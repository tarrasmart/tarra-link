package linkfwd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

func TestPortsInReadsPrintedLoopbackAddresses(t *testing.T) {
	out := []byte("  \x1b[32m➜\x1b[39m  \x1b[1mLocal\x1b[22m:   \x1b[36mhttp://localhost:\x1b[1m5173\x1b[22m/\x1b[39m\r\n" +
		"Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ...\n" +
		"listening on http://127.0.0.1:4321 and http://[::1]:4321\n" +
		"remote http://192.168.1.4:9999 is not loopback; localhost:5173 again\n")
	if got, want := PortsIn(out), []int{5173, 8000, 4321}; !reflect.DeepEqual(got, want) {
		t.Fatalf("PortsIn = %v, want %v", got, want)
	}
}

func TestLoopbackFindsAnsweringPortsAndConnectsOnlyToLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	closed := freePort(t)
	l := &Loopback{Printed: func() []Server { return []Server{{Port: port, Name: "claude"}, {Port: closed}, {Port: 0}} }}
	found := map[int]string{}
	for _, s := range l.Servers(context.Background()) {
		found[s.Port] = s.Name
	}
	if name, ok := found[port]; !ok || name != "claude" {
		t.Fatalf("listening port %d not found with its name: %v", port, found)
	}
	if _, ok := found[closed]; ok {
		t.Fatalf("closed port %d listed", closed)
	}
	if _, err := l.Connect(context.Background(), closed); err == nil {
		t.Fatal("connected where nothing answers")
	}
	c, err := l.Connect(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	if ra := c.(net.Conn).RemoteAddr().(*net.TCPAddr); !ra.IP.IsLoopback() {
		t.Fatalf("connected to %v", ra)
	}
	_ = c.Close()
	for _, h := range loopbacks {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			t.Fatalf("%s is not a loopback address", h)
		}
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// pipeSock is one end of an in-memory connection whose writes block until read, like a full socket buffer.
type pipeSock struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p pipeSock) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipeSock) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p pipeSock) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func pipePair() (pipeSock, pipeSock) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return pipeSock{ar, aw}, pipeSock{br, bw}
}

type sink struct {
	mu     sync.Mutex
	frames []linkmux.Frame
	more   chan struct{}
}

func newSink() *sink { return &sink{more: make(chan struct{}, 1)} }

func (s *sink) all() []linkmux.Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]linkmux.Frame(nil), s.frames...)
}

func (s *sink) send(f linkmux.Frame) error {
	if _, err := f.Encode(); err != nil {
		return err
	}
	s.mu.Lock()
	s.frames = append(s.frames, f)
	s.mu.Unlock()
	select {
	case s.more <- struct{}{}:
	default:
	}
	return nil
}

// wait returns the frames once cond holds for them.
func (s *sink) wait(t *testing.T, what string, cond func([]linkmux.Frame) bool) []linkmux.Frame {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		s.mu.Lock()
		all := append([]linkmux.Frame(nil), s.frames...)
		s.mu.Unlock()
		if cond(all) {
			return all
		}
		select {
		case <-s.more:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("%s never happened; frames %v", what, all)
		}
	}
}

func credited(fs []linkmux.Frame) int {
	n := 0
	for _, f := range fs {
		if f.Type == linkmux.TypeCredit {
			n += int(f.CreditBytes())
		}
	}
	return n
}

func dataOf(fs []linkmux.Frame) []byte {
	var b []byte
	for _, f := range fs {
		if f.Type == linkmux.TypeData {
			b = append(b, f.Payload...)
		}
	}
	return b
}

func has(fs []linkmux.Frame, typ byte) bool {
	for _, f := range fs {
		if f.Type == typ {
			return true
		}
	}
	return false
}

func TestStreamCreditsOnlyAfterTheWriteAndKeepsThePeersWindow(t *testing.T) {
	here, server := pipePair()
	out := newSink()
	ended := make(chan struct{})
	s := NewStream(1, out.send, func() { close(ended) })
	s.Start(func() (io.ReadWriteCloser, error) { return here, nil })

	// Peer to server: nothing is credited while the server has not read the bytes.
	s.OnFrame(linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: []byte("GET / HTTP/1.1\r\n\r\n")})
	time.Sleep(100 * time.Millisecond)
	if n := credited(out.all()); n != 0 {
		t.Fatalf("credited %d bytes before the write", n)
	}
	got := make([]byte, 18)
	if _, err := io.ReadFull(server, got); err != nil || string(got) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("server read %q, %v", got, err)
	}
	out.wait(t, "credit after the write", func(fs []linkmux.Frame) bool { return credited(fs) == 18 })

	// Server to peer: 300 KB stops at the 256 KB window, in frames of at most 16 KB, until credit comes.
	body := bytes.Repeat([]byte("0123456789abcdef"), 300*1024/16)
	go func() { _, _ = server.Write(body) }()
	out.wait(t, "the window filled", func(fs []linkmux.Frame) bool { return len(dataOf(fs)) == linkmux.InitialWindow })
	time.Sleep(100 * time.Millisecond)
	if n := len(dataOf(out.all())); n != linkmux.InitialWindow {
		t.Fatalf("sent %d bytes over a window of %d", n, linkmux.InitialWindow)
	}
	for _, f := range out.all() {
		if f.Type == linkmux.TypeData && len(f.Payload) > Chunk {
			t.Fatalf("DATA of %d bytes", len(f.Payload))
		}
	}
	s.OnFrame(linkmux.Credit(1, linkmux.InitialWindow))
	out.wait(t, "the rest", func(fs []linkmux.Frame) bool { return len(dataOf(fs)) == len(body) })
	if !bytes.Equal(dataOf(out.all()), body) {
		t.Fatal("bytes changed on the way")
	}

	// The server's end sends CLOSE and ends the stream.
	_ = server.Close()
	out.wait(t, "CLOSE", func(fs []linkmux.Frame) bool { return has(fs, linkmux.TypeClose) })
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end")
	}
}

func TestStreamWritesWhatCameBeforeThePeersClose(t *testing.T) {
	here, server := pipePair()
	out := newSink()
	ended := make(chan struct{})
	s := NewStream(3, out.send, func() { close(ended) })
	s.Start(func() (io.ReadWriteCloser, error) { return here, nil })
	s.OnFrame(linkmux.Frame{Type: linkmux.TypeData, Stream: 3, Payload: []byte("last words")})
	s.OnFrame(linkmux.Frame{Type: linkmux.TypeClose, Stream: 3})
	got, err := io.ReadAll(server)
	if err != nil || string(got) != "last words" {
		t.Fatalf("server read %q, %v", got, err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end")
	}
}

func resetCode(t *testing.T, fs []linkmux.Frame) string {
	t.Helper()
	for _, f := range fs {
		if f.Type == linkmux.TypeReset {
			m, err := linkcodec.ParseObject(f.Payload)
			if err != nil {
				t.Fatal(err)
			}
			code, _ := m["code"].(string)
			return code
		}
	}
	return ""
}

func TestStreamResetsWhenNothingAnswersOrThePeerOverruns(t *testing.T) {
	out := newSink()
	ended := make(chan struct{})
	s := NewStream(5, out.send, func() { close(ended) })
	s.Start(func() (io.ReadWriteCloser, error) { return nil, errors.New("refused") })
	fs := out.wait(t, "RESET", func(fs []linkmux.Frame) bool { return has(fs, linkmux.TypeReset) })
	if c := resetCode(t, fs); c != CodeNotFound {
		t.Fatalf("reset %q", c)
	}
	<-ended

	// A peer that sends past the 256 KB it was given while the socket does not read is reset with too_large.
	here, server := pipePair()
	defer server.Close()
	out = newSink()
	ended = make(chan struct{})
	s = NewStream(7, out.send, func() { close(ended) })
	s.Start(func() (io.ReadWriteCloser, error) { return here, nil })
	chunk := bytes.Repeat([]byte{'x'}, Chunk)
	for i := 0; i <= linkmux.InitialWindow/Chunk+1; i++ {
		s.OnFrame(linkmux.Frame{Type: linkmux.TypeData, Stream: 7, Payload: chunk})
	}
	fs = out.wait(t, "RESET", func(fs []linkmux.Frame) bool { return has(fs, linkmux.TypeReset) })
	if c := resetCode(t, fs); c != linkcodec.CodeTooLarge {
		t.Fatalf("reset %q", c)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end")
	}
}

func TestStreamDownClosesTheSocket(t *testing.T) {
	here, server := pipePair()
	out := newSink()
	s := NewStream(9, out.send, func() {})
	s.Start(func() (io.ReadWriteCloser, error) { return here, nil })
	time.Sleep(50 * time.Millisecond)
	s.Down()
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Fatal("socket still open after Down")
	}
	<-s.Done()
	if fs := out.all(); has(fs, linkmux.TypeData) {
		t.Fatalf("frames after Down: %v", fs)
	}
}

func TestPortOfTakesOnlyPortsInRange(t *testing.T) {
	for v, ok := range map[int64]bool{0: false, 1: true, 5173: true, 65535: true, 65536: false, -1: false} {
		_, got := PortOf(map[string]any{"port": v})
		if got != ok {
			t.Fatalf("port %d: %v", v, got)
		}
	}
	if _, ok := PortOf(map[string]any{"port": "5173"}); ok {
		t.Fatal("a string port accepted")
	}
}
