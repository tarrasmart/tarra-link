package host

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkfwd"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// linkPeer is the viewing device's end in memory, with an optional role (a share connection).
type linkPeer struct {
	in   chan linkmux.Frame
	out  chan linkmux.Frame
	done chan struct{}
	role *linkmux.Role
}

func (p *linkPeer) Frames() <-chan linkmux.Frame { return p.in }
func (p *linkPeer) Done() <-chan struct{}        { return p.done }
func (p *linkPeer) Send(_ context.Context, f linkmux.Frame) error {
	if _, err := f.Encode(); err != nil {
		return err
	}
	p.out <- f
	return nil
}

type rolePeer struct{ *linkPeer }

func (p rolePeer) Role() linkmux.Role { return *p.role }

// servePreviews serves a host whose previews reach this computer's loopback; role nil is an own device.
func servePreviews(t *testing.T, role *linkmux.Role, previews linkfwd.Previews) *linkPeer {
	t.Helper()
	h := &Host{Name: "test", Approvals: NewApprovals(), Clock: func() int64 { return time.Now().UnixMilli() }, Previews: previews}
	p := &linkPeer{in: make(chan linkmux.Frame, 256), out: make(chan linkmux.Frame, 4096), done: make(chan struct{}), role: role}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var peer Peer = p
	if role != nil {
		peer = rolePeer{p}
	}
	go h.Serve(ctx, peer, nil)
	return p
}

func (p *linkPeer) call(t *testing.T, id int64, m map[string]any) map[string]any {
	t.Helper()
	m["id"] = id
	p.in <- linkmux.Frame{Type: linkmux.TypeData, Payload: linkcodec.JCS(m)}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-p.out:
			if f.Stream != 0 || f.Type != linkmux.TypeData {
				continue
			}
			a, _ := linkcodec.ParseObject(f.Payload)
			if re, err := linkcodec.Int(a, "re"); err == nil && re == id {
				return a
			}
		case <-deadline:
			t.Fatalf("no answer to %v", m)
		}
	}
}

func errCode(a map[string]any) string {
	e, _ := a["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// devServer is an HTTP server on 127.0.0.1 that counts its connections.
func devServer(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "<h1>hello from %s</h1>", r.URL.Path)
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				conns.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port, &conns
}

// fetch sends one GET through forward stream id and reads the response, crediting what it reads.
func (p *linkPeer) fetch(t *testing.T, stream uint32, port int, path string) string {
	t.Helper()
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: stream, Payload: linkcodec.JCS(map[string]any{"kind": "forward", "port": int64(port)})}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", path, port)
	p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: stream, Payload: []byte(req)}
	var got strings.Builder
	creditedBack := 0
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-p.out:
			if f.Stream != stream {
				continue
			}
			switch f.Type {
			case linkmux.TypeData:
				got.Write(f.Payload)
				p.in <- linkmux.Credit(stream, uint32(len(f.Payload)))
			case linkmux.TypeCredit:
				creditedBack += int(f.CreditBytes())
			case linkmux.TypeClose:
				if creditedBack != len(req) {
					t.Fatalf("credited %d of %d request bytes", creditedBack, len(req))
				}
				return got.String()
			case linkmux.TypeReset:
				t.Fatalf("stream reset: %s", f.Payload)
			}
		case <-deadline:
			t.Fatalf("no response; got %q", got.String())
		}
	}
}

func TestAComputerServesAPreviewThroughTheEncryptedChannel(t *testing.T) {
	port, _ := devServer(t)
	closed := func() int {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	}()
	p := servePreviews(t, nil, &linkfwd.Loopback{Printed: func() []linkfwd.Server {
		return []linkfwd.Server{{Port: port, Name: "claude"}, {Port: closed}}
	}})

	a := p.call(t, 1, map[string]any{"op": "preview.list"})
	servers, _ := a["servers"].([]any)
	found := false
	for _, s := range servers {
		d := s.(map[string]any)
		n, _ := linkcodec.Int(d, "port")
		if int(n) == closed {
			t.Fatalf("closed port listed: %v", a)
		}
		if int(n) == port && d["name"] == "claude" {
			found = true
		}
	}
	if a["ok"] != true || !found {
		t.Fatalf("preview.list: %v", a)
	}
	if a := p.call(t, 2, map[string]any{"op": "forward.open", "port": int64(port)}); a["ok"] != true {
		t.Fatalf("forward.open: %v", a)
	}
	if a := p.call(t, 3, map[string]any{"op": "forward.open", "port": int64(closed)}); errCode(a) != linkfwd.CodeNotFound {
		t.Fatalf("forward.open on a closed port: %v", a)
	}
	if a := p.call(t, 4, map[string]any{"op": "forward.open", "port": int64(70000)}); errCode(a) != linkcodec.CodeMalformed {
		t.Fatalf("forward.open out of range: %v", a)
	}

	resp := p.fetch(t, 1, port, "/")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") || !strings.Contains(resp, "<h1>hello from /</h1>") {
		t.Fatalf("response %q", resp)
	}
	// Three at once, as a page loads its assets.
	for i, id := range []uint32{3, 5, 7} {
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: id, Payload: linkcodec.JCS(map[string]any{"kind": "forward", "port": int64(port)})}
		req := fmt.Sprintf("GET /asset%d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", i)
		p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: id, Payload: []byte(req)}
	}
	bodies := map[uint32]*strings.Builder{3: {}, 5: {}, 7: {}}
	closedStreams := 0
	deadline := time.After(10 * time.Second)
	for closedStreams < 3 {
		select {
		case f := <-p.out:
			b, ok := bodies[f.Stream]
			if !ok {
				continue
			}
			switch f.Type {
			case linkmux.TypeData:
				b.Write(f.Payload)
				p.in <- linkmux.Credit(f.Stream, uint32(len(f.Payload)))
			case linkmux.TypeClose:
				closedStreams++
			case linkmux.TypeReset:
				t.Fatalf("stream %d reset: %s", f.Stream, f.Payload)
			}
		case <-deadline:
			t.Fatal("assets did not load")
		}
	}
	for id, b := range bodies {
		if !strings.Contains(b.String(), "200 OK") || !strings.Contains(b.String(), "hello from /asset") {
			t.Fatalf("stream %d: %q", id, b.String())
		}
	}
}

func TestARoleBelowDeveloperGetsNoPreviewAndNeverReachesTheServer(t *testing.T) {
	port, conns := devServer(t)
	for _, r := range []linkmux.Role{linkmux.RoleView, linkmux.RoleInput, linkmux.RoleWorkspace} {
		role := r
		p := servePreviews(t, &role, &linkfwd.Loopback{})
		if a := p.call(t, 1, map[string]any{"op": "preview.list"}); errCode(a) != linkcodec.CodeRoleDenied {
			t.Fatalf("%s preview.list: %v", role, a)
		}
		if a := p.call(t, 2, map[string]any{"op": "forward.open", "port": int64(port)}); errCode(a) != linkcodec.CodeRoleDenied {
			t.Fatalf("%s forward.open: %v", role, a)
		}
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{"kind": "forward", "port": int64(port)})}
		p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: []byte("GET / HTTP/1.1\r\n\r\n")}
		select {
		case f := <-p.out:
			m, _ := linkcodec.ParseObject(f.Payload)
			if f.Type != linkmux.TypeReset || f.Stream != 1 || m["code"] != linkcodec.CodeRoleDenied {
				t.Fatalf("%s OPEN forward: %v %s", role, f, f.Payload)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s OPEN forward not refused", role)
		}
	}
	// Developer gets the list (a share of a project).
	dev := linkmux.RoleDeveloper
	if a := servePreviews(t, &dev, &linkfwd.Loopback{}).call(t, 1, map[string]any{"op": "preview.list"}); a["ok"] != true {
		t.Fatalf("developer preview.list: %v", a)
	}
	time.Sleep(100 * time.Millisecond)
	if n := conns.Load(); n != 0 {
		t.Fatalf("the dev server saw %d connections from refused peers", n)
	}
}

func TestAComputerWithoutPreviewsRefusesThem(t *testing.T) {
	p := servePreviews(t, nil, nil)
	if a := p.call(t, 1, map[string]any{"op": "preview.list"}); errCode(a) != CodeInternal {
		t.Fatalf("preview.list: %v", a)
	}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{"kind": "forward", "port": int64(3000)})}
	f := <-p.out
	if f.Type != linkmux.TypeReset {
		t.Fatalf("OPEN forward: %v", f)
	}
}

func TestForwardStreamsEndWithTheConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	p := servePreviews(t, nil, &linkfwd.Loopback{})
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{"kind": "forward", "port": int64(port)})}
	p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: []byte("ping\n")}
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection")
	}
	defer c.Close()
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "ping\n" {
		t.Fatalf("read %q, %v", line, err)
	}
	// The channel drops: a TCP connection cannot continue on a new Noise session.
	close(p.done)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("connection still open after the drop: %v", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
