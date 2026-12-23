//go:build !windows

package host

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

func startShell(t *testing.T, p *fakePeer, id int64) string {
	t.Helper()
	p.control(map[string]any{"id": id, "op": "session.start", "kind": "shell", "cols": int64(80), "rows": int64(24)})
	a := p.answer(t, id)
	if a["ok"] != true {
		t.Fatalf("session.start: %v", a)
	}
	return a["session"].(string)
}

// resetCode waits for a RESET on stream and returns its code.
func resetCode(t *testing.T, p *fakePeer, stream uint32) string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-p.out:
			if f.Stream == stream && f.Type == linkmux.TypeReset {
				m, _ := linkcodec.ParseObject(f.Payload)
				code, _ := m["code"].(string)
				return code
			}
		case <-deadline:
			t.Fatalf("no RESET on stream %d", stream)
		}
	}
}

// ping proves the connection still answers after abuse.
func ping(t *testing.T, p *fakePeer, id int64) {
	t.Helper()
	p.control(map[string]any{"id": id, "op": "session.list"})
	if a := p.answer(t, id); a["ok"] != true {
		t.Fatalf("connection stopped answering: %v", a)
	}
}

// Garbage on the control stream (not JSON, not an object, wrong field types, a huge id) is dropped or refused, never
// a panic, and the connection goes on answering.
func TestGarbageControlMessagesDoNotBreakTheConnection(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	for _, raw := range []string{`{`, `[]`, `"x"`, `null`, `42`, ``, `{"op":42}`, `{"id":{},"op":"session.start"}`, `{"id":1,"op":"session.stop","session":7}`,
		`{"id":2,"op":"approval.answer","request":[],"decision":{}}`, `{"id":3,"op":"session.start","kind":{"a":1}}`,
		`{"id":4,"op":"session.signal","session":"nope","signal":"KILL"}`, `{"id":5,"op":"transfer.offer"}`} {
		p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: 0, Payload: []byte(raw)}
	}
	ping(t, p, 100)
}

// A stream ID the peer reuses, one with the wrong parity, and the 65th open terminal each end with their own code, and
// DATA, CREDIT and CLOSE on streams that were never opened are ignored.
func TestStreamAbuseIsRefusedWithCodes(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	sid := startShell(t, p, 1)
	open := func(stream uint32) {
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: stream, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	}
	open(1)
	open(1)
	if code := resetCode(t, p, 1); code != linkmux.CodeBadStream {
		t.Fatalf("reused stream: %q", code)
	}
	open(2)
	if code := resetCode(t, p, 2); code != linkmux.CodeBadStream {
		t.Fatalf("wrong parity: %q", code)
	}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 3, Payload: []byte("not json")}
	if code := resetCode(t, p, 3); code == "" {
		t.Fatal("garbage OPEN payload")
	}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 5, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": "no-such-session", "mode": "view"})}
	if code := resetCode(t, p, 5); code == "" {
		t.Fatal("OPEN of an unknown session")
	}
	for _, f := range []linkmux.Frame{
		{Type: linkmux.TypeData, Stream: 99, Payload: []byte("x")}, linkmux.Credit(99, 5),
		{Type: linkmux.TypeClose, Stream: 99}, {Type: linkmux.TypeReset, Stream: 99}, {Type: linkmux.TypePing, Stream: 0, Payload: make([]byte, 8)},
		{Type: linkmux.TypeData, Stream: 1, Payload: nil}, {Type: linkmux.TypeData, Stream: 1, Payload: []byte{subResize, 0xff, 0xff, 0xff, 0xff}},
		{Type: linkmux.TypeData, Stream: 1, Payload: []byte{subResize, 1}}, {Type: linkmux.TypeData, Stream: 1, Payload: []byte{0xee}},
	} {
		p.in <- f
	}
	ping(t, p, 101)
}

// The peer may hold 64 streams; the next OPEN is refused as busy and a closed stream's ID is never accepted again.
func TestTheSixtyFifthStreamIsBusy(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	sid := startShell(t, p, 1)
	for i := 0; i < linkmux.MaxOpenStreams; i++ {
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: uint32(2*i + 1), Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1001, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	if code := resetCode(t, p, 1001); code != linkcodec.CodeBusy {
		t.Fatalf("65th stream: %q", code)
	}
	p.in <- linkmux.Frame{Type: linkmux.TypeClose, Stream: 1}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	if code := resetCode(t, p, 1); code != linkmux.CodeBadStream {
		t.Fatalf("closed id reused: %q", code)
	}
}

// Stopping or signalling a session that does not exist, or with a signal outside INT and TERM, is refused with an
// answer the phone can show.
func TestStopAndSignalOfWhatIsNotThere(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	p.control(map[string]any{"id": int64(1), "op": "session.stop", "session": "none", "how": "force"})
	if a := p.answer(t, 1); a["ok"] != false {
		t.Fatalf("stop of nothing: %v", a)
	}
	sid := startShell(t, p, 2)
	p.control(map[string]any{"id": int64(3), "op": "session.signal", "session": sid, "signal": "KILL"})
	a := p.answer(t, 3)
	e, _ := a["error"].(map[string]any)
	if a["ok"] != false || e["code"] != linkcodec.CodeMalformed {
		t.Fatalf("signal KILL: %v", a)
	}
}

// A peer that drops with a viewer open ends the connection's work: after many connect-view-drop rounds against one
// session no goroutine stays behind, and the session itself keeps running for the next connection.
func TestPeerDropsMidSessionLeaveNoGoroutinesAndTheSessionRuns(t *testing.T) {
	h, first := newHost(t, &UnixBackend{NoTmux: true})
	sid := startShell(t, first, 1)
	close(first.done)
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 15; i++ {
		p := newPeer()
		ctx, cancel := context.WithCancel(context.Background())
		finished := make(chan struct{})
		go func() { h.Serve(ctx, p, nil); close(finished) }()
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "input"})}
		p.in <- input(1, "echo round\r")
		time.Sleep(20 * time.Millisecond)
		if i%2 == 0 {
			close(p.done) // the network dropped
		} else {
			cancel() // the connector side ended it
		}
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatal("Serve did not return after the peer dropped")
		}
		cancel()
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+3 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+3 {
		t.Fatalf("goroutines %d -> %d after 15 dropped connections", before, n)
	}
	if s, ok := h.Session(sid); !ok || s.Ended() {
		t.Fatal("the session did not survive the drops")
	}
}

// A connection whose frame channel closes (the transport ended it) returns without a panic even mid-request.
func TestFramesChannelClosingEndsServe(t *testing.T) {
	h, _ := newHost(t, &UnixBackend{NoTmux: true})
	p := newPeer()
	finished := make(chan struct{})
	go func() { h.Serve(context.Background(), p, nil); close(finished) }()
	p.control(map[string]any{"id": int64(1), "op": "session.list"})
	close(p.in)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve ignores a closed frame channel")
	}
}

// Stop of a session that already ended (a second Stop, or after the shell exited by itself) answers ok, and a
// stopped session reads stopped at once.
func TestStopTwiceAndStopAfterTheShellExitedAnswerOk(t *testing.T) {
	h, p := newHost(t, &UnixBackend{NoTmux: true})
	sid := startShell(t, p, 1)
	p.control(map[string]any{"id": int64(2), "op": "session.stop", "session": sid, "how": "force"})
	if a := p.answer(t, 2); a["ok"] != true {
		t.Fatalf("first stop: %v", a)
	}
	if s, _ := h.Session(sid); s.State() != StateStopped {
		t.Fatalf("state right after stop: %s", s.State())
	}
	p.control(map[string]any{"id": int64(3), "op": "session.stop", "session": sid, "how": "stop"})
	if a := p.answer(t, 3); a["ok"] != true {
		t.Fatalf("second stop: %v", a)
	}
	own := startShell(t, p, 4)
	s, _ := h.Session(own)
	if _, err := s.term.Write([]byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	if !s.waitEnded(10 * time.Second) {
		t.Fatal("the shell did not exit")
	}
	p.control(map[string]any{"id": int64(5), "op": "session.stop", "session": own, "how": "stop"})
	if a := p.answer(t, 5); a["ok"] != true {
		t.Fatalf("stop after the shell exited: %v", a)
	}
}
