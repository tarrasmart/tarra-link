//go:build !windows

package host

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

func hostSession(t *testing.T, backend Backend) {
	_, p := newHost(t, backend)
	p.control(map[string]any{"id": int64(5), "op": "session.start", "kind": "shell", "cols": int64(80), "rows": int64(24)})
	a := p.answer(t, 5)
	if a["ok"] != true {
		t.Fatalf("session.start: %v", a)
	}
	sid := a["session"].(string)
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{
		"kind": "terminal", "session": sid, "mode": "input", "cols": int64(80), "rows": int64(24),
	})}
	p.in <- input(1, "echo marker-$((40+2))\r")
	p.output(t, 1, "marker-42")
	// Resize and a second viewer in view mode, whose keys are dropped.
	resize := []byte{subResize, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(resize[1:], 100)
	binary.BigEndian.PutUint16(resize[3:], 30)
	p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: resize}
	p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 3, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	p.in <- input(3, "echo dropped-$((1+1))\r")
	p.in <- input(1, "stty size\r")
	p.output(t, 1, "30 100")
	p.control(map[string]any{"id": int64(6), "op": "session.list"})
	list := p.answer(t, 6)
	if s, _ := list["sessions"].([]any); len(s) != 1 {
		t.Fatalf("session.list: %v", list)
	}
	p.control(map[string]any{"id": int64(7), "op": "session.stop", "session": sid, "how": "force"})
	if a := p.answer(t, 7); a["ok"] != true {
		t.Fatalf("session.stop: %v", a)
	}
}

func TestHostsAShellSessionInAPTY(t *testing.T) {
	hostSession(t, &UnixBackend{NoTmux: true})
}

func TestHostsAShellSessionInTmux(t *testing.T) {
	if tmuxVersion() == "" {
		t.Skip("tmux 3.0 or later is not installed on this computer")
	}
	hostSession(t, &UnixBackend{})
}

func TestAgentSessionWithoutTmuxIsRefused(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	p.control(map[string]any{"id": int64(9), "op": "session.start", "kind": "agent", "agent": "claude"})
	a := p.answer(t, 9)
	if e, _ := a["error"].(map[string]any); a["ok"] != false || e["code"] != CodeTmuxMissing {
		t.Fatalf("want tmux_missing, got %v", a)
	}
}

func TestUnknownAndForeignOpsAreRefused(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	p.control(map[string]any{"id": int64(1), "op": "no.such.op"})
	if a := p.answer(t, 1); a["ok"] != false {
		t.Fatalf("unknown op accepted: %v", a)
	}
	p.control(map[string]any{"id": int64(2), "op": "state", "session": "x", "state": "running"})
	if a := p.answer(t, 2); a["ok"] != false {
		t.Fatalf("state from a peer accepted: %v", a)
	}
}

func TestApprovalAnsweredFromThePhone(t *testing.T) {
	h, p := newHost(t, &UnixBackend{NoTmux: true})
	woke := make(chan string, 1)
	h.Approvals.Attention = func(s string) { woke <- s }
	got := make(chan string, 1)
	go func() {
		got <- h.Approvals.Hold(map[string]any{"requestId": "r1", "sessionId": "s1", "kind": "permission"}, 5*time.Second)
	}()
	if s := <-woke; s != "s1" {
		t.Fatalf("attention for %q", s)
	}
	p.control(map[string]any{"id": int64(3), "op": "approval.list", "session": "s1"})
	if l := p.answer(t, 3)["requests"].([]any); len(l) != 1 {
		t.Fatalf("approval.list: %v", l)
	}
	p.control(map[string]any{"id": int64(4), "op": "approval.answer", "request": "r1", "decision": "approve"})
	if a := p.answer(t, 4); a["ok"] != true {
		t.Fatalf("approval.answer: %v", a)
	}
	if d := <-got; d != DecisionApprove {
		t.Fatalf("decision %q", d)
	}
	p.control(map[string]any{"id": int64(5), "op": "approval.answer", "request": "r1", "decision": "deny"})
	if e, _ := p.answer(t, 5)["error"].(map[string]any); e["code"] != CodeAnswerLate {
		t.Fatal("a second answer was not late")
	}
}
