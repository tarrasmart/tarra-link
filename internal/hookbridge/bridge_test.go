//go:build !windows

package hookbridge

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/recipes"
)

const claudeHooks = `{
  "events": {
    "PermissionRequest": { "kind": "decide", "decide": "permission" },
    "PreToolUse": { "kind": "decide", "decide": "guard" },
    "Stop": { "kind": "event", "name": "stop", "textPointer": "/last_assistant_message" }
  },
  "decisionOutput": {
    "PermissionRequest": {
      "allow": { "stdout": { "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": { "behavior": "allow" } } }, "exit": 0 },
      "deny": { "stdout": { "hookSpecificOutput": { "decision": { "behavior": "deny", "message": "{reason}" } } }, "exit": 0 },
      "none": { "stdout": null, "exit": 0 }
    },
    "PreToolUse": {
      "allow": { "stdout": null, "exit": 0 },
      "deny": { "stdout": null, "stderr": "{reason}", "exit": 2 },
      "none": { "stdout": null, "exit": 0 }
    }
  },
  "toolMap": { "Bash": { "action": "run_command", "command": "/tool_input/command" } },
  "timeoutSeconds": 40
}`

type bench struct {
	h    *host.Host
	s    *host.Session
	sock string
	rec  *recipes.Recipe
}

func newBench(t *testing.T) *bench {
	t.Helper()
	t.Setenv("SHELL", "/bin/sh")
	dir := t.TempDir()
	h := &host.Host{Backend: &host.UnixBackend{NoTmux: true}, Approvals: host.NewApprovals(), Clock: func() int64 { return time.Now().UnixMilli() }, RunDir: dir}
	h.Start()
	s, err := h.StartSession("shell", "", "", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	var hooks recipes.Hooks
	if err := json.Unmarshal([]byte(claudeHooks), &hooks); err != nil {
		t.Fatal(err)
	}
	rec := &recipes.Recipe{ID: "claude", Kind: "agent", Hooks: &hooks}
	ln, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Host: h, Clock: h.Clock, Hold: 300 * time.Millisecond, Recipe: func(a string) (*recipes.Recipe, bool) { return rec, a == "claude" }}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ln.Close()
		h.Detach()
	})
	return &bench{h: h, s: s, sock: Path(dir), rec: rec}
}

func (b *bench) call(event, mode, stdin string, env map[string]string) (int, string, string) {
	vars := map[string]string{"TARRA_SESSION": b.s.ID, "TARRA_TOKEN": b.s.Token, "TARRA_HOOK_SOCKET": b.sock, "TARRA_GUARD_HOOKS": b.rec.GuardHooks()}
	for k, v := range env {
		vars[k] = v
	}
	var out, errOut bytes.Buffer
	h := &Helper{
		Agent: "claude", Event: event, Mode: mode, Version: "1.0.0",
		Env:   func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut, Dial: Dial,
	}
	return h.Run(), out.String(), errOut.String()
}

// answerNext answers the next held request with decision.
func (b *bench) answerNext(t *testing.T, decision string) chan map[string]any {
	seen := make(chan map[string]any, 1)
	go func() {
		for range 200 {
			if l := b.h.Approvals.List(b.s.ID); len(l) > 0 {
				r := l[0].(map[string]any)
				seen <- r
				_ = b.h.Approvals.Answer(r["requestId"].(string), decision)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return seen
}

func TestPermissionApprovedOnThePhone(t *testing.T) {
	b := newBench(t)
	seen := b.answerNext(t, host.DecisionApprove)
	code, out, _ := b.call("PermissionRequest", "wait", `{"tool_name":"Bash","tool_input":{"command":"npm install"}}`, nil)
	if code != 0 || !strings.Contains(out, `"behavior":"allow"`) {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	r := <-seen
	if r["command"] != "npm install" || r["action"] != "run_command" || r["kind"] != "permission" {
		t.Fatalf("approval request %v", r)
	}
}

func TestDeniedPermissionCarriesTheReason(t *testing.T) {
	b := newBench(t)
	b.answerNext(t, host.DecisionDeny)
	code, out, _ := b.call("PermissionRequest", "wait", `{"tool_name":"Bash"}`, nil)
	if code != 0 || !strings.Contains(out, "Denied by the user in AI Code.") {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func TestUnansweredGuardDeniesAndPermissionPasses(t *testing.T) {
	b := newBench(t)
	code, _, errOut := b.call("PreToolUse", "guard", `{"tool_name":"Bash"}`, nil)
	if code != 2 || !strings.Contains(errOut, "No answer") {
		t.Fatalf("guard: exit %d, stderr %q", code, errOut)
	}
	code, out, _ := b.call("PermissionRequest", "wait", `{}`, nil)
	if code != 0 || out != "" {
		t.Fatalf("permission: exit %d, stdout %q", code, out)
	}
}

func TestHelperFailsClosedForGuardsOnly(t *testing.T) {
	b := newBench(t)
	gone := map[string]string{"TARRA_HOOK_SOCKET": b.sock + ".missing"}
	if code, _, errOut := b.call("PreToolUse", "guard", `{}`, gone); code != 2 || !strings.Contains(errOut, guardMessage) {
		t.Fatalf("guard without the connector: exit %d %q", code, errOut)
	}
	if code, out, _ := b.call("PermissionRequest", "wait", `{}`, gone); code != 0 || out != "" {
		t.Fatalf("permission without the connector: exit %d %q", code, out)
	}
	if code, _, _ := b.call("Stop", "", `{}`, gone); code != 0 {
		t.Fatal("event without the connector blocked")
	}
	wrong := map[string]string{"TARRA_TOKEN": "forged"}
	if code, _, _ := b.call("PreToolUse", "guard", `{}`, wrong); code != 2 {
		t.Fatal("a forged token was not refused")
	}
	outside := map[string]string{"TARRA_SESSION": ""}
	if code, out, errOut := b.call("PreToolUse", "guard", `{}`, outside); code != 0 || out != "" || errOut != "" {
		t.Fatal("an agent outside AI Code was affected")
	}
}

func TestStopEventReachesAttention(t *testing.T) {
	b := newBench(t)
	if code, _, _ := b.call("Stop", "", `{"last_assistant_message":"All tests pass."}`, nil); code != 0 {
		t.Fatal("event failed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, events := b.h.Approvals.Fetch()
		if len(events) == 1 {
			if e := events[0].(map[string]any); e["text"] != "All tests pass." || e["event"] != "stop" {
				t.Fatalf("event %v", e)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no attention event")
}
