package hookbridge

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Waits of the helper: 200 ms for an event's ack (2 s after a prompt), 35 s for a decision.
const (
	ackWait      = 200 * time.Millisecond
	promptWait   = 2 * time.Second
	decisionWait = 35 * time.Second
	guardMessage = "AI Code couldn't check this action."
)

// Helper is one call of `tarra-link hook <agent> <event> [wait|guard]`.
type Helper struct {
	Agent   string
	Event   string
	Mode    string // "", "wait" (permission) or "guard"
	Version string
	// Env looks up an environment variable (os.LookupEnv).
	Env    func(string) (string, bool)
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Dial   func(path string) (net.Conn, error)
}

// guard tells whether a failure must block: the `guard` argument, `TARRA_GUARD_HOOKS` naming this hook, or a missing
// `TARRA_GUARD_HOOKS` altogether. It also returns the blocking code (default 2).
func (h *Helper) guard() (bool, int) {
	list, set := h.Env("TARRA_GUARD_HOOKS")
	code := 2
	listed := false
	for _, item := range strings.Fields(list) {
		name, c, _ := strings.Cut(item, "=")
		if name == h.Agent+":"+h.Event {
			listed = true
			if n, err := strconv.Atoi(c); err == nil && n > 0 && n < 256 {
				code = n
			}
		}
	}
	return h.Mode == "guard" || listed || !set, code
}

func (h *Helper) getenv(k string) string {
	v, _ := h.Env(k)
	return v
}

// Run runs the call and returns the exit code.
func (h *Helper) Run() int {
	session := h.getenv("TARRA_SESSION")
	if session == "" {
		// An agent run outside AI Code is unaffected.
		return 0
	}
	guard, code := h.guard()
	failed := func() int {
		if guard {
			fmt.Fprintln(h.Stderr, guardMessage)
			return code
		}
		return 0
	}
	in, err := io.ReadAll(io.LimitReader(h.Stdin, MaxFrame+1))
	if err != nil || len(in) > MaxFrame {
		return failed()
	}
	var payload any
	if len(strings.TrimSpace(string(in))) > 0 && json.Unmarshal(in, &payload) != nil {
		return failed()
	}
	c, err := h.Dial(h.getenv("TARRA_HOOK_SOCKET"))
	if err != nil {
		return failed()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(decisionWait))
	err = writeFrame(c, map[string]any{
		"t": "hello", "v": BridgeV, "helper": HelperName, "helperVersion": h.Version, "session": session,
		"token": h.getenv("TARRA_TOKEN"), "agent": h.Agent, "event": h.Event, "pid": os.Getppid(),
	})
	if err != nil {
		return failed()
	}
	hello, err := readFrame(c)
	if err != nil || hello["t"] != "hello" || hello["ok"] != true {
		return failed()
	}
	hook, _ := hello["hook"].(map[string]any)
	if hook == nil {
		// Unknown to the runtime: a guard denies, an event passes.
		return failed()
	}
	if k, _ := hook["kind"].(string); k == "guard" {
		guard = true
	}
	switch hook["t"] {
	case "event":
		name, _ := hook["name"].(string)
		wait := ackWait
		if name == "prompt_submitted" {
			wait = promptWait
		}
		_ = c.SetDeadline(time.Now().Add(wait))
		if writeFrame(c, map[string]any{"t": "event", "id": 1, "name": name, "payload": payload}) == nil {
			_, _ = readFrame(c)
		}
		return 0
	case "status":
		if writeFrame(c, map[string]any{"t": "status", "id": 1, "payload": payload}) != nil {
			return 0
		}
		if ack, err := readFrame(c); err == nil {
			if line, _ := ack["line"].(string); line != "" {
				fmt.Fprintln(h.Stdout, line)
			}
		}
		return 0
	case "decide":
		kind := "permission"
		if guard {
			kind = "guard"
		}
		cwd, _ := os.Getwd()
		if writeFrame(c, map[string]any{"t": "decide", "id": 1, "kind": kind, "cwd": cwd, "payload": payload}) != nil {
			return failed()
		}
		d, err := readFrame(c)
		if err != nil || d["t"] != "decision" {
			return failed()
		}
		re, _ := d["re"].(float64)
		exit, hasExit := d["exit"].(float64)
		if re != 1 || !hasExit || exit < 0 || exit > 255 {
			return failed()
		}
		stdout, _ := d["stdout"].(string)
		stderr, _ := d["stderr"].(string)
		fmt.Fprint(h.Stdout, stdout)
		fmt.Fprint(h.Stderr, stderr)
		return int(exit)
	}
	return failed()
}
