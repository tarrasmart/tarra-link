package hookbridge

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/recipes"
)

// Messages of decisions (decide rules 1 and 2).
const (
	reasonUser    = "Denied by the user in AI Code."
	reasonTimeout = "No answer in AI Code within 30 seconds."
	maxCommand    = 32 << 10
)

// Server answers hook helpers for the sessions of one host.
type Server struct {
	Host   *host.Host
	Recipe func(agent string) (*recipes.Recipe, bool)
	Clock  func() int64
	// Hold is how long a decide waits for an answer (decide rule 1: 30 s).
	Hold time.Duration

	mu   sync.Mutex
	open map[string]int
}

// Serve accepts helpers until ln closes.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func fail(c net.Conn, re any, code string) {
	m := map[string]any{"t": "error", "code": code}
	if re != nil {
		m["re"] = re
	}
	_ = writeFrame(c, m)
}

func (s *Server) enter(session string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[string]int{}
	}
	if s.open[session] >= maxPerSess {
		return false
	}
	s.open[session]++
	return true
}

func (s *Server) leave(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open[session]--
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(40 * time.Second))
	hello, err := readFrame(c)
	if err != nil {
		code := "bad_frame"
		if err == errTooLarge {
			code = codeTooLarge
		}
		fail(c, nil, code)
		return
	}
	if hello["t"] != "hello" {
		fail(c, nil, "bad_frame")
		return
	}
	if v, _ := hello["v"].(float64); v < BridgeV {
		fail(c, nil, "version_unsupported")
		return
	}
	sid, _ := hello["session"].(string)
	token, _ := hello["token"].(string)
	agent, _ := hello["agent"].(string)
	event, _ := hello["event"].(string)
	sess, ok := s.Host.SessionByToken(sid, token)
	if !ok || len(agent) > 32 || len(event) > 64 {
		fail(c, nil, "unknown_token")
		return
	}
	if !s.enter(sid) {
		fail(c, nil, "busy")
		return
	}
	defer s.leave(sid)
	var rec *recipes.Recipe
	var ev recipes.Event
	known := false
	if s.Recipe != nil {
		if r, ok := s.Recipe(agent); ok && r.Hooks != nil {
			rec = r
			ev, known = r.Hooks.Events[event]
		}
	}
	answer := map[string]any{"t": "hello", "v": BridgeV, "ok": true}
	if known {
		hook := map[string]any{"t": ev.Kind}
		if ev.Name != "" {
			hook["name"] = ev.Name
		}
		if ev.Kind == "decide" {
			hook["kind"] = ev.Decide
		}
		answer["hook"] = hook
	}
	if writeFrame(c, answer) != nil {
		return
	}
	req, err := readFrame(c)
	if err != nil {
		fail(c, nil, "bad_frame")
		return
	}
	id := req["id"]
	switch req["t"] {
	case "event":
		_ = writeFrame(c, map[string]any{"t": "ack", "re": id})
		name, _ := req["name"].(string)
		if known && (name == "notification" || name == "stop") {
			e := map[string]any{"sessionId": sess.ID, "agentId": agent, "event": name, "at": s.Clock()}
			if text, ok := pointer(req["payload"], ev.TextPointer).(string); ok {
				e["text"] = cut(text, 200)
			}
			s.Host.Approvals.Event(e)
		}
	case "status":
		_ = writeFrame(c, map[string]any{"t": "ack", "re": id, "line": ""})
	case "decide":
		_ = c.SetDeadline(time.Now().Add(40 * time.Second))
		s.decide(c, id, sess, agent, event, rec, req)
	default:
		fail(c, id, "bad_frame")
	}
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// pointer evaluates a JSON Pointer (RFC 6901) on a parsed JSON value.
func pointer(v any, p string) any {
	if p == "" {
		return nil
	}
	for _, tok := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		tok = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
		switch t := v.(type) {
		case map[string]any:
			v = t[tok]
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		default:
			return nil
		}
	}
	return v
}

func newRequestID() string {
	b := make([]byte, linkcodec.IDLen)
	_, _ = rand.Read(b)
	return linkcodec.EncodeID(b)
}

// decide holds the request as an approval and answers the rendered decision (decide rules).
func (s *Server) decide(c net.Conn, id any, sess *host.Session, agent, event string, rec *recipes.Recipe, req map[string]any) {
	kind, _ := req["kind"].(string)
	if kind != "permission" && kind != "guard" {
		fail(c, id, "bad_frame")
		return
	}
	payload := req["payload"]
	if b, _ := json.Marshal(payload); len(b) > MaxPayload {
		fail(c, id, codeTooLarge)
		return
	}
	now := s.Clock()
	r := map[string]any{
		"requestId": newRequestID(), "sessionId": sess.ID, "projectId": sess.Project, "agentId": agent, "kind": kind,
		"action": "use_tool", "tool": "", "command": "", "paths": []any{}, "outsideProject": false, "risky": false,
		"hasChanges": false, "profile": "", "createdAt": now, "expiresAt": now + host.HoldFor.Milliseconds(),
	}
	tool, _ := pointer(payload, "/tool_name").(string)
	r["tool"] = cut(tool, 128)
	if rec != nil {
		if t, ok := rec.Hooks.ToolMap[tool]; ok {
			r["action"] = t.Action
			if cmd, ok := pointer(payload, t.Command).(string); ok {
				r["command"] = cut(cmd, maxCommand)
			}
			if p, ok := pointer(payload, t.Path).(string); ok {
				r["paths"] = []any{p}
			}
			_, has := pointer(payload, t.Content).(string)
			r["hasChanges"] = has
		}
	}
	sess.Waiting(1)
	hold := s.Hold
	if hold <= 0 {
		hold = host.HoldFor
	}
	r["expiresAt"] = now + hold.Milliseconds()
	answer := s.Host.Approvals.Hold(r, hold)
	sess.Waiting(-1)
	result, by, reason := "none", "timeout", ""
	switch {
	case answer == host.DecisionApprove:
		result, by = "allow", "user"
	case answer == host.DecisionDeny:
		result, by, reason = "deny", "user", reasonUser
	case kind == "guard":
		result, reason = "deny", reasonTimeout
	}
	out := render(rec, event, result, kind, reason)
	_ = writeFrame(c, map[string]any{
		"t": "decision", "re": id, "result": result, "reason": reason, "by": by,
		"stdout": out.stdout, "stderr": out.stderr, "exit": out.exit,
	})
}

type rendered struct {
	stdout, stderr string
	exit           int
}

// render turns a result into the agent's answer with the recipe's decisionOutput; `{reason}` is the only placeholder.
// Without an output for it, a guard deny fails closed with the reason on stderr and exit 2 (decide rule 4).
func render(rec *recipes.Recipe, event, result, kind, reason string) rendered {
	if rec != nil {
		if out, ok := rec.Hooks.DecisionOutput[event][result]; ok {
			r := rendered{stderr: strings.ReplaceAll(out.Stderr, "{reason}", reason), exit: out.Exit}
			if len(out.Stdout) > 0 && !bytes.Equal(out.Stdout, []byte("null")) {
				var v any
				if json.Unmarshal(out.Stdout, &v) == nil {
					v = replaceReason(v, reason)
					b, _ := json.Marshal(v)
					r.stdout = string(b) + "\n"
				}
			}
			return r
		}
	}
	if result == "deny" && kind == "guard" {
		return rendered{stderr: reason + "\n", exit: 2}
	}
	return rendered{}
}

func replaceReason(v any, reason string) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "{reason}", reason)
	case []any:
		for i := range t {
			t[i] = replaceReason(t[i], reason)
		}
	case map[string]any:
		for k := range t {
			t[k] = replaceReason(t[k], reason)
		}
	}
	return v
}
