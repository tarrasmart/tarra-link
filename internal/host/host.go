package host

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkfwd"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
)

// Peer is one Link connection to a paired device (a *transport.Conn).
type Peer interface {
	Frames() <-chan linkmux.Frame
	Send(ctx context.Context, f linkmux.Frame) error
	Done() <-chan struct{}
}

// pathed is a Peer that knows its path (a *transport.Conn): files over 100 MB never travel on the relay.
type pathed interface {
	Path() (string, bool)
}

// Agent is an agent this computer can start (a recipe whose health check passed).
type Agent struct {
	ID   string
	Argv []string
	Env  map[string]string
	// Prepare writes the agent's per-session hook files into dir and returns the launch arguments they add.
	Prepare func(dir string) ([]string, error)
}

// Host serves this computer's sessions to paired devices.
type Host struct {
	Backend   Backend
	Name      string
	Version   string
	Agents    func() []Agent
	RunDir    string
	HookPath  string // TARRA_HOOK_SOCKET
	Approvals *Approvals
	Clock     func() int64
	// Previews serves Link previews of this computer's servers; nil refuses them.
	Previews linkfwd.Previews
	// Inbox receives files from the account's own devices; nil refuses transfers.
	Inbox *linkxfer.Inbox

	mu       sync.Mutex
	sessions map[string]*Session
}

// Error codes of control answers.
const (
	CodeTmuxMissing = "tmux_missing"
	CodeInternal    = "internal"
	CodeBusy        = "busy"
	maxStreams      = 64
	stateEvery      = 10 * time.Second
	chunk           = 16 << 10
	// endWait bounds how long session.stop waits, after the program ended, for the session to read stopped.
	endWait = 5 * time.Second
)

// Start adopts the tmux sessions left from an earlier run. A session keeps its kind, agent, project and token from
// the record StartSession saved, so the agent inside, which still holds its TARRA_TOKEN, reaches the hook bridge
// again; a session without a readable record is adopted as a shell with a new token.
func (h *Host) Start() {
	h.mu.Lock()
	if h.sessions == nil {
		h.sessions = map[string]*Session{}
	}
	h.mu.Unlock()
	for id, t := range h.Backend.Adopt(96, 32) {
		var s *Session
		if r := loadRecord(h.RunDir, id); r != nil {
			s = newSession(id, r.Kind, r.Agent, r.Project, r.Token, t, r.CreatedAt)
		} else {
			s = newSession(id, "shell", "", "", randomToken(), t, h.Clock())
		}
		h.add(s)
	}
}

func (h *Host) add(s *Session) {
	h.mu.Lock()
	if h.sessions == nil {
		h.sessions = map[string]*Session{}
	}
	h.sessions[s.ID] = s
	h.mu.Unlock()
	go s.pump(func(ended *Session) {
		time.AfterFunc(time.Minute, func() {
			h.mu.Lock()
			delete(h.sessions, ended.ID)
			h.mu.Unlock()
			if h.RunDir != "" {
				_ = os.RemoveAll(filepath.Join(h.RunDir, ended.ID))
			}
		})
	})
}

// Session returns a session by ID.
func (h *Host) Session(id string) (*Session, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[id]
	return s, ok
}

// SessionByToken finds the session whose TARRA_TOKEN this is (the hook bridge's hello).
func (h *Host) SessionByToken(id, token string) (*Session, bool) {
	s, ok := h.Session(id)
	if !ok || token == "" || s.Token != token {
		return nil, false
	}
	return s, true
}

// Sessions lists the sessions, oldest first.
func (h *Host) Sessions() []*Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*Session, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// Detach leaves every session: tmux sessions keep running, ConPTY children end.
func (h *Host) Detach() {
	for _, s := range h.Sessions() {
		_ = s.term.Detach()
	}
}

func randomToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return linkcodec.B64(b)
}

func newID() string {
	b := make([]byte, linkcodec.IDLen)
	_, _ = rand.Read(b)
	return linkcodec.EncodeID(b)
}

// Shells lists the shells found on this computer.
func Shells() []string {
	var names []string
	if runtime.GOOS == "windows" {
		names = []string{"pwsh", "powershell", "cmd"}
	} else {
		names = []string{"bash", "zsh", "fish", "sh"}
	}
	out := []string{}
	for _, n := range names {
		if _, err := exec.LookPath(n); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func defaultShell() []string {
	if runtime.GOOS == "windows" {
		for _, n := range []string{"pwsh.exe", "powershell.exe"} {
			if p, err := exec.LookPath(n); err == nil {
				return []string{p, "-NoLogo"}
			}
		}
		if c := os.Getenv("ComSpec"); c != "" {
			return []string{c}
		}
		return []string{"cmd.exe"}
	}
	if sh := os.Getenv("SHELL"); sh != "" {
		return []string{sh, "-l"}
	}
	return []string{"/bin/sh", "-l"}
}

// StartSession starts a session (session.start).
func (h *Host) StartSession(kind, agent, project string, cols, rows uint16) (*Session, error) {
	if cols == 0 || rows == 0 {
		cols, rows = 96, 32
	}
	id := newID()
	spec := Spec{ID: id, Cols: cols, Rows: rows, Env: map[string]string{}}
	spec.Dir, _ = os.UserHomeDir()
	switch kind {
	case "shell":
		spec.Argv = defaultShell()
	case "agent":
		if runtime.GOOS != "windows" && h.Backend.TmuxVersion() == "" {
			return nil, linkcodec.Fail(CodeTmuxMissing, "agent sessions need tmux 3.0 or later")
		}
		var found *Agent
		if h.Agents != nil {
			for _, a := range h.Agents() {
				if a.ID == agent {
					found = &a
					break
				}
			}
		}
		if found == nil {
			return nil, linkcodec.Fail(CodeInternal, "agent %q is not ready on this computer", agent)
		}
		spec.Argv = append([]string(nil), found.Argv...)
		for k, v := range found.Env {
			spec.Env[k] = v
		}
		if found.Prepare != nil && h.RunDir != "" {
			dir := filepath.Join(h.RunDir, id)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
			args, err := found.Prepare(dir)
			if err != nil {
				return nil, err
			}
			spec.Argv = append(spec.Argv, args...)
		}
	default:
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "session kind %q", kind)
	}
	token := randomToken()
	spec.Env["TARRA_SESSION"] = id
	spec.Env["TARRA_TOKEN"] = token
	if h.HookPath != "" {
		spec.Env["TARRA_HOOK_SOCKET"] = h.HookPath
	}
	t, err := h.Backend.Start(spec)
	if err != nil {
		return nil, linkcodec.Fail(CodeInternal, "start: %v", err)
	}
	s := newSession(id, kind, agent, project, token, t, h.Clock())
	if h.RunDir != "" && t.SurvivesRestart() {
		// A session that outlives this connector is adopted with its token after a restart.
		if err := saveRecord(h.RunDir, s); err != nil {
			fmt.Fprintf(os.Stderr, "tarra-link: session %s will not keep its approvals across a restart: %v\n", id, err)
		}
	}
	h.add(s)
	return s, nil
}

// conn is one connection's state: streams, viewers and viewed sessions.
type conn struct {
	h       *Host
	p       Peer
	ctx     context.Context
	streams *linkmux.Streams
	mu      sync.Mutex
	views   map[uint32]*viewer
	nextID  int64
	// role is what the peer may do, checked on every request and every OPEN.
	role     linkmux.Role
	forwards map[uint32]*linkfwd.Stream
	files    *linkxfer.Receiver
}

// Serve answers one paired device until the connection ends. The connector is the answering side, so the phone
// owns the odd stream IDs.
func (h *Host) Serve(ctx context.Context, p Peer, hello map[string]any) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &conn{h: h, p: p, ctx: ctx, streams: linkmux.NewStreams(false), views: map[uint32]*viewer{}}
	c.role, c.forwards = roleOf(p), map[uint32]*linkfwd.Stream{}
	// Files only from the account's own devices (`own`); a share's connection never transfers.
	if h.Inbox != nil && c.role == linkmux.RoleOwn {
		c.files = &linkxfer.Receiver{
			Inbox: h.Inbox, Device: deviceOf(p), Send: c.send, Released: c.streams.Close,
			OnRelay: func() bool {
				if pp, ok := p.(pathed); ok {
					path, _ := pp.Path()
					return path != "direct"
				}
				return false
			},
		}
		defer c.files.CloseAll()
	}
	if hello != nil {
		c.nextID++
		m := map[string]any{"id": c.nextID, "op": "hello"}
		for k, v := range hello {
			m[k] = v
		}
		c.control(m)
	}
	go c.states()
	defer c.closeViews()
	for {
		select {
		case f, ok := <-p.Frames():
			if !ok {
				return
			}
			c.onFrame(f)
		case <-p.Done():
			return
		case <-ctx.Done():
			return
		}
	}
}

// deviceOf is the peer's device ID when it has one (a *transport.Conn), so parts of one sender never mix with another's.
func deviceOf(p Peer) string {
	if d, ok := p.(interface{ DeviceID() string }); ok {
		return d.DeviceID()
	}
	return "peer"
}

func (c *conn) send(f linkmux.Frame) error {
	ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
	defer cancel()
	return c.p.Send(ctx, f)
}

func (c *conn) control(m map[string]any) {
	_ = c.send(linkmux.Frame{Type: linkmux.TypeData, Stream: linkmux.ControlStream, Payload: linkcodec.JCS(m)})
}

func (c *conn) reply(id any, fields map[string]any) {
	m := map[string]any{"re": id, "ok": true}
	for k, v := range fields {
		m[k] = v
	}
	c.control(m)
}

func (c *conn) fail(id any, err error) {
	code := linkcodec.CodeOf(err)
	c.control(map[string]any{"re": id, "ok": false, "error": map[string]any{"code": code, "message": errMessage(err)}})
}

// errMessage is the answer's message: at most 200 characters, never content (error).
func errMessage(err error) string {
	var e *linkcodec.Error
	if !errors.As(err, &e) {
		return "internal error"
	}
	if len(e.Detail) > 200 {
		return e.Detail[:200]
	}
	return e.Detail
}

func (c *conn) reset(stream uint32, code string) {
	_ = c.send(linkmux.Frame{Type: linkmux.TypeReset, Stream: stream, Payload: linkcodec.JCS(map[string]any{"code": code})})
}

func (c *conn) onFrame(f linkmux.Frame) {
	switch {
	case f.Stream == linkmux.ControlStream && f.Type == linkmux.TypeData:
		c.onControl(f.Payload)
	case f.Type == linkmux.TypeOpen:
		c.onOpen(f)
	case c.forward(f.Stream) != nil:
		c.forward(f.Stream).OnFrame(f)
	case f.Type == linkmux.TypeData:
		if v := c.view(f.Stream); v != nil {
			v.input(f.Payload)
		} else if c.files != nil {
			c.files.Data(f.Stream, f.Payload)
		}
	case f.Type == linkmux.TypeCredit:
		if v := c.view(f.Stream); v != nil {
			v.credit(f.CreditBytes())
		}
	case f.Type == linkmux.TypeClose || f.Type == linkmux.TypeReset:
		c.mu.Lock()
		v := c.views[f.Stream]
		delete(c.views, f.Stream)
		c.mu.Unlock()
		c.streams.Close(f.Stream)
		if v != nil {
			v.stop()
		}
		if c.files != nil {
			c.files.Closed(f.Stream)
		}
	}
}

func (c *conn) view(id uint32) *viewer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.views[id]
}

func (c *conn) closeViews() {
	c.mu.Lock()
	views := c.views
	c.views = map[uint32]*viewer{}
	c.mu.Unlock()
	for _, v := range views {
		v.stop()
	}
	c.downForwards()
}

func u16(m map[string]any, k string) uint16 {
	v, err := linkcodec.Int(m, k)
	if err != nil || v < 1 || v > 1000 {
		return 0
	}
	return uint16(v)
}

func (c *conn) onControl(payload []byte) {
	m, err := linkcodec.ParseObject(payload)
	if err != nil {
		return
	}
	if _, isAnswer := m["re"]; isAnswer {
		return
	}
	id := m["id"]
	op, _ := m["op"].(string)
	if err := linkmux.CheckOp(c.role, op); err != nil {
		if id != nil {
			c.fail(id, err)
		}
		return
	}
	switch op {
	case "hello":
		if id != nil {
			c.reply(id, nil)
		}
	case "session.list":
		project, _ := m["project"].(string)
		list := []any{}
		for _, s := range c.h.Sessions() {
			if project == "" || s.Project == project {
				list = append(list, s.Doc())
			}
		}
		c.reply(id, map[string]any{"sessions": list})
	case "session.start":
		kind, _ := m["kind"].(string)
		agent, _ := m["agent"].(string)
		project, _ := m["project"].(string)
		s, err := c.h.StartSession(kind, agent, project, u16(m, "cols"), u16(m, "rows"))
		if err != nil {
			c.fail(id, err)
			return
		}
		c.reply(id, map[string]any{"session": s.ID, "admission": map[string]any{"decision": "allow"}})
	case "session.stop", "session.signal":
		sid, _ := m["session"].(string)
		s, ok := c.h.Session(sid)
		if !ok {
			c.fail(id, linkcodec.Fail(CodeInternal, "no such session"))
			return
		}
		if op == "session.stop" {
			// A session that already ended is stopped: a second Stop, or one racing the program's own exit, answers ok
			// (Windows answered "Access is denied" and the phone said the session did not stop).
			how, _ := m["how"].(string)
			if !s.Ended() {
				err = s.term.Stop(how)
			}
			if err == nil && !s.waitEnded(endWait) {
				err = fmt.Errorf("the session did not end within %v of Stop", endWait)
			}
			if err != nil && s.Ended() {
				err = nil
			}
		} else {
			sig, _ := m["signal"].(string)
			if sig != "INT" && sig != "TERM" {
				c.fail(id, linkcodec.Fail(linkcodec.CodeMalformed, "signal %q", sig))
				return
			}
			err = s.term.Signal(sig)
		}
		if err != nil {
			c.fail(id, linkcodec.Fail(CodeInternal, "%v", err))
			return
		}
		c.reply(id, nil)
	case "approval.list":
		sid, _ := m["session"].(string)
		c.reply(id, map[string]any{"requests": c.h.Approvals.List(sid)})
	case "approval.answer":
		req, _ := m["request"].(string)
		decision, _ := m["decision"].(string)
		if err := c.h.Approvals.Answer(req, decision); err != nil {
			c.fail(id, err)
			return
		}
		c.reply(id, nil)
	case linkxfer.OpOffer:
		if c.files == nil {
			c.fail(id, linkcodec.Fail(CodeInternal, "transfers are not received here"))
			return
		}
		a, err := c.files.Offer(m)
		if err != nil {
			c.fail(id, err)
			return
		}
		c.reply(id, a)
	case "attention.fetch":
		requests, events := c.h.Approvals.Fetch()
		c.reply(id, map[string]any{"requests": requests, "events": events})
	case linkfwd.OpPreviews, linkfwd.OpOpen:
		c.onPreviewOp(id, op, m)
	default:
		if id != nil {
			c.fail(id, linkcodec.Fail(CodeInternal, "%s is not served by this connector", op))
		}
	}
}

// states sends `state` for every session this connection views, at least every 10 s.
func (c *conn) states() {
	t := time.NewTicker(stateEvery)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
		}
		seen := map[string]bool{}
		c.mu.Lock()
		for _, v := range c.views {
			seen[v.s.ID] = true
		}
		c.mu.Unlock()
		for id := range seen {
			if s, ok := c.h.Session(id); ok {
				c.control(map[string]any{"op": "state", "session": id, "state": s.State(), "at": c.h.Clock()})
			}
		}
	}
}

func (c *conn) onOpen(f linkmux.Frame) {
	if err := c.streams.AcceptRemote(f.Stream); err != nil {
		// `busy` at 64 open streams, `bad_stream` for a reused or wrong-parity ID, as the phone's host answers.
		c.reset(f.Stream, linkcodec.CodeOf(err))
		return
	}
	m, err := linkcodec.ParseObject(f.Payload)
	kind, _ := m["kind"].(string)
	mode, _ := m["mode"].(string)
	if err == nil && kind == linkfwd.Kind {
		c.openForward(f.Stream, m)
		return
	}
	if err == nil && kind == linkxfer.KindFile && c.files != nil {
		// Only the account's own devices reach this host (transfers need `own`).
		if err := linkmux.CheckOp(c.role, linkxfer.OpOffer); err != nil {
			c.reset(f.Stream, linkcodec.CodeRoleDenied)
			c.streams.Close(f.Stream)
			return
		}
		c.files.Open(f.Stream, m)
		return
	}
	if err != nil || kind != "terminal" {
		c.reset(f.Stream, CodeInternal)
		c.streams.Close(f.Stream)
		return
	}
	if err := linkmux.CheckOpen(c.role, kind, mode); err != nil {
		c.reset(f.Stream, linkcodec.CodeRoleDenied)
		c.streams.Close(f.Stream)
		return
	}
	c.mu.Lock()
	full := len(c.views) >= maxStreams
	c.mu.Unlock()
	if full {
		c.reset(f.Stream, CodeBusy)
		c.streams.Close(f.Stream)
		return
	}
	sid, _ := m["session"].(string)
	s, ok := c.h.Session(sid)
	if !ok {
		c.reset(f.Stream, CodeInternal)
		c.streams.Close(f.Stream)
		return
	}
	v := &viewer{c: c, s: s, stream: f.Stream, window: linkmux.NewWindow(), credits: make(chan struct{}, 1), done: make(chan struct{})}
	v.inputMode = mode == "input"
	if cols, rows := u16(m, "cols"), u16(m, "rows"); v.inputMode && cols > 0 && rows > 0 {
		_ = s.term.Resize(cols, rows)
	}
	c.mu.Lock()
	c.views[f.Stream] = v
	c.mu.Unlock()
	from, hasSeq := uint64(0), false
	if seq, err := linkcodec.Int(m, "seq"); err == nil && seq >= 0 {
		from, hasSeq = uint64(seq), true
	}
	go v.run(from, hasSeq)
}

// Terminal stream sub-types.
const (
	subOutput byte = 1
	subInput  byte = 2
	subResize byte = 3
	subResync byte = 4
)

// viewer streams a session's output to one terminal stream within the peer's credit window.
type viewer struct {
	c         *conn
	s         *Session
	stream    uint32
	inputMode bool
	wmu       sync.Mutex
	window    *linkmux.Window
	credits   chan struct{}
	done      chan struct{}
	once      sync.Once
}

func (v *viewer) stop() { v.once.Do(func() { close(v.done) }) }

func (v *viewer) available() int64 {
	v.wmu.Lock()
	defer v.wmu.Unlock()
	return v.window.Available()
}

func (v *viewer) consume(n int) error {
	v.wmu.Lock()
	defer v.wmu.Unlock()
	return v.window.Consume(n)
}

func (v *viewer) credit(n uint32) {
	v.wmu.Lock()
	err := v.window.Add(n)
	v.wmu.Unlock()
	if err != nil {
		return
	}
	select {
	case v.credits <- struct{}{}:
	default:
	}
}

// input handles the viewer's DATA: keys (dropped in view mode) and resizes; its bytes go back as credit.
func (v *viewer) input(p []byte) {
	if len(p) == 0 {
		return
	}
	switch p[0] {
	case subInput:
		if v.inputMode {
			_, _ = v.s.term.Write(p[1:])
		}
	case subResize:
		if len(p) == 5 {
			cols, rows := binary.BigEndian.Uint16(p[1:3]), binary.BigEndian.Uint16(p[3:5])
			if cols > 0 && rows > 0 {
				_ = v.s.term.Resize(cols, rows)
			}
		}
	}
	_ = v.c.send(linkmux.Credit(v.stream, uint32(len(p))))
}

func (v *viewer) run(from uint64, hasSeq bool) {
	start, end := v.s.Offsets()
	seq := end
	switch {
	case hasSeq && from >= start && from <= end:
		// A reconnecting viewer gets the output it missed.
		seq = from
	case v.s.term.SurvivesRestart():
		// tmux redraws the whole screen for a new viewer.
		v.s.term.Refresh()
	default:
		seq = start
	}
	for {
		avail := v.available()
		for avail <= 9 {
			select {
			case <-v.credits:
			case <-v.done:
				return
			case <-v.c.ctx.Done():
				return
			}
			avail = v.available()
		}
		data, at, behind, changed := v.s.since(seq, int(min(avail-9, chunk)))
		if behind {
			_ = v.c.send(linkmux.Frame{Type: linkmux.TypeData, Stream: v.stream, Payload: []byte{subResync}, Flags: linkmux.FlagFin})
			// The viewer opens a fresh stream; this one's ID is free again.
			v.c.release(v)
			return
		}
		if len(data) == 0 {
			if v.s.Ended() {
				_ = v.c.send(linkmux.Frame{Type: linkmux.TypeClose, Stream: v.stream, Payload: linkcodec.JCS(map[string]any{"code": "ended"})})
				v.c.release(v)
				return
			}
			select {
			case <-changed:
			case <-v.done:
				return
			case <-v.c.ctx.Done():
				return
			}
			continue
		}
		payload := make([]byte, 9, 9+len(data))
		payload[0] = subOutput
		binary.BigEndian.PutUint64(payload[1:], at)
		payload = append(payload, data...)
		if v.consume(len(payload)) != nil {
			continue
		}
		if err := v.c.send(linkmux.Frame{Type: linkmux.TypeData, Stream: v.stream, Payload: payload}); err != nil {
			return
		}
		seq = at + uint64(len(data))
	}
}
