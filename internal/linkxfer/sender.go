package linkxfer

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// Conn is one Link connection the sender opened (a *transport.Conn).
type Conn interface {
	Frames() <-chan linkmux.Frame
	Send(ctx context.Context, f linkmux.Frame) error
	Done() <-chan struct{}
	// Path is "direct", "turn" or "relay".
	Path() (string, bool)
	Close(code string)
}

// Source is a file to send: its relative name in the transfer and where it is on this computer.
type Source struct {
	Name   string
	Path   string
	Size   int64
	SHA256 string
}

// Events reports a sending transfer; nil fields are skipped.
type Events struct {
	Offered      func([]Answer)
	Progress     func(name string, sent, confirmed int64)
	Done         func(name string)
	Damaged      func(name string)
	WaitDirect   func(name string)
	Interrupted  func()
	Reconnecting func(attempt int)
}

// Outcome of a transfer.
type Outcome struct {
	// Code is empty when every file arrived (or was refused as listed in Events.Offered); otherwise "offline" or the
	// receiver's refusal (no_space, damaged, excluded, role_denied, ...).
	Code string
	Name string
	// ClockOffMs is the receiver's clock minus this computer's when Code is clock_skew.
	ClockOffMs int64
}

// OutcomeOffline is the code when the receiver could not be reached within the reconnect window.
const OutcomeOffline = "offline"

// Dial refusals that end a transfer at once: trying again in the window cannot help, so the user hears
// the cause now instead of "offline" after 10 minutes. The relay codes are the transport's.
const (
	CodeRelayCap     = "relay_cap"
	CodeRelayBusy    = "relay_busy"
	CodePlanRequired = "plan_required"
)

// finalDial reports whether a dial error's code ends the transfer at once.
func finalDial(code string) bool {
	switch code {
	case CodeRelayCap, CodePlanRequired, linkcodec.CodeVerifyFailed, linkcodec.CodeBadSignature, linkcodec.CodeNotListed,
		linkcodec.CodeVersionUnsupported, linkcodec.CodeClockSkew:
		return true
	}
	return false
}

// dialCode is the failure code a dial error carries, or "" for a plain network error.
func dialCode(err error) string {
	var le *linkcodec.Error
	if errors.As(err, &le) {
		return le.Code
	}
	return ""
}

// OutcomeCancelled is the code when the sender's own context ended (the user cancelled or `run` stopped): the
// receiver was not the problem, so it is never reported as offline.
const OutcomeCancelled = "cancelled"

// Sender sends one transfer: offer, then one stream per file from the receiver's resume point;
// after a drop it connects again on the schedule for up to 10 minutes and resumes from the last confirmed byte.
type Sender struct {
	TransferID string
	Files      []Source
	Events     Events
	// Dial opens a connection to the receiver.
	Dial func(ctx context.Context) (Conn, error)
	// Window is the reconnect window (10 minutes).
	Window time.Duration
	// Delay is the wait before reconnect attempt n after elapsed; ok false ends the window.
	Delay func(attempt int, elapsed time.Duration) (time.Duration, bool)

	finished map[string]bool
	damaged  map[string]int
}

var errDropped = errors.New("dropped")

// Run sends until every file is through, the receiver refuses, or the receiver stays unreachable.
func (s *Sender) Run(ctx context.Context) Outcome {
	s.finished, s.damaged = map[string]bool{}, map[string]int{}
	attempt := 0
	var downSince time.Time
	// last is the code of the last failed dial; a busy relay at the end of the window is said as busy, not offline.
	last := ""
	for {
		c, err := s.Dial(ctx)
		if err != nil && ctx.Err() == nil {
			last = dialCode(err)
			if finalDial(last) {
				out := Outcome{Code: last}
				var cs *linkcodec.ClockSkewError
				if errors.As(err, &cs) {
					out.ClockOffMs = cs.OffsetMs
				}
				return out
			}
		}
		if err == nil {
			attempt, downSince = 0, time.Time{}
			out, again := s.session(ctx, c)
			c.Close("local")
			if !again {
				return out
			}
			if s.Events.Interrupted != nil {
				s.Events.Interrupted()
			}
		}
		if ctx.Err() != nil {
			return Outcome{Code: OutcomeCancelled}
		}
		if downSince.IsZero() {
			downSince = time.Now()
		}
		attempt++
		wait, ok := s.Delay(attempt, time.Since(downSince))
		if !ok || time.Since(downSince) > s.Window {
			if last == CodeRelayBusy {
				return Outcome{Code: CodeRelayBusy}
			}
			return Outcome{Code: OutcomeOffline}
		}
		if s.Events.Reconnecting != nil {
			s.Events.Reconnecting(attempt)
		}
		select {
		case <-ctx.Done():
			return Outcome{Code: OutcomeCancelled}
		case <-time.After(wait):
		}
	}
}

// link is the per-connection state: answers to requests, progress reports and the open file stream.
type link struct {
	c       Conn
	ctx     context.Context
	streams *linkmux.Streams
	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan map[string]any
	file    *fileStream
	ended   chan struct{}
}

type fileStream struct {
	id        uint32
	name      string
	window    *linkmux.Window
	credits   chan struct{}
	end       chan string // "done", "damaged", "dropped" or a refusal code
	once      sync.Once
	confirmed atomic.Int64
}

func (f *fileStream) finish(v string) { f.once.Do(func() { f.end <- v; close(f.end) }) }

func (l *link) read() {
	defer close(l.ended)
	for {
		var fr linkmux.Frame
		var ok bool
		select {
		case fr, ok = <-l.c.Frames():
		case <-l.c.Done():
			ok = false
		case <-l.ctx.Done():
			ok = false
		}
		if !ok {
			l.mu.Lock()
			f := l.file
			l.mu.Unlock()
			if f != nil {
				f.finish("dropped")
			}
			return
		}
		if fr.Stream == linkmux.ControlStream {
			if fr.Type == linkmux.TypeData {
				l.control(fr.Payload)
			}
			continue
		}
		l.mu.Lock()
		f := l.file
		l.mu.Unlock()
		if f == nil || f.id != fr.Stream {
			continue
		}
		switch fr.Type {
		case linkmux.TypeCredit:
			if f.window.Add(fr.CreditBytes()) == nil {
				select {
				case f.credits <- struct{}{}:
				default:
				}
			}
		case linkmux.TypeReset:
			code := CodeInternal
			if m, err := linkcodec.ParseObject(fr.Payload); err == nil {
				if c, ok := m["code"].(string); ok {
					code = c
				}
			}
			f.finish(code)
		case linkmux.TypeClose:
			f.finish("dropped")
		}
	}
}

func (l *link) control(p []byte) {
	m, err := linkcodec.ParseObject(p)
	if err != nil {
		return
	}
	if re, ok := m["re"].(int64); ok {
		l.mu.Lock()
		ch := l.pending[re]
		delete(l.pending, re)
		l.mu.Unlock()
		if ch != nil {
			ch <- m
		}
		return
	}
	switch m["op"] {
	case "hello":
		if id, ok := m["id"]; ok {
			_ = l.send(linkmux.Frame{Type: linkmux.TypeData, Stream: linkmux.ControlStream, Payload: linkcodec.JCS(map[string]any{"re": id, "ok": true})})
		}
	case OpProgress:
		pr, ok := ParseProgress(m)
		l.mu.Lock()
		f := l.file
		l.mu.Unlock()
		if !ok || f == nil || pr.Name != f.name {
			return
		}
		switch {
		case pr.Done:
			f.finish("done")
		case pr.Damaged:
			f.finish("damaged")
		default:
			f.confirmed.Store(pr.Confirmed)
		}
	}
}

func (l *link) send(f linkmux.Frame) error {
	ctx, cancel := context.WithTimeout(l.ctx, 30*time.Second)
	defer cancel()
	return l.c.Send(ctx, f)
}

func (l *link) call(op string, fields map[string]any) (map[string]any, error) {
	l.mu.Lock()
	l.nextID++
	id := l.nextID
	ch := make(chan map[string]any, 1)
	l.pending[id] = ch
	l.mu.Unlock()
	m := map[string]any{"id": id, "op": op}
	for k, v := range fields {
		m[k] = v
	}
	if err := l.send(linkmux.Frame{Type: linkmux.TypeData, Stream: linkmux.ControlStream, Payload: linkcodec.JCS(m)}); err != nil {
		return nil, errDropped
	}
	select {
	case a := <-ch:
		if ok, _ := a["ok"].(bool); ok {
			return a, nil
		}
		code := CodeInternal
		if e, ok := a["error"].(map[string]any); ok {
			if c, ok := e["code"].(string); ok {
				code = c
			}
		}
		return nil, linkcodec.Fail(code, "%s refused", op)
	case <-l.ended:
		return nil, errDropped
	case <-time.After(30 * time.Second):
		return nil, errDropped
	}
}

// session runs the transfer on one connection; again is true when the connection dropped and a new one may resume.
func (s *Sender) session(ctx context.Context, c Conn) (Outcome, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l := &link{c: c, ctx: ctx, streams: linkmux.NewStreams(true), pending: map[int64]chan map[string]any{}, ended: make(chan struct{})}
	go l.read()
	files := make([]any, len(s.Files))
	for i, f := range s.Files {
		files[i] = Offered{Name: f.Name, Size: f.Size, SHA256: f.SHA256}.Doc()
	}
	for {
		a, err := l.call(OpOffer, map[string]any{"transferId": s.TransferID, "files": files})
		if errors.Is(err, errDropped) {
			return Outcome{}, true
		}
		if err != nil {
			return Outcome{Code: linkcodec.CodeOf(err)}, false
		}
		list, _ := linkcodec.Arr(a, "files")
		answers := map[string]Answer{}
		all := []Answer{}
		for _, v := range list {
			if m, ok := v.(map[string]any); ok {
				if an, ok := ParseAnswer(m); ok {
					answers[an.Name] = an
					all = append(all, an)
				}
			}
		}
		if s.Events.Offered != nil {
			s.Events.Offered(all)
		}
		left := []Source{}
		for _, f := range s.Files {
			an, ok := answers[f.Name]
			if ok && an.Done && !s.finished[f.Name] {
				s.finished[f.Name] = true
				if s.Events.Done != nil {
					s.Events.Done(f.Name)
				}
			}
			if s.finished[f.Name] || (ok && an.Refused != "") {
				continue
			}
			left = append(left, f)
		}
		sort.SliceStable(left, func(i, j int) bool { return left[i].Size < left[j].Size })
		if len(left) == 0 {
			return Outcome{}, false
		}
		restart := false
		for _, f := range left {
			if path, _ := c.Path(); path != "direct" && f.Size > RelayMax {
				if s.Events.WaitDirect != nil {
					s.Events.WaitDirect(f.Name)
				}
				if !s.awaitDirect(l) {
					return Outcome{}, true
				}
				restart = true
				break
			}
			end := s.sendFile(l, f, answers[f.Name].Confirmed)
			switch end {
			case "done":
				s.finished[f.Name] = true
				if s.Events.Done != nil {
					s.Events.Done(f.Name)
				}
			case "damaged":
				s.damaged[f.Name]++
				if s.Events.Damaged != nil {
					s.Events.Damaged(f.Name)
				}
				if s.damaged[f.Name] > DamagedRetries {
					return Outcome{Code: CodeDamaged, Name: f.Name}, false
				}
				restart = true
			case "dropped":
				return Outcome{}, true
			default:
				return Outcome{Code: end, Name: f.Name}, false
			}
			if restart {
				break
			}
		}
		if !restart {
			return Outcome{}, false
		}
	}
}

// awaitDirect waits for the relayed connection to move to a direct path; false when it ended first.
func (s *Sender) awaitDirect(l *link) bool {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if p, _ := l.c.Path(); p == "direct" {
			return true
		}
		select {
		case <-l.ended:
			return false
		case <-t.C:
		}
	}
}

func (s *Sender) sendFile(l *link, src Source, offset int64) string {
	id, err := l.streams.OpenLocal()
	if err != nil {
		return linkcodec.CodeOf(err)
	}
	defer l.streams.Close(id)
	f := &fileStream{id: id, name: src.Name, window: linkmux.NewWindow(), credits: make(chan struct{}, 1), end: make(chan string, 1)}
	f.confirmed.Store(offset)
	l.mu.Lock()
	l.file = f
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.file = nil
		l.mu.Unlock()
	}()
	open := Offered{Name: src.Name, Size: src.Size, SHA256: src.SHA256}.Doc()
	open["kind"], open["transferId"], open["offset"] = KindFile, s.TransferID, offset
	if l.send(linkmux.Frame{Type: linkmux.TypeOpen, Stream: id, Payload: linkcodec.JCS(open)}) != nil {
		return "dropped"
	}
	if offset < src.Size {
		in, err := os.Open(src.Path)
		if err != nil {
			return CodeNotOffered
		}
		defer in.Close()
		if _, err := in.Seek(offset, io.SeekStart); err != nil {
			return CodeNotOffered
		}
		buf := make([]byte, Chunk)
		sent := offset
		for sent < src.Size {
			for f.window.Available() <= 0 {
				select {
				case <-f.credits:
				case v := <-f.end:
					return v
				}
			}
			want := min(int64(len(buf)), src.Size-sent, f.window.Available())
			n, err := io.ReadFull(in, buf[:want])
			if n <= 0 || (err != nil && !errors.Is(err, io.ErrUnexpectedEOF)) {
				return CodeNotOffered
			}
			if f.window.Consume(n) != nil {
				return "dropped"
			}
			if l.send(linkmux.Frame{Type: linkmux.TypeData, Stream: id, Payload: append([]byte(nil), buf[:n]...)}) != nil {
				return "dropped"
			}
			sent += int64(n)
			if s.Events.Progress != nil {
				s.Events.Progress(src.Name, sent, f.confirmed.Load())
			}
		}
	}
	return <-f.end
}
