//go:build !windows

package host

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkfwd"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

type wireStep struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Stream uint32 `json:"stream"`
	Text   string `json:"text"`
	Hex    string `json:"hex"`
}

// recorder keeps every frame the connector sends and credits terminal and forward DATA back as the phone does.
type recorder struct {
	mu     sync.Mutex
	frames []linkmux.Frame
}

func (r *recorder) run(p *fakePeer) {
	for f := range p.out {
		r.mu.Lock()
		r.frames = append(r.frames, f)
		r.mu.Unlock()
		if f.Stream != 0 && f.Type == linkmux.TypeData {
			p.in <- linkmux.Credit(f.Stream, uint32(len(f.Payload)))
		}
	}
}

func (r *recorder) await(t *testing.T, what string, cond func([]linkmux.Frame) bool) []linkmux.Frame {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		all := append([]linkmux.Frame(nil), r.frames...)
		r.mu.Unlock()
		if cond(all) {
			return all
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s never came", what)
	return nil
}

// answerTo is the control answer to id, as LinkSessionClient.call matches it (`re` as a Long).
func answerTo(fs []linkmux.Frame, id int64) map[string]any {
	for _, f := range fs {
		if f.Stream != 0 || f.Type != linkmux.TypeData {
			continue
		}
		m, err := linkcodec.ParseObject(f.Payload)
		if err != nil {
			continue
		}
		if re, ok := m["re"].(int64); ok && re == id {
			return m
		}
	}
	return nil
}

// terminalOutput is the output bodies on a stream, read as RemoteTerminal.onData reads sub-type 1.
func terminalOutput(fs []linkmux.Frame, stream uint32) (string, uint64) {
	var b strings.Builder
	first := uint64(1<<64 - 1)
	for _, f := range fs {
		if f.Stream == stream && f.Type == linkmux.TypeData && len(f.Payload) >= 9 && f.Payload[0] == subOutput {
			first = min(first, binary.BigEndian.Uint64(f.Payload[1:9]))
			b.Write(f.Payload[9:])
		}
	}
	return b.String(), first
}

func TestTheConnectorAnswersEveryFrameThePhonesClientSends(t *testing.T) {
	raw, err := os.ReadFile("testdata/link-session-client.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Steps []wireStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	port, conns := devServer(t)
	h, p := newHost(t, &UnixBackend{NoTmux: true})
	h.Previews = &linkfwd.Loopback{Printed: h.PrintedPorts}
	rec := &recorder{}
	go rec.run(p)

	// The connector's hello comes first, with id 1, and carries what the phone reads.
	fs := rec.await(t, "hello", func(fs []linkmux.Frame) bool { return len(fs) > 0 })
	hello, _ := linkcodec.ParseObject(fs[0].Payload)
	if hello["op"] != "hello" || hello["id"] != int64(1) {
		t.Fatalf("first frame %s", fs[0].Payload)
	}

	session := ""
	fill := func(s string) string {
		return strings.NewReplacer("{session}", session, "{port}", strconv.Itoa(port)).Replace(s)
	}
	types := map[string]byte{"data": linkmux.TypeData, "open": linkmux.TypeOpen, "close": linkmux.TypeClose}
	for _, st := range file.Steps {
		payload := []byte(fill(st.Text))
		if st.Hex != "" {
			if payload, err = hex.DecodeString(st.Hex); err != nil {
				t.Fatal(err)
			}
		}
		// Control and OPEN payloads are JCS on both sides: parsing and writing again gives the same bytes.
		if (st.Stream == 0 || st.Type == "open") && len(payload) > 0 {
			m, err := linkcodec.ParseObject(payload)
			if err != nil || !bytes.Equal(linkcodec.JCS(m), payload) {
				t.Fatalf("%s: not JCS: %s", st.Name, payload)
			}
		}
		f := linkmux.Frame{Type: types[st.Type], Stream: st.Stream, Payload: payload}
		if _, err := f.Encode(); err != nil {
			t.Fatalf("%s: %v", st.Name, err)
		}
		p.in <- f
		id := int64(0)
		if st.Stream == 0 {
			m, _ := linkcodec.ParseObject(payload)
			id, _ = m["id"].(int64)
		}
		var a map[string]any
		if id != 0 {
			fs = rec.await(t, st.Name, func(fs []linkmux.Frame) bool { return answerTo(fs, id) != nil })
			a = answerTo(fs, id)
		}
		switch st.Name {
		case "session.list":
			// RemoteSession.parse: `session` and `state` strings required; `createdAt` Long, `survivesRestart` Boolean.
			if a["ok"] != true {
				t.Fatalf("session.list: %v", a)
			}
			if _, ok := a["sessions"].([]any); !ok {
				t.Fatalf("session.list without sessions: %v", a)
			}
		case "project.list":
			// LinkSessionClient.projects reads a refusal as "no projects" (computers start in the home folder).
			if a["ok"] != false || errCode(a) == "" {
				t.Fatalf("project.list: %v", a)
			}
		case "session.start":
			s, _ := a["session"].(string)
			if a["ok"] != true || s == "" {
				t.Fatalf("session.start: %v", a)
			}
			if _, ok := a["admission"].(map[string]any); !ok {
				t.Fatalf("session.start without admission: %v", a)
			}
			session = s
			p.control(map[string]any{"id": int64(100), "op": "session.list"})
			fs = rec.await(t, "list", func(fs []linkmux.Frame) bool { return answerTo(fs, 100) != nil })
			list := answerTo(fs, 100)["sessions"].([]any)
			d := list[0].(map[string]any)
			_, created := d["createdAt"].(int64)
			_, survives := d["survivesRestart"].(bool)
			if d["session"] != session || d["kind"] != "shell" || d["state"] == nil || !created || !survives {
				t.Fatalf("session doc %v", d)
			}
		case "resize":
			// The input and the resize reached the shell; output frames carry `seq u64` as RemoteTerminal reads it.
			rec.await(t, "terminal output", func(fs []linkmux.Frame) bool {
				out, _ := terminalOutput(fs, 1)
				return strings.Contains(out, "wire-42")
			})
		case "approval.list":
			if _, ok := a["requests"].([]any); a["ok"] != true || !ok {
				t.Fatalf("approval.list: %v", a)
			}
		case "attention.fetch":
			_, r := a["requests"].([]any)
			_, e := a["events"].([]any)
			if a["ok"] != true || !r || !e {
				t.Fatalf("attention.fetch: %v", a)
			}
		case "session.signal":
			if a["ok"] != true {
				t.Fatalf("session.signal: %v", a)
			}
		case "reopen with seq":
			// After a drop the phone reopens with the next offset it expects; the connector replays from there.
			fs = rec.await(t, "replay", func(fs []linkmux.Frame) bool {
				out, _ := terminalOutput(fs, 3)
				return strings.Contains(out, "wire-42")
			})
			if _, first := terminalOutput(fs, 3); first != 0 {
				t.Fatalf("replay starts at %d, want 0", first)
			}
		case "preview.list":
			found := false
			for _, s := range a["servers"].([]any) {
				d := s.(map[string]any)
				if n, ok := d["port"].(int64); ok && int(n) == port {
					found = true
				}
			}
			// The dev server's port is not a common one: the shell printed it, so the connector's detection finds it.
			if a["ok"] != true || !found {
				t.Fatalf("preview.list: %v", a)
			}
		case "forward.open":
			if a["ok"] != true {
				t.Fatalf("forward.open: %v", a)
			}
		case "forward data":
			fs = rec.await(t, "forward response", func(fs []linkmux.Frame) bool {
				for _, f := range fs {
					if f.Stream == 5 && f.Type == linkmux.TypeClose {
						return true
					}
				}
				return false
			})
			var body bytes.Buffer
			credit := 0
			for _, f := range fs {
				if f.Stream == 5 && f.Type == linkmux.TypeData {
					body.Write(f.Payload)
				}
				if f.Stream == 5 && f.Type == linkmux.TypeCredit {
					credit += int(f.CreditBytes())
				}
			}
			if !strings.Contains(body.String(), "200 OK") || !strings.Contains(body.String(), "hello from /wire") {
				t.Fatalf("forward response %q", body.String())
			}
			if credit != len(payload) {
				t.Fatalf("credited %d of %d bytes", credit, len(payload))
			}
			if conns.Load() < 2 {
				t.Fatalf("dev server saw %d connections, want the check and the stream", conns.Load())
			}
		case "session.stop":
			if a["ok"] != true {
				t.Fatalf("session.stop: %v", a)
			}
			// The viewing stream ends with CLOSE {"code":"ended"}, which RemoteTerminal reads as the end.
			rec.await(t, "ended", func(fs []linkmux.Frame) bool {
				for _, f := range fs {
					if f.Stream == 3 && f.Type == linkmux.TypeClose {
						m, _ := linkcodec.ParseObject(f.Payload)
						return m["code"] == "ended"
					}
				}
				return false
			})
		}
	}
	// Nothing the connector sent was refused by the frame rules the phone's decoder applies.
	for _, f := range rec.await(t, "all", func([]linkmux.Frame) bool { return true }) {
		if _, err := f.Encode(); err != nil {
			t.Fatalf("frame %v: %v", f, err)
		}
		if f.Type == linkmux.TypeReset {
			t.Fatalf("stream %d reset: %s", f.Stream, f.Payload)
		}
	}
}

func TestEndedTerminalStreamsFreeTheirIDs(t *testing.T) {
	// More than 64 views of sessions that end: each CLOSE "ended" frees its stream, so none is refused as busy.
	h, p := newHost(t, &UnixBackend{NoTmux: true})
	rec := &recorder{}
	go rec.run(p)
	p.control(map[string]any{"id": int64(1), "op": "session.start", "kind": "shell"})
	fs := rec.await(t, "start", func(fs []linkmux.Frame) bool { return answerTo(fs, 1) != nil })
	sid := answerTo(fs, 1)["session"].(string)
	s, _ := h.Session(sid)
	_ = s.term.Stop("force")
	rec.await(t, "the session ended", func([]linkmux.Frame) bool { return s.Ended() })
	for i := uint32(0); i < 70; i++ {
		id := 2*i + 1
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: id, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
		rec.await(t, "CLOSE on "+strconv.Itoa(int(id)), func(fs []linkmux.Frame) bool {
			for _, f := range fs {
				if f.Stream == id && (f.Type == linkmux.TypeClose || f.Type == linkmux.TypeReset) {
					return true
				}
			}
			return false
		})
	}
	for _, f := range rec.await(t, "all", func([]linkmux.Frame) bool { return true }) {
		if f.Type == linkmux.TypeReset {
			t.Fatalf("stream %d refused: %s", f.Stream, f.Payload)
		}
	}
}

func TestTheSixtyFifthStreamIsRefusedAsBusy(t *testing.T) {
	_, p := newHost(t, &UnixBackend{NoTmux: true})
	rec := &recorder{}
	go rec.run(p)
	p.control(map[string]any{"id": int64(1), "op": "session.start", "kind": "shell"})
	fs := rec.await(t, "start", func(fs []linkmux.Frame) bool { return answerTo(fs, 1) != nil })
	sid := answerTo(fs, 1)["session"].(string)
	for i := uint32(0); i <= linkmux.MaxOpenStreams; i++ {
		p.in <- linkmux.Frame{Type: linkmux.TypeOpen, Stream: 2*i + 1, Payload: linkcodec.JCS(map[string]any{"kind": "terminal", "session": sid, "mode": "view"})}
	}
	last := uint32(2*linkmux.MaxOpenStreams + 1)
	fs = rec.await(t, "busy", func(fs []linkmux.Frame) bool {
		for _, f := range fs {
			if f.Type == linkmux.TypeReset {
				return true
			}
		}
		return false
	})
	for _, f := range fs {
		if f.Type == linkmux.TypeReset {
			m, _ := linkcodec.ParseObject(f.Payload)
			if f.Stream != last || m["code"] != linkcodec.CodeBusy {
				t.Fatalf("stream %d reset %s; want %d busy", f.Stream, f.Payload, last)
			}
		}
	}
}
