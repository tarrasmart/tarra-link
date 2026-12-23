package linkmux_test

import (
	"encoding/hex"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
)

const muxFile = "link-mux.json"

type frameVector struct {
	Name    string `json:"name"`
	Type    byte   `json:"type"`
	Flags   byte   `json:"flags"`
	Stream  uint32 `json:"stream"`
	Payload string `json:"payload"`
	Bytes   string `json:"bytes"`
}

type invalidFrame struct {
	Name  string `json:"name"`
	Bytes string `json:"bytes"`
	Error string `json:"error"`
}

type roleCase struct {
	Role  string `json:"role"`
	Op    string `json:"op,omitempty"`
	Open  string `json:"open,omitempty"`
	Mode  string `json:"mode,omitempty"`
	Error string `json:"error"`
}

type scopeCase struct {
	Scope   string `json:"scope"`
	Role    string `json:"role"`
	Allowed bool   `json:"allowed"`
}

type muxVectors struct {
	Description string         `json:"description"`
	Frames      []frameVector  `json:"frames"`
	Invalid     []invalidFrame `json:"invalid"`
	Roles       []roleCase     `json:"roles"`
	Scopes      []scopeCase    `json:"scopes"`
}

func roleOf(name string) linkmux.Role {
	if name == "own" {
		return linkmux.RoleOwn
	}
	r, err := linkmux.ParseRole(name)
	if err != nil {
		panic(err)
	}
	return r
}

var roleNames = []string{"view", "input", "workspace", "developer", "owner", "own"}

var ops = []string{
	"hello", "session.list", "session.start", "session.stop", "session.signal", "approval.list", "approval.answer",
	"attention.fetch", "fs.read", "fs.write", "vcs.diff", "vcs.savepoint", "vcs.sync", "ship.deploy", "transfer.offer",
	"forward.open", "exec.run", "role.changed", "state", "no.such.op",
}

var opens = [][2]string{{"terminal", "view"}, {"terminal", "input"}, {"file", ""}, {"forward", ""}, {"exec", ""}, {"unknown", ""}}

func generate(t *testing.T) muxVectors {
	v := muxVectors{Description: "Mux frames and role checks. Hex for bytes. `own` is " +
		"the account's own devices. `error` empty means allowed."}
	frames := []struct {
		name string
		f    linkmux.Frame
	}{
		{"control-data", linkmux.Frame{Type: linkmux.TypeData, Payload: []byte(`{"id":1,"op":"session.list"}`)}},
		{"open-terminal", linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: []byte(`{"kind":"terminal","mode":"view"}`)}},
		{"data-fin-compressed", linkmux.Frame{Type: linkmux.TypeData, Flags: linkmux.FlagFin | linkmux.FlagCompressed, Stream: 0xfffffffe, Payload: []byte{0, 1, 2}}},
		{"close-empty", linkmux.Frame{Type: linkmux.TypeClose, Stream: 2}},
		{"reset", linkmux.Frame{Type: linkmux.TypeReset, Stream: 3, Payload: []byte(`{"code":"busy"}`)}},
		{"credit", linkmux.Credit(5, 262144)},
		{"ping", linkmux.Ping(linkvectors.NowMs)},
		{"pong", linkmux.Pong(linkmux.Ping(linkvectors.NowMs))},
		{"goaway", linkmux.Frame{Type: linkmux.TypeGoAway, Payload: []byte(`{"code":"share_ended"}`)}},
		{"largest", linkmux.Frame{Type: linkmux.TypeData, Stream: 7, Payload: make([]byte, linkmux.MaxPayload)}},
	}
	for _, f := range frames {
		b, err := f.f.Encode()
		if err != nil {
			t.Fatal(err)
		}
		v.Frames = append(v.Frames, frameVector{Name: f.name, Type: f.f.Type, Flags: f.f.Flags, Stream: f.f.Stream,
			Payload: hex.EncodeToString(f.f.Payload), Bytes: hex.EncodeToString(b)})
	}
	invalid := []struct{ name, bytes string }{
		{"reserved-rekey-type", "0700000000010000"},
		{"unknown-type", "0900000000000000"},
		{"unknown-flag", "0004000000000000"},
		{"short-header", "00000000000000"},
		{"length-over-message", "000000000000000201"},
		{"length-under-message", "00000000000000010102"},
		{"open-stream-0", "0100000000000000"},
		{"credit-stream-0", "040000000000000400000001"},
		{"credit-short", "0400000000010000020001"},
		{"ping-short", "0500000000000000"},
	}
	for _, c := range invalid {
		b, _ := hex.DecodeString(c.bytes)
		_, err := linkmux.Decode(b)
		v.Invalid = append(v.Invalid, invalidFrame{Name: c.name, Bytes: c.bytes, Error: linkcodec.CodeOf(err)})
	}
	big := make([]byte, linkmux.HeaderLen+linkmux.MaxPayload+1)
	big[6], big[7] = 0xff, 0xe8
	_, err := linkmux.Decode(big)
	v.Invalid = append(v.Invalid, invalidFrame{Name: "payload-over-limit", Bytes: hex.EncodeToString(big), Error: linkcodec.CodeOf(err)})

	for _, role := range roleNames {
		for _, op := range ops {
			v.Roles = append(v.Roles, roleCase{Role: role, Op: op, Error: codeOrEmpty(linkmux.CheckOp(roleOf(role), op))})
		}
		for _, o := range opens {
			v.Roles = append(v.Roles, roleCase{Role: role, Open: o[0], Mode: o[1], Error: codeOrEmpty(linkmux.CheckOpen(roleOf(role), o[0], o[1]))})
		}
		if role != "own" {
			for _, scope := range []string{"session", "project"} {
				v.Scopes = append(v.Scopes, scopeCase{Scope: scope, Role: role, Allowed: linkmux.AllowedInScope(scope, roleOf(role))})
			}
		}
	}
	return v
}

func codeOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return linkcodec.CodeOf(err)
}

func TestMuxVectors(t *testing.T) {
	linkvectors.Check(t, muxFile, generate(t))
	var v muxVectors
	linkvectors.Load(t, muxFile, &v)
	for _, f := range v.Frames {
		b, _ := hex.DecodeString(f.Bytes)
		got, err := linkmux.Decode(b)
		if err != nil || got.Type != f.Type || got.Flags != f.Flags || got.Stream != f.Stream || hex.EncodeToString(got.Payload) != f.Payload {
			t.Errorf("%s: %v", f.Name, err)
		}
	}
	for _, c := range v.Invalid {
		if c.Error == "" || c.Error == "internal" {
			t.Errorf("%s: invalid frame without a code", c.Name)
		}
	}
	if v.Invalid[0].Error != linkmux.CodeReservedType {
		t.Error("0x07 is reserved")
	}
}

func TestStreamsAndWindows(t *testing.T) {
	opener, other := linkmux.NewStreams(true), linkmux.NewStreams(false)
	id, _ := opener.OpenLocal()
	if id != 1 {
		t.Fatalf("opener's first stream %d", id)
	}
	if err := other.AcceptRemote(id); err != nil {
		t.Fatal(err)
	}
	if err := other.AcceptRemote(id); linkcodec.CodeOf(err) != linkmux.CodeBadStream {
		t.Error("a stream ID was reused")
	}
	if err := other.AcceptRemote(2); linkcodec.CodeOf(err) != linkmux.CodeBadStream {
		t.Error("a stream of the wrong parity was accepted")
	}
	for range linkmux.MaxOpenStreams - 1 {
		if _, err := opener.OpenLocal(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := opener.OpenLocal(); linkcodec.CodeOf(err) != linkcodec.CodeBusy {
		t.Error("a 65th stream opened")
	}
	opener.Close(1)
	if next, err := opener.OpenLocal(); err != nil || next == 1 {
		t.Errorf("after close: %d %v", next, err)
	}

	w := linkmux.NewWindow()
	if err := w.Consume(linkmux.InitialWindow + 1); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Error("a sender exceeded the window")
	}
	if err := w.Consume(linkmux.InitialWindow); err != nil || w.Available() != 0 {
		t.Fatal(err)
	}
	if err := w.Add(1000); err != nil || w.Available() != 1000 {
		t.Fatal(err)
	}

	var q linkmux.Queue
	_ = q.Push(linkmux.ClassFile, linkmux.Frame{Stream: 9})
	_ = q.Push(linkmux.ClassTerminal, linkmux.Frame{Stream: 3})
	_ = q.Push(linkmux.ClassControl, linkmux.Frame{Stream: 0})
	for _, want := range []uint32{0, 3, 9} {
		if f, ok := q.Pop(); !ok || f.Stream != want {
			t.Errorf("priority: got %d, want %d", f.Stream, want)
		}
	}
	if err := q.Push(linkmux.ClassFile, linkmux.Frame{Payload: make([]byte, linkmux.MaxFileChunk+1)}); err == nil {
		t.Error("a file chunk over 16 KB queued")
	}
}
