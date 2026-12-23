package linkxfer_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
)

// outside lists every file below root that is not below allowed.
func filesOutside(t *testing.T, root string, allowed ...string) []string {
	var out []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, _ error) error {
		if info == nil || info.IsDir() {
			return nil
		}
		for _, a := range allowed {
			if strings.HasPrefix(p, a) {
				return nil
			}
		}
		out = append(out, p)
		return nil
	})
	return out
}

// A name that could leave the received folder is refused by the receiver, whatever the sender did, and nothing
// is written outside the received folder.
func TestPathTraversalNamesNeverLeaveTheReceivedFolder(t *testing.T) {
	for _, name := range []string{
		"../escape.txt", "a/../../escape.txt", "/etc/escape.txt", "a\x00b.txt", "a\\..\\escape.txt", "..", ".", "a//b",
		"C:\\escape.txt", "dir/\x7f", strings.Repeat("d/", 3000) + "x",
	} {
		f := newFixture(t)
		src := f.file("safe.txt", []byte("payload"))
		src.Name = name
		out := f.sender("tp", []linkxfer.Source{src}, linkxfer.Events{}).Run(context.Background())
		if out.Code != linkcodec.CodeMalformed {
			t.Errorf("%q: outcome %+v, want malformed", name, out)
		}
		if got := filesOutside(t, filepath.Dir(f.received), f.src); len(got) != 0 {
			t.Errorf("%q: files written %v", name, got)
		}
	}
}

// A symbolic link where a folder of the received tree should be is never followed: the file is not placed, the
// target outside stays empty, and the sender hears an internal failure, not success.
func TestALinkInTheReceivedFolderIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks")
	}
	f := newFixture(t)
	outside := t.TempDir()
	if err := os.MkdirAll(f.received, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(f.received, "dir")); err != nil {
		t.Fatal(err)
	}
	out := f.sender("tl", []linkxfer.Source{f.file("dir/a.txt", []byte("a"))}, linkxfer.Events{}).Run(context.Background())
	if out.Code != linkxfer.CodeInternal {
		t.Fatalf("outcome %+v", out)
	}
	if e, _ := os.ReadDir(outside); len(e) != 0 {
		t.Fatalf("followed the link: %v", e)
	}
}

// An unwritable target (here: the received folder's parent is a file) ends with a failure the sender can name, and
// an unwritable parts folder refuses the offer; both leave nothing behind (the cause reaches the user).
func TestUnwritableTargetsEndWithAFailure(t *testing.T) {
	f := newFixture(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.inbox.Dir = filepath.Join(blocker, "received")
	if out := f.sender("tw1", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{}).Run(context.Background()); out.Code != linkxfer.CodeInternal {
		t.Fatalf("unwritable received folder: %+v", out)
	}
	g := newFixture(t)
	g.inbox.Parts = filepath.Join(blocker, "parts")
	if out := g.sender("tw2", []linkxfer.Source{g.file("a.txt", []byte("a"))}, linkxfer.Events{}).Run(context.Background()); out.Code != linkxfer.CodeInternal {
		t.Fatalf("unwritable parts folder: %+v", out)
	}
}

// A source that is shorter than it said, longer than it said, or gone, ends with its own outcome, never a hang.
func TestSizeMismatchBetweenOfferAndFile(t *testing.T) {
	f := newFixture(t)
	short := f.file("short.bin", random(t, 1000))
	short.Size = 5000 // offered 5000 bytes, the file holds 1000
	if out := f.sender("ts1", []linkxfer.Source{short}, linkxfer.Events{}).Run(context.Background()); out.Code != linkxfer.CodeNotOffered || out.Name != "short.bin" {
		t.Fatalf("shorter than offered: %+v", out)
	}
	g := newFixture(t)
	long := g.file("long.bin", random(t, 5000))
	long.Size = 1000 // offered 1000 bytes, the file holds 5000: the first 1000 do not match the hash
	damaged := 0
	if out := g.sender("ts2", []linkxfer.Source{long}, linkxfer.Events{Damaged: func(string) { damaged++ }}).Run(context.Background()); out.Code != linkxfer.CodeDamaged {
		t.Fatalf("longer than offered: %+v", out)
	}
	h := newFixture(t)
	gone := h.file("gone.bin", []byte("x"))
	_ = os.Remove(gone.Path)
	if out := h.sender("ts3", []linkxfer.Source{gone}, linkxfer.Events{}).Run(context.Background()); out.Code != linkxfer.CodeNotOffered {
		t.Fatalf("file removed after the offer was prepared: %+v", out)
	}
}

// capture is a Receiver wired to a recording Send.
type capture struct {
	mu     sync.Mutex
	frames []linkmux.Frame
}

func (c *capture) send(f linkmux.Frame) error {
	c.mu.Lock()
	c.frames = append(c.frames, f)
	c.mu.Unlock()
	return nil
}

func (c *capture) reset(stream uint32) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.frames {
		if f.Type == linkmux.TypeReset && f.Stream == stream {
			m, _ := linkcodec.ParseObject(f.Payload)
			code, _ := m["code"].(string)
			return code, true
		}
	}
	return "", false
}

// The receiver refuses a stream with no offer, a resume offset past what it holds, more bytes than offered, a chunk
// over 16 KB, and an excluded name opened without an offer, each with a RESET code, never a panic.
func TestReceiverRefusesStreamsThatBreakTheRules(t *testing.T) {
	f := newFixture(t)
	cap := &capture{}
	r := &linkxfer.Receiver{Inbox: f.inbox, Device: "phone-1", Send: cap.send}
	sum := strings.Repeat("a", 64)
	open := func(name string, size int64, offset int64) map[string]any {
		return map[string]any{"transferId": "t", "name": name, "size": size, "sha256": sum, "offset": offset}
	}
	r.Open(1, open("never-offered.txt", 10, 0))
	if code, ok := cap.reset(1); !ok || code != linkxfer.CodeNotOffered {
		t.Fatalf("no offer: %q %v", code, ok)
	}
	if _, err := r.Offer(map[string]any{"transferId": "t", "files": []any{linkxfer.Offered{Name: "a.bin", Size: 100, SHA256: sum}.Doc(), linkxfer.Offered{Name: "b.bin", Size: 100000, SHA256: sum}.Doc()}}); err != nil {
		t.Fatal(err)
	}
	r.Open(3, open("a.bin", 100, 50))
	if code, _ := cap.reset(3); code != linkxfer.CodeNotOffered {
		t.Fatalf("offset past the held bytes: %q", code)
	}
	r.Open(5, open("a.bin", 100, 0))
	r.Data(5, make([]byte, 101))
	if code, _ := cap.reset(5); code != linkxfer.CodeTooLarge {
		t.Fatalf("more than offered: %q", code)
	}
	r.Open(7, open("b.bin", 100000, 0))
	r.Data(7, make([]byte, linkxfer.Chunk+1))
	if code, _ := cap.reset(7); code != linkxfer.CodeTooLarge {
		t.Fatalf("chunk over 16 KB: %q", code)
	}
	r.Open(9, open(".codex/auth.json", 10, 0))
	if code, _ := cap.reset(9); code != linkxfer.CodeExcluded {
		t.Fatalf("excluded without offer: %q", code)
	}
	r.Open(11, map[string]any{"transferId": "t", "name": "../x", "size": int64(1), "sha256": sum})
	if code, _ := cap.reset(11); code != linkcodec.CodeMalformed {
		t.Fatalf("traversal in OPEN: %q", code)
	}
	r.Data(99, []byte("x")) // data on a stream never opened: ignored
	r.Closed(99)
}

// Malformed offers (no id, id too long, files not a list, a file that is not an object, a name twice, more than
// 10000 files, a negative size, a bad hash) are refused with their own code.
func TestMalformedOffersAreRefused(t *testing.T) {
	f := newFixture(t)
	r := &linkxfer.Receiver{Inbox: f.inbox, Device: "phone-1", Send: (&capture{}).send}
	sum := strings.Repeat("a", 64)
	file := func(name string) any { return linkxfer.Offered{Name: name, Size: 1, SHA256: sum}.Doc() }
	many := make([]any, linkxfer.MaxFiles+1)
	for i := range many {
		many[i] = file("f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)))
	}
	for name, c := range map[string]struct {
		m    map[string]any
		code string
	}{
		"no id":         {map[string]any{"files": []any{}}, linkcodec.CodeMalformed},
		"long id":       {map[string]any{"transferId": strings.Repeat("i", 65), "files": []any{}}, linkcodec.CodeMalformed},
		"files missing": {map[string]any{"transferId": "t"}, linkcodec.CodeMalformed},
		"not an object": {map[string]any{"transferId": "t", "files": []any{"x"}}, linkcodec.CodeMalformed},
		"name twice":    {map[string]any{"transferId": "t", "files": []any{file("a"), file("a")}}, linkcodec.CodeMalformed},
		"negative size": {map[string]any{"transferId": "t", "files": []any{map[string]any{"name": "a", "size": int64(-1), "sha256": sum}}}, linkcodec.CodeMalformed},
		"bad hash":      {map[string]any{"transferId": "t", "files": []any{map[string]any{"name": "a", "size": int64(1), "sha256": "XYZ"}}}, linkcodec.CodeMalformed},
		"too many":      {map[string]any{"transferId": "t", "files": many}, linkxfer.CodeTooLarge},
	} {
		if _, err := r.Offer(c.m); linkcodec.CodeOf(err) != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
}

// After a drop the sender resumes only a part that is the same file: a source that changed in between (another
// hash under the same transfer) restarts from byte 0, never from the old part.
func TestAChangedSourceDoesNotResumeFromTheOldPart(t *testing.T) {
	f := newFixture(t)
	old := random(t, 3*mb)
	first := f.file("data.bin", old)
	var confirmed []int64
	dropped := false
	ev := linkxfer.Events{
		Progress: func(_ string, _, c int64) {
			if c >= mb && !dropped {
				dropped = true
				f.current.Load().Close("network")
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := f.sender("tc", []linkxfer.Source{first}, ev)
	s.Dial = func(ctx context.Context) (linkxfer.Conn, error) {
		if f.dials.Load() == 1 {
			// the file changes while the connection is down
			first = f.file("data.bin", random(t, 3*mb))
			s.Files = []linkxfer.Source{first}
		}
		return f.dial(ctx)
	}
	ev.Offered = func(a []linkxfer.Answer) { confirmed = append(confirmed, a[0].Confirmed) }
	s.Events = ev
	if out := s.Run(ctx); out.Code != "" {
		t.Fatalf("outcome %+v", out)
	}
	if len(confirmed) != 2 || confirmed[1] != 0 {
		t.Fatalf("offer answers %v: the changed file must restart at 0", confirmed)
	}
	got, _ := os.ReadFile(filepath.Join(f.received, "data.bin"))
	if string(got) != string(mustRead(t, first.Path)) {
		t.Fatal("received file is not the new content")
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The user cancelling (the context ending) while sending is reported as cancelled, never as "offline", and leaves
// no goroutine behind (2026-12-05 a cancel was read as offline).
func TestCancelWhileSendingIsNotOffline(t *testing.T) {
	f := newFixture(t)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	ev := linkxfer.Events{Progress: func(_ string, sent, _ int64) {
		if sent > 2*mb {
			cancel()
		}
	}}
	out := f.sender("tcancel", []linkxfer.Source{f.file("big.bin", random(t, 8*mb))}, ev).Run(ctx)
	if out.Code != linkxfer.OutcomeCancelled {
		t.Fatalf("outcome %+v, want cancelled", out)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Fatalf("goroutines %d -> %d after a cancel", before, n)
	}
}

// A receiver that stays unreachable past the window ends with "offline", and a dial that always fails does too.
func TestUnreachableReceiverEndsOfflineAfterTheWindow(t *testing.T) {
	f := newFixture(t)
	s := f.sender("toff", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{})
	s.Window = 50 * time.Millisecond
	s.Dial = func(context.Context) (linkxfer.Conn, error) { return nil, errors.New("no route to host") }
	reconnects := 0
	s.Events.Reconnecting = func(int) { reconnects++ }
	out := s.Run(context.Background())
	if out.Code != linkxfer.OutcomeOffline || reconnects == 0 {
		t.Fatalf("outcome %+v reconnects %d", out, reconnects)
	}
}

// A laptop that slept past the window: the next attempt after the gap ends the transfer as offline instead of
// retrying for ever (the elapsed time, not the attempt count, ends it).
func TestALongGapEndsTheWindow(t *testing.T) {
	f := newFixture(t)
	s := f.sender("tsleep", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{})
	s.Window = 30 * time.Millisecond
	s.Delay = func(int, time.Duration) (time.Duration, bool) { return 5 * time.Millisecond, true }
	s.Dial = func(context.Context) (linkxfer.Conn, error) {
		time.Sleep(60 * time.Millisecond) // the "sleep": one dial takes longer than the whole window
		return nil, errors.New("timeout")
	}
	start := time.Now()
	if out := s.Run(context.Background()); out.Code != linkxfer.OutcomeOffline {
		t.Fatalf("outcome %+v", out)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("did not stop after the window")
	}
}

// A dial the relay or the peer check refuses for good ends the transfer at once with that code, never as
// "offline" after the 10-minute window.
func TestFinalDialRefusalsEndAtOnceWithTheirCode(t *testing.T) {
	for _, code := range []string{linkxfer.CodeRelayCap, linkxfer.CodePlanRequired, linkcodec.CodeVerifyFailed, linkcodec.CodeVersionUnsupported} {
		f := newFixture(t)
		s := f.sender("tfinal", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{})
		s.Window = time.Minute
		dials := 0
		s.Dial = func(context.Context) (linkxfer.Conn, error) { dials++; return nil, linkcodec.Fail(code, "refused") }
		start := time.Now()
		out := s.Run(context.Background())
		if out.Code != code || dials != 1 || time.Since(start) > 5*time.Second {
			t.Fatalf("%s: outcome %+v after %d dials", code, out, dials)
		}
	}
}

// A receiver that refuses the offer for the clocks ends the transfer at once with clock_skew and how far apart the
// clocks are, so the line can say it; retrying for 10 minutes would never help.
func TestClockRefusalEndsAtOnceWithTheOffset(t *testing.T) {
	f := newFixture(t)
	s := f.sender("tclock", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{})
	s.Window = time.Minute
	dials := 0
	s.Dial = func(context.Context) (linkxfer.Conn, error) {
		dials++
		return nil, &linkcodec.ClockSkewError{OffsetMs: -7 * 60_000}
	}
	out := s.Run(context.Background())
	if out.Code != linkcodec.CodeClockSkew || out.ClockOffMs != -7*60_000 || dials != 1 {
		t.Fatalf("outcome %+v after %d dials", out, dials)
	}
}

// Negative case of the dial-refusal test: a busy relay and a plain network failure keep retrying in the window; at its end a busy relay
// is said as busy and a network failure as offline.
func TestBusyRelayAndNetworkKeepRetrying(t *testing.T) {
	for err, want := range map[error]string{
		linkcodec.Fail(linkxfer.CodeRelayBusy, "busy"): linkxfer.CodeRelayBusy,
		errors.New("no route to host"):                 linkxfer.OutcomeOffline,
		linkcodec.Fail("no_path", "no answer"):         linkxfer.OutcomeOffline,
	} {
		f := newFixture(t)
		s := f.sender("tbusy", []linkxfer.Source{f.file("a.txt", []byte("a"))}, linkxfer.Events{})
		s.Window = 50 * time.Millisecond
		dials := 0
		s.Dial = func(context.Context) (linkxfer.Conn, error) { dials++; return nil, err }
		if out := s.Run(context.Background()); out.Code != want || dials < 2 {
			t.Fatalf("%v: outcome %+v after %d dials", err, out, dials)
		}
	}
}
