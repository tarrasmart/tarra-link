package linkxfer_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
)

// pipe is one end of an in-memory connection; both ends share done.
type pipe struct {
	in   chan linkmux.Frame
	peer *pipe
	done chan struct{}
	once *sync.Once
	path string
}

func newPipe(path string) (*pipe, *pipe) {
	done, once := make(chan struct{}), &sync.Once{}
	a := &pipe{in: make(chan linkmux.Frame, 1024), done: done, once: once, path: path}
	b := &pipe{in: make(chan linkmux.Frame, 1024), done: done, once: once, path: path}
	a.peer, b.peer = b, a
	return a, b
}

func (p *pipe) Frames() <-chan linkmux.Frame { return p.in }
func (p *pipe) Done() <-chan struct{}        { return p.done }
func (p *pipe) Path() (string, bool)         { return p.path, false }
func (p *pipe) DeviceID() string             { return "phone-1" }
func (p *pipe) Close(string)                 { p.once.Do(func() { close(p.done) }) }
func (p *pipe) Send(ctx context.Context, f linkmux.Frame) error {
	select {
	case <-p.done:
		return errors.New("closed")
	case p.peer.in <- f:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type fixture struct {
	t        *testing.T
	inbox    *linkxfer.Inbox
	received string
	src      string
	dials    atomic.Int32
	path     string
	current  atomic.Pointer[pipe]
	// shared serves the connection as a share recipient's instead of an own device's.
	shared bool
	// serving counts the host goroutines still running; the cleanup waits for them so a late write into the parts
	// folder cannot race the removal of the temporary folder.
	serving sync.WaitGroup
}

// sharedPeer is the host's end of a share recipient's connection: it carries a role below own.
type sharedPeer struct{ *pipe }

func (sharedPeer) Role() linkmux.Role { return linkmux.RoleDeveloper }

func newFixture(t *testing.T) *fixture {
	root := t.TempDir()
	f := &fixture{t: t, received: filepath.Join(root, "received"), src: filepath.Join(root, "src"), path: "direct"}
	f.inbox = &linkxfer.Inbox{Dir: f.received, Parts: filepath.Join(root, "parts"), Clock: func() int64 { return time.Now().UnixMilli() }}
	t.Cleanup(func() {
		if c := f.current.Load(); c != nil {
			c.Close("test ended")
		}
		f.serving.Wait()
	})
	return f
}

// dial serves a new connection with the connector's host, as the phone would reach a computer's `run`.
func (f *fixture) dial(ctx context.Context) (linkxfer.Conn, error) {
	f.dials.Add(1)
	mine, theirs := newPipe(f.path)
	h := &host.Host{Inbox: f.inbox, Clock: func() int64 { return 0 }}
	f.serving.Add(1)
	go func() {
		defer f.serving.Done()
		if f.shared {
			h.Serve(ctx, sharedPeer{theirs}, nil)
		} else {
			h.Serve(ctx, theirs, nil)
		}
	}()
	f.current.Store(mine)
	return mine, nil
}

func (f *fixture) file(name string, data []byte) linkxfer.Source {
	p := filepath.Join(f.src, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return linkxfer.Source{Name: name, Path: p, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

func (f *fixture) sender(id string, files []linkxfer.Source, ev linkxfer.Events) *linkxfer.Sender {
	return &linkxfer.Sender{
		TransferID: id, Files: files, Events: ev, Dial: f.dial, Window: time.Minute,
		Delay: func(int, time.Duration) (time.Duration, bool) { return 10 * time.Millisecond, true },
	}
}

func random(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

const mb = 1 << 20

func TestAFolderArrivesWithMatchingHashesAndConfirmations(t *testing.T) {
	f := newFixture(t)
	big := random(t, 3*mb+123)
	files := []linkxfer.Source{f.file("app/build/app.bin", big), f.file("app/README.md", []byte("hello")), f.file("app/empty.txt", nil)}
	var confirms []int64
	ev := linkxfer.Events{Progress: func(name string, _, confirmed int64) {
		if name == "app/build/app.bin" && (len(confirms) == 0 || confirms[len(confirms)-1] != confirmed) {
			confirms = append(confirms, confirmed)
		}
	}}
	if out := f.sender("t1", files, ev).Run(context.Background()); out.Code != "" {
		t.Fatalf("outcome %+v", out)
	}
	got, _ := os.ReadFile(filepath.Join(f.received, "app", "build", "app.bin"))
	if !bytes.Equal(got, big) {
		t.Fatal("app.bin differs")
	}
	if b, _ := os.ReadFile(filepath.Join(f.received, "app", "README.md")); string(b) != "hello" {
		t.Fatalf("README %q", b)
	}
	if st, err := os.Stat(filepath.Join(f.received, "app", "empty.txt")); err != nil || st.Size() != 0 {
		t.Fatal("empty file missing")
	}
	if len(confirms) < 2 {
		t.Fatalf("confirmations %v", confirms)
	}
}

func TestAnInterruptedTransferResumesFromTheLastConfirmedPart(t *testing.T) {
	f := newFixture(t)
	data := random(t, 5*mb)
	var answers [][]linkxfer.Answer
	var sent atomic.Int64
	dropped := atomic.Bool{}
	ev := linkxfer.Events{
		Offered: func(a []linkxfer.Answer) { answers = append(answers, a) },
		Progress: func(_ string, s, confirmed int64) {
			sent.Add(linkxfer.Chunk)
			if confirmed >= 3*mb && dropped.CompareAndSwap(false, true) {
				f.current.Load().Close("network")
			}
		},
	}
	if out := f.sender("t2", []linkxfer.Source{f.file("video.mp4", data)}, ev).Run(context.Background()); out.Code != "" {
		t.Fatalf("outcome %+v", out)
	}
	if f.dials.Load() != 2 || len(answers) != 2 {
		t.Fatalf("dials %d answers %d", f.dials.Load(), len(answers))
	}
	if answers[1][0].Confirmed < 3*mb {
		t.Fatalf("resumed at %d", answers[1][0].Confirmed)
	}
	if sent.Load() > int64(len(data))+int64(len(data))/2 {
		t.Fatalf("sent %d of %d: not resumed", sent.Load(), len(data))
	}
	got, _ := os.ReadFile(filepath.Join(f.received, "video.mp4"))
	if !bytes.Equal(got, data) {
		t.Fatal("video differs")
	}
}

func TestACredentialFileIsRefusedAndTheRestArrives(t *testing.T) {
	f := newFixture(t)
	var answers []linkxfer.Answer
	files := []linkxfer.Source{f.file("home/.codex/auth.json", []byte(`{"token":"secret-7f3a"}`)), f.file("home/main.go", []byte("package main"))}
	ev := linkxfer.Events{Offered: func(a []linkxfer.Answer) { answers = a }}
	if out := f.sender("t3", files, ev).Run(context.Background()); out.Code != "" {
		t.Fatalf("outcome %+v", out)
	}
	if answers[0].Refused != linkxfer.CodeExcluded {
		t.Fatalf("answers %+v", answers)
	}
	if _, err := os.Stat(filepath.Join(f.received, "home", ".codex", "auth.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("auth.json arrived")
	}
	_ = filepath.Walk(filepath.Dir(f.received), func(p string, info os.FileInfo, _ error) error {
		if info != nil && !info.IsDir() && !strings.HasPrefix(p, f.src) {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("secret-7f3a")) {
				t.Fatalf("%s holds the secret", p)
			}
		}
		return nil
	})
}

func TestADamagedFileIsDeletedAndTriedAgainThenStops(t *testing.T) {
	f := newFixture(t)
	src := f.file("data.bin", random(t, 100_000))
	src.SHA256 = strings.Repeat("0", 64)
	damaged := 0
	out := f.sender("t4", []linkxfer.Source{src}, linkxfer.Events{Damaged: func(string) { damaged++ }}).Run(context.Background())
	if out.Code != linkxfer.CodeDamaged || damaged != linkxfer.DamagedRetries+1 {
		t.Fatalf("outcome %+v damaged %d", out, damaged)
	}
	if _, err := os.Stat(filepath.Join(f.received, "data.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("damaged file kept")
	}
}

func TestALargeFileWaitsForADirectPathOnTheRelay(t *testing.T) {
	f := newFixture(t)
	f.path = "relay"
	big := linkxfer.Source{Name: "disk.img", Path: filepath.Join(f.src, "missing"), Size: linkxfer.RelayMax + 1, SHA256: strings.Repeat("0", 64)}
	small := f.file("note.txt", []byte("note"))
	var events []string
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ev := linkxfer.Events{
		Done:       func(n string) { events = append(events, "done:"+n) },
		WaitDirect: func(n string) { events = append(events, "large:"+n); cancel() },
	}
	f.sender("t5", []linkxfer.Source{big, small}, ev).Run(ctx)
	if strings.Join(events, ",") != "done:note.txt,large:disk.img" {
		t.Fatalf("events %v", events)
	}
}

func TestNoSpaceRefusesTheOffer(t *testing.T) {
	f := newFixture(t)
	f.inbox.Free = func() int64 { return 10 * mb }
	out := f.sender("t6", []linkxfer.Source{f.file("big.bin", make([]byte, 20*mb))}, linkxfer.Events{}).Run(context.Background())
	if out.Code != linkxfer.CodeNoSpace {
		t.Fatalf("outcome %+v", out)
	}
}

func TestExcludedNames(t *testing.T) {
	for name, want := range map[string]bool{
		".codex/auth.json": true, "proj/home/.codex/auth.json": true, ".claude/.credentials.json": true,
		".ssh/id_ed25519": true, ".ssh/id_ed25519.pub": false, ".ssh/known_hosts": false, ".ssh/keys/x": true,
		"keys/id_rsa": true, ".netrc": true, "a/.npmrc": true, ".aws/credentials": true, ".config/gcloud/x.json": true,
		"proj/.tarra/state.json": true, "proj/.env": true, "proj/.env.local": true, "proj/.env.example": false,
		".config/tarra-link/identity.json": true, "src/main.go": false, "auth.json": false, "README.md": false,
	} {
		if got := linkxfer.Excluded(name); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", name, got, want)
		}
	}
}

// The recipe bundle's credential paths join the built-in list, on the sender and the receiver.
func TestRecipeCredentialPathsJoinTheDenyList(t *testing.T) {
	creds := []string{".newagent/token.json", ".config/tool/*.key", ".vault"}
	for name, want := range map[string]bool{
		".newagent/token.json": true, "proj/home/.newagent/token.json": true, ".config/tool/a.key": true,
		".config/tool/readme.md": false, ".vault/x/y": true, ".vault": true, "src/token.json": false,
		".codex/auth.json": true, "main.go": false,
	} {
		if got := linkxfer.ExcludedBy(name, creds); got != want {
			t.Errorf("ExcludedBy(%q) = %v, want %v", name, got, want)
		}
	}
	f := newFixture(t)
	f.inbox.Credentials = func() []string { return creds }
	answers, err := f.inbox.Offer("dev1", "t9", []linkxfer.Offered{
		{Name: "home/.newagent/token.json", Size: 3, SHA256: strings.Repeat("0", 64)},
		{Name: "home/notes.txt", Size: 3, SHA256: strings.Repeat("0", 64)},
	})
	if err != nil || answers[0].Refused != linkxfer.CodeExcluded || answers[1].Refused != "" {
		t.Fatalf("answers %+v, %v", answers, err)
	}
}

func TestValidNames(t *testing.T) {
	for name, want := range map[string]bool{
		"a.txt": true, "dir/a.txt": true, "/etc/passwd": false, "../x": false, "a/../x": false, "a//b": false,
		"a/./b": false, "a\\b": false, "a\x00b": false, "": false, "a/": false, strings.Repeat("x", 256): false,
	} {
		if got := linkxfer.ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", name, got, want)
		}
	}
}

// The wire as JCS bytes; the phone's TransferWireTest checks the same strings.
func TestWireVectors(t *testing.T) {
	offer := map[string]any{"id": int64(1), "op": linkxfer.OpOffer, "transferId": "t1", "files": []any{
		linkxfer.Offered{Name: "app/README.md", Size: 5, SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}.Doc(),
	}}
	const wantOffer = `{"files":[{"name":"app/README.md","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}],"id":1,"op":"transfer.offer","transferId":"t1"}`
	if got := string(linkcodec.JCS(offer)); got != wantOffer {
		t.Fatalf("offer %s", got)
	}
	const wantProgress = `{"confirmed":1048576,"name":"video.mp4","op":"transfer.progress","transferId":"t2"}`
	if got := string(linkcodec.JCS(linkxfer.Progress{TransferID: "t2", Name: "video.mp4", Confirmed: mb}.Doc())); got != wantProgress {
		t.Fatalf("progress %s", got)
	}
	const wantAnswer = `{"confirmed":3145728,"name":"video.mp4"}`
	if got := string(linkcodec.JCS(linkxfer.Answer{Name: "video.mp4", Confirmed: 3 * mb}.Doc())); got != wantAnswer {
		t.Fatalf("answer %s", got)
	}
}

func TestAShareRecipientCannotSendFilesToTheComputer(t *testing.T) {
	f := newFixture(t)
	f.shared = true
	out := f.sender("t9", []linkxfer.Source{f.file("x.txt", []byte("x"))}, linkxfer.Events{}).Run(context.Background())
	if out.Code != linkcodec.CodeRoleDenied {
		t.Fatalf("outcome %+v", out)
	}
	if _, err := os.Stat(f.received); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("something was received")
	}
}
