//go:build !windows

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
	"github.com/tarrasmart/tarra-link/internal/pairing"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/signin"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

func now() int64 { return time.Now().UnixMilli() }

// account is the control plane's view of one account: the signed chain and the registered devices.
type account struct {
	mu         sync.Mutex
	srv        *transporttest.Server
	entries    []map[string]any
	registered map[string]bool
	// removed are device IDs the account removed: the token and register routes answer device_removed for good.
	removed map[string]bool
	wakes   []string
	id      string
	// conflict are device IDs registered under another account: `POST /v1/devices/register` answers 409 conflict for them.
	conflict map[string]bool
}

func (ac *account) chain() []map[string]any {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return append([]map[string]any(nil), ac.entries...)
}

// fakePlane is the control plane as one device sees it.
type fakePlane struct {
	*transporttest.Plane
	ac     *account
	device string
	// sessionErr is `POST /v1/account/session`'s refusal, when a test sets one.
	sessionErr error
}

func (p *fakePlane) AccountSession(context.Context, string) (plane.Session, error) {
	if p.sessionErr != nil {
		return plane.Session{}, p.sessionErr
	}
	return plane.Session{AccountSession: "session", AccountID: p.ac.id}, nil
}

func (p *fakePlane) Register(context.Context, string, []byte, linkid.Binding) error {
	p.ac.mu.Lock()
	if p.ac.removed[p.device] {
		p.ac.mu.Unlock()
		return &plane.Error{Status: 403, Code: "device_removed"}
	}
	if p.ac.conflict[p.device] {
		p.ac.mu.Unlock()
		return &plane.Error{Status: 409, Code: "conflict"}
	}
	p.ac.registered[p.device] = true
	p.ac.mu.Unlock()
	p.ac.srv.AddDevice(p.device, p.ac.id, nil)
	return nil
}

func (p *fakePlane) RefreshToken(context.Context) (string, error) {
	p.ac.mu.Lock()
	defer p.ac.mu.Unlock()
	if p.ac.removed[p.device] {
		return "", &plane.Error{Status: 403, Code: "device_removed"}
	}
	if !p.ac.registered[p.device] {
		return "", &plane.Error{Status: 401, Code: "unauthenticated"}
	}
	return p.device, nil
}

func (p *fakePlane) Devices(_ context.Context, from int64) (plane.Chain, error) {
	// `GET /v1/devices` takes a device token: a device the server no longer knows (account deleted) gets `POST /v1/device/token`'s 401.
	p.ac.mu.Lock()
	known := p.device == "" || p.ac.registered[p.device]
	p.ac.mu.Unlock()
	if !known {
		return plane.Chain{}, &plane.Error{Status: 401, Code: "unauthenticated"}
	}
	all := p.ac.chain()
	return plane.Chain{AccountID: p.ac.id, Head: int64(len(all)), Entries: all[from:]}, nil
}

func (p *fakePlane) Append(_ context.Context, expected int64, entry map[string]any) error {
	p.ac.mu.Lock()
	defer p.ac.mu.Unlock()
	if int64(len(p.ac.entries)) != expected {
		return &plane.Error{Status: 409, Code: "list_conflict"}
	}
	p.ac.entries = append(p.ac.entries, entry)
	return nil
}

func (p *fakePlane) Wake(_ context.Context, to, _, _ string) error {
	p.ac.mu.Lock()
	defer p.ac.mu.Unlock()
	p.ac.wakes = append(p.ac.wakes, to)
	return nil
}

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in tests")
}

func phoneLocal() *transport.Local {
	d := linkvectors.NewDevice("phone")
	return &transport.Local{
		DeviceID: d.ID, Identity: d.Identity, Noise: d.Noise,
		Binding:    linkid.NewBinding(d.Identity, d.ID, d.Noise.Public(), now()+linkid.BindingLifetimeMs),
		ClientKind: "app", ClientVersion: "1.0.0", Caps: []string{},
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The connector pairs with a phone by the typed code, then hosts a shell session the phone drives over Link, all in
// one process: fake signalling and relay, real Noise, HPKE, Ed25519, PTY.
func TestPairThenHostASession(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	// Files received land below HOME (receivedDir).
	t.Setenv("HOME", t.TempDir())
	srv := transporttest.NewServer()
	rtc := transporttest.NewRTC()
	accountID := linkvectors.ID("account")
	ac := &account{srv: srv, registered: map[string]bool{}, id: accountID}
	phone := phoneLocal()
	ac.registered[phone.ID()] = true
	srv.AddDevice(phone.ID(), accountID, map[string]any{"identityKey": linkcodec.B64(phone.Identity.Public()), "binding": phone.Binding.Doc()})
	ac.entries = append(ac.entries, devicelist.Sign(phone.Identity, map[string]any{
		"v": int64(1), "accountId": accountID, "version": int64(1), "op": "genesis", "createdAt": now(),
		"signer": phone.ID(), "device": map[string]any{
			"deviceId": phone.ID(), "kind": "phone", "nameSealed": linkcodec.B64([]byte("sealed")),
			"identityKey": linkcodec.B64(phone.Identity.Public()), "binding": phone.Binding.Doc(),
		},
	}))
	timing := transport.Timing{
		ICELimit: 500 * time.Millisecond, AnswerLimit: 3 * time.Second, JoinLimit: 3 * time.Second, RelayLimit: 3 * time.Second,
		UpgradeEvery: time.Hour, RoomPing: time.Second, Secure: transport.DefaultSecureTiming,
	}
	errOut := &syncBuf{}
	out := &syncBuf{}
	a := &App{
		Store: &store.Store{Dir: filepath.Join(t.TempDir(), "tl")},
		In:    strings.NewReader("y\n"), Out: out, Err: errOut,
		Clock: now, Dialer: srv, Peers: rtc.Factory, Backend: &host.UnixBackend{NoTmux: true},
		HTTP: &http.Client{Transport: offline{}}, Timing: timing, APIBase: "https://api.test",
		NewPlane: func(_ string, id *store.Identity) Plane {
			return &fakePlane{Plane: srv.Plane(id.ID()), ac: ac, device: id.ID()}
		},
		SignIn: func(context.Context, bool) (string, error) { return "firebase-id-token", nil },
	}

	// The phone shows the code; its user confirms; it appends the add entry and sends the chain.
	secret := pairing.NewSecret()
	phoneCode := make(chan string, 1)
	show := &pairing.Show{
		Dialer: srv, Plane: srv.Plane(phone.ID()), Local: phone, Clock: now, Secret: secret,
		Confirm: func(c string) bool { phoneCode <- c; return true },
		Add: func(_ context.Context, name string, n linksession.Payload) (int64, []map[string]any, error) {
			if name == "" {
				return 0, nil, errors.New("no name")
			}
			held := ac.chain()
			entry := devicelist.Sign(phone.Identity, map[string]any{
				"v": int64(1), "accountId": accountID, "version": int64(len(held) + 1), "op": "add", "createdAt": now(),
				"prev": linkcodec.B64(devicelist.Hash(held[len(held)-1])), "signer": phone.ID(),
				"device": map[string]any{
					"deviceId": linkcodec.EncodeID(n.DeviceID), "kind": "computer", "nameSealed": linkcodec.B64([]byte(name)),
					"identityKey": linkcodec.B64(n.IdentityKey), "binding": n.Binding.Doc(),
				},
			})
			if err := (&fakePlane{ac: ac}).Append(context.Background(), int64(len(held)), entry); err != nil {
				return 0, nil, err
			}
			all := ac.chain()
			return int64(len(all)), all, nil
		},
	}
	joined := make(chan struct{})
	showErr := make(chan error, 1)
	go func() { showErr <- show.Run(context.Background(), func() { close(joined) }) }()
	<-joined
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if code := a.Pair(ctx, linkpair.TypedCode(secret), false); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, errOut.String())
	}
	if err := <-showErr; err != nil {
		t.Fatal(err)
	}
	if c := <-phoneCode; !strings.Contains(errOut.String(), "Safety code: "+c) || !strings.Contains(errOut.String(), "is paired.") {
		t.Fatalf("the computer did not show the phone's safety code %s: %s", c, errOut.String())
	}
	id, _, state, err := a.paired()
	if err != nil || state.Version != 2 {
		t.Fatalf("paired state: %v", err)
	}

	// The connector runs; the phone connects through the account room and drives a shell.
	runCtx, stopRun := context.WithCancel(context.Background())
	runExit := make(chan int, 1)
	go func() { runExit <- a.Run(runCtx) }()
	peers := transport.PeersFunc(func(room, dev string) (transport.PeerKeys, bool) {
		if dev != id.ID() {
			return transport.PeerKeys{}, false
		}
		return transport.PeerKeys{IdentityKey: id.Key().Public(), NoiseKey: id.Binding.NoiseKey}, true
	})
	ep := transport.NewEndpoint(srv, srv.Plane(phone.ID()), peers, phone, rtc.Factory, now, timing)
	defer ep.Close()
	var conn *transport.Conn
	for deadline := time.Now().Add(10 * time.Second); conn == nil; {
		conn, err = ep.Connect(ctx, transport.AccountRoom, id.ID())
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("connect: %v; connector said %s", err, errOut.String())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	send := func(f linkmux.Frame) {
		if err := conn.Send(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	control := func(m map[string]any) { send(linkmux.Frame{Type: linkmux.TypeData, Payload: linkcodec.JCS(m)}) }
	var hello, started map[string]any
	var output strings.Builder
	control(map[string]any{"id": int64(1), "op": "session.start", "kind": "shell", "cols": int64(80), "rows": int64(24)})
	deadline := time.After(20 * time.Second)
	for !strings.Contains(output.String(), "linked-42") {
		select {
		case f := <-conn.Frames():
			switch {
			case f.Stream == 0 && f.Type == linkmux.TypeData:
				m, _ := linkcodec.ParseObject(f.Payload)
				if m["op"] == "hello" {
					hello = m
					control(map[string]any{"re": m["id"], "ok": true})
				}
				if re, _ := linkcodec.Int(m, "re"); re == 1 {
					started = m
					send(linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{
						"kind": "terminal", "session": m["session"], "mode": "input", "cols": int64(80), "rows": int64(24),
					})})
					send(linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: append([]byte{2}, "echo linked-$((40+2))\r"...)})
				}
			case f.Stream == 1 && f.Type == linkmux.TypeData && len(f.Payload) > 9 && f.Payload[0] == 1:
				output.Write(f.Payload[9:])
				send(linkmux.Credit(1, uint32(len(f.Payload))))
			}
		case <-deadline:
			t.Fatalf("no output; hello %v, start %v, output %q, connector %s", hello, started, output.String(), errOut.String())
		}
	}
	if hello == nil || hello["kind"] != "computer" || hello["os"] != "linux" {
		t.Fatalf("hello %v", hello)
	}
	if code := a.Status(); code != ExitOK || !strings.Contains(out.String(), "Paired: yes") {
		t.Fatalf("status: %s", out.String())
	}
	transfersBothWays(ctx, t, a, ep, id.ID(), phone.ID(), errOut)
	stopRun()
	select {
	case code := <-runExit:
		if code != ExitOK {
			t.Fatalf("run exit %d: %s", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
}

// transfersBothWays: the phone sends a file into receivedDir, then `tarra-link send` hands a folder to `run`, which
// sends it to the phone; a credential file in it stays behind.
func transfersBothWays(ctx context.Context, t *testing.T, a *App, ep *transport.Endpoint, computer, phoneID string, errOut *syncBuf) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(src, []byte("from the phone"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("from the phone"))
	in := &linkxfer.Sender{
		TransferID: "phone-t1", Window: time.Minute, Delay: transport.ReconnectDelay,
		Files: []linkxfer.Source{{Name: "notes.txt", Path: src, Size: 14, SHA256: hex.EncodeToString(sum[:])}},
		Dial: func(ctx context.Context) (linkxfer.Conn, error) {
			return ep.Connect(ctx, transport.AccountRoom, computer)
		},
	}
	if out := in.Run(ctx); out.Code != "" {
		t.Fatalf("phone to computer: %+v; connector said %s", out, errOut.String())
	}
	cfg, _ := a.config()
	if b, err := os.ReadFile(filepath.Join(receivedDir(cfg), "notes.txt")); err != nil || string(b) != "from the phone" {
		t.Fatalf("received %q %v", b, err)
	}
	if !strings.Contains(errOut.String(), "Received notes.txt from "+phoneID) {
		t.Fatalf("no arrival line: %s", errOut.String())
	}

	phoneInbox := &linkxfer.Inbox{Dir: filepath.Join(t.TempDir(), "received"), Parts: t.TempDir(), Clock: now}
	go func() {
		for {
			select {
			case c := <-ep.Incoming():
				go (&host.Host{Inbox: phoneInbox, Clock: now}).Serve(ctx, c, nil)
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { _ = ep.Listen(ctx, transport.AccountRoom, func(error) {}) }()
	folder := filepath.Join(t.TempDir(), "project")
	for name, body := range map[string]string{"main.go": "package main", ".codex/auth.json": "secret-7f3a"} {
		p := filepath.Join(folder, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		_ = os.WriteFile(p, []byte(body), 0o600)
	}
	if code := a.Send(ctx, folder, phoneID[:8]); code != ExitOK {
		t.Fatalf("send exit %d: %s", code, errOut.String())
	}
	if b, err := os.ReadFile(filepath.Join(phoneInbox.Dir, "project", "main.go")); err != nil || string(b) != "package main" {
		t.Fatalf("phone received %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(phoneInbox.Dir, "project", ".codex")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the credential folder travelled")
	}
	if !strings.Contains(errOut.String(), "project/.codex/auth.json holds sign-in data or secrets, so it isn't sent.") ||
		!strings.Contains(errOut.String(), "Sent.") {
		t.Fatalf("send said %s", errOut.String())
	}
}

func TestSendArgumentsAndTheRunCheck(t *testing.T) {
	a := &App{Store: &store.Store{Dir: t.TempDir()}, Err: &syncBuf{}, Clock: now}
	if a.runAlive() {
		t.Fatal("alive without a status file")
	}
	_ = os.MkdirAll(a.Store.Path(store.RunDir), 0o700)
	_ = os.WriteFile(filepath.Join(a.Store.Path(store.RunDir), StatusFile), []byte(fmt.Sprintf(`{"at":%d}`, now()-120_000)), 0o600)
	if a.runAlive() {
		t.Fatal("a status two minutes old counts as running")
	}
	link := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(link, []byte("x"), 0o600)
	folder := filepath.Join(t.TempDir(), "p")
	_ = os.MkdirAll(filepath.Join(folder, ".tarra"), 0o700)
	_ = os.WriteFile(filepath.Join(folder, "a.txt"), []byte("a"), 0o600)
	_ = os.WriteFile(filepath.Join(folder, ".tarra", "state.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(folder, ".env"), []byte("KEY=v"), 0o600)
	_ = os.Symlink(link, filepath.Join(folder, "out.txt"))
	_ = os.Symlink(filepath.Join(folder, "a.txt"), filepath.Join(folder, "in.txt"))
	files, excluded, err := a.collect(folder)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "p/a.txt,p/in.txt" || strings.Join(excluded, ",") != "p/.env,p/.tarra/state.json" {
		t.Fatalf("files %v excluded %v", names, excluded)
	}
}

func TestRunWithoutPairingSaysSo(t *testing.T) {
	errOut := &syncBuf{}
	a := &App{Store: &store.Store{Dir: t.TempDir()}, Err: errOut, Out: errOut, Clock: now}
	if code := a.Run(context.Background()); code != ExitNotPaired || !strings.Contains(errOut.String(), "tarra-link pair") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if code := a.Devices(); code != ExitNotPaired {
		t.Fatal("devices without pairing")
	}
}

// unauthPlane answers every token request with 401, as the control plane does for a computer it does not know yet.
type unauthPlane struct{ Plane }

func (unauthPlane) RefreshToken(context.Context) (string, error) {
	return "", &plane.Error{Status: 401, Code: "unauthenticated"}
}

// Google refusing the browserless sign-in says what to do, not an OAuth word.
func TestPairWithoutABrowserSaysWhereToSignIn(t *testing.T) {
	errOut := &syncBuf{}
	a := &App{
		Store: &store.Store{Dir: t.TempDir()}, Err: errOut, Out: errOut, Clock: now, APIBase: "https://api.test",
		NewPlane: func(string, *store.Identity) Plane { return unauthPlane{} },
		SignIn:   func(context.Context, bool) (string, error) { return "", signin.ErrNoDeviceSignIn },
	}
	if code := a.Pair(context.Background(), "", false); code != ExitSignIn {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "where a browser can open") || strings.Contains(errOut.String(), "invalid_client") {
		t.Fatalf("message: %s", errOut.String())
	}
}

// refusingPlane is unknown to the control plane and refuses the account session with code.
type refusingPlane struct {
	Plane
	code string
}

func (refusingPlane) RefreshToken(context.Context) (string, error) {
	return "", &plane.Error{Status: 401, Code: "unauthenticated"}
}

func (r refusingPlane) AccountSession(context.Context, string) (plane.Session, error) {
	return plane.Session{}, &plane.Error{Status: 410, Code: r.code}
}

// A refused sign-in says why and what to do, never the bare API code.
func TestPairSignInRefusalsSayWhatToDo(t *testing.T) {
	for code, want := range map[string]string{
		"account_deleted": "was deleted",
		"not_found":       "Sign in in the AI Code app",
		"rate_limited":    "Wait a few minutes",
	} {
		errOut := &syncBuf{}
		a := &App{
			Store: &store.Store{Dir: t.TempDir()}, Err: errOut, Out: errOut, Clock: now, APIBase: "https://api.test",
			NewPlane: func(string, *store.Identity) Plane { return refusingPlane{code: code} },
			SignIn:   func(context.Context, bool) (string, error) { return "firebase-id-token", nil },
		}
		a.Pair(context.Background(), "", false)
		if !strings.Contains(errOut.String(), want) || strings.Contains(errOut.String(), "HTTP 410") {
			t.Errorf("%s: %s", code, errOut.String())
		}
	}
}

// A Google account the app never signed in with has no AI Code account; the server refuses to make one for the
// connector, and the user is told to sign in in the app first, without registering anything.
func TestPairWithoutAnAccountSaysSignInInTheAppFirst(t *testing.T) {
	ac := &account{srv: transporttest.NewServer(), registered: map[string]bool{}, id: linkvectors.ID("account")}
	id, err := store.NewIdentity(now())
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePlane{ac: ac, device: id.ID(), sessionErr: &plane.Error{Status: 404, Code: "not_found"}}
	errOut := &syncBuf{}
	a := &App{Err: errOut, Out: errOut, Clock: now, SignIn: func(context.Context, bool) (string, error) { return "firebase-id-token", nil }}
	if code := a.register(context.Background(), p, id, false); code != ExitSignIn {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), msgNoAccount) || ac.registered[id.ID()] {
		t.Fatalf("message %q, registered %v", errOut.String(), ac.registered[id.ID()])
	}
}

// pairAcrossAccounts runs `tarra-link pair` for a computer whose keys are registered under account W while the phone's
// room belongs to account B, with [input] typed at the prompts. It returns the exit code, the output, and the old and
// final device IDs.
func pairAcrossAccounts(t *testing.T, input string) (int, string, string, string) {
	t.Helper()
	srv := transporttest.NewServer()
	b := &account{srv: srv, registered: map[string]bool{}, id: linkvectors.ID("account-b")}
	w := &account{srv: srv, registered: map[string]bool{}, id: linkvectors.ID("account-w")}
	phone := phoneLocal()
	b.registered[phone.ID()] = true
	srv.AddDevice(phone.ID(), b.id, map[string]any{"identityKey": linkcodec.B64(phone.Identity.Public()), "binding": phone.Binding.Doc()})
	b.entries = append(b.entries, devicelist.Sign(phone.Identity, map[string]any{
		"v": int64(1), "accountId": b.id, "version": int64(1), "op": "genesis", "createdAt": now(),
		"signer": phone.ID(), "device": map[string]any{
			"deviceId": phone.ID(), "kind": "phone", "nameSealed": linkcodec.B64([]byte("sealed")),
			"identityKey": linkcodec.B64(phone.Identity.Public()), "binding": phone.Binding.Doc(),
		},
	}))
	st := &store.Store{Dir: filepath.Join(t.TempDir(), "tl")}
	old, err := store.NewIdentity(now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIdentity(old); err != nil {
		t.Fatal(err)
	}
	// The first sign-in picked W: its token works, so `pair` never asked to sign in again.
	w.registered[old.ID()] = true
	srv.AddDevice(old.ID(), w.id, nil)
	errOut := &syncBuf{}
	a := &App{
		Store: st, In: strings.NewReader(input), Out: errOut, Err: errOut, Clock: now, Dialer: srv,
		HTTP: &http.Client{Transport: offline{}}, APIBase: "https://api.test",
		NewPlane: func(_ string, id *store.Identity) Plane {
			ac := b
			if id.ID() == old.ID() {
				ac = w
			}
			return &fakePlane{Plane: srv.Plane(id.ID()), ac: ac, device: id.ID()}
		},
		SignIn: func(context.Context, bool) (string, error) { return "firebase-id-token", nil },
	}
	secret := pairing.NewSecret()
	show := &pairing.Show{
		Dialer: srv, Plane: srv.Plane(phone.ID()), Local: phone, Clock: now, Secret: secret,
		Confirm: func(string) bool { return true },
		Add: func(_ context.Context, name string, n linksession.Payload) (int64, []map[string]any, error) {
			held := b.chain()
			entry := devicelist.Sign(phone.Identity, map[string]any{
				"v": int64(1), "accountId": b.id, "version": int64(len(held) + 1), "op": "add", "createdAt": now(),
				"prev": linkcodec.B64(devicelist.Hash(held[len(held)-1])), "signer": phone.ID(),
				"device": map[string]any{
					"deviceId": linkcodec.EncodeID(n.DeviceID), "kind": "computer", "nameSealed": linkcodec.B64([]byte(name)),
					"identityKey": linkcodec.B64(n.IdentityKey), "binding": n.Binding.Doc(),
				},
			})
			if err := (&fakePlane{ac: b}).Append(context.Background(), int64(len(held)), entry); err != nil {
				return 0, nil, err
			}
			all := b.chain()
			return int64(len(all)), all, nil
		},
	}
	joined := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() { _ = show.Run(ctx, func() { close(joined) }) }()
	<-joined
	code := a.Pair(ctx, linkpair.TypedCode(secret), false)
	final := ""
	if id, err := st.LoadIdentity(); err == nil {
		final = id.ID()
	}
	return code, errOut.String(), old.ID(), final
}

// A computer signed in to another Google account than the phone's is offered a new sign-in when the room
// says different_account; a yes makes new keys for the phone's account and the pairing goes through with the same code.
func TestPairAfterDifferentAccountOffersANewSignIn(t *testing.T) {
	code, out, old, final := pairAcrossAccounts(t, "y\ny\n")
	if code != ExitOK || !strings.Contains(out, "Sign in again with the one your phone uses?") || !strings.Contains(out, "is paired.") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if final == "" || final == old {
		t.Fatalf("the computer kept the other account's keys: old %s, now %s", old, final)
	}
}

// Negative: no answer (or "n") changes nothing and says how to get out; never silently.
func TestPairAfterDifferentAccountWithoutAYesKeepsTheKeys(t *testing.T) {
	for _, input := range []string{"", "n\n"} {
		code, out, old, final := pairAcrossAccounts(t, input)
		if code != ExitDifferentAccount || !strings.Contains(out, msgDifferentAccount) || !strings.Contains(out, "answer y") {
			t.Fatalf("input %q: exit %d: %s", input, code, out)
		}
		if final != old {
			t.Fatalf("input %q: the keys changed without a yes", input)
		}
	}
}

// registerWithConflict signs in for account B with a computer whose ID `POST /v1/devices/register` holds under another account, with
// [input] typed at the prompt; it returns the exit code, the output, the old ID and the ID the store holds after.
func registerWithConflict(t *testing.T, input string) (int, string, string, string) {
	t.Helper()
	srv := transporttest.NewServer()
	b := &account{srv: srv, registered: map[string]bool{}, id: linkvectors.ID("account-b"), conflict: map[string]bool{}}
	st := &store.Store{Dir: filepath.Join(t.TempDir(), "tl")}
	old, err := store.NewIdentity(now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIdentity(old); err != nil {
		t.Fatal(err)
	}
	b.conflict[old.ID()] = true
	out := &syncBuf{}
	a := &App{
		Store: st, In: strings.NewReader(input), Out: out, Err: out, Clock: now,
		NewPlane: func(_ string, id *store.Identity) Plane {
			return &fakePlane{Plane: srv.Plane(id.ID()), ac: b, device: id.ID()}
		},
		SignIn: func(context.Context, bool) (string, error) { return "firebase-id-token", nil },
	}
	_, _, code := a.registerAs(context.Background(), "https://api.test", a.NewPlane("", old), old, false)
	final := ""
	if id, err := st.LoadIdentity(); err == nil {
		final = id.ID()
	}
	return code, out.String(), old.ID(), final
}

// `POST /v1/devices/register` `conflict` (this computer's ID is registered under another Google account) offers new keys for the
// account just signed in with; a yes registers them and gets a device token.
func TestRegisterConflictOffersNewKeys(t *testing.T) {
	code, out, old, final := registerWithConflict(t, "y\n")
	if code != ExitOK || !strings.Contains(out, "belong to another Google account") || !strings.Contains(out, "Made new Link keys") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if final == "" || final == old {
		t.Fatalf("kept the other account's keys: old %s, now %s", old, final)
	}
	// A guest row on the other account cannot be removed in the app, and the server replaces it by itself;
	// the line asks for a removal only when that account's Link lists this computer.
	if !strings.Contains(out, "If the other account's Link lists it") || !strings.Contains(out, "otherwise nothing is left to do") {
		t.Fatalf("new-keys line asks for a removal that may be impossible: %s", out)
	}
}

// Negative: no answer or "n" keeps the keys and says how to get out; never silently.
func TestRegisterConflictWithoutAYesKeepsTheKeys(t *testing.T) {
	for _, input := range []string{"", "n\n"} {
		code, out, old, final := registerWithConflict(t, input)
		if code != ExitDifferentAccount || !strings.Contains(out, "answer y") || final != old {
			t.Fatalf("input %q: exit %d, keys %s to %s: %s", input, code, old, final, out)
		}
	}
}
