//go:build !windows

package app

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/pairing"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// linkWorld is one account with a phone on its chain and one connector App, all in memory.
type linkWorld struct {
	t      *testing.T
	srv    *transporttest.Server
	ac     *account
	phone  *transport.Local
	a      *App
	errOut *syncBuf
}

func newLinkWorld(t *testing.T) *linkWorld {
	t.Helper()
	srv := transporttest.NewServer()
	rtc := transporttest.NewRTC()
	accountID := linkvectors.ID("account")
	ac := &account{srv: srv, registered: map[string]bool{}, removed: map[string]bool{}, id: accountID}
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
	a := &App{
		Store: &store.Store{Dir: filepath.Join(t.TempDir(), "tl")},
		Out:   errOut, Err: errOut,
		Clock: now, Dialer: srv, Peers: rtc.Factory, Backend: &host.UnixBackend{NoTmux: true},
		HTTP: &http.Client{Transport: offline{}}, Timing: timing, APIBase: "https://api.test",
		NewPlane: func(_ string, id *store.Identity) Plane {
			return &fakePlane{Plane: srv.Plane(id.ID()), ac: ac, device: id.ID()}
		},
		SignIn: func(context.Context, bool) (string, error) { return "firebase-id-token", nil },
	}
	return &linkWorld{t: t, srv: srv, ac: ac, phone: phone, a: a, errOut: errOut}
}

// pair shows a fresh code on the phone and runs `tarra-link pair` with it; it returns the exit code.
func (w *linkWorld) pair() int {
	w.t.Helper()
	w.a.In = strings.NewReader("y\n")
	w.a.in = nil
	secret := pairing.NewSecret()
	show := &pairing.Show{
		Dialer: w.srv, Plane: w.srv.Plane(w.phone.ID()), Local: w.phone, Clock: now, Secret: secret,
		Confirm: func(string) bool { return true },
		Add: func(_ context.Context, name string, n linksession.Payload) (int64, []map[string]any, error) {
			held := w.ac.chain()
			entry := devicelist.Sign(w.phone.Identity, map[string]any{
				"v": int64(1), "accountId": w.ac.id, "version": int64(len(held) + 1), "op": "add", "createdAt": now(),
				"prev": linkcodec.B64(devicelist.Hash(held[len(held)-1])), "signer": w.phone.ID(),
				"device": map[string]any{
					"deviceId": linkcodec.EncodeID(n.DeviceID), "kind": "computer", "nameSealed": linkcodec.B64([]byte(name)),
					"identityKey": linkcodec.B64(n.IdentityKey), "binding": n.Binding.Doc(),
				},
			})
			if err := (&fakePlane{ac: w.ac}).Append(context.Background(), int64(len(held)), entry); err != nil {
				return 0, nil, err
			}
			all := w.ac.chain()
			return int64(len(all)), all, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	joined := make(chan struct{})
	showErr := make(chan error, 1)
	go func() { showErr <- show.Run(ctx, func() { close(joined) }) }()
	<-joined
	code := w.a.Pair(ctx, linkpair.TypedCode(secret), false)
	if code == ExitOK {
		select {
		case err := <-showErr:
			if err != nil {
				w.t.Fatalf("phone side: %v", err)
			}
		case <-time.After(10 * time.Second):
			w.t.Fatalf("pair answered OK but never paired with the phone's code: %s", w.errOut.String())
		}
	}
	return code
}

// remove is the phone's Devices > Link > Remove: a signed remove entry, and the server marks the device removed.
func (w *linkWorld) remove(device string) {
	w.t.Helper()
	held := w.ac.chain()
	entry := devicelist.Sign(w.phone.Identity, map[string]any{
		"v": int64(1), "accountId": w.ac.id, "version": int64(len(held) + 1), "prev": linkcodec.B64(devicelist.Hash(held[len(held)-1])),
		"op": "remove", "createdAt": now(), "signer": w.phone.ID(), "deviceId": device, "reason": "removed",
	})
	if err := (&fakePlane{ac: w.ac}).Append(context.Background(), int64(len(held)), entry); err != nil {
		w.t.Fatal(err)
	}
	w.ac.mu.Lock()
	w.ac.removed[device] = true
	w.ac.mu.Unlock()
}

func (w *linkWorld) deviceID() string {
	w.t.Helper()
	id, err := w.a.Store.LoadIdentity()
	if err != nil {
		w.t.Fatalf("identity: %v", err)
	}
	return id.ID()
}

// The computer removed on the phone stops `run`, erases its own keys and list, says to pair again, and
// `tarra-link pair` with a new code then works without `uninstall`.
func TestRemovedComputerErasesItsKeysAndPairsAgain(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("first pair exit %d: %s", code, w.errOut.String())
	}
	first := w.deviceID()
	w.remove(first)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if code := w.a.Run(ctx); code != ExitNotPaired {
		t.Fatalf("run exit %d: %s", code, w.errOut.String())
	}
	if !strings.Contains(w.errOut.String(), "Link keys were deleted") || !strings.Contains(w.errOut.String(), "tarra-link pair") {
		t.Fatalf("run said %s", w.errOut.String())
	}
	if _, err := os.Stat(w.a.Store.Path(store.IdentityFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("identity kept after removal: %v", err)
	}
	if _, err := os.Stat(w.a.Store.Path(store.ListFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("list kept after removal: %v", err)
	}
	if _, err := os.Stat(w.a.Store.Path(store.ConfigFile)); err != nil {
		t.Fatalf("config.json went with the keys: %v", err)
	}

	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair after removal exit %d: %s", code, w.errOut.String())
	}
	if second := w.deviceID(); second == first {
		t.Fatal("pairing again reused the removed device ID")
	}
	if _, _, _, err := w.a.paired(); err != nil {
		t.Fatalf("not paired after pairing again: %v", err)
	}
}

// A computer whose keys survived the removal (an older tarra-link, or `run` never ran) pairs again with
// new keys; before, `pair` stopped at "already paired" because the local list still listed it.
func TestPairAfterRemovalWithKeptKeysMakesNewKeys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("first pair exit %d: %s", code, w.errOut.String())
	}
	first := w.deviceID()
	w.remove(first)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair after removal exit %d: %s", code, w.errOut.String())
	}
	if strings.Contains(w.errOut.String(), "already paired") || !strings.Contains(w.errOut.String(), "new keys") {
		t.Fatalf("pair said %s", w.errOut.String())
	}
	if w.deviceID() == first {
		t.Fatal("same device ID after removal")
	}
}

// offlinePlane cannot reach the control plane.
type offlinePlane struct{ Plane }

func (offlinePlane) RefreshToken(context.Context) (string, error) {
	return "", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")}
}

// Negative cases: a paired computer that is still listed stays paired; offline, `pair` says it checked only locally
// and keeps the keys; a token refusal other than device_removed keeps the keys.
func TestPairKeepsKeysUnlessTheServerSaysRemoved(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	first := w.deviceID()
	if code := w.a.Pair(context.Background(), "", false); code != ExitOK || !strings.Contains(w.errOut.String(), "already paired") {
		t.Fatalf("listed computer: exit %d: %s", code, w.errOut.String())
	}
	online := w.a.NewPlane
	w.a.NewPlane = func(string, *store.Identity) Plane { return offlinePlane{} }
	if code := w.a.Pair(context.Background(), "", false); code != ExitOK || !strings.Contains(w.errOut.String(), "not reachable") {
		t.Fatalf("offline: exit %d: %s", code, w.errOut.String())
	}
	w.a.NewPlane = func(string, *store.Identity) Plane { return refusingPlane{code: "rate_limited"} }
	w.a.Pair(context.Background(), "", false)
	w.a.NewPlane = online
	if w.deviceID() != first {
		t.Fatal("keys changed without a device_removed answer")
	}
}

// Removal while `run` holds the account room (the server closes the socket with device_removed) ends
// `run` the same way: keys erased, told to pair again; before, it said "Tarrasmart refused this computer" and kept
// the refused keys.
func TestRemovalWhileRunningErasesTheKeys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	id := w.deviceID()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exit := make(chan int, 1)
	go func() { exit <- w.a.Run(ctx) }()
	for !w.srv.InRoom("account:"+w.ac.id, id) {
		if ctx.Err() != nil {
			t.Fatalf("run never joined: %s", w.errOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	w.remove(id)
	w.srv.RemoveDevice(id)
	select {
	case code := <-exit:
		if code != ExitNotPaired || !strings.Contains(w.errOut.String(), "Link keys were deleted") {
			t.Fatalf("run exit %d: %s", code, w.errOut.String())
		}
	case <-ctx.Done():
		t.Fatalf("run kept going after removal: %s", w.errOut.String())
	}
	if _, err := os.Stat(w.a.Store.Path(store.IdentityFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("identity kept: %v", err)
	}
}
