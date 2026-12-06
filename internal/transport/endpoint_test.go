package transport_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

type world struct {
	srv          *transporttest.Server
	rtc          *transporttest.RTC
	phone, comp  *transport.Local
	epP, epC     *transport.Endpoint
	cancelListen context.CancelFunc
}

func quick() transport.Timing {
	return transport.Timing{
		ICELimit: 300 * time.Millisecond, AnswerLimit: 2 * time.Second, JoinLimit: 2 * time.Second,
		RelayLimit: 2 * time.Second, UpgradeEvery: 200 * time.Millisecond, RoomPing: time.Second,
		Secure: fast,
	}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	now := func() int64 { return time.Now().UnixMilli() }
	w := &world{srv: transporttest.NewServer(), rtc: transporttest.NewRTC()}
	w.phone, w.comp = local("phone", now), local("computer", now)
	w.srv.AddDevice(w.phone.ID(), "acct", nil)
	w.srv.AddDevice(w.comp.ID(), "acct", nil)
	peers := listOf(w.phone, w.comp)
	w.epP = transport.NewEndpoint(w.srv, w.srv.Plane(w.phone.ID()), peers, w.phone, w.rtc.Factory, now, quick())
	w.epC = transport.NewEndpoint(w.srv, w.srv.Plane(w.comp.ID()), peers, w.comp, w.rtc.Factory, now, quick())
	ctx, cancel := context.WithCancel(context.Background())
	w.cancelListen = cancel
	joined := make(chan error, 1)
	go func() {
		_ = w.epC.Listen(ctx, transport.AccountRoom, func(err error) {
			select {
			case joined <- err:
			default:
			}
		})
	}()
	if err := <-joined; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		w.epP.Close()
		w.epC.Close()
	})
	return w
}

func (w *world) connect(t *testing.T) (*transport.Conn, *transport.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := w.epP.Connect(ctx, transport.AccountRoom, w.comp.ID())
	if err != nil {
		return nil, nil, err
	}
	select {
	case in := <-w.epC.Incoming():
		return c, in, nil
	case <-ctx.Done():
		t.Fatal("no incoming connection")
	}
	return nil, nil, nil
}

func roundTrip(t *testing.T, a, b *transport.Conn, msg string) {
	t.Helper()
	ctx := context.Background()
	if err := a.Send(ctx, linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: []byte(msg)}); err != nil {
		t.Fatal(err)
	}
	select {
	case f := <-b.Frames():
		if string(f.Payload) != msg {
			t.Fatalf("got %q", f.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("frame lost")
	}
}

func TestEndpointConnectsDirect(t *testing.T) {
	w := newWorld(t)
	c, in, err := w.connect(t)
	if err != nil {
		t.Fatal(err)
	}
	if kind, same := c.Path(); kind != transport.PathDirect || !same {
		t.Fatalf("path %s %v", kind, same)
	}
	roundTrip(t, c, in, "hello computer")
	roundTrip(t, in, c, "hello phone")
	// STUN only: TURN is not enabled.
	for _, ice := range w.rtc.ICEServers {
		if len(ice) != 1 || ice[0].URLs[0] != "stun:stun.cloudflare.com:3478" {
			t.Fatalf("ICE servers %v", ice)
		}
	}
	if w.srv.RelayCount() != 0 {
		t.Fatal("direct path used the relay")
	}
}

func TestEndpointFallsBackToTheRelayWhichSeesNoPlaintext(t *testing.T) {
	w := newWorld(t)
	w.rtc.ICE.Store(false)
	w.epP.Timing.UpgradeEvery = time.Hour
	c, in, err := w.connect(t)
	if err != nil {
		t.Fatal(err)
	}
	if kind, _ := c.Path(); kind != transport.PathRelay {
		t.Fatalf("path %s", kind)
	}
	marker := "PLAINTEXT-MARKER-4711"
	roundTrip(t, c, in, marker)
	roundTrip(t, in, c, marker)
	if w.srv.RelayCount() == 0 {
		t.Fatal("relay unused")
	}
	for _, f := range w.srv.Relayed {
		if bytes.Contains(f, []byte(marker)) {
			t.Fatal("plaintext through the relay")
		}
	}
	for _, f := range w.srv.RoomFrames {
		if strings.Contains(f, "192.168.") || strings.Contains(f, "a=candidate") || strings.Contains(f, "fingerprint") {
			t.Fatal("SDP or address readable by the room")
		}
	}
}

func TestEndpointMovesFromRelayToDirect(t *testing.T) {
	w := newWorld(t)
	w.rtc.ICE.Store(false)
	c, in, err := w.connect(t)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, in, "before")
	w.rtc.ICE.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		kind, _ := c.Path()
		inKind, _ := in.Path()
		if kind == transport.PathDirect && inKind == transport.PathDirect {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no move to direct: %s %s", kind, inKind)
		}
		time.Sleep(20 * time.Millisecond)
	}
	relayed := w.srv.RelayCount()
	roundTrip(t, c, in, "after")
	roundTrip(t, in, c, "after back")
	if w.srv.RelayCount() != relayed {
		t.Fatal("frames still through the relay after the move")
	}
	if c.Link() != c.Link() || c.Code() != "" {
		t.Fatal("session changed")
	}
}

func TestEndpointAlteredOfferStopsWithVerifyFailed(t *testing.T) {
	w := newWorld(t)
	w.srv.Tamper = func(env map[string]any) {
		if env["kind"] == transport.KindOffer {
			ct := []byte(env["ct"].(string))
			ct[5] ^= 1
			env["ct"] = string(ct)
		}
	}
	_, _, err := w.connect(t)
	if linkcodec.CodeOf(err) != linkcodec.CodeVerifyFailed {
		t.Fatalf("want verify_failed, got %v", err)
	}
}

func TestEndpointRelayRefusals(t *testing.T) {
	for _, code := range []string{transport.CodeRelayCap, transport.CodeRelayBusy} {
		w := newWorld(t)
		w.rtc.ICE.Store(false)
		w.srv.RelayRefusal = code
		_, _, err := w.connect(t)
		if linkcodec.CodeOf(err) != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}
}

func TestEndpointRemovedDeviceDropsAtOnce(t *testing.T) {
	w := newWorld(t)
	c, in, err := w.connect(t)
	if err != nil {
		t.Fatal(err)
	}
	_ = c
	w.srv.RemoveDevice(w.phone.ID())
	select {
	case <-in.Done():
		if in.Code() != linkcodec.CodeVerifyFailed {
			t.Fatalf("code %s", in.Code())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection of a removed device kept running")
	}
}

func TestEndpointOfflineDeviceIsWoken(t *testing.T) {
	w := newWorld(t)
	w.cancelListen()
	w.epC.Close()
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := w.epP.Connect(ctx, transport.AccountRoom, w.comp.ID())
	if linkcodec.CodeOf(err) != transport.CodeOffline {
		t.Fatalf("want offline, got %v", err)
	}
	if len(w.srv.Wakes) == 0 || w.srv.Wakes[0] != w.comp.ID() {
		t.Fatalf("no wake asked: %v", w.srv.Wakes)
	}
}
