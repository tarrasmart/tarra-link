package transport_test

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

const room = "account:01jd8x4m2q7c9v3k5t6w8y0zab"

// testClock is a clock tests can move forward.
type testClock struct{ ms atomic.Int64 }

func newClock() *testClock {
	c := &testClock{}
	c.ms.Store(1_795_400_000_000)
	return c
}

func (c *testClock) now() int64              { return c.ms.Load() }
func (c *testClock) advance(d time.Duration) { c.ms.Add(d.Milliseconds()) }

func local(label string, clock func() int64) *transport.Local {
	d := linkvectors.NewDevice(label)
	return &transport.Local{
		DeviceID: d.ID, Identity: d.Identity, Noise: d.Noise,
		Binding:    linkid.NewBinding(d.Identity, d.ID, d.Noise.Public(), clock()+linkid.BindingLifetimeMs),
		ClientKind: "connector", ClientVersion: "1.0.0", Caps: []string{"exec", "attention"},
	}
}

func keysOf(l *transport.Local) transport.PeerKeys {
	return transport.PeerKeys{IdentityKey: l.Identity.Public(), NoiseKey: l.Noise.Public()}
}

func listOf(ls ...*transport.Local) transport.Peers {
	m := map[string]transport.PeerKeys{}
	for _, l := range ls {
		m[l.ID()] = keysOf(l)
	}
	return transport.PeersFunc(func(_, id string) (transport.PeerKeys, bool) {
		k, ok := m[id]
		return k, ok
	})
}

var fast = transport.SecureTiming{Heartbeat: 20 * time.Millisecond, DownAfter: 2 * time.Second, HandshakeLimit: 2 * time.Second, MoveLimit: 2 * time.Second}

func pair(t *testing.T, a, b *transport.Local, peersA, peersB transport.Peers, ca, cb transport.Carrier, clock func() int64, timing transport.SecureTiming) (*transport.SecureLink, *transport.SecureLink, error, error) {
	t.Helper()
	ctx := context.Background()
	pa, _ := transport.SessionPrologue(room, a, b.ID())
	pb, _ := transport.SessionPrologue(room, b, a.ID())
	type res struct {
		s   *transport.SecureLink
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := transport.OpenSecure(ctx, cb, false, pb, b, transport.Verifier(room, a.ID(), peersB, clock), clock, timing)
		ch <- res{s, err}
	}()
	sa, errA := transport.OpenSecure(ctx, ca, true, pa, a, transport.Verifier(room, b.ID(), peersA, clock), clock, timing)
	r := <-ch
	return sa, r.s, errA, r.err
}

func data(stream uint32, s string) linkmux.Frame {
	return linkmux.Frame{Type: linkmux.TypeData, Stream: stream, Payload: []byte(s)}
}

func recv(t *testing.T, s *transport.SecureLink) linkmux.Frame {
	t.Helper()
	select {
	case f, ok := <-s.Frames():
		if !ok {
			t.Fatalf("session ended: %s", s.Code())
		}
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("no frame")
	}
	return linkmux.Frame{}
}

func TestSecureLinkHandshakeAndFrames(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	ca, cb := transporttest.Pipe()
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, cb, clock.now, fast)
	if errA != nil || errB != nil {
		t.Fatalf("handshake: %v %v", errA, errB)
	}
	defer sa.Close(transport.CodeLocal)
	defer sb.Close(transport.CodeLocal)
	if !bytes.Equal(sa.Hash(), sb.Hash()) {
		t.Fatal("handshake hashes differ")
	}
	if sb.Peer.ClientVersion != "1.0.0" || !bytes.Equal(sb.Peer.DeviceID, a.DeviceID) {
		t.Fatal("peer payload")
	}
	ctx := context.Background()
	for i := range 3 {
		if err := sa.Send(ctx, data(1, "to-b")); err != nil {
			t.Fatal(err)
		}
		if err := sb.Send(ctx, data(2, "to-a")); err != nil {
			t.Fatal(err)
		}
		if f := recv(t, sb); string(f.Payload) != "to-b" {
			t.Fatalf("frame %d: %q", i, f.Payload)
		}
		if f := recv(t, sa); string(f.Payload) != "to-a" {
			t.Fatalf("frame %d: %q", i, f.Payload)
		}
	}
	// Heartbeats run underneath and measure the round trip.
	deadline := time.Now().Add(3 * time.Second)
	for sa.RTT() < 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sa.RTT() < 0 {
		t.Fatal("no round trip measured")
	}
}

func TestSecureLinkRefusesWrongKeys(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	other := local("other", clock.now)
	// B's list holds another Noise key for A: verify_failed.
	wrong := transport.PeersFunc(func(_, id string) (transport.PeerKeys, bool) {
		return transport.PeerKeys{IdentityKey: a.Identity.Public(), NoiseKey: other.Noise.Public()}, id == a.ID()
	})
	ca, cb := transporttest.Pipe()
	_, _, _, errB := pair(t, a, b, listOf(b), wrong, ca, cb, clock.now, fast)
	if linkcodec.CodeOf(errB) != linkcodec.CodeVerifyFailed {
		t.Fatalf("want verify_failed, got %v", errB)
	}
	// A is not in B's list at all: not_listed.
	ca, cb = transporttest.Pipe()
	_, _, _, errB = pair(t, a, b, listOf(b), listOf(other), ca, cb, clock.now, fast)
	if linkcodec.CodeOf(errB) != linkcodec.CodeNotListed {
		t.Fatalf("want not_listed, got %v", errB)
	}
}

// silent forwards nothing after the handshake.
type silent struct {
	transport.Carrier
	mute atomic.Bool
}

func (s *silent) Send(ctx context.Context, msg []byte) error {
	if s.mute.Load() {
		return nil
	}
	return s.Carrier.Send(ctx, msg)
}

func TestSecureLinkSilentCarrierEnds(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	ca, cb := transporttest.Pipe()
	quiet := &silent{Carrier: cb}
	timing := fast
	timing.DownAfter = 200 * time.Millisecond
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, quiet, func() int64 { return time.Now().UnixMilli() }, timing)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sb.Close(transport.CodeLocal)
	quiet.mute.Store(true)
	select {
	case <-sa.Ended():
		if sa.Code() != transport.CodeHeartbeat {
			t.Fatalf("code %s", sa.Code())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("silent carrier did not end the session")
	}
}

func TestSecureLinkNewKeysAfterAnHour(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	ca, cb := transporttest.Pipe()
	timing := fast
	timing.DownAfter = 3 * time.Hour
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, cb, clock.now, timing)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sa.Close(transport.CodeLocal)
	defer sb.Close(transport.CodeLocal)
	first := sa.Hash()
	clock.advance(61 * time.Minute)
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for bytes.Equal(sa.Hash(), first) || !bytes.Equal(sa.Hash(), sb.Hash()) {
		if time.Now().After(deadline) {
			t.Fatal("no new keys")
		}
		// Frames keep flowing while the new handshake runs.
		if err := sa.Send(ctx, data(1, "x")); err != nil {
			t.Fatal(err)
		}
		recv(t, sb)
		time.Sleep(10 * time.Millisecond)
	}
	if err := sb.Send(ctx, data(2, "after")); err != nil {
		t.Fatal(err)
	}
	if f := recv(t, sa); string(f.Payload) != "after" {
		t.Fatalf("after new keys: %q", f.Payload)
	}
}

func TestSecureLinkMovesCarrierWithoutLoss(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	ca, cb := transporttest.Pipe()
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, cb, clock.now, fast)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sa.Close(transport.CodeLocal)
	defer sb.Close(transport.CodeLocal)
	ctx := context.Background()
	for i := range 5 {
		_ = sa.Send(ctx, data(1, string(rune('a'+i))))
	}
	na, nb := transporttest.Pipe()
	done := make(chan error, 1)
	go func() { done <- sb.MoveTo(ctx, nb) }()
	if err := sa.MoveTo(ctx, na); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		_ = sa.Send(ctx, data(1, string(rune('f'+i))))
	}
	var got string
	for range 10 {
		got += string(recv(t, sb).Payload)
	}
	if got != "abcdefghij" {
		t.Fatalf("order across the move: %q", got)
	}
	// The old carrier is closed once both directions left it.
	if err := ca.Send(ctx, []byte("late")); err == nil {
		t.Fatal("old carrier still open")
	}
	if err := sb.Send(ctx, data(2, "back")); err != nil {
		t.Fatal(err)
	}
	if f := recv(t, sa); string(f.Payload) != "back" {
		t.Fatal("frame after the move")
	}
}
