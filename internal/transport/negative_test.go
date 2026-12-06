package transport_test

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// scripted is a socket that answers reads from a script, then fails with end.
type scripted struct {
	mu     sync.Mutex
	reads  []readItem
	end    error
	writes [][]byte
	closed atomic.Bool
	gone   chan struct{}
	once   sync.Once
}

func (s *scripted) goneCh() chan struct{} {
	s.once.Do(func() { s.gone = make(chan struct{}) })
	return s.gone
}

type readItem struct {
	binary bool
	data   []byte
}

func (s *scripted) Read(ctx context.Context) (bool, []byte, error) {
	s.mu.Lock()
	if len(s.reads) > 0 {
		r := s.reads[0]
		s.reads = s.reads[1:]
		s.mu.Unlock()
		return r.binary, r.data, nil
	}
	s.mu.Unlock()
	if s.end != nil {
		return false, nil, s.end
	}
	select {
	case <-s.goneCh():
		return false, nil, &transport.ClosedError{Code: transport.CloseNormal, Reason: "closed locally"}
	case <-ctx.Done():
		return false, nil, ctx.Err()
	}
}

func (s *scripted) Write(_ context.Context, _ bool, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, append([]byte(nil), data...))
	return nil
}

func (s *scripted) Close(int, string) {
	s.closed.Store(true)
	select {
	case <-s.goneCh():
	default:
		close(s.gone)
	}
}

type scriptDialer struct {
	sock *scripted
	err  error
}

func (d scriptDialer) Dial(context.Context, string, string) (transport.Socket, error) {
	if d.err != nil {
		return nil, d.err
	}
	return d.sock, nil
}

// A relay that refuses the join (4429 relay_busy or relay_cap, or HTTP 403), a socket that dies before the peer joined
// and a peer that never joins each end the open with an error that names its cause, so the phone and the connector
// can say "busy" and "offline" in different words.
func TestRelayRefusalsAndSilence(t *testing.T) {
	ctx := context.Background()
	for _, code := range []string{transport.CodeRelayBusy, transport.CodeRelayCap} {
		sock := &scripted{end: &transport.ClosedError{Code: transport.CloseRateLimited, Reason: code}}
		_, err := transport.OpenRelay(ctx, scriptDialer{sock: sock}, "fake://relay/t", "tok", true, 2*time.Second)
		if transport.RelayEndCode(err) != code {
			t.Errorf("%s: %v (end code %q)", code, err, transport.RelayEndCode(err))
		}
	}
	_, err := transport.OpenRelay(ctx, scriptDialer{err: &transport.ClosedError{HTTPStatus: 403, APICode: "forbidden"}}, "x", "tok", true, time.Second)
	var ce *transport.ClosedError
	if !errors.As(err, &ce) || ce.HTTPStatus != 403 {
		t.Fatalf("refused upgrade: %v", err)
	}
	quiet := &scripted{}
	start := time.Now()
	_, err = transport.OpenRelay(ctx, scriptDialer{sock: quiet}, "x", "tok", true, 400*time.Millisecond)
	if !errors.As(err, &ce) || ce.Code != transport.CloseAbnormal || time.Since(start) > 3*time.Second {
		t.Fatalf("peer that never joins: %v after %v", err, time.Since(start))
	}
	if !quiet.closed.Load() {
		t.Fatal("the socket stayed open after the wait ended")
	}
}

// A relay socket that closes in the middle of a frame stream delivers what arrived, then the close; text frames,
// unknown one-byte sync frames and empty frames never reach Noise as data; an oversized send is refused locally.
func TestRelaySocketClosedMidStream(t *testing.T) {
	good := bytes.Repeat([]byte{7}, 40)
	sock := &scripted{
		reads: []readItem{
			{false, []byte("text frame")}, {true, []byte{0x09}}, {true, []byte{0x02}}, // text, unknown sync, hear
			{true, good}, {true, good[:20]},
		},
		end: &transport.ClosedError{Code: transport.CloseAbnormal, Reason: "reset by peer"},
	}
	c, err := transport.OpenRelay(context.Background(), scriptDialer{sock: sock}, "x", "tok", false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i, want := range [][]byte{good, good[:20]} {
		got, err := c.Recv(ctx)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("frame %d: %v %d bytes", i, err, len(got))
		}
	}
	_, err = c.Recv(ctx)
	var ce *transport.ClosedError
	if !errors.As(err, &ce) || ce.Code != transport.CloseAbnormal {
		t.Fatalf("after the drop: %v", err)
	}
	if err := c.Send(ctx, make([]byte, linksession.MaxMessage+1)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("oversized relay frame: %v", err)
	}
	if err := c.Send(ctx, []byte("late")); err == nil {
		t.Fatal("send on a dead relay succeeded")
	}
}

// Opening and closing relay carriers does not leak the pump goroutine.
func TestRelayCarriersLeaveNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		sock := &scripted{}
		c, err := transport.OpenRelay(context.Background(), scriptDialer{sock: sock}, "x", "tok", false, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		c.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// Like a real socket, the fake's Read fails once the socket is closed, so the pump must end with Close.
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Fatalf("goroutines %d -> %d after 30 closed relay carriers", before, n)
	}
}

// tamper sits between the Noise session and its carrier and changes the messages it sends after the handshake.
type tamper struct {
	transport.Carrier
	mode  atomic.Int32 // 0 pass, 1 duplicate, 2 truncate, 3 flip a bit, 4 oversized
	count atomic.Int32
}

func (t *tamper) Send(ctx context.Context, msg []byte) error {
	switch t.mode.Load() {
	case 1:
		if err := t.Carrier.Send(ctx, msg); err != nil {
			return err
		}
	case 2:
		msg = msg[:len(msg)/2]
	case 3:
		msg = bytes.Clone(msg)
		msg[len(msg)-1] ^= 1
	case 4:
		msg = make([]byte, linksession.MaxMessage+10)
	}
	return t.Carrier.Send(ctx, msg)
}

// A replayed, truncated, bit-flipped or oversized Noise message ends the session at once with the code of its cause,
// and its Frames channel closes: no hang, no panic, no half-open session.
func TestSecureLinkEndsOnBadMessages(t *testing.T) {
	for name, c := range map[string]struct {
		mode int32
		code string
	}{
		"replay":    {1, linksession.CodeDecryptFailed},
		"truncated": {2, linksession.CodeDecryptFailed},
		"bit flip":  {3, linksession.CodeDecryptFailed},
		"oversized": {4, linkcodec.CodeTooLarge},
	} {
		clock := newClock()
		a, b := local("phone", clock.now), local("computer", clock.now)
		ca, cb := transporttest.Pipe()
		bad := &tamper{Carrier: ca}
		timing := fast
		timing.Heartbeat = time.Hour // no background messages
		sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), bad, cb, clock.now, timing)
		if errA != nil || errB != nil {
			t.Fatal(name, errA, errB)
		}
		bad.mode.Store(c.mode)
		_ = sa.Send(context.Background(), data(1, "x"))
		select {
		case <-sb.Ended():
			if sb.Code() != c.code {
				t.Errorf("%s: code %q, want %q", name, sb.Code(), c.code)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the session did not end", name)
		}
		select {
		case _, ok := <-sb.Frames():
			if ok {
				// the first, untampered copy of a replay may be delivered before the end; the channel must still close.
				for range sb.Frames() {
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Frames never closed", name)
		}
		sa.Close(transport.CodeLocal)
	}
}

// A carrier that closes under a live session ends it with carrier_closed on both sides' reading end, not heartbeat
// and not a hang (the network dropped; the user's line is "reconnecting", not a failure).
func TestSecureLinkCarrierClosedMidSession(t *testing.T) {
	clock := newClock()
	a, b := local("phone", clock.now), local("computer", clock.now)
	ca, cb := transporttest.Pipe()
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, cb, clock.now, fast)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sa.Close(transport.CodeLocal)
	cb.Close()
	select {
	case <-sb.Ended():
		if sb.Code() != transport.CodeCarrierClosed {
			t.Fatalf("code %s", sb.Code())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session outlived its carrier")
	}
	if err := sb.Send(context.Background(), data(1, "late")); err == nil {
		t.Fatal("send on an ended session succeeded")
	}
}

// stepClock is a wall clock that can jump.
type stepClock struct{ offset atomic.Int64 }

func (c *stepClock) now() int64 { return time.Now().UnixMilli() + c.offset.Load() }

// A clock that steps back (a time sync) while the peer is silent must not hide the silence: the link still ends with
// heartbeat within the timeout, not after the length of the step (clock skew).
func TestSecureLinkSilenceIsDetectedAfterTheClockStepsBack(t *testing.T) {
	clk := &stepClock{}
	a, b := local("phone", clk.now), local("computer", clk.now)
	ca, cb := transporttest.Pipe()
	quiet := &silent{Carrier: cb}
	timing := fast
	timing.DownAfter = 300 * time.Millisecond
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, quiet, clk.now, timing)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sb.Close(transport.CodeLocal)
	quiet.mute.Store(true)
	clk.offset.Store(-int64(time.Hour / time.Millisecond))
	select {
	case <-sa.Ended():
		if sa.Code() != transport.CodeHeartbeat {
			t.Fatalf("code %s", sa.Code())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a silent peer was not noticed after the clock stepped back one hour")
	}
}

// A laptop that slept: the clock jumps an hour forward, the silent peer is noticed at the next tick (heartbeat), so the
// connector reconnects instead of showing a dead session as live.
func TestSecureLinkSleepEndsAsHeartbeat(t *testing.T) {
	clk := &stepClock{}
	a, b := local("phone", clk.now), local("computer", clk.now)
	ca, cb := transporttest.Pipe()
	quiet := &silent{Carrier: cb}
	sa, sb, errA, errB := pair(t, a, b, listOf(b), listOf(a), ca, quiet, clk.now, fast)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	defer sb.Close(transport.CodeLocal)
	quiet.mute.Store(true)
	clk.offset.Store(int64(time.Hour / time.Millisecond))
	select {
	case <-sa.Ended():
		// Both ends share the jumped clock, so the computer may notice first and close the carrier: any of the three
		// endings is the reconnect this test wants; only a session that stays up is wrong.
		if c := sa.Code(); c != transport.CodeHeartbeat && c != transport.CodeOverdue && c != transport.CodeCarrierClosed {
			t.Fatalf("code %s", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session survived a one-hour sleep")
	}
}

// killDialer opens sockets on the server and lets a test end the current one with a close code, as the control plane
// does when a device token expires mid-session (4401) or the device is removed (4403).
type killDialer struct {
	srv   *transporttest.Server
	dials atomic.Int32
	mu    sync.Mutex
	kill  chan *transport.ClosedError
}

func (d *killDialer) Dial(ctx context.Context, url, token string) (transport.Socket, error) {
	s, err := d.srv.Dial(ctx, url, token)
	if err != nil {
		return nil, err
	}
	d.dials.Add(1)
	ch := make(chan *transport.ClosedError, 1)
	d.mu.Lock()
	d.kill = ch
	d.mu.Unlock()
	return &killSocket{Socket: s, kill: ch}, nil
}

func (d *killDialer) end(code int, reason string) {
	d.mu.Lock()
	ch := d.kill
	d.mu.Unlock()
	ch <- &transport.ClosedError{Code: code, Reason: reason}
}

type killSocket struct {
	transport.Socket
	kill chan *transport.ClosedError
}

func (k *killSocket) Read(ctx context.Context) (bool, []byte, error) {
	type res struct {
		b    bool
		d    []byte
		err  error
		done bool
	}
	ch := make(chan res, 1)
	go func() { b, d, err := k.Socket.Read(ctx); ch <- res{b, d, err, true} }()
	select {
	case r := <-ch:
		return r.b, r.d, r.err
	case e := <-k.kill:
		k.Socket.Close(transport.CloseNormal, "killed")
		return false, nil, e
	}
}

func listenWorld(t *testing.T) (*transport.Endpoint, *killDialer, context.CancelFunc, chan error) {
	t.Helper()
	now := func() int64 { return time.Now().UnixMilli() }
	srv := transporttest.NewServer()
	comp := local("computer", now)
	srv.AddDevice(comp.ID(), "acct", nil)
	d := &killDialer{srv: srv}
	ep := transport.NewEndpoint(d, srv.Plane(comp.ID()), listOf(comp), comp, nil, now, transport.Timing{
		JoinLimit: 2 * time.Second, RoomPing: time.Second, Secure: fast,
	})
	t.Cleanup(ep.Close)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ep.Listen(ctx, transport.AccountRoom, nil) }()
	deadline := time.Now().Add(3 * time.Second)
	for d.dials.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return ep, d, cancel, done
}

// A token that expires mid-session closes the room with 4401; the connector rejoins with a fresh token instead of
// giving up, and only a refusal that cannot change (4403 not a member, removed) ends Listen.
func TestListenRejoinsAfterTokenExpiryAndStopsOnRemoval(t *testing.T) {
	_, d, cancel, done := listenWorld(t)
	defer cancel()
	if d.dials.Load() != 1 {
		t.Fatalf("dials %d", d.dials.Load())
	}
	d.end(transport.CloseTokenExpired, "token_expired")
	deadline := time.Now().Add(5 * time.Second)
	for d.dials.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if d.dials.Load() < 2 {
		t.Fatal("no rejoin after the token expired")
	}
	select {
	case err := <-done:
		t.Fatalf("Listen ended on a token expiry: %v", err)
	default:
	}
	d.end(transport.CloseNotMember, "not_member")
	select {
	case err := <-done:
		var ce *transport.ClosedError
		if !errors.As(err, &ce) || ce.Code != transport.CloseNotMember {
			t.Fatalf("Listen ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Listen kept retrying for a removed device")
	}
}

// Cancelling the context ends Listen at once and leaves the room.
func TestListenEndsWithItsContext(t *testing.T) {
	ep, d, cancel, done := listenWorld(t)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Listen ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Listen ignores its context")
	}
	_ = d
	ep.Close()
}
