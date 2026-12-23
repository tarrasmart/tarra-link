package transport_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// skewedWorld is newWorld with the opener's clock set ahead of the listener's by skew.
func skewedWorld(t *testing.T, skew time.Duration) *world {
	t.Helper()
	now := func() int64 { return time.Now().UnixMilli() }
	ahead := func() int64 { return time.Now().Add(skew).UnixMilli() }
	w := &world{srv: transporttest.NewServer(), rtc: transporttest.NewRTC()}
	w.phone, w.comp = local("phone", ahead), local("computer", now)
	w.srv.AddDevice(w.phone.ID(), "acct", nil)
	w.srv.AddDevice(w.comp.ID(), "acct", nil)
	peers := listOf(w.phone, w.comp)
	w.epP = transport.NewEndpoint(w.srv, w.srv.Plane(w.phone.ID()), peers, w.phone, w.rtc.Factory, ahead, quick())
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

// A listed device whose clock is 5 minutes off sends an offer the listener refuses as stale. The listener answers
// `bye` with reason `clock` and its own time, so the opener ends with the clock words and how far the clocks differ,
// never with "Couldn't verify".
func TestStaleOfferIsAnsweredWithTheClock(t *testing.T) {
	w := skewedWorld(t, 5*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := w.epP.Connect(ctx, transport.AccountRoom, w.comp.ID())
	if linkcodec.CodeOf(err) != linkcodec.CodeClockSkew {
		t.Fatalf("want clock_skew, got %v", err)
	}
	var cs *linkcodec.ClockSkewError
	if !errors.As(err, &cs) {
		t.Fatalf("want a ClockSkewError, got %T %v", err, err)
	}
	if m := cs.Minutes(); m != 5 {
		t.Fatalf("want about 5 minutes, got %d (offset %d ms)", m, cs.OffsetMs)
	}
	if cs.OffsetMs > 0 {
		t.Fatalf("the listener's clock is behind the opener's: want a negative offset, got %d", cs.OffsetMs)
	}
}

// The clock answer is sent at most once per device in 10 s: a second stale offer right after the first gets none,
// and the opener then ends on its own answer limit, not on a verify failure.
func TestClockAnswerIsRateLimited(t *testing.T) {
	w := skewedWorld(t, 5*time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := w.epP.Connect(ctx, transport.AccountRoom, w.comp.ID()); linkcodec.CodeOf(err) != linkcodec.CodeClockSkew {
		t.Fatalf("first: want clock_skew, got %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	_, err := w.epP.Connect(ctx2, transport.AccountRoom, w.comp.ID())
	if c := linkcodec.CodeOf(err); c == linkcodec.CodeClockSkew || c == linkcodec.CodeVerifyFailed {
		t.Fatalf("second within 10 s: want no answer, got %v", err)
	}
}

// Two clocks within the 2-minute window connect as usual.
func TestClocksWithinTheWindowConnect(t *testing.T) {
	w := skewedWorld(t, 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := w.epP.Connect(ctx, transport.AccountRoom, w.comp.ID())
	if err != nil {
		t.Fatalf("want a connection, got %v", err)
	}
	c.Close(transport.CodeLocal)
}
