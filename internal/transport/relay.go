package transport

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linksession"
)

// Carrier is one reliable, ordered message path: a WebRTC data channel or a relay socket. Each message is one Noise
// message.
type Carrier interface {
	Send(ctx context.Context, msg []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close()
}

// ErrCarrierClosed is returned by a carrier that closed.
var ErrCarrierClosed = errors.New("carrier closed")

// Relay sync frames.
const (
	relayHello byte = 0x01
	relayHear  byte = 0x02
	// RelaySyncEvery is how often the Noise initiator repeats its hello until the peer answers.
	RelaySyncEvery = 250 * time.Millisecond
)

// RelayCarrier is the relay path: binary frames through a `RelaySession`, one Noise message per frame,
// forwarded unchanged. One-byte sync frames run before the handshake and never reach Noise.
type RelayCarrier struct {
	sock  Socket
	in    chan []byte
	ready chan struct{}
	done  chan struct{}
	once  sync.Once
	rOnce sync.Once
	mu    sync.Mutex
	err   error
}

// OpenRelay joins the relay at url. The initiator waits until the peer answers its sync frames, at most limit; a
// socket the relay refuses or closes returns a *ClosedError.
func OpenRelay(ctx context.Context, d Dialer, url, token string, initiator bool, limit time.Duration) (*RelayCarrier, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	sock, err := d.Dial(ctx, url, token)
	if err != nil {
		return nil, err
	}
	c := &RelayCarrier{sock: sock, in: make(chan []byte, 1024), ready: make(chan struct{}), done: make(chan struct{})}
	go c.pump()
	if !initiator {
		return c, nil
	}
	t := time.NewTicker(RelaySyncEvery)
	defer t.Stop()
	for {
		if err := sock.Write(ctx, true, []byte{relayHello}); err != nil {
			c.Close()
			return nil, err
		}
		select {
		case <-c.ready:
			return c, nil
		case <-c.done:
			return nil, c.closedErr()
		case <-ctx.Done():
			c.Close()
			return nil, &ClosedError{Code: CloseAbnormal, Reason: "relay peer did not join"}
		case <-t.C:
		}
	}
}

func (c *RelayCarrier) pump() {
	for {
		binary, b, err := c.sock.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.err = err
			c.mu.Unlock()
			c.once.Do(func() { close(c.done) })
			return
		}
		if !binary {
			continue
		}
		if len(b) == 1 {
			switch b[0] {
			case relayHello:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = c.sock.Write(ctx, true, []byte{relayHear})
				cancel()
			case relayHear:
				c.rOnce.Do(func() { close(c.ready) })
			}
			continue
		}
		select {
		case c.in <- b:
		case <-c.done:
			return
		}
	}
}

func (c *RelayCarrier) closedErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrCarrierClosed
}

// Send sends one Noise message as one binary frame.
func (c *RelayCarrier) Send(ctx context.Context, msg []byte) error {
	if len(msg) > linksession.MaxMessage {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "relay frame %d bytes", len(msg))
	}
	select {
	case <-c.done:
		return c.closedErr()
	default:
	}
	return c.sock.Write(ctx, true, msg)
}

// Recv returns the next Noise message.
func (c *RelayCarrier) Recv(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.in:
		return b, nil
	case <-c.done:
		select {
		case b := <-c.in:
			return b, nil
		default:
			return nil, c.closedErr()
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close leaves the relay.
func (c *RelayCarrier) Close() {
	c.sock.Close(CloseNormal, "bye")
	c.once.Do(func() { close(c.done) })
}

// RelayEndCode is the failure code of a relay close (4429 with relay_cap or relay_busy), or "".
func RelayEndCode(err error) string {
	var ce *ClosedError
	if errors.As(err, &ce) && ce.Code == CloseRateLimited && ce.Reason != "" {
		return ce.Reason
	}
	return ""
}
