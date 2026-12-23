package transporttest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/tarrasmart/tarra-link/internal/transport"
)

// RTC is an in-memory stand-in for WebRTC: an offer and its answer link two peers, and their data channel opens when
// ICE is allowed to connect.
type RTC struct {
	mu    sync.Mutex
	peers map[string]*rtcPeer
	// ICE tells whether ICE connects; false sends connections to the relay.
	ICE atomic.Bool
	// Kind is the selected pair's kind (transport.PathDirect or transport.PathTURN).
	Kind string
	// ICEServers records the servers each peer was made with.
	ICEServers [][]transport.ICEServer
}

// NewRTC makes a stand-in whose ICE connects.
func NewRTC() *RTC {
	r := &RTC{peers: map[string]*rtcPeer{}, Kind: transport.PathDirect}
	r.ICE.Store(true)
	return r
}

// Factory implements transport.PeerFactory.
func (r *RTC) Factory(ice []transport.ICEServer) (transport.Peer, error) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	p := &rtcPeer{rtc: r, id: fmt.Sprintf("%x", b), open: make(chan transport.Carrier, 1), closed: make(chan struct{})}
	r.mu.Lock()
	r.peers[p.id] = p
	r.ICEServers = append(r.ICEServers, ice)
	r.mu.Unlock()
	return p, nil
}

type rtcPeer struct {
	rtc    *RTC
	id     string
	open   chan transport.Carrier
	closed chan struct{}
	once   sync.Once
	end    *memCarrier
}

func sdpFor(id string) string {
	sum := sha256.Sum256([]byte(id))
	hexes := make([]string, 32)
	for i, b := range sum {
		hexes[i] = fmt.Sprintf("%02X", b)
	}
	return "v=0\r\na=fingerprint:sha-256 " + strings.Join(hexes, ":") + "\r\na=candidate:1 1 udp 1 192.168.1.2 4000 typ host\r\na=x-peer:" + id + "\r\n"
}

func peerOf(sdp string) string {
	for _, l := range strings.Split(sdp, "\r\n") {
		if strings.HasPrefix(l, "a=x-peer:") {
			return strings.TrimPrefix(l, "a=x-peer:")
		}
	}
	return ""
}

func (p *rtcPeer) Offer(context.Context) (string, error) { return sdpFor(p.id), nil }

func (p *rtcPeer) Answer(_ context.Context, offer string) (string, error) {
	p.rtc.mu.Lock()
	o := p.rtc.peers[peerOf(offer)]
	p.rtc.mu.Unlock()
	if o == nil {
		return "", errors.New("unknown offer")
	}
	if p.rtc.ICE.Load() {
		a, b := memPipe()
		p.end, o.end = a, b
		p.open <- a
		o.open <- b
	}
	return sdpFor(p.id), nil
}

func (p *rtcPeer) Accept(string) error { return nil }

func (p *rtcPeer) AddRemoteCandidate(string) {}

func (p *rtcPeer) Channel(ctx context.Context) (transport.Carrier, error) {
	select {
	case c := <-p.open:
		return c, nil
	case <-p.closed:
		return nil, errors.New("peer closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *rtcPeer) Path() (string, bool) { return p.rtc.Kind, p.rtc.Kind == transport.PathDirect }

func (p *rtcPeer) Close() {
	p.once.Do(func() {
		close(p.closed)
		if p.end != nil {
			p.end.Close()
		}
	})
}

// memCarrier is one end of an in-memory ordered pipe.
type memCarrier struct {
	in    chan []byte
	out   chan []byte
	done  chan struct{}
	other *memCarrier
	once  sync.Once
}

func memPipe() (*memCarrier, *memCarrier) {
	x, y := make(chan []byte, 4096), make(chan []byte, 4096)
	a := &memCarrier{in: x, out: y, done: make(chan struct{})}
	b := &memCarrier{in: y, out: x, done: make(chan struct{})}
	a.other, b.other = b, a
	return a, b
}

func (c *memCarrier) Send(ctx context.Context, msg []byte) error {
	select {
	case <-c.done:
		return transport.ErrCarrierClosed
	default:
	}
	select {
	case c.out <- append([]byte(nil), msg...):
		return nil
	case <-c.done:
		return transport.ErrCarrierClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *memCarrier) Recv(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.in:
		return b, nil
	case <-c.done:
		select {
		case b := <-c.in:
			return b, nil
		default:
			return nil, transport.ErrCarrierClosed
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *memCarrier) Close() {
	c.once.Do(func() { close(c.done) })
	c.other.once.Do(func() { close(c.other.done) })
}

// Pipe is an in-memory carrier pair for Noise session tests.
func Pipe() (transport.Carrier, transport.Carrier) { return memPipe() }
