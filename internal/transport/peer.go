package transport

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

// DataChannelLabel is the one reliable, ordered data channel of a Link connection.
const DataChannelLabel = "tarra-link/1"

// gatherLimit caps full ICE gathering before the SDP is read (no trickle).
const gatherLimit = 5 * time.Second

// Path kinds of a selected candidate pair.
const (
	PathDirect = "direct"
	PathTURN   = "turn"
	PathRelay  = "relay"
)

// Peer is one WebRTC peer connection with its data channel. Tests use an in-memory stand-in.
type Peer interface {
	// Offer makes the full offer SDP (every candidate, with the DTLS fingerprint).
	Offer(ctx context.Context) (string, error)
	// Answer takes an offer and makes the full answer SDP.
	Answer(ctx context.Context, offer string) (string, error)
	// Accept takes the answer on the offering side.
	Accept(answer string) error
	// AddRemoteCandidate adds a late candidate line (`candidate:…`).
	AddRemoteCandidate(candidate string)
	// Channel waits until the data channel is open.
	Channel(ctx context.Context) (Carrier, error)
	// Path is the kind of the selected candidate pair, and whether both ends are host candidates (same network).
	Path() (kind string, sameNetwork bool)
	Close()
}

// PeerFactory makes a peer for the given ICE servers.
type PeerFactory func(ice []ICEServer) (Peer, error)

// NewPionPeer is the PeerFactory on pion/webrtc.
func NewPionPeer(ice []ICEServer) (Peer, error) {
	cfg := webrtc.Configuration{}
	for _, s := range ice {
		cfg.ICEServers = append(cfg.ICEServers, webrtc.ICEServer{URLs: s.URLs, Username: s.Username, Credential: s.Credential})
	}
	var se webrtc.SettingEngine
	se.SetIncludeLoopbackCandidate(false)
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(cfg)
	if err != nil {
		return nil, err
	}
	p := &pionPeer{pc: pc, open: make(chan *dcConn, 1), failed: make(chan struct{})}
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		if s == webrtc.PeerConnectionStateFailed || s == webrtc.PeerConnectionStateClosed {
			p.failOnce.Do(func() { close(p.failed) })
		}
	})
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		if dc.Label() == DataChannelLabel {
			p.watch(dc)
		}
	})
	return p, nil
}

type pionPeer struct {
	pc       *webrtc.PeerConnection
	open     chan *dcConn
	failed   chan struct{}
	failOnce sync.Once
}

func (p *pionPeer) watch(dc *webrtc.DataChannel) {
	c := newDCConn(dc)
	dc.OnOpen(func() {
		select {
		case p.open <- c:
		default:
		}
	})
}

func (p *pionPeer) gathered(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, gatherLimit)
	defer cancel()
	select {
	case <-webrtc.GatheringCompletePromise(p.pc):
	case <-ctx.Done():
	}
	d := p.pc.LocalDescription()
	if d == nil {
		return "", errors.New("no local description")
	}
	return d.SDP, nil
}

func (p *pionPeer) Offer(ctx context.Context) (string, error) {
	ordered := true
	dc, err := p.pc.CreateDataChannel(DataChannelLabel, &webrtc.DataChannelInit{Ordered: &ordered})
	if err != nil {
		return "", err
	}
	p.watch(dc)
	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		return "", err
	}
	if err := p.pc.SetLocalDescription(offer); err != nil {
		return "", err
	}
	return p.gathered(ctx)
}

func (p *pionPeer) Answer(ctx context.Context, offer string) (string, error) {
	if err := p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return "", err
	}
	answer, err := p.pc.CreateAnswer(nil)
	if err != nil {
		return "", err
	}
	if err := p.pc.SetLocalDescription(answer); err != nil {
		return "", err
	}
	return p.gathered(ctx)
}

func (p *pionPeer) Accept(answer string) error {
	return p.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer})
}

func (p *pionPeer) AddRemoteCandidate(candidate string) {
	_ = p.pc.AddICECandidate(webrtc.ICECandidateInit{Candidate: candidate})
}

func (p *pionPeer) Channel(ctx context.Context) (Carrier, error) {
	select {
	case c := <-p.open:
		return c, nil
	case <-p.failed:
		return nil, errors.New("ICE failed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *pionPeer) Path() (string, bool) {
	sctp := p.pc.SCTP()
	if sctp == nil || sctp.Transport() == nil || sctp.Transport().ICETransport() == nil {
		return PathDirect, false
	}
	pair, err := sctp.Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil || pair.Local == nil || pair.Remote == nil {
		return PathDirect, false
	}
	if pair.Local.Typ == webrtc.ICECandidateTypeRelay || pair.Remote.Typ == webrtc.ICECandidateTypeRelay {
		return PathTURN, false
	}
	return PathDirect, pair.Local.Typ == webrtc.ICECandidateTypeHost && pair.Remote.Typ == webrtc.ICECandidateTypeHost
}

func (p *pionPeer) Close() { _ = p.pc.Close() }

// Data channel flow control on the buffered amount (from the probe).
const (
	dcHighWater = 1 << 20
	dcLowWater  = 256 << 10
)

// dcConn adapts a pion data channel to Carrier.
type dcConn struct {
	dc     *webrtc.DataChannel
	in     chan []byte
	low    chan struct{}
	closed chan struct{}
	once   sync.Once
}

// newDCConn wires the handlers at once, before the channel opens, so no message is missed.
func newDCConn(dc *webrtc.DataChannel) *dcConn {
	c := &dcConn{dc: dc, in: make(chan []byte, 1024), low: make(chan struct{}, 1), closed: make(chan struct{})}
	dc.SetBufferedAmountLowThreshold(dcLowWater)
	dc.OnBufferedAmountLow(func() {
		select {
		case c.low <- struct{}{}:
		default:
		}
	})
	dc.OnMessage(func(m webrtc.DataChannelMessage) {
		select {
		case c.in <- m.Data:
		case <-c.closed:
		}
	})
	dc.OnClose(c.markClosed)
	return c
}

func (c *dcConn) markClosed() { c.once.Do(func() { close(c.closed) }) }

func (c *dcConn) Send(ctx context.Context, msg []byte) error {
	for c.dc.BufferedAmount() > dcHighWater {
		select {
		case <-c.low:
		case <-c.closed:
			return ErrCarrierClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case <-c.closed:
		return ErrCarrierClosed
	default:
	}
	return c.dc.Send(msg)
}

func (c *dcConn) Recv(ctx context.Context) ([]byte, error) {
	select {
	case f := <-c.in:
		return f, nil
	case <-c.closed:
		select {
		case f := <-c.in:
			return f, nil
		default:
			return nil, ErrCarrierClosed
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *dcConn) Close() {
	c.markClosed()
	_ = c.dc.Close()
}
