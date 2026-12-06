package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linksession"
)

// OpPathSwitch is the transport's control op that moves a side's sending to a new carrier. The transport
// consumes it; it never reaches the layer above.
const OpPathSwitch = "path.switch"

// SecureTiming holds the timings of a Noise session on a carrier.
type SecureTiming struct {
	Heartbeat      time.Duration
	DownAfter      time.Duration
	HandshakeLimit time.Duration
	MoveLimit      time.Duration
}

// DefaultSecureTiming is PING every 15 s, down after 45 s, 15 s for a handshake, 10 s to follow a carrier move.
var DefaultSecureTiming = SecureTiming{
	Heartbeat: 15 * time.Second, DownAfter: 45 * time.Second, HandshakeLimit: 15 * time.Second, MoveLimit: 10 * time.Second,
}

// Verify checks a peer's handshake payload and the static key it used.
type Verify func(p linksession.Payload, peerStatic []byte) error

// SecureLink is the Noise session of one Link connection on whichever carrier won: the XX handshake with the checks,
// then one mux frame per Noise transport message. The transport keeps PING and PONG, the new-keys handshake and
// `path.switch` (rule 8) to itself and passes every other frame up through Frames.
type SecureLink struct {
	initiator bool
	prologue  []byte
	local     *Local
	verify    Verify
	clock     func() int64
	timing    SecureTiming
	noise     *linksession.Channel
	// Peer is the peer's checked handshake payload.
	Peer linksession.Payload

	ctx    context.Context
	cancel context.CancelFunc

	sendMu      sync.Mutex
	sendCarrier Carrier

	moveMu      sync.Mutex
	recvCarrier Carrier
	retiring    Carrier
	offered     Carrier
	movedSend   bool
	movedRecv   bool
	next        chan Carrier

	pauseMu sync.Mutex
	paused  chan struct{}

	hsMu  sync.Mutex
	rekey *linksession.Handshake

	lastInbound atomic.Int64
	rtt         atomic.Int64
	frames      chan linkmux.Frame
	endOnce     sync.Once
	ended       chan struct{}
	endCode     string
}

// OpenSecure runs the XX handshake on carrier as initiator (the side that opened the channel) and starts
// the session. verify checks the peer's payload; any failure returns its protocol code.
func OpenSecure(ctx context.Context, carrier Carrier, initiator bool, prologue []byte, local *Local, verify Verify, clock func() int64, timing SecureTiming) (*SecureLink, error) {
	hctx, cancel := context.WithTimeout(ctx, timing.HandshakeLimit)
	defer cancel()
	hs, err := linksession.NewHandshake(initiator, prologue, local.Noise, nil)
	if err != nil {
		return nil, err
	}
	var peer linksession.Payload
	read := func() (linksession.Payload, error) {
		msg, err := carrier.Recv(hctx)
		if err != nil {
			return linksession.Payload{}, err
		}
		pl, err := hs.Read(msg)
		if err != nil {
			return linksession.Payload{}, err
		}
		p, err := linksession.ParsePayload(pl)
		if err != nil {
			return p, err
		}
		return p, verify(p, hs.PeerStatic())
	}
	write := func(payload []byte) error {
		msg, err := hs.Write(payload)
		if err != nil {
			return err
		}
		return carrier.Send(hctx, msg)
	}
	if initiator {
		if err = write(nil); err == nil {
			if peer, err = read(); err == nil {
				err = write(local.Payload().Bytes())
			}
		}
	} else {
		var msg []byte
		if msg, err = carrier.Recv(hctx); err == nil {
			if _, err = hs.Read(msg); err == nil {
				if err = write(local.Payload().Bytes()); err == nil {
					peer, err = read()
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	s := &SecureLink{
		initiator: initiator, prologue: prologue, local: local, verify: verify, clock: clock, timing: timing,
		noise: linksession.NewChannel(hs, clock()), Peer: peer,
		sendCarrier: carrier, recvCarrier: carrier, next: make(chan Carrier, 1),
		frames: make(chan linkmux.Frame, 256), ended: make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.lastInbound.Store(clock())
	s.rtt.Store(-1)
	go s.read()
	go s.tick()
	return s, nil
}

// Frames delivers every frame for the layer above; it is closed when the session ends.
func (s *SecureLink) Frames() <-chan linkmux.Frame { return s.frames }

// Ended is closed when the session ends; Code then tells why.
func (s *SecureLink) Ended() <-chan struct{} { return s.ended }

// Code is the code that ended the session (or a transport code), "" while it runs.
func (s *SecureLink) Code() string {
	select {
	case <-s.ended:
		return s.endCode
	default:
		return ""
	}
}

// RTT is the last heartbeat round trip in milliseconds, -1 before the first.
func (s *SecureLink) RTT() int64 { return s.rtt.Load() }

// Hash is the handshake hash of the keys in use.
func (s *SecureLink) Hash() []byte { return s.noise.Hash() }

// Send seals one frame and sends it on the current carrier; it waits while new keys are pending.
func (s *SecureLink) Send(ctx context.Context, f linkmux.Frame) error {
	plain, err := f.Encode()
	if err != nil {
		return err
	}
	return s.sendPlain(ctx, plain)
}

func (s *SecureLink) pausedCh() chan struct{} {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	return s.paused
}

// whenSendable runs fn under the send lock once sending is not paused.
func (s *SecureLink) whenSendable(ctx context.Context, fn func() error) error {
	for {
		select {
		case <-s.ended:
			return linkcodec.Fail(linksession.CodeClosed, "session ended")
		default:
		}
		if p := s.pausedCh(); p != nil {
			select {
			case <-p:
			case <-s.ended:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		s.sendMu.Lock()
		if s.pausedCh() != nil {
			s.sendMu.Unlock()
			continue
		}
		err := fn()
		s.sendMu.Unlock()
		return err
	}
}

func (s *SecureLink) sendPlain(ctx context.Context, plain []byte) error {
	return s.whenSendable(ctx, func() error {
		msg, err := s.noise.Seal(plain)
		if err != nil {
			return err
		}
		return s.sendCarrier.Send(ctx, msg)
	})
}

// MoveTo moves this side's sending to next and lets the reader follow the peer's move onto it. The
// old carrier closes once both directions left it.
func (s *SecureLink) MoveTo(ctx context.Context, next Carrier) error {
	s.moveMu.Lock()
	s.offered = next
	s.moveMu.Unlock()
	select {
	case <-s.next:
	default:
	}
	s.next <- next
	switchFrame, err := linksession.ControlFrame(map[string]any{"op": OpPathSwitch})
	if err != nil {
		return err
	}
	var old Carrier
	err = s.whenSendable(ctx, func() error {
		msg, err := s.noise.Seal(switchFrame)
		if err != nil {
			return err
		}
		old = s.sendCarrier
		if err := old.Send(ctx, msg); err != nil {
			return err
		}
		s.sendCarrier = next
		return nil
	})
	if err != nil {
		return err
	}
	s.retire(old, true)
	return nil
}

func (s *SecureLink) retire(old Carrier, send bool) {
	s.moveMu.Lock()
	defer s.moveMu.Unlock()
	s.retiring = old
	if send {
		s.movedSend = true
	} else {
		s.movedRecv = true
	}
	if s.movedSend && s.movedRecv {
		old.Close()
		s.retiring, s.movedSend, s.movedRecv = nil, false, false
	}
}

// Close ends the session with code; the first code wins.
func (s *SecureLink) Close(code string) {
	s.endOnce.Do(func() {
		s.endCode = code
		close(s.ended)
		s.cancel()
		s.noise.Close()
		s.sendMu.Lock()
		send := s.sendCarrier
		s.sendMu.Unlock()
		s.moveMu.Lock()
		for _, c := range []Carrier{s.recvCarrier, send, s.retiring, s.offered} {
			if c != nil {
				c.Close()
			}
		}
		s.moveMu.Unlock()
		select {
		case c := <-s.next:
			c.Close()
		default:
		}
	})
}

func (s *SecureLink) read() {
	defer close(s.frames)
	for {
		s.moveMu.Lock()
		carrier := s.recvCarrier
		s.moveMu.Unlock()
		msg, err := carrier.Recv(s.ctx)
		if err != nil {
			if code := RelayEndCode(err); code != "" {
				s.Close(code)
			} else {
				s.Close(CodeCarrierClosed)
			}
			return
		}
		plain, err := s.noise.Open(msg)
		if err != nil {
			s.Close(linkcodec.CodeOf(err))
			return
		}
		f, err := linkmux.Decode(plain)
		if err != nil {
			s.Close(linkcodec.CodeOf(err))
			return
		}
		s.lastInbound.Store(s.clock())
		if err := s.onFrame(f, plain); err != nil {
			s.Close(linkcodec.CodeOf(err))
			return
		}
	}
}

func (s *SecureLink) up(f linkmux.Frame) {
	select {
	case s.frames <- f:
	case <-s.ctx.Done():
	}
}

func (s *SecureLink) onFrame(f linkmux.Frame, plain []byte) error {
	switch f.Type {
	case linkmux.TypePing:
		go func() {
			ctx, cancel := context.WithTimeout(s.ctx, s.timing.DownAfter)
			defer cancel()
			if b, err := linkmux.Pong(f).Encode(); err == nil {
				_ = s.sendPlain(ctx, b)
			}
		}()
	case linkmux.TypePong:
		sent := int64(binary.BigEndian.Uint64(f.Payload))
		s.rtt.Store(max(s.clock()-sent, 0))
	case linkmux.TypeGoAway:
		s.up(f)
		s.Close(CodeGoAway)
	case linkmux.TypeData:
		if f.Stream != linkmux.ControlStream {
			s.up(f)
			return nil
		}
		m, err := linkcodec.ParseObject(f.Payload)
		op, _ := m["op"].(string)
		switch {
		case err == nil && op == linksession.OpHandshake:
			msg, err := linksession.ReadHandshake(plain)
			if err != nil {
				return err
			}
			return s.onHandshake(msg)
		case err == nil && op == OpPathSwitch:
			return s.onSwitch()
		default:
			s.up(f)
		}
	default:
		s.up(f)
	}
	return nil
}

func (s *SecureLink) onSwitch() error {
	t := time.NewTimer(s.timing.MoveLimit)
	defer t.Stop()
	var next Carrier
	select {
	case next = <-s.next:
	case <-t.C:
		return linkcodec.Fail(CodeCarrierClosed, "peer moved to a carrier this side does not have")
	case <-s.ctx.Done():
		return linkcodec.Fail(linksession.CodeClosed, "session ended")
	}
	s.moveMu.Lock()
	old := s.recvCarrier
	s.recvCarrier = next
	s.offered = nil
	s.moveMu.Unlock()
	s.retire(old, false)
	return nil
}

// onHandshake runs the new handshake on the open channel (the four steps of linksession.Channel).
func (s *SecureLink) onHandshake(msg []byte) error {
	s.hsMu.Lock()
	pending := s.rekey
	s.hsMu.Unlock()
	switch {
	case s.initiator:
		// Step 3: message 2 arrived; seal message 3 with the old keys, then switch.
		if pending == nil {
			return linkcodec.Fail(linkcodec.CodeMalformed, "handshake message without a new handshake")
		}
		if err := s.checkNext(pending, msg); err != nil {
			return err
		}
		m3, err := pending.Write(s.local.Payload().Bytes())
		if err != nil {
			return err
		}
		frame, err := linksession.HandshakeFrame(m3)
		if err != nil {
			return err
		}
		s.sendMu.Lock()
		sealed, err := s.noise.Seal(frame)
		if err == nil {
			err = s.sendCarrier.Send(s.ctx, sealed)
		}
		if err == nil {
			err = s.noise.Install(pending, s.clock())
		}
		s.sendMu.Unlock()
		s.hsMu.Lock()
		s.rekey = nil
		s.hsMu.Unlock()
		return err
	case pending == nil:
		// Step 2: message 1 arrived; answer message 2 and hold sending until message 3.
		hs, err := linksession.NewHandshake(false, s.prologue, s.local.Noise, nil)
		if err != nil {
			return err
		}
		if _, err := hs.Read(msg); err != nil {
			return err
		}
		m2, err := hs.Write(s.local.Payload().Bytes())
		if err != nil {
			return err
		}
		frame, err := linksession.HandshakeFrame(m2)
		if err != nil {
			return err
		}
		s.sendMu.Lock()
		sealed, err := s.noise.Seal(frame)
		if err == nil {
			err = s.sendCarrier.Send(s.ctx, sealed)
		}
		if err == nil {
			s.noise.PauseSend()
			s.pauseMu.Lock()
			s.paused = make(chan struct{})
			s.pauseMu.Unlock()
		}
		s.sendMu.Unlock()
		s.hsMu.Lock()
		s.rekey = hs
		s.hsMu.Unlock()
		return err
	default:
		// Step 4: message 3 arrived under the old keys; switch.
		if err := s.checkNext(pending, msg); err != nil {
			return err
		}
		if err := s.noise.Install(pending, s.clock()); err != nil {
			return err
		}
		s.hsMu.Lock()
		s.rekey = nil
		s.hsMu.Unlock()
		s.pauseMu.Lock()
		close(s.paused)
		s.paused = nil
		s.pauseMu.Unlock()
		return nil
	}
}

// checkNext reads a new handshake's payload: the peer must be the same device and its keys must still verify.
func (s *SecureLink) checkNext(hs *linksession.Handshake, msg []byte) error {
	pl, err := hs.Read(msg)
	if err != nil {
		return err
	}
	p, err := linksession.ParsePayload(pl)
	if err != nil {
		return err
	}
	if err := p.CheckExpected(s.Peer.DeviceID, s.Peer.IdentityKey); err != nil {
		return err
	}
	return s.verify(p, hs.PeerStatic())
}

func (s *SecureLink) startRekey() {
	hs, err := linksession.NewHandshake(true, s.prologue, s.local.Noise, nil)
	if err != nil {
		return
	}
	m1, err := hs.Write(nil)
	if err != nil {
		return
	}
	frame, err := linksession.HandshakeFrame(m1)
	if err != nil {
		return
	}
	s.hsMu.Lock()
	s.rekey = hs
	s.hsMu.Unlock()
	_ = s.sendPlain(s.ctx, frame)
}

func (s *SecureLink) tick() {
	t := time.NewTicker(s.timing.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-s.ended:
			return
		case <-t.C:
		}
		now := s.clock()
		// A clock that stepped back (a time sync) would put the last inbound frame in the future and hide a silent
		// peer for as long as the step; count from now instead.
		if s.lastInbound.Load() > now {
			s.lastInbound.Store(now)
		}
		if now-s.lastInbound.Load() >= s.timing.DownAfter.Milliseconds() {
			s.Close(CodeHeartbeat)
			return
		}
		if s.noise.Overdue(now) {
			s.Close(CodeOverdue)
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(s.ctx, s.timing.DownAfter)
			defer cancel()
			if b, err := linkmux.Ping(uint64(now)).Encode(); err == nil {
				_ = s.sendPlain(ctx, b)
			}
		}()
		s.hsMu.Lock()
		idle := s.rekey == nil
		s.hsMu.Unlock()
		if s.initiator && idle && s.noise.RekeyDue(now) {
			go s.startRekey()
		}
	}
}

// SessionPrologue is the prologue for room between this device and peer.
func SessionPrologue(room string, local *Local, peer string) ([]byte, error) {
	id, err := linkcodec.DecodeID(peer)
	if err != nil {
		return nil, err
	}
	return linksession.SessionPrologue(room, local.DeviceID, id), nil
}

// Verifier is the check for a session with `expected` in room: the static key is the bound Noise key, the
// binding verifies and is not expired, a common major version exists, and the device and keys are the ones the
// device list (or the share grant) holds.
func Verifier(room, expected string, peers Peers, clock func() int64) Verify {
	return func(p linksession.Payload, peerStatic []byte) error {
		if err := p.VerifyKeys(peerStatic, clock()); err != nil {
			return err
		}
		if _, _, err := linksession.Negotiate(linksession.Current, p.Proto); err != nil {
			return err
		}
		keys, ok := peers.Lookup(room, expected)
		if !ok {
			return linkcodec.Fail(linkcodec.CodeNotListed, "peer not in the device list")
		}
		id, err := linkcodec.DecodeID(expected)
		if err != nil {
			return err
		}
		if err := p.CheckExpected(id, keys.IdentityKey); err != nil {
			return err
		}
		if !bytes.Equal(p.Binding.NoiseKey, keys.NoiseKey) {
			return linkcodec.Fail(linkcodec.CodeVerifyFailed, "peer Noise key differs from the device list")
		}
		return nil
	}
}
