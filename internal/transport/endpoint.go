package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkenvelope"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// AccountRoom is the query value of the account room.
const AccountRoom = "account"

// Timing holds the limits of connection set-up.
type Timing struct {
	ICELimit     time.Duration // ICE opens the channel within 10 s, else the relay
	AnswerLimit  time.Duration // an answer within 30 s
	JoinLimit    time.Duration
	RelayLimit   time.Duration // both sides open a relay ticket's socket within 60 s
	UpgradeEvery time.Duration // on the relay, a direct path is tried again every 60 s
	RoomPing     time.Duration
	Secure       SecureTiming
}

// DefaultTiming holds the values of the API.
var DefaultTiming = Timing{
	ICELimit: 10 * time.Second, AnswerLimit: 30 * time.Second, JoinLimit: 15 * time.Second,
	RelayLimit: 60 * time.Second, UpgradeEvery: 60 * time.Second, RoomPing: RoomPingMs * time.Millisecond,
	Secure: DefaultSecureTiming,
}

const byeEvery = 10 * time.Second

// Endpoint is Link transport for this device: it holds the signalling rooms, answers other
// devices' offers (Incoming) and opens connections (Connect). Every connection runs the path order and
// carries one Noise session; the servers see only signed, encrypted envelopes and Noise ciphertext.
type Endpoint struct {
	Dialer  Dialer
	Plane   ControlPlane
	Peers   Peers
	Local   *Local
	Factory PeerFactory
	Clock   func() int64
	Timing  Timing
	// OnListChanged is told the room's `list_changed` head (the caller fetches and verifies the new entries).
	OnListChanged func(head int64)
	// OnRemoved is told a `device_removed` for any device, this one included.
	OnRemoved func(device string)
	// AccountID, when it returns one, pins the account room's welcome to `account:<id>`.
	AccountID func() string

	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	rooms   map[string]*SignalClient
	routes  map[string]chan SignalEvent
	openers map[string]map[chan SignalEvent]bool
	conns   map[*Conn]bool
	lastBye map[string]time.Time
	// lastClock is when each sender last got a clock answer (sayClockOff).
	lastClock map[string]time.Time
	incoming  chan *Conn
	refused   chan string
	// replay is the one replay window of every room socket this endpoint opens, across rejoins.
	replay *linkenvelope.ReplayWindow
}

// NewEndpoint makes an endpoint; Close ends it.
func NewEndpoint(d Dialer, plane ControlPlane, peers Peers, local *Local, factory PeerFactory, clock func() int64, timing Timing) *Endpoint {
	ctx, cancel := context.WithCancel(context.Background())
	return &Endpoint{
		Dialer: d, Plane: plane, Peers: peers, Local: local, Factory: factory, Clock: clock, Timing: timing,
		ctx: ctx, cancel: cancel,
		rooms: map[string]*SignalClient{}, routes: map[string]chan SignalEvent{},
		openers: map[string]map[chan SignalEvent]bool{}, conns: map[*Conn]bool{}, lastBye: map[string]time.Time{},
		lastClock: map[string]time.Time{},
		incoming:  make(chan *Conn, 16), refused: make(chan string, 16), replay: linkenvelope.NewReplayWindow(),
	}
}

// Incoming delivers connections other devices opened to this one, once their Noise session is up.
func (e *Endpoint) Incoming() <-chan *Conn { return e.incoming }

// Refused delivers devices whose envelope failed a check.
func (e *Endpoint) Refused() <-chan string { return e.refused }

// Room joins the room for query once (or returns the joined one).
func (e *Endpoint) Room(ctx context.Context, query string) (*SignalClient, error) {
	e.mu.Lock()
	if s, ok := e.rooms[query]; ok {
		select {
		case <-s.Done():
		default:
			e.mu.Unlock()
			return s, nil
		}
	}
	e.mu.Unlock()
	jctx, cancel := context.WithTimeout(ctx, e.Timing.JoinLimit)
	defer cancel()
	opts := RoomOptions{Replay: e.replay}
	if e.AccountID != nil {
		opts.AccountID = e.AccountID()
	}
	s, err := JoinRoomWith(jctx, e.Dialer, e.Plane, query, false, e.Local, e.senderKeys, e.Clock, e.Timing.RoomPing, opts)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.rooms[query] = s
	e.mu.Unlock()
	go e.route(query, s)
	return s, nil
}

func (e *Endpoint) senderKeys(room, from string, _ map[string]any) ([]byte, bool) {
	k, ok := e.Peers.Lookup(room, from)
	return k.IdentityKey, ok
}

// Listen keeps the room for query joined until ctx ends, rejoining after drops on the schedule. It returns
// when the room refuses this device for good (not a member, removed, expired) or ctx ends.
func (e *Endpoint) Listen(ctx context.Context, query string, joined func(error)) error {
	attempt := 0
	since := time.Now()
	for {
		s, err := e.Room(ctx, query)
		if joined != nil {
			joined(err)
		}
		if err == nil {
			attempt, since = 0, time.Now()
			select {
			case <-s.Done():
			case <-ctx.Done():
				return ctx.Err()
			}
			err = s.closeErr()
		}
		if final(err) {
			return err
		}
		attempt++
		wait, ok := ReconnectDelay(attempt, time.Since(since))
		if !ok {
			wait = 30 * time.Second
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func final(err error) bool {
	var ce *ClosedError
	if !errors.As(err, &ce) {
		return false
	}
	switch {
	case ce.HTTPStatus == 403 || ce.HTTPStatus == 410:
		return true
	case ce.Code == CloseNotMember || ce.Code == CloseRoomExpired:
		return true
	}
	return false
}

// ReconnectDelay is the schedule: 1, 2, 4, 8, 16, 30 s, then every 30 s, for 10 minutes.
func ReconnectDelay(attempt int, elapsed time.Duration) (time.Duration, bool) {
	if elapsed >= 10*time.Minute {
		return 0, false
	}
	steps := []time.Duration{1, 2, 4, 8, 16, 30}
	if attempt-1 < len(steps) {
		return steps[max(attempt-1, 0)] * time.Second, true
	}
	return 30 * time.Second, true
}

// Close ends every connection and leaves every room.
func (e *Endpoint) Close() {
	e.cancel()
	e.mu.Lock()
	rooms := e.rooms
	conns := e.conns
	e.rooms = map[string]*SignalClient{}
	e.conns = map[*Conn]bool{}
	e.mu.Unlock()
	for c := range conns {
		c.Close(CodeLocal)
	}
	for _, s := range rooms {
		s.Close()
	}
}

func newSessionID() string {
	b := make([]byte, linkcodec.IDLen)
	_, _ = rand.Read(b)
	return linkcodec.EncodeID(b)
}

func (e *Endpoint) routeSession(id string, box chan SignalEvent) {
	e.mu.Lock()
	e.routes[id] = box
	e.mu.Unlock()
}

func (e *Endpoint) unroute(id string) {
	e.mu.Lock()
	delete(e.routes, id)
	e.mu.Unlock()
}

func (e *Endpoint) route(query string, s *SignalClient) {
	for ev := range s.Events() {
		switch ev.Type {
		case EventEnvelope:
			e.dispatch(query, s, ev)
		case EventRejected:
			select {
			case e.refused <- ev.From:
			default:
			}
			if ev.Code == linkenvelope.CodeStale && ev.Kind == KindOffer {
				e.sayClockOff(s, ev.From, ev.TS)
			}
			// A copy the room kept past the 2-minute window or delivered twice, or one for another device, says
			// nothing about the sender's keys, so it never ends the sender's live offer as "Couldn't verify".
			if !harmlessRefusal(ev.Code) {
				e.sayVerifyFailed(s, ev.From, "")
			}
		case EventListChanged:
			if e.OnListChanged != nil {
				e.OnListChanged(ev.Head)
			}
		case EventDeviceRemoved:
			if e.OnRemoved != nil {
				e.OnRemoved(ev.From)
			}
			e.mu.Lock()
			var hit []*Conn
			for c := range e.conns {
				if c.Device == ev.From {
					hit = append(hit, c)
				}
			}
			e.mu.Unlock()
			for _, c := range hit {
				c.Close(linkcodec.CodeVerifyFailed)
			}
		}
	}
}

func (e *Endpoint) dispatch(query string, s *SignalClient, ev SignalEvent) {
	session, _ := ev.Body["session"].(string)
	e.mu.Lock()
	box := e.routes[session]
	var openers []chan SignalEvent
	for b := range e.openers[ev.From] {
		openers = append(openers, b)
	}
	e.mu.Unlock()
	switch {
	case box != nil && session != "":
		select {
		case box <- ev:
		default:
		}
	case ev.Kind == KindOffer:
		go e.answer(query, s, ev)
	case ev.Kind == KindBye:
		for _, b := range openers {
			select {
			case b <- ev:
			default:
			}
		}
	}
}

// sayVerifyFailed answers a refused envelope from a listed sender with `bye verify_failed`, at most once per sender
// in 10 s.
func (e *Endpoint) sayVerifyFailed(s *SignalClient, from, session string) {
	keys, ok := e.Peers.Lookup(s.Room, from)
	if !ok {
		return
	}
	e.mu.Lock()
	if t, ok := e.lastBye[from]; ok && time.Since(t) < byeEvery {
		e.mu.Unlock()
		return
	}
	e.lastBye[from] = time.Now()
	e.mu.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	_ = s.Send(ctx, from, KindBye, map[string]any{"session": session, "reason": linkcodec.CodeVerifyFailed}, false, keys.NoiseKey)
}

// harmlessRefusal is true for an envelope refused for its time, a second delivery or another receiver.
func harmlessRefusal(code string) bool {
	switch code {
	case linkenvelope.CodeStale, linkenvelope.CodeReplay, linkenvelope.CodeNotForMe:
		return true
	}
	return false
}

// sayClockOff answers a connection offer from a listed sender, signed and dated outside this device's 2-minute
// window, with `bye` reason `clock` and this device's time, at most once per sender in 10 s. The answer is dated with
// the offer's own time, so the sender takes it only when the offer was live (its time is the sender's clock now): the
// room's kept copy of an old offer gets an answer the sender drops as stale, never a false alarm.
func (e *Endpoint) sayClockOff(s *SignalClient, from string, offeredAt int64) {
	keys, ok := e.Peers.Lookup(s.Room, from)
	if !ok {
		return
	}
	e.mu.Lock()
	if t, ok := e.lastClock[from]; ok && time.Since(t) < byeEvery {
		e.mu.Unlock()
		return
	}
	e.lastClock[from] = time.Now()
	e.mu.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	body := map[string]any{"session": "", "reason": ReasonClock, "now": s.clock()}
	_ = s.SendAt(ctx, from, KindBye, body, keys.NoiseKey, offeredAt)
}

func (e *Endpoint) turn(ctx context.Context, want bool) []ICEServer {
	ice := []ICEServer{STUN}
	if !want {
		return ice
	}
	servers, err := e.Plane.TURNServers(ctx)
	if err != nil {
		return ice
	}
	return append(ice, servers...)
}

func (e *Endpoint) send(ctx context.Context, s *SignalClient, to, kind string, body map[string]any, wake bool) error {
	keys, ok := e.Peers.Lookup(s.Room, to)
	if !ok {
		return linkcodec.Fail(linkcodec.CodeNotListed, "no keys for the receiver")
	}
	return s.Send(ctx, to, kind, body, wake, keys.NoiseKey)
}

// ReasonClock is the `bye` reason of a receiver whose clock and the sender's differ by more than 2 minutes; its
// body carries the receiver's time as `now`.
const ReasonClock = "clock"

// byeEnd is the error a `bye` ends an attempt with, or nil when it does not end it: a clock answer whose time is
// within 2 minutes of this device's means the two clocks agree and the offer it answered was not this one.
func (e *Endpoint) byeEnd(ev SignalEvent) error {
	switch ev.Body["reason"] {
	case linkcodec.CodeVerifyFailed:
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "peer said bye")
	case ReasonClock:
		theirs, err := linkcodec.Int(ev.Body, "now")
		if err != nil {
			return nil
		}
		off := theirs - e.Clock()
		if off <= linkenvelope.ClockSkewMs && off >= -linkenvelope.ClockSkewMs {
			return nil
		}
		return &linkcodec.ClockSkewError{OffsetMs: off}
	}
	return linkcodec.Fail(CodeNoPath, "peer said bye")
}

func candidatesOf(ev SignalEvent) []string { return ids(ev.Body["candidates"]) }

// Conn is one live Link connection with its Noise session; on the relay its carrier may move to a direct path
// without the session changing.
type Conn struct {
	Device string
	// Room is the full room name (`account:<id>`).
	Room   string
	Opener bool
	link   *SecureLink
	ep     *Endpoint
	path   atomic.Value
	same   atomic.Bool
	peerMu sync.Mutex
	peer   Peer
	box    chan SignalEvent
	id     string
	query  string
}

// DeviceID is the peer's device ID (file transfer keys its parts by sender).
func (c *Conn) DeviceID() string { return c.Device }

// Frames delivers the peer's frames; closed when the session ends.
func (c *Conn) Frames() <-chan linkmux.Frame { return c.link.Frames() }

// Send seals and sends one frame.
func (c *Conn) Send(ctx context.Context, f linkmux.Frame) error { return c.link.Send(ctx, f) }

// Done is closed when the session ends.
func (c *Conn) Done() <-chan struct{} { return c.link.Ended() }

// Code tells why the session ended.
func (c *Conn) Code() string { return c.link.Code() }

// Link is the Noise session.
func (c *Conn) Link() *SecureLink { return c.link }

// Path is the path kind (direct, turn, relay) and whether both ends are on the same network.
func (c *Conn) Path() (string, bool) {
	p, _ := c.path.Load().(string)
	return p, c.same.Load()
}

// Close ends the connection.
func (c *Conn) Close(code string) {
	c.link.Close(code)
}

func (c *Conn) setPeer(p Peer) {
	c.peerMu.Lock()
	old := c.peer
	c.peer = p
	c.peerMu.Unlock()
	if old != nil && old != p {
		old.Close()
	}
}

func (e *Endpoint) track(c *Conn) {
	e.mu.Lock()
	e.conns[c] = true
	e.mu.Unlock()
	go func() {
		<-c.Done()
		c.setPeer(nil)
		e.unroute(c.id)
		e.mu.Lock()
		delete(e.conns, c)
		e.mu.Unlock()
	}()
}

// The answering side.

func (e *Endpoint) answer(query string, s *SignalClient, ev SignalEvent) {
	offer, err := ParseDescription(ev.Body)
	if err != nil {
		session, _ := ev.Body["session"].(string)
		if linkcodec.CodeOf(err) == linkcodec.CodeVerifyFailed {
			e.sayVerifyFailed(s, ev.From, session)
		}
		return
	}
	box := make(chan SignalEvent, 32)
	e.routeSession(offer.Session, box)
	c := &Conn{Device: ev.From, Room: s.Room, ep: e, box: box, id: offer.Session, query: query}
	carrier, kind, same, err := e.answerPath(s, c, offer)
	if err == nil {
		var prologue []byte
		if prologue, err = SessionPrologue(s.Room, e.Local, ev.From); err == nil {
			c.link, err = OpenSecure(e.ctx, carrier, false, prologue, e.Local, Verifier(s.Room, ev.From, e.Peers, e.Clock), e.Clock, e.Timing.Secure)
		}
		if err != nil {
			carrier.Close()
		}
	}
	if err != nil {
		c.setPeer(nil)
		e.unroute(offer.Session)
		if linkcodec.CodeOf(err) == linkcodec.CodeVerifyFailed {
			e.sayVerifyFailed(s, ev.From, offer.Session)
		}
		return
	}
	c.path.Store(kind)
	c.same.Store(same)
	e.track(c)
	go e.answerUpgrades(c)
	select {
	case e.incoming <- c:
	case <-e.ctx.Done():
		c.Close(CodeLocal)
	}
}

// answerPath answers the offer and waits for whichever path the opener reaches first: the data channel or a relay
// ticket.
func (e *Endpoint) answerPath(s *SignalClient, c *Conn, offer Description) (Carrier, string, bool, error) {
	ctx, cancel := context.WithTimeout(e.ctx, e.Timing.RelayLimit+e.Timing.ICELimit)
	defer cancel()
	p, err := e.Factory(e.turn(ctx, offer.TURN))
	if err != nil {
		return nil, "", false, err
	}
	c.setPeer(p)
	sdp, err := p.Answer(ctx, offer.SDP)
	if err != nil {
		return nil, "", false, err
	}
	if err := e.send(ctx, s, c.Device, KindAnswer, Description{SDP: sdp, Session: offer.Session, Relay: true, TURN: offer.TURN}.Body(), false); err != nil {
		return nil, "", false, err
	}
	direct := make(chan Carrier, 1)
	go func() {
		if ch, err := p.Channel(ctx); err == nil {
			direct <- ch
		}
	}()
	for {
		select {
		case ch := <-direct:
			kind, same := p.Path()
			return ch, kind, same, nil
		case ev := <-c.box:
			switch ev.Kind {
			case KindCandidates:
				for _, cand := range candidatesOf(ev) {
					p.AddRemoteCandidate(cand)
				}
			case KindBye:
				if err := e.byeEnd(ev); err != nil {
					return nil, "", false, err
				}
			case KindRelay:
				ticket, _ := ev.Body["ticket"].(string)
				if ticket == "" {
					return nil, "", false, linkcodec.Fail(linkcodec.CodeMalformed, "relay ticket")
				}
				c.setPeer(nil)
				token, err := e.Plane.DeviceToken(ctx)
				if err != nil {
					return nil, "", false, err
				}
				r, err := OpenRelay(ctx, e.Dialer, e.Plane.RelayURL(ticket), token, false, e.Timing.RelayLimit)
				if err != nil {
					return nil, "", false, err
				}
				return r, PathRelay, false, nil
			}
		case <-ctx.Done():
			return nil, "", false, linkcodec.Fail(CodeNoPath, "no path")
		}
	}
}

// answerUpgrades: on the answering side a new offer for the live session is the opener's direct retry; a
// channel that opens takes the session over through path.switch.
func (e *Endpoint) answerUpgrades(c *Conn) {
	for {
		select {
		case <-c.Done():
			return
		case ev := <-c.box:
			if ev.Kind != KindOffer {
				continue
			}
			offer, err := ParseDescription(ev.Body)
			if err != nil || offer.Session != c.id {
				continue
			}
			go e.upgradeAnswer(c, offer)
		}
	}
}

func (e *Endpoint) upgradeAnswer(c *Conn, offer Description) {
	ctx, cancel := context.WithTimeout(e.ctx, 2*e.Timing.ICELimit)
	defer cancel()
	s, err := e.Room(ctx, c.query)
	if err != nil {
		return
	}
	p, err := e.Factory(e.turn(ctx, offer.TURN))
	if err != nil {
		return
	}
	sdp, err := p.Answer(ctx, offer.SDP)
	if err == nil {
		err = e.send(ctx, s, c.Device, KindAnswer, Description{SDP: sdp, Session: offer.Session, Relay: true, TURN: offer.TURN}.Body(), false)
	}
	if err != nil {
		p.Close()
		return
	}
	e.moveOnto(ctx, c, p)
}

// moveOnto waits for p's channel and moves the session onto it; false (and p closed) when it does not open.
func (e *Endpoint) moveOnto(ctx context.Context, c *Conn, p Peer) bool {
	ch, err := p.Channel(ctx)
	if err != nil {
		p.Close()
		return false
	}
	if err := c.link.MoveTo(ctx, ch); err != nil {
		p.Close()
		return false
	}
	kind, same := p.Path()
	c.setPeer(p)
	c.path.Store(kind)
	c.same.Store(same)
	return true
}

// The opening side.

// Connect opens a connection to device through the room for query: an offer with every candidate (with a
// wake), ICE, the relay when ICE has not opened the channel within the limit, then the Noise session as initiator.
// On the relay it retries a direct path every UpgradeEvery and moves the session onto it.
func (e *Endpoint) Connect(ctx context.Context, query, device string) (*Conn, error) {
	s, err := e.Room(ctx, query)
	if err != nil {
		return nil, err
	}
	id := newSessionID()
	box := make(chan SignalEvent, 32)
	e.routeSession(id, box)
	e.mu.Lock()
	if e.openers[device] == nil {
		e.openers[device] = map[chan SignalEvent]bool{}
	}
	e.openers[device][box] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.openers[device], box)
		e.mu.Unlock()
	}()
	c := &Conn{Device: device, Room: s.Room, Opener: true, ep: e, box: box, id: id, query: query}
	carrier, kind, same, err := e.openPath(ctx, s, c, query)
	if err == nil {
		var prologue []byte
		if prologue, err = SessionPrologue(s.Room, e.Local, device); err == nil {
			c.link, err = OpenSecure(e.ctx, carrier, true, prologue, e.Local, Verifier(s.Room, device, e.Peers, e.Clock), e.Clock, e.Timing.Secure)
		}
		if err != nil {
			carrier.Close()
		}
	}
	if err != nil {
		c.setPeer(nil)
		e.unroute(id)
		return nil, err
	}
	c.path.Store(kind)
	c.same.Store(same)
	e.track(c)
	if kind == PathRelay {
		go e.upgradeLoop(c, query)
	}
	return c, nil
}

func (e *Endpoint) awaitAnswer(ctx context.Context, c *Conn, p Peer) (Description, error) {
	for {
		select {
		case ev := <-c.box:
			switch ev.Kind {
			case KindAnswer:
				return ParseDescription(ev.Body)
			case KindCandidates:
				for _, cand := range candidatesOf(ev) {
					p.AddRemoteCandidate(cand)
				}
			case KindBye:
				if err := e.byeEnd(ev); err != nil {
					return Description{}, err
				}
			}
		case <-ctx.Done():
			return Description{}, ctx.Err()
		}
	}
}

func (e *Endpoint) openPath(ctx context.Context, s *SignalClient, c *Conn, query string) (Carrier, string, bool, error) {
	ice := e.turn(ctx, true)
	p, err := e.Factory(ice)
	if err != nil {
		return nil, "", false, err
	}
	c.setPeer(p)
	sdp, err := p.Offer(ctx)
	if err != nil {
		return nil, "", false, err
	}
	turn := len(ice) > 1
	if err := e.send(ctx, s, c.Device, KindOffer, Description{SDP: sdp, Session: c.id, Relay: true, TURN: turn}.Body(), true); err != nil {
		return nil, "", false, err
	}
	actx, cancel := context.WithTimeout(ctx, e.Timing.AnswerLimit)
	answer, err := e.awaitAnswer(actx, c, p)
	cancel()
	if err != nil {
		var le *linkcodec.Error
		if errors.As(err, &le) {
			return nil, "", false, err
		}
		code := CodeOffline
		if s.Online(c.Device) {
			code = CodeNoPath
		}
		return nil, "", false, linkcodec.Fail(code, "no answer")
	}
	if err := p.Accept(answer.SDP); err != nil {
		return nil, "", false, err
	}
	ictx, cancel := context.WithTimeout(ctx, e.Timing.ICELimit)
	ch, err := p.Channel(ictx)
	cancel()
	if err == nil {
		kind, same := p.Path()
		return ch, kind, same, nil
	}
	c.setPeer(nil)
	r, err := e.openRelay(ctx, s, c, query)
	if err != nil {
		return nil, "", false, err
	}
	return r, PathRelay, false, nil
}

func (e *Endpoint) openRelay(ctx context.Context, s *SignalClient, c *Conn, query string) (Carrier, error) {
	for tries := 1; ; tries++ {
		t, err := e.Plane.RelayTicket(ctx, c.Device, query)
		if err != nil {
			var rr *RelayRefused
			if errors.As(err, &rr) && (rr.Code == CodeRelayCap || rr.Code == CodeRelayBusy || rr.Code == CodePlanRequired) {
				return nil, linkcodec.Fail(rr.Code, "relay refused")
			}
			return nil, linkcodec.Fail(CodeNoPath, "relay ticket: %v", err)
		}
		if err := e.send(ctx, s, c.Device, KindRelay, map[string]any{"session": c.id, "ticket": t.Ticket}, false); err != nil {
			return nil, err
		}
		token, err := e.Plane.DeviceToken(ctx)
		if err != nil {
			return nil, err
		}
		r, err := OpenRelay(ctx, e.Dialer, t.URL, token, true, e.Timing.RelayLimit)
		if err == nil {
			return r, nil
		}
		// A ticket lost to an eviction answers 404; one new ticket is asked for.
		var ce *ClosedError
		if errors.As(err, &ce) && ce.HTTPStatus == 404 && tries < 2 {
			continue
		}
		if code := RelayEndCode(err); code != "" {
			return nil, linkcodec.Fail(code, "relay closed")
		}
		return nil, linkcodec.Fail(CodeNoPath, "relay: %v", err)
	}
}

// upgradeLoop: every UpgradeEvery on the relay, a new offer for the same session; a channel that opens takes the
// session over (only from the relay).
func (e *Endpoint) upgradeLoop(c *Conn, query string) {
	for {
		select {
		case <-c.Done():
			return
		case <-time.After(e.Timing.UpgradeEvery):
		}
		if e.tryUpgrade(c, query) {
			return
		}
	}
}

func (e *Endpoint) tryUpgrade(c *Conn, query string) bool {
	ctx, cancel := context.WithTimeout(e.ctx, 2*e.Timing.ICELimit)
	defer cancel()
	s, err := e.Room(ctx, query)
	if err != nil {
		return false
	}
	ice := e.turn(ctx, true)
	p, err := e.Factory(ice)
	if err != nil {
		return false
	}
	sdp, err := p.Offer(ctx)
	if err == nil {
		err = e.send(ctx, s, c.Device, KindOffer, Description{SDP: sdp, Session: c.id, Relay: true, TURN: len(ice) > 1}.Body(), false)
	}
	var answer Description
	if err == nil {
		actx, acancel := context.WithTimeout(ctx, e.Timing.ICELimit)
		answer, err = e.awaitAnswer(actx, c, p)
		acancel()
	}
	if err == nil {
		err = p.Accept(answer.SDP)
	}
	if err != nil {
		p.Close()
		return false
	}
	ictx, icancel := context.WithTimeout(ctx, e.Timing.ICELimit)
	defer icancel()
	return e.moveOnto(ictx, c, p)
}
