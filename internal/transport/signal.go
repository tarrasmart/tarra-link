package transport

import (
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkenvelope"
)

// Room limits.
const (
	MaxRoomFrame = 16 * 1024
	RoomPingMs   = 30_000
)

// Signal event types: what a room delivers to this device.
const (
	EventEnvelope      = "envelope"
	EventRejected      = "rejected"
	EventDeviceRemoved = "device_removed"
	EventListChanged   = "list_changed"
	EventRoomError     = "error"
	EventPeerKey       = "peer_key"
	EventClosed        = "closed"
)

// SignalEvent is one thing a room delivered. Envelope: Kind, From, Body (decrypted plaintext) and Env (the raw
// envelope). Rejected: From and Code (the protocol cause). DeviceRemoved: From. ListChanged: Head. RoomError: Code.
// PeerKey: Msg. Closed: Err.
type SignalEvent struct {
	Type string
	Kind string
	From string
	Body map[string]any
	Env  map[string]any
	Msg  map[string]any
	Code string
	Head int64
	Err  error
	// TS is a refused envelope's signed time, when it was read (EventRejected).
	TS int64
}

// SenderKeys resolves the identity key that must have signed an envelope from `from` in this room; env lets a
// pairing room read the keys N's first envelope carries. False refuses the envelope (not_listed).
type SenderKeys func(room, from string, env map[string]any) ([]byte, bool)

// SignalClient is one signalling room: envelopes sealed to the receiver's Noise key and signed by this
// device, text `ping` every 30 s, `fetch` after a wake. The room sees only headers and ciphertext.
type SignalClient struct {
	sock   Socket
	Room   string
	local  *Local
	clock  func() int64
	opener *linkenvelope.Opener
	events chan SignalEvent
	done   chan struct{}

	mu     sync.Mutex
	online map[string]bool
	err    error
}

// RoomOptions are the endpoint-wide parts of a room join.
type RoomOptions struct {
	// Replay is the endpoint's one replay window, shared by every socket it opens so a rejoin never forgets a
	// nonce. Nil gives the socket its own.
	Replay *linkenvelope.ReplayWindow
	// AccountID, when known, pins the query `account` to `account:<AccountID>`.
	AccountID string
}

// JoinRoom joins the room named by the query value (`account`, `share:<id>`, `pair:<hash>`; create for the pairing
// room's creator) and waits for `welcome`.
func JoinRoom(ctx context.Context, d Dialer, plane ControlPlane, query string, create bool, local *Local, keys SenderKeys, clock func() int64, pingEvery time.Duration) (*SignalClient, error) {
	return JoinRoomWith(ctx, d, plane, query, create, local, keys, clock, pingEvery, RoomOptions{})
}

// RoomMatches tells whether full, a room name from `welcome`, is the room the query value asks for: `account` is
// `account:<id>` (exactly `account:<accountID>` when known), every other query is the room name itself.
func RoomMatches(query, full, accountID string) bool {
	const prefix = "account:"
	if query != "account" {
		return full == query
	}
	if len(full) <= len(prefix) || full[:len(prefix)] != prefix {
		return false
	}
	return accountID == "" || full == prefix+accountID
}

// JoinRoomWith is JoinRoom with the endpoint's options. A welcome that names another device or another room closes
// the socket: the room this client serves, signs envelopes for and looks keys up in is the room
// it asked for, never one the server picks.
func JoinRoomWith(ctx context.Context, d Dialer, plane ControlPlane, query string, create bool, local *Local, keys SenderKeys, clock func() int64, pingEvery time.Duration, opts RoomOptions) (*SignalClient, error) {
	token, err := plane.DeviceToken(ctx)
	if err != nil {
		return nil, err
	}
	sock, err := d.Dial(ctx, plane.SignalURL(query, create), token)
	if err != nil {
		return nil, err
	}
	var welcome map[string]any
	var early []map[string]any
	for welcome == nil {
		_, b, err := sock.Read(ctx)
		if err != nil {
			sock.Close(CloseNormal, "no welcome")
			return nil, err
		}
		m, perr := linkcodec.ParseObject(b)
		if perr != nil {
			continue
		}
		switch m["type"] {
		case "welcome":
			welcome = m
		case "error":
			sock.Close(CloseNormal, "refused")
			code, _ := m["code"].(string)
			return nil, &ClosedError{Code: CloseNotMember, Reason: code, APICode: code}
		default:
			early = append(early, m)
		}
	}
	if welcome["you"] != local.ID() {
		sock.Close(CloseNormal, "not me")
		return nil, &ClosedError{Code: CloseNotMember, Reason: "welcome names another device"}
	}
	room, _ := welcome["room"].(string)
	if !RoomMatches(query, room, opts.AccountID) {
		sock.Close(CloseNormal, "not this room")
		return nil, &ClosedError{Code: CloseNotMember, Reason: "welcome names another room"}
	}
	replay := opts.Replay
	if replay == nil {
		replay = linkenvelope.NewReplayWindow()
	}
	s := &SignalClient{
		sock: sock, Room: room, local: local, clock: clock,
		events: make(chan SignalEvent, 256), done: make(chan struct{}), online: map[string]bool{},
	}
	for _, id := range ids(welcome["members"]) {
		s.online[id] = true
	}
	s.opener = &linkenvelope.Opener{
		Self:     local.ID(),
		NoiseKey: local.Noise,
		Replay:   replay,
	}
	go s.pump(early, keys)
	go s.pinger(pingEvery)
	return s, nil
}

// Events delivers everything the room sends, in order; it is closed after EventClosed.
func (s *SignalClient) Events() <-chan SignalEvent { return s.events }

// Done is closed when the room socket has ended.
func (s *SignalClient) Done() <-chan struct{} { return s.done }

// Online tells whether a member device is connected now (`welcome.members`, then `presence`).
func (s *SignalClient) Online(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.online[id]
}

// Send seals body to the receiver's Noise key and sends it; wake asks the room for a push when `to` is absent.
func (s *SignalClient) Send(ctx context.Context, to, kind string, body map[string]any, wake bool, receiverNoiseKey []byte) error {
	return s.SendExtra(ctx, to, kind, body, wake, receiverNoiseKey, nil)
}

// SendExtra is Send with extra signed header fields (the first pairing envelope).
func (s *SignalClient) SendExtra(ctx context.Context, to, kind string, body map[string]any, wake bool, receiverNoiseKey []byte, extra map[string]any) error {
	return s.sendAt(ctx, to, kind, body, wake, receiverNoiseKey, extra, s.clock())
}

// SendAt is Send dated ts instead of this device's clock (the clock answer is dated with the offer it answers).
func (s *SignalClient) SendAt(ctx context.Context, to, kind string, body map[string]any, receiverNoiseKey []byte, ts int64) error {
	return s.sendAt(ctx, to, kind, body, false, receiverNoiseKey, nil, ts)
}

func (s *SignalClient) sendAt(ctx context.Context, to, kind string, body map[string]any, wake bool, receiverNoiseKey []byte, extra map[string]any, ts int64) error {
	nonce, err := linkenvelope.NewNonce(rand.Reader)
	if err != nil {
		return err
	}
	h := linkenvelope.Header{Kind: kind, Room: s.Room, From: s.local.ID(), To: to, TS: ts, Nonce: nonce}
	env, err := linkenvelope.SealExtra(h, extra, linkcodec.JCS(body), receiverNoiseKey, s.local.Identity)
	if err != nil {
		return err
	}
	return s.text(ctx, map[string]any{"type": "send", "to": to, "env": env, "wake": wake})
}

// Fetch asks for every pending envelope after a wake.
func (s *SignalClient) Fetch(ctx context.Context, wakeID string) error {
	m := map[string]any{"type": "fetch"}
	if wakeID != "" {
		m["wakeId"] = wakeID
	}
	return s.text(ctx, m)
}

func (s *SignalClient) closeErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		return &ClosedError{Code: CloseAbnormal, Reason: "room closed"}
	}
	return s.err
}

// Presence asks which members are connected.
func (s *SignalClient) Presence(ctx context.Context) error {
	return s.text(ctx, map[string]any{"type": "presence"})
}

// Close leaves the room.
func (s *SignalClient) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.text(ctx, map[string]any{"type": "bye"})
	s.sock.Close(CloseNormal, "bye")
}

func (s *SignalClient) text(ctx context.Context, m map[string]any) error {
	b := linkcodec.JCS(m)
	if len(b) > MaxRoomFrame {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "room frame %d bytes", len(b))
	}
	return s.sock.Write(ctx, false, b)
}

func (s *SignalClient) pinger(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.sock.Write(ctx, false, []byte("ping"))
			cancel()
		}
	}
}

func (s *SignalClient) pump(early []map[string]any, keys SenderKeys) {
	defer close(s.events)
	defer close(s.done)
	for _, m := range early {
		s.onMessage(m, keys)
	}
	for {
		binary, b, err := s.sock.Read(context.Background())
		if err != nil {
			s.mu.Lock()
			s.err = err
			s.mu.Unlock()
			s.events <- SignalEvent{Type: EventClosed, Err: err}
			return
		}
		if binary || string(b) == "pong" {
			continue
		}
		m, err := linkcodec.ParseObject(b)
		if err != nil {
			continue
		}
		s.onMessage(m, keys)
	}
}

func (s *SignalClient) onMessage(m map[string]any, keys SenderKeys) {
	switch m["type"] {
	case "presence":
		online := map[string]bool{}
		for _, id := range ids(m["online"]) {
			online[id] = true
		}
		s.mu.Lock()
		s.online = online
		s.mu.Unlock()
	case "deliver":
		s.deliver(m, keys)
	case "device_removed":
		if id, ok := m["deviceId"].(string); ok {
			s.events <- SignalEvent{Type: EventDeviceRemoved, From: id}
		}
	case "list_changed":
		if head, err := linkcodec.Int(m, "head"); err == nil {
			s.events <- SignalEvent{Type: EventListChanged, Head: head}
		}
	case "peer_key":
		s.events <- SignalEvent{Type: EventPeerKey, Msg: m}
	case "error":
		code, _ := m["code"].(string)
		if code == "" {
			code = linkcodec.CodeMalformed
		}
		s.events <- SignalEvent{Type: EventRoomError, Code: code}
	}
}

func (s *SignalClient) deliver(m map[string]any, keys SenderKeys) {
	id, _ := m["id"].(string)
	from, _ := m["from"].(string)
	if id == "" || from == "" {
		return
	}
	ev := SignalEvent{Type: EventRejected, From: from}
	env, err := linkcodec.Obj(m, "env")
	switch {
	case err != nil:
		ev.Code = linkcodec.CodeOf(err)
	case env["from"] != from:
		ev.Code = linkcodec.CodeVerifyFailed
	case env["room"] != s.Room:
		// The signed room must be this room, as the app checks.
		ev.Code = linkcodec.CodeVerifyFailed
	default:
		opener := *s.opener
		opener.SenderKey = func(f string) ([]byte, bool) { return keys(s.Room, f, env) }
		h, plain, err := opener.Open(env, s.clock())
		if err != nil {
			ev.Code = linkcodec.CodeOf(err)
			ev.Kind, ev.TS = h.Kind, h.TS
			break
		}
		body, err := linkcodec.ParseObject(plain)
		if err != nil {
			ev.Code = linkcodec.CodeOf(err)
			break
		}
		ev = SignalEvent{Type: EventEnvelope, Kind: h.Kind, From: from, Body: body, Env: env}
	}
	// A refused envelope is never retried, so it is acknowledged like a good one.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = s.text(ctx, map[string]any{"type": "ack", "ids": []any{id}})
	cancel()
	s.events <- ev
}

func ids(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}
