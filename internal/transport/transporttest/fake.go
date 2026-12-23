// Package transporttest is an in-memory control plane for tests: signalling rooms with the server rules the client
// relies on (welcome, presence, deliver, pending envelopes with wakes, peer_key in pairing rooms, the room
// fixing the sender) and relay sessions that pair two sockets, drop frames sent before both joined and forward binary
// frames unchanged. It mirrors the Kotlin FakeServer.
package transporttest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

type frame struct {
	binary bool
	data   []byte
	closed *transport.ClosedError
}

// Socket is one in-memory WebSocket.
type Socket struct {
	in      chan frame
	onWrite func(binary bool, data []byte)
	onClose func()
	once    sync.Once
	done    chan struct{}
}

func newSocket() *Socket { return &Socket{in: make(chan frame, 8192), done: make(chan struct{})} }

// Read implements transport.Socket.
func (s *Socket) Read(ctx context.Context) (bool, []byte, error) {
	select {
	case f := <-s.in:
		if f.closed != nil {
			s.once.Do(func() { close(s.done) })
			return false, nil, f.closed
		}
		return f.binary, f.data, nil
	case <-s.done:
		return false, nil, &transport.ClosedError{Code: transport.CloseNormal, Reason: "closed"}
	case <-ctx.Done():
		return false, nil, ctx.Err()
	}
}

// Write implements transport.Socket.
func (s *Socket) Write(_ context.Context, binary bool, data []byte) error {
	select {
	case <-s.done:
		return &transport.ClosedError{Code: transport.CloseAbnormal, Reason: "closed"}
	default:
	}
	s.onWrite(binary, append([]byte(nil), data...))
	return nil
}

// Close implements transport.Socket.
func (s *Socket) Close(int, string) {
	first := false
	s.once.Do(func() { close(s.done); first = true })
	if first && s.onClose != nil {
		s.onClose()
	}
}

func (s *Socket) push(f frame) {
	select {
	case s.in <- f:
	default:
	}
}

// kill closes the socket from the server side with a close code.
func (s *Socket) kill(code int, reason string) {
	s.push(frame{closed: &transport.ClosedError{Code: code, Reason: reason}})
}

type member struct {
	device string
	sock   *Socket
}

type pending struct {
	id, to, from string
	env          json.RawMessage
}

type room struct {
	name    string
	members map[string]*member
	pending []pending
	creator string
	used    bool
}

type relay struct {
	creator, peer string
	socks         map[string]*Socket
}

// Server is the in-memory control plane.
type Server struct {
	mu      sync.Mutex
	account map[string]string // device -> account
	keys    map[string]map[string]any
	rooms   map[string]*room
	relays  map[string]*relay
	next    int
	// Tamper, when set, may change each envelope the room forwards.
	Tamper func(env map[string]any)
	// WelcomeRoom, when set, is the room name a lying server's `welcome` claims for a socket that joined name.
	WelcomeRoom func(name string) string
	// Wakes records the devices a `send` with wake asked a push for.
	Wakes []string
	// Relayed records every binary frame the relays forwarded.
	Relayed [][]byte
	// RoomFrames records every text frame clients sent to rooms.
	RoomFrames []string
	// RelayRefusal, when set, refuses tickets with that code.
	RelayRefusal string
	// Down refuses every new socket (a control-plane outage).
	Down bool
	// Refuse, when set, may refuse a device's room join with an HTTP refusal (for example 403 plan_required).
	Refuse func(device, room string) error
}

// NewServer makes an empty server.
func NewServer() *Server {
	return &Server{
		account: map[string]string{}, keys: map[string]map[string]any{},
		rooms: map[string]*room{}, relays: map[string]*relay{},
	}
}

// AddDevice registers a device of an account; keys is its `peer_key` body (identityKey, binding).
func (s *Server) AddDevice(device, account string, keys map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.account[device] = account
	s.keys[device] = keys
}

// Plane is the control plane as one device sees it.
func (s *Server) Plane(device string) *Plane { return &Plane{s: s, device: device} }

// Dial implements transport.Dialer; the token is the device ID.
func (s *Server) Dial(_ context.Context, raw, token string) (transport.Socket, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Down {
		return nil, &transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 503, APICode: "unavailable"}
	}
	switch u.Host {
	case "signal":
		return s.joinRoom(token, u.Query().Get("room"), u.Query().Get("create") == "1")
	case "relay":
		return s.joinRelay(token, strings.TrimPrefix(u.Path, "/"))
	}
	return nil, fmt.Errorf("unknown url %s", raw)
}

func refused(status int, code string) error {
	return &transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: status, APICode: code}
}

func (s *Server) joinRoom(device, query string, create bool) (transport.Socket, error) {
	acct, ok := s.account[device]
	if !ok {
		return nil, refused(401, "unauthenticated")
	}
	name := query
	if query == "account" {
		name = "account:" + acct
	}
	if s.Refuse != nil {
		if err := s.Refuse(device, name); err != nil {
			return nil, err
		}
	}
	r := s.rooms[name]
	if strings.HasPrefix(name, "pair:") {
		switch {
		case r == nil && !create:
			return nil, refused(404, "not_found")
		case r == nil:
			r = &room{name: name, members: map[string]*member{}, creator: device}
			s.rooms[name] = r
		case s.account[r.creator] != acct:
			return nil, refused(403, "different_account")
		case r.used:
			return nil, refused(404, "not_found")
		}
	} else if r == nil {
		r = &room{name: name, members: map[string]*member{}}
		s.rooms[name] = r
	}
	if old, ok := r.members[device]; ok {
		old.sock.kill(transport.CloseNormal, "replaced")
	}
	sock := newSocket()
	m := &member{device: device, sock: sock}
	sock.onWrite = func(binary bool, data []byte) { s.onRoomFrame(r, m, binary, data) }
	sock.onClose = func() { s.leave(r, m) }
	others := []any{}
	for id := range r.members {
		others = append(others, id)
	}
	r.members[device] = m
	count := 0
	for _, p := range r.pending {
		if p.to == device {
			count++
		}
	}
	claimed := name
	if s.WelcomeRoom != nil {
		claimed = s.WelcomeRoom(name)
	}
	push(sock, map[string]any{"type": "welcome", "room": claimed, "you": device, "members": others, "pending": count})
	s.presence(r)
	if strings.HasPrefix(name, "pair:") && device != r.creator {
		if len(r.members) == 2 {
			r.used = true
		}
		if k := s.keys[r.creator]; k != nil {
			msg := map[string]any{"type": "peer_key", "deviceId": r.creator}
			for kk, v := range k {
				msg[kk] = v
			}
			push(sock, msg)
		}
	}
	return sock, nil
}

func push(sock *Socket, m map[string]any) {
	sock.push(frame{data: linkcodec.JCS(m)})
}

func (s *Server) presence(r *room) {
	online := []any{}
	for id := range r.members {
		online = append(online, id)
	}
	for _, m := range r.members {
		push(m.sock, map[string]any{"type": "presence", "online": online})
	}
}

func (s *Server) leave(r *room, m *member) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.members[m.device] == m {
		delete(r.members, m.device)
		s.presence(r)
	}
}

func (s *Server) onRoomFrame(r *room, m *member, binary bool, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if binary {
		m.sock.kill(transport.CloseAbnormal, "text_only")
		return
	}
	s.RoomFrames = append(s.RoomFrames, string(data))
	if string(data) == "ping" {
		m.sock.push(frame{data: []byte("pong")})
		return
	}
	var msg map[string]any
	if json.Unmarshal(data, &msg) != nil {
		return
	}
	switch msg["type"] {
	case "send":
		s.forward(r, m, msg)
	case "fetch":
		for _, p := range r.pending {
			if p.to == m.device {
				m.sock.push(frame{data: deliverText(p.id, p.from, p.env)})
			}
		}
	case "ack":
		ids, _ := msg["ids"].([]any)
		keep := r.pending[:0]
		for _, p := range r.pending {
			acked := false
			for _, id := range ids {
				if id == p.id && p.to == m.device {
					acked = true
				}
			}
			if !acked {
				keep = append(keep, p)
			}
		}
		r.pending = keep
	case "presence":
		online := []any{}
		for id := range r.members {
			online = append(online, id)
		}
		push(m.sock, map[string]any{"type": "presence", "online": online})
	}
}

func deliverText(id, from string, env json.RawMessage) []byte {
	return []byte(fmt.Sprintf(`{"type":"deliver","id":%q,"from":%q,"env":%s}`, id, from, env))
}

func (s *Server) forward(r *room, m *member, msg map[string]any) {
	to, _ := msg["to"].(string)
	env, _ := msg["env"].(map[string]any)
	if env == nil || env["from"] != m.device || env["room"] != r.name || env["to"] != to {
		push(m.sock, map[string]any{"type": "error", "code": "bad_request"})
		return
	}
	if s.Tamper != nil {
		s.Tamper(env)
	}
	raw, _ := json.Marshal(env)
	s.next++
	id := fmt.Sprintf("m%d", s.next)
	if t, ok := r.members[to]; ok {
		t.sock.push(frame{data: deliverText(id, m.device, raw)})
		return
	}
	if strings.HasPrefix(r.name, "pair:") {
		push(m.sock, map[string]any{"type": "error", "code": "not_found"})
		return
	}
	r.pending = append(r.pending, pending{id: id, to: to, from: m.device, env: raw})
	if msg["wake"] == true {
		s.Wakes = append(s.Wakes, to)
	}
}

// RemoveDevice closes the device's sockets with device_removed in every room.
func (s *Server) RemoveDevice(device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rooms {
		if m, ok := r.members[device]; ok {
			m.sock.kill(transport.CloseNotMember, "device_removed")
			delete(r.members, device)
			for _, o := range r.members {
				push(o.sock, map[string]any{"type": "device_removed", "deviceId": device})
			}
		}
	}
	delete(s.account, device)
}

// Refused is the HTTP refusal of a socket upgrade, as the Worker answers it (status and API code).
func Refused(status int, code string) error { return refused(status, code) }

// Kill closes device's sockets in every room with code and reason (the server ending them, e.g. 4410 account_deleted).
func (s *Server) Kill(device string, code int, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rooms {
		if m, ok := r.members[device]; ok {
			m.sock.kill(code, reason)
			delete(r.members, device)
		}
	}
}

// Post sends a text frame from the server to device's socket in room (a lying server's own frames).
func (s *Server) Post(room, device string, text []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rooms[room]; r != nil {
		if m, ok := r.members[device]; ok {
			m.sock.push(frame{data: append([]byte(nil), text...)})
		}
	}
}

// InRoom tells whether device has a socket in room now.
func (s *Server) InRoom(room, device string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.rooms[room]; r != nil {
		_, ok := r.members[device]
		return ok
	}
	return false
}

// DropRooms closes every room socket (an outage starts).
func (s *Server) DropRooms() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rooms {
		for id, m := range r.members {
			m.sock.kill(transport.CloseGoingAway, "going away")
			delete(r.members, id)
		}
	}
}

func (s *Server) joinRelay(device, ticket string) (transport.Socket, error) {
	rl := s.relays[ticket]
	if rl == nil {
		return nil, refused(404, "not_found")
	}
	if device != rl.creator && device != rl.peer {
		return nil, refused(403, "not_member")
	}
	sock := newSocket()
	sock.onWrite = func(binary bool, data []byte) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !binary {
			if string(data) != "ping" {
				sock.kill(transport.CloseAbnormal, "binary_only")
			}
			return
		}
		other := rl.creator
		if device == rl.creator {
			other = rl.peer
		}
		o, ok := rl.socks[other]
		if !ok || rl.socks[device] != sock {
			return // dropped: both sides have not joined
		}
		s.Relayed = append(s.Relayed, data)
		o.push(frame{binary: true, data: data})
	}
	sock.onClose = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for id, o := range rl.socks {
			if o != sock {
				o.kill(transport.CloseNormal, "peer left")
			}
			delete(rl.socks, id)
		}
	}
	rl.socks[device] = sock
	return sock, nil
}

// RelayCount is how many binary frames the relays forwarded.
func (s *Server) RelayCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Relayed)
}

// Plane implements transport.ControlPlane for one device.
type Plane struct {
	s      *Server
	device string
	// TURN, when set, is what `POST /v1/turn` answers.
	TURN []transport.ICEServer
}

// SignalURL implements transport.ControlPlane.
func (p *Plane) SignalURL(room string, create bool) string {
	q := url.Values{"room": {room}}
	if create {
		q.Set("create", "1")
	}
	return "fake://signal/?" + q.Encode()
}

// RelayURL implements transport.ControlPlane.
func (p *Plane) RelayURL(ticket string) string { return "fake://relay/" + ticket }

// DeviceToken implements transport.ControlPlane.
func (p *Plane) DeviceToken(context.Context) (string, error) { return p.device, nil }

// TURNServers implements transport.ControlPlane.
func (p *Plane) TURNServers(context.Context) ([]transport.ICEServer, error) { return p.TURN, nil }

// RelayTicket implements transport.ControlPlane.
func (p *Plane) RelayTicket(_ context.Context, peer, _ string) (transport.RelayTicket, error) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if p.s.RelayRefusal != "" {
		return transport.RelayTicket{}, &transport.RelayRefused{Code: p.s.RelayRefusal}
	}
	p.s.next++
	id := fmt.Sprintf("t%d", p.s.next)
	p.s.relays[id] = &relay{creator: p.device, peer: peer, socks: map[string]*Socket{}}
	return transport.RelayTicket{Ticket: id, URL: p.RelayURL(id), SecondsLeft: 3600, BytesLeft: 1 << 30}, nil
}
