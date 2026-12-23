package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// The lying-server tests of: a welcome naming another room, an envelope signed for
// another room, and an envelope replayed on the socket after a rejoin.

const shareRoom = "share:01jd8x6q0n3b5c7d9f1g3h5j7k"

func joinAs(srv *transporttest.Server, l *transport.Local, query, accountID string) (*transport.SignalClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	now := func() int64 { return time.Now().UnixMilli() }
	return transport.JoinRoomWith(ctx, srv, srv.Plane(l.ID()), query, false, l,
		func(string, string, map[string]any) ([]byte, bool) { return nil, false }, now, time.Second,
		transport.RoomOptions{AccountID: accountID})
}

func wantNotMember(t *testing.T, what string, err error) {
	t.Helper()
	var ce *transport.ClosedError
	if !errors.As(err, &ce) || ce.Code != transport.CloseNotMember {
		t.Fatalf("%s: want a not_member close, got %v", what, err)
	}
}

func TestWelcomeNamingAnotherRoomClosesTheSocket(t *testing.T) {
	now := func() int64 { return time.Now().UnixMilli() }
	srv := transporttest.NewServer()
	phone := local("phone", now)
	srv.AddDevice(phone.ID(), "acct", nil)

	srv.WelcomeRoom = func(string) string { return "account:acct" }
	_, err := joinAs(srv, phone, shareRoom, "")
	wantNotMember(t, "share join told the account room", err)
	if srv.InRoom(shareRoom, phone.ID()) {
		t.Fatal("the refused socket stayed open")
	}

	srv.WelcomeRoom = func(string) string { return shareRoom }
	_, err = joinAs(srv, phone, transport.AccountRoom, "")
	wantNotMember(t, "account join told a share room", err)

	srv.WelcomeRoom = func(string) string { return "account:" }
	_, err = joinAs(srv, phone, transport.AccountRoom, "")
	wantNotMember(t, "account join told no account", err)

	srv.WelcomeRoom = func(string) string { return "account:other" }
	_, err = joinAs(srv, phone, transport.AccountRoom, "acct")
	wantNotMember(t, "account join told another account", err)

	srv.WelcomeRoom = nil
	s, err := joinAs(srv, phone, transport.AccountRoom, "acct")
	if err != nil || s.Room != "account:acct" {
		t.Fatalf("honest welcome: %v %v", s, err)
	}
	s.Close()
}

func TestRoomMatches(t *testing.T) {
	cases := []struct {
		query, full, account string
		want                 bool
	}{
		{"account", "account:a1", "", true},
		{"account", "account:a1", "a1", true},
		{"account", "account:a2", "a1", false},
		{"account", "account:", "", false},
		{"account", shareRoom, "", false},
		{shareRoom, shareRoom, "a1", true},
		{shareRoom, "account:a1", "a1", false},
		{"pair:ab", "pair:ab", "", true},
		{"pair:ab", "pair:ac", "", false},
	}
	for _, c := range cases {
		if got := transport.RoomMatches(c.query, c.full, c.account); got != c.want {
			t.Errorf("RoomMatches(%q, %q, %q) = %v", c.query, c.full, c.account, got)
		}
	}
}

// keep records the raw JSON of every envelope the server forwards.
type keep struct {
	mu   sync.Mutex
	envs []json.RawMessage
}

func (k *keep) tamper(env map[string]any) {
	raw, _ := json.Marshal(env)
	k.mu.Lock()
	k.envs = append(k.envs, raw)
	k.mu.Unlock()
}

func (k *keep) last(t *testing.T) json.RawMessage {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		k.mu.Lock()
		n := len(k.envs)
		k.mu.Unlock()
		if n > 0 {
			k.mu.Lock()
			defer k.mu.Unlock()
			return k.envs[n-1]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no envelope forwarded")
	return nil
}

func deliver(id, from string, env json.RawMessage) []byte {
	return []byte(fmt.Sprintf(`{"type":"deliver","id":%q,"from":%q,"env":%s}`, id, from, env))
}

func refusedFrom(t *testing.T, ep *transport.Endpoint, want string) {
	t.Helper()
	select {
	case got := <-ep.Refused():
		if got != want {
			t.Fatalf("refused %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the envelope was taken")
	}
}

func noRefusal(t *testing.T, ep *transport.Endpoint) {
	t.Helper()
	select {
	case got := <-ep.Refused():
		t.Fatalf("refused %q", got)
	case <-time.After(300 * time.Millisecond):
	}
}

func sendBye(t *testing.T, s *transport.SignalClient, to *transport.Local) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Send(ctx, to.ID(), transport.KindBye, map[string]any{"session": "x"}, false, to.Noise.Public()); err != nil {
		t.Fatal(err)
	}
}

func TestEnvelopeSignedForAnotherRoomIsRefused(t *testing.T) {
	w := newWorld(t)
	k := &keep{}
	w.srv.Tamper = k.tamper
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The phone signs an envelope for a share room; the comp is not there, so the server holds it.
	s, err := w.epP.Room(ctx, shareRoom)
	if err != nil {
		t.Fatal(err)
	}
	sendBye(t, s, w.comp)
	env := k.last(t)
	// A lying server delivers it on the comp's account-room socket.
	w.srv.Post("account:acct", w.comp.ID(), deliver("moved", w.phone.ID(), env))
	refusedFrom(t, w.epC, w.phone.ID())
}

func TestEnvelopeReplayedAfterARejoinIsRefused(t *testing.T) {
	w := newWorld(t)
	k := &keep{}
	w.srv.Tamper = k.tamper
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := w.epP.Room(ctx, transport.AccountRoom)
	if err != nil {
		t.Fatal(err)
	}
	sendBye(t, s, w.comp)
	env := k.last(t)
	noRefusal(t, w.epC)

	// The server drops the comp's socket; Listen rejoins, and the server replays the envelope on the new socket.
	w.srv.DropRooms()
	deadline := time.Now().Add(5 * time.Second)
	for !w.srv.InRoom("account:acct", w.comp.ID()) {
		if time.Now().After(deadline) {
			t.Fatal("no rejoin")
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.srv.Post("account:acct", w.comp.ID(), deliver("again", w.phone.ID(), env))
	refusedFrom(t, w.epC, w.phone.ID())
}
