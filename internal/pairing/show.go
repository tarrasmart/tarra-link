package pairing

import (
	"bytes"
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// Show holds what the device A that already has Link needs to pair a new device (A's side).
type Show struct {
	Dialer transport.Dialer
	Plane  transport.ControlPlane
	Local  *transport.Local
	Clock  func() int64
	// Secret is the one-time secret S (10 bytes) shown as the code.
	Secret []byte
	// Confirm shows the safety code and returns the user's answer.
	Confirm func(code string) bool
	// Add appends the `add` entry for the new device after both confirmed and returns the whole chain.
	Add func(ctx context.Context, name string, n linksession.Payload) (head int64, entries []map[string]any, err error)
}

// NewSecret makes a one-time secret S (80 bits).
func NewSecret() []byte {
	s := make([]byte, linkpair.SecretLen)
	if _, err := rand.Read(s); err != nil {
		panic(err)
	}
	return s
}

// Run opens the pairing room, waits for N and runs A's side; joined is told once the room is open.
func (s *Show) Run(ctx context.Context, joined func()) error {
	ctx, cancel := context.WithTimeout(ctx, RoomLife)
	defer cancel()
	roomHash := linkpair.RoomHash(s.Secret)

	// N's first noise envelope carries its identity key and binding in the header; A accepts them only
	// here, and the handshake and the secret proof decide whether N is trusted.
	var mu sync.Mutex
	var nID string
	var nIdentity []byte
	var nBinding linkid.Binding
	keys := func(_, from string, env map[string]any) ([]byte, bool) {
		mu.Lock()
		defer mu.Unlock()
		if nID != "" {
			return nIdentity, from == nID
		}
		ik, err := linkcodec.Bin(env, "identityKey", linkid.KeyLen)
		if err != nil {
			return nil, false
		}
		bd, err := linkcodec.Obj(env, "binding")
		if err != nil {
			return nil, false
		}
		b, err := linkid.ParseBinding(bd)
		if err != nil {
			return nil, false
		}
		id, err := linkcodec.DecodeID(from)
		if err != nil || b.Verify(ik, id) != nil || b.Expired(s.Clock()) {
			return nil, false
		}
		nID, nIdentity, nBinding = from, ik, b
		return ik, true
	}
	room, err := transport.JoinRoom(ctx, s.Dialer, s.Plane, linkpair.RoomName(s.Secret), true, s.Local, keys, s.Clock, transport.RoomPingMs*time.Millisecond)
	if err != nil {
		return roomError(err)
	}
	defer room.Close()
	if joined != nil {
		joined()
	}
	// Message 1 arrives before A knows N's Noise key, so the channel is wired once the first envelope passed.
	var first transport.SignalEvent
	for first.Type == "" {
		select {
		case ev, ok := <-room.Events():
			if !ok || ev.Type == transport.EventClosed {
				return roomError(ev.Err)
			}
			if ev.Type == transport.EventEnvelope && ev.Kind == transport.KindNoise {
				first = ev
			}
		case <-ctx.Done():
			return linkcodec.Fail(CodeExpired, "no device joined")
		}
	}
	mu.Lock()
	peer, peerIdentity, peerBinding := nID, nIdentity, nBinding
	mu.Unlock()
	c := newChannel(room, peer, peerBinding.NoiseKey)
	m1, err := linkcodec.Bin(first.Body, "msg", -1)
	if err != nil {
		return err
	}
	nDevice, _ := linkcodec.DecodeID(peer)
	hs, err := linksession.NewHandshake(false, linksession.PairingPrologue(roomHash, s.Local.DeviceID, nDevice), s.Local.Noise, nil)
	if err != nil {
		return err
	}
	if _, err := hs.Read(m1); err != nil {
		return err
	}
	nonceA := make([]byte, linkpair.NonceLen)
	if _, err := rand.Read(nonceA); err != nil {
		return err
	}
	payload := s.Local.Payload()
	payload.Pair = &linksession.Pair{Commit: linkpair.Commit(nonceA)}
	m2, err := hs.Write(payload.Bytes())
	if err != nil {
		return err
	}
	if err := c.sendRaw(ctx, m2); err != nil {
		return err
	}
	m3, err := c.recvRaw(ctx)
	if err != nil {
		return err
	}
	pl, err := hs.Read(m3)
	if err != nil {
		return err
	}
	nPayload, err := linksession.ParsePayload(pl)
	if err != nil {
		return err
	}
	if err := nPayload.VerifyKeys(hs.PeerStatic(), s.Clock()); err != nil {
		return err
	}
	if err := nPayload.CheckExpected(nDevice, peerIdentity); err != nil {
		return err
	}
	if !bytes.Equal(nPayload.Binding.NoiseKey, peerBinding.NoiseKey) {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "N's Noise key differs from its first envelope")
	}
	if nPayload.Pair == nil || nPayload.Pair.Nonce == nil {
		return linkcodec.Fail(linkpair.CodePairAbort, "N sent no nonce")
	}
	c.ch = linksession.NewChannel(hs, s.Clock())
	conf := &linksession.Confirmation{
		Side: linkpair.SideA, PSK: linkpair.PairPSK(s.Secret), Hash: hs.Hash(), NonceA: nonceA, NonceN: nPayload.Pair.Nonce,
	}
	proof, err := c.recvFrame(ctx)
	if err != nil {
		return err
	}
	if err := conf.Accept(proof); err != nil {
		return err
	}
	frame, err := conf.Frame()
	if err != nil {
		return err
	}
	if err := c.sendFrame(ctx, frame); err != nil {
		return err
	}
	// The user's answer and N's pair.match, in either order.
	answer := make(chan bool, 1)
	go func() { answer <- s.Confirm(conf.SafetyCode()) }()
	matched := make(chan map[string]any, 1)
	failed := make(chan error, 1)
	go func() {
		m, _, err := c.recvControl(ctx)
		if err != nil {
			failed <- err
			return
		}
		if m["op"] != OpMatch {
			failed <- linkcodec.Fail(linkcodec.CodeMalformed, "expected %s", OpMatch)
			return
		}
		matched <- m
	}()
	var match map[string]any
	for ok := false; !ok || match == nil; {
		select {
		case yes := <-answer:
			if !yes {
				_ = c.sendControl(ctx, abortFrame())
				return linkcodec.Fail(CodeMismatch, "the codes did not match")
			}
			ok = true
		case match = <-matched:
		case err := <-failed:
			return err
		case <-ctx.Done():
			return linkcodec.Fail(CodeExpired, "pairing timed out")
		}
	}
	name, _ := match["name"].(string)
	head, entries, err := s.Add(ctx, name, nPayload)
	if err != nil {
		_ = c.sendControl(ctx, addAbortFrame(err))
		return err
	}
	for _, part := range listParts(head, entries) {
		if err := c.sendControl(ctx, part); err != nil {
			return err
		}
	}
	return nil
}
