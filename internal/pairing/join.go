package pairing

import (
	"bytes"
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// Join holds what the new device N needs to pair by the typed code.
type Join struct {
	Dialer transport.Dialer
	Plane  transport.ControlPlane
	Local  *transport.Local
	Clock  func() int64
	// Code is the 16-character code shown on the other device.
	Code string
	// Name is this device's name for the `add` entry.
	Name string
	// Confirm shows the safety code and returns the user's answer (`y` / `n`).
	Confirm func(code string) bool
	// Answer, when set, replaces Confirm and may report that no answer could be read (an error with CodeNoAnswer,
	// Standard input at its end), which is kept apart from a typed "n".
	Answer func(code string) (bool, error)
	// Waiting is told once the other device answered, before the handshake.
	Waiting func()
}

// Result is a finished pairing: the verified chain that lists this device, received inside the Noise channel.
type Result struct {
	Peer    string
	Head    int64
	Entries []map[string]any
	State   *devicelist.State
}

// Run pairs this device with the device that shows the code (N's side).
func (j *Join) Run(ctx context.Context) (Result, error) {
	var res Result
	secret, err := linkpair.ParseTypedCode(j.Code)
	if err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(ctx, RoomLife)
	defer cancel()
	roomHash := linkpair.RoomHash(secret)

	var mu sync.Mutex
	var peerID string
	var peerIdentity []byte
	keys := func(_, from string, _ map[string]any) ([]byte, bool) {
		mu.Lock()
		defer mu.Unlock()
		return peerIdentity, peerID != "" && from == peerID
	}
	room, err := transport.JoinRoom(ctx, j.Dialer, j.Plane, linkpair.RoomName(secret), false, j.Local, keys, j.Clock, transport.RoomPingMs*time.Millisecond)
	if err != nil {
		return res, roomError(err)
	}
	defer room.Close()

	// Step 2: the room sends A's public keys (typed-code path); the handshake and the safety code confirm them.
	var peerKey map[string]any
	wait := time.NewTimer(peerKeyWait)
	defer wait.Stop()
	for peerKey == nil {
		select {
		case ev, ok := <-room.Events():
			if !ok || ev.Type == transport.EventClosed {
				return res, roomError(ev.Err)
			}
			switch ev.Type {
			case transport.EventPeerKey:
				peerKey = ev.Msg
			case transport.EventRoomError:
				return res, roomError(&transport.ClosedError{APICode: ev.Code})
			}
		case <-wait.C:
			return res, linkcodec.Fail(CodeExpired, "the other device is not in the room")
		case <-ctx.Done():
			return res, linkcodec.Fail(CodeExpired, "code expired")
		}
	}
	aID, err := linkcodec.ID(peerKey, "deviceId")
	if err != nil {
		return res, err
	}
	aIdentity, err := linkcodec.Bin(peerKey, "identityKey", linkid.KeyLen)
	if err != nil {
		return res, err
	}
	bd, err := linkcodec.Obj(peerKey, "binding")
	if err != nil {
		return res, err
	}
	aBinding, err := linkid.ParseBinding(bd)
	if err != nil {
		return res, err
	}
	if err := aBinding.Verify(aIdentity, aID); err != nil || aBinding.Expired(j.Clock()) {
		return res, linkcodec.Fail(linkcodec.CodeVerifyFailed, "the other device's keys do not verify")
	}
	mu.Lock()
	peerID, peerIdentity = linkcodec.EncodeID(aID), aIdentity
	mu.Unlock()
	res.Peer = peerID
	if j.Waiting != nil {
		j.Waiting()
	}

	// Step 3: XX, N is the initiator; messages travel in noise envelopes encrypted to A.
	c := newChannel(room, peerID, aBinding.NoiseKey)
	c.extra = map[string]any{"identityKey": linkcodec.B64(j.Local.Identity.Public()), "binding": j.Local.Binding.Doc()}
	hs, err := linksession.NewHandshake(true, linksession.PairingPrologue(roomHash, aID, j.Local.DeviceID), j.Local.Noise, nil)
	if err != nil {
		return res, err
	}
	m1, err := hs.Write(nil)
	if err != nil {
		return res, err
	}
	if err := c.sendRaw(ctx, m1); err != nil {
		return res, err
	}
	m2, err := c.recvRaw(ctx)
	if err != nil {
		return res, err
	}
	pl, err := hs.Read(m2)
	if err != nil {
		return res, err
	}
	aPayload, err := linksession.ParsePayload(pl)
	if err != nil {
		return res, err
	}
	// Step 4: A's static key is the Noise key the room gave, under A's binding.
	if err := aPayload.VerifyKeys(hs.PeerStatic(), j.Clock()); err != nil {
		return res, err
	}
	if err := aPayload.CheckExpected(aID, aIdentity); err != nil {
		return res, err
	}
	if !bytes.Equal(aPayload.Binding.NoiseKey, aBinding.NoiseKey) {
		return res, linkcodec.Fail(linkcodec.CodeVerifyFailed, "A's Noise key differs from the room's")
	}
	if _, _, err := linksession.Negotiate(linksession.Current, aPayload.Proto); err != nil {
		return res, err
	}
	if aPayload.Pair == nil || aPayload.Pair.Commit == nil {
		return res, linkcodec.Fail(linkpair.CodePairAbort, "A sent no commit")
	}
	nonceN := make([]byte, linkpair.NonceLen)
	if _, err := rand.Read(nonceN); err != nil {
		return res, err
	}
	payload := j.Local.Payload()
	payload.ListVersion = 0
	payload.Pair = &linksession.Pair{Nonce: nonceN}
	m3, err := hs.Write(payload.Bytes())
	if err != nil {
		return res, err
	}
	if err := c.sendRaw(ctx, m3); err != nil {
		return res, err
	}
	c.ch = linksession.NewChannel(hs, j.Clock())
	conf := &linksession.Confirmation{
		Side: linkpair.SideN, PSK: linkpair.PairPSK(secret), Hash: hs.Hash(), Commit: aPayload.Pair.Commit, NonceN: nonceN,
	}
	// N's proof is its first transport message; A answers its proof and the reveal of nA.
	frame, err := conf.Frame()
	if err != nil {
		return res, err
	}
	if err := c.sendFrame(ctx, frame); err != nil {
		return res, err
	}
	answer, err := c.recvFrame(ctx)
	if err != nil {
		return res, err
	}
	if err := conf.Accept(answer); err != nil {
		if linkcodec.CodeOf(err) == linkpair.CodeConfirmMismatch {
			return res, linkcodec.Fail(CodeExpired, "the code does not match the other device")
		}
		return res, err
	}

	// Steps 5 and 6: the safety code, confirmed by the user.
	same, err := j.answer(conf.SafetyCode())
	if err != nil {
		// No answer is not a mismatch: the phone reads `expired`, never "someone may be in between".
		_ = c.sendControl(ctx, map[string]any{"op": OpAbort, "reason": CodeExpired})
		return res, err
	}
	if !same {
		_ = c.sendControl(ctx, abortFrame())
		return res, linkcodec.Fail(CodeMismatch, "the codes did not match")
	}
	if err := c.sendControl(ctx, map[string]any{"op": OpMatch, "name": j.Name}); err != nil {
		return res, err
	}

	// Step 7: A adds this device and sends the whole chain inside the channel.
	head, entries, err := readList(ctx, c)
	if err != nil {
		return res, err
	}
	state, err := devicelist.Extend(nil, entries, head)
	if err != nil {
		return res, err
	}
	self, ok := state.Listed(j.Local.ID())
	if !ok || !bytes.Equal(self.IdentityKey, j.Local.Identity.Public()) || !bytes.Equal(self.Binding.NoiseKey, j.Local.Binding.NoiseKey) {
		return res, linkcodec.Fail(linkcodec.CodeVerifyFailed, "the device list does not list this computer")
	}
	if a, ok := state.Listed(peerID); !ok || !bytes.Equal(a.IdentityKey, aIdentity) {
		return res, linkcodec.Fail(linkcodec.CodeVerifyFailed, "the device list does not list the other device")
	}
	res.Head, res.Entries, res.State = head, entries, state
	return res, nil
}

func (j *Join) answer(code string) (bool, error) {
	if j.Answer != nil {
		return j.Answer(code)
	}
	return j.Confirm(code), nil
}
