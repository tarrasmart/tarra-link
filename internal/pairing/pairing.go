// Package pairing runs Link pairing over a pairing room: the plain Noise XX
// handshake carried in `noise` envelopes, the proof of the one-time secret, commit-reveal, the 6-digit safety code
// and, after both users confirm, the signed device list sent inside the Noise channel. The connector is always the
// new device N on the typed-code path; Show is the device A side, which the tests and the
// cross-check run.
package pairing

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// Control ops of a pairing channel on stream 0. `pair.confirm` and `pair_abort` are protocol operations; `pair.match`
// and `pair.list` are this package's (proposed):
//   - `pair.match {"name"}`: N's user confirmed equal codes; `name` is N's device name for the `add` entry;
//   - `pair.list {"part","parts","data"}`: A sends `{"head","entries"}` (JCS) cut into parts of at most 4 KB, so
//     each `noise` envelope stays inside the 16 KB room frame.
const (
	OpAbort  = "pair_abort"
	OpMatch  = "pair.match"
	OpList   = "pair.list"
	listPart = 4096
)

// Failure codes (exit codes 5 to 7). CodeUsed, CodeDeviceLimit and CodePlanRequired come only from a
// `pair_abort` reason of the other device.
const (
	CodeExpired          = "expired"
	CodeDifferentAccount = "different_account"
	CodeMismatch         = "codes_mismatch"
	CodeUsed             = "used"
	CodeDeviceLimit      = "device_limit"
	CodePlanRequired     = "plan_required"
	// CodeAddFailed: the showing device's own add failed for a cause this side cannot act on.
	CodeAddFailed = "add_failed"
	// CodeNoAnswer: the user's answer to the safety code could not be read.
	CodeNoAnswer = "no_answer"
	// Room refusals: each reads its own line, never the socket's HTTP text.
	CodeBusy        = "busy"
	CodeSignIn      = "sign_in"
	CodeRemoved     = "device_removed"
	CodeDeleted     = "account_deleted"
	CodeUnreachable = "unreachable"
	CodeRefused     = "refused"
)

// abortError is the error of a peer's `pair_abort` by its `reason` (`mismatch`, `expired`, `used`,
// `different_account`, `device_limit`, `plan_required`, `add_failed`). An absent reason means `mismatch` (protocol rule), and so
// does one this build does not know, as `PairingFailure.ofWire` reads it on the phone.
func abortError(reason any) error {
	switch reason {
	case "expired":
		return linkcodec.Fail(CodeExpired, "the other device stopped pairing: the code expired")
	case "used":
		return linkcodec.Fail(CodeUsed, "the other device stopped pairing: the code was already used")
	case "different_account":
		return linkcodec.Fail(CodeDifferentAccount, "the other device stopped pairing: another account")
	case "device_limit":
		return linkcodec.Fail(CodeDeviceLimit, "the other device stopped pairing: the device limit")
	case "plan_required":
		return linkcodec.Fail(CodePlanRequired, "the other device stopped pairing: Link needs Pro")
	case "add_failed":
		return linkcodec.Fail(CodeAddFailed, "the other device could not add this one")
	}
	return linkcodec.Fail(CodeMismatch, "the other device stopped pairing")
}

// Limits: the room and the secret live 5 minutes.
const (
	RoomLife    = 5 * time.Minute
	peerKeyWait = 30 * time.Second
)

// roomError maps a refused or broken pairing-room socket to the user's message (errors):
// every API code of the room has its own failure code; a socket that broke without an answer is
// unreachable; nothing reaches the user as "socket refused: HTTP ...".
func roomError(err error) error {
	var ce *transport.ClosedError
	if !errors.As(err, &ce) {
		return err
	}
	switch {
	case ce.APICode == CodeDifferentAccount:
		return linkcodec.Fail(CodeDifferentAccount, "this code belongs to another account")
	case ce.APICode == CodePlanRequired:
		return linkcodec.Fail(CodePlanRequired, "the account has no Pro")
	case ce.APICode == "not_member" || ce.Code == transport.CloseNotMember:
		return linkcodec.Fail(CodeUsed, "the room already holds two devices")
	case ce.APICode == "account_deleted":
		return linkcodec.Fail(CodeDeleted, "the account was deleted")
	case ce.HTTPStatus == 404 || ce.HTTPStatus == 410 || ce.APICode == "expired" || ce.Code == transport.CloseRoomExpired:
		return linkcodec.Fail(CodeExpired, "code expired or used")
	case ce.APICode == "capacity" || ce.APICode == "rate_limited" || ce.HTTPStatus == 429:
		return linkcodec.Fail(CodeBusy, "the pairing room is busy (%s)", ce.APICode)
	case ce.APICode == "unauthenticated" || ce.APICode == "reauth_required" || ce.HTTPStatus == 401:
		return linkcodec.Fail(CodeSignIn, "the device token was refused")
	case ce.APICode == "device_removed":
		return linkcodec.Fail(CodeRemoved, "this computer was removed")
	case ce.HTTPStatus >= 500 || (ce.HTTPStatus == 0 && ce.Code == transport.CloseAbnormal):
		return linkcodec.Fail(CodeUnreachable, "the pairing room could not be reached: %s", ce.Error())
	case ce.HTTPStatus != 0:
		return linkcodec.Fail(CodeRefused, "the pairing room refused this computer (%d %s)", ce.HTTPStatus, ce.APICode)
	}
	return err
}

// channel carries Noise transport messages as `noise` envelopes in the pairing room.
type channel struct {
	room   *transport.SignalClient
	peer   string
	noise  []byte // the peer's Noise key, for HPKE
	extra  map[string]any
	inbox  chan []byte
	errs   chan error
	ch     *linksession.Channel
	sendMu sync.Mutex
}

func newChannel(room *transport.SignalClient, peer string, peerNoise []byte) *channel {
	c := &channel{room: room, peer: peer, noise: peerNoise, inbox: make(chan []byte, 64), errs: make(chan error, 1)}
	go c.pump()
	return c
}

func (c *channel) pump() {
	for ev := range c.room.Events() {
		switch ev.Type {
		case transport.EventEnvelope:
			if ev.Kind != transport.KindNoise || ev.From != c.peer {
				continue
			}
			msg, err := linkcodec.Bin(ev.Body, "msg", -1)
			if err != nil {
				c.fail(err)
				return
			}
			c.inbox <- msg
		case transport.EventRejected:
			if ev.From == c.peer {
				c.fail(linkcodec.Fail(ev.Code, "pairing envelope refused"))
				return
			}
		case transport.EventRoomError:
			c.fail(roomError(&transport.ClosedError{APICode: ev.Code}))
			return
		case transport.EventClosed:
			c.fail(roomError(ev.Err))
			return
		}
	}
}

func (c *channel) fail(err error) {
	select {
	case c.errs <- err:
	default:
	}
}

func (c *channel) sendRaw(ctx context.Context, msg []byte) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	extra := c.extra
	c.extra = nil
	return c.room.SendExtra(ctx, c.peer, transport.KindNoise, map[string]any{"msg": linkcodec.B64(msg)}, false, c.noise, extra)
}

func (c *channel) recvRaw(ctx context.Context) ([]byte, error) {
	select {
	case m := <-c.inbox:
		return m, nil
	case err := <-c.errs:
		return nil, err
	case <-ctx.Done():
		return nil, linkcodec.Fail(CodeExpired, "the other device did not answer")
	}
}

func (c *channel) sendControl(ctx context.Context, m map[string]any) error {
	frame, err := linksession.ControlFrame(m)
	if err != nil {
		return err
	}
	return c.sendFrame(ctx, frame)
}

func (c *channel) sendFrame(ctx context.Context, frame []byte) error {
	sealed, err := c.ch.Seal(frame)
	if err != nil {
		return err
	}
	return c.sendRaw(ctx, sealed)
}

func (c *channel) recvFrame(ctx context.Context) ([]byte, error) {
	msg, err := c.recvRaw(ctx)
	if err != nil {
		return nil, err
	}
	return c.ch.Open(msg)
}

// recvControl reads the next control message; pair_abort from the peer ends pairing.
func (c *channel) recvControl(ctx context.Context) (map[string]any, []byte, error) {
	frame, err := c.recvFrame(ctx)
	if err != nil {
		return nil, nil, err
	}
	m, err := linksession.ParseControl(frame)
	if err != nil {
		return nil, nil, err
	}
	if m["op"] == OpAbort {
		return nil, nil, abortError(m["reason"])
	}
	return m, frame, nil
}

func abortFrame() map[string]any { return map[string]any{"op": OpAbort} }

// addAbortFrame is A's `pair_abort` after a failed `add`, with the control plane's refusal as its reason:
// `device_limit`, `plan_required`, `different_account` (`not_member` is another account's device) keep their own;
// every other failure is this side's own, `add_failed`, never the absent reason that reads as "someone may
// be in between".
func addAbortFrame(err error) map[string]any {
	reason := CodeAddFailed
	switch code := linkcodec.CodeOf(err); code {
	case CodeDeviceLimit, CodePlanRequired, CodeDifferentAccount:
		reason = code
	case "not_member":
		reason = CodeDifferentAccount
	}
	return map[string]any{"op": OpAbort, "reason": reason}
}

// listParts cuts the chain into pair.list messages.
func listParts(head int64, entries []map[string]any) []map[string]any {
	arr := make([]any, len(entries))
	for i, e := range entries {
		arr[i] = e
	}
	data := linkcodec.JCS(map[string]any{"head": head, "entries": arr})
	n := (len(data) + listPart - 1) / listPart
	var out []map[string]any
	for i := range n {
		end := min((i+1)*listPart, len(data))
		out = append(out, map[string]any{"op": OpList, "part": int64(i), "parts": int64(n), "data": linkcodec.B64(data[i*listPart : end])})
	}
	return out
}

// readList reassembles pair.list parts into the chain.
func readList(ctx context.Context, c *channel) (int64, []map[string]any, error) {
	var data []byte
	for part, parts := int64(0), int64(1); part < parts; part++ {
		m, _, err := c.recvControl(ctx)
		if err != nil {
			return 0, nil, err
		}
		if m["op"] != OpList {
			return 0, nil, linkcodec.Fail(linkcodec.CodeMalformed, "expected %s", OpList)
		}
		got, err := linkcodec.Int(m, "part")
		if err != nil || got != part {
			return 0, nil, linkcodec.Fail(linkcodec.CodeMalformed, "list part out of order")
		}
		if parts, err = linkcodec.Int(m, "parts"); err != nil || parts < 1 || parts > 1024 {
			return 0, nil, linkcodec.Fail(linkcodec.CodeMalformed, "list parts")
		}
		chunk, err := linkcodec.Bin(m, "data", -1)
		if err != nil || len(chunk) > listPart {
			return 0, nil, linkcodec.Fail(linkcodec.CodeMalformed, "list data")
		}
		data = append(data, chunk...)
	}
	doc, err := linkcodec.ParseObject(data)
	if err != nil {
		return 0, nil, err
	}
	head, err := linkcodec.Int(doc, "head")
	if err != nil {
		return 0, nil, err
	}
	arr, err := linkcodec.Arr(doc, "entries")
	if err != nil {
		return 0, nil, err
	}
	var entries []map[string]any
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return 0, nil, linkcodec.Fail(linkcodec.CodeMalformed, "entry")
		}
		entries = append(entries, m)
	}
	return head, entries, nil
}
