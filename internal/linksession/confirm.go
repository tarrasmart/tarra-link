package linksession

import (
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
)

// Confirmation is the step after the XX handshake of a pairing or share join: each side proves
// it holds the one-time secret with an HMAC over the final handshake hash, and A reveals the nonce it
// committed to in message 2, so both sides can derive the safety code.
//
// Order: N (the joining side, the initiator) sends its proof as its first transport message right after message 3;
// A sends its proof and its revealed nonce as its first transport message after reading message 3. Each side closes
// the channel on a wrong proof (confirm_mismatch) or, on N, a reveal that does not match the commit (pair_abort).
type Confirmation struct {
	Side   linkpair.Side
	PSK    []byte
	Hash   []byte
	Commit []byte
	NonceA []byte
	NonceN []byte
}

func (c *Confirmation) peer() linkpair.Side {
	if c.Side == linkpair.SideA {
		return linkpair.SideN
	}
	return linkpair.SideA
}

// Frame is this side's pair.confirm message: N sends its proof, A its proof and nA.
func (c *Confirmation) Frame() ([]byte, error) {
	var reveal []byte
	if c.Side == linkpair.SideA {
		reveal = c.NonceA
	}
	return ConfirmFrame(linkpair.Confirm(c.PSK, c.Side, c.Hash), reveal)
}

// Accept checks the peer's pair.confirm message.
func (c *Confirmation) Accept(frame []byte) error {
	mac, reveal, err := ReadConfirm(frame)
	if err != nil {
		return err
	}
	if err := linkpair.CheckConfirm(c.PSK, c.peer(), c.Hash, mac); err != nil {
		return err
	}
	if c.Side == linkpair.SideN {
		if reveal == nil {
			return linkcodec.Fail(linkpair.CodePairAbort, "A did not reveal its nonce")
		}
		if err := linkpair.CheckReveal(c.Commit, reveal); err != nil {
			return err
		}
		c.NonceA = reveal
	}
	return nil
}

// SafetyCode is the 6-digit code both screens show, known once both nonces are.
func (c *Confirmation) SafetyCode() string { return linkpair.SafetyCode(c.Hash, c.NonceA, c.NonceN) }
