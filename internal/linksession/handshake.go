// Package linksession runs the Noise handshakes of Link on flynn/noise:
// `Noise_XX_25519_ChaChaPoly_SHA256` with length-prefixed prologues, the handshake payload and its checks, version
// negotiation, the transport channel with its byte and time limits, and the new handshake that replaces rekeying.
// Every cryptographic operation is the library's.
package linksession

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/flynn/noise"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// Protocol is the Noise protocol of pairing, share joins and sessions.
const Protocol = "Noise_XX_25519_ChaChaPoly_SHA256"

// Sizes.
const (
	MaxMessage = 65535
	TagLen     = 16
	// MaxPlaintext is the largest transport plaintext: one mux frame.
	MaxPlaintext = MaxMessage - TagLen
	// MaxPayload is the largest handshake payload.
	MaxPayload = 4096
)

// CodeDecryptFailed ends a connection: a handshake or transport message that does not decrypt.
const CodeDecryptFailed = "decrypt_failed"

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

const (
	pairLabel    = "tarra-link/1/pair"
	sessionLabel = "tarra-link/1/session"
)

func field(p, b []byte) []byte {
	p = binary.BigEndian.AppendUint16(p, uint16(len(b)))
	return append(p, b...)
}

// PairingPrologue is, each field with a 2-byte big-endian length: "tarra-link/1/pair", the 16 raw bytes of the room
// hash, deviceId(A), deviceId(N) (73 bytes).
func PairingPrologue(roomHash, deviceA, deviceN []byte) []byte {
	p := field(nil, []byte(pairLabel))
	p = field(p, roomHash)
	p = field(p, deviceA)
	return field(p, deviceN)
}

// SessionPrologue is, each field length-prefixed: "tarra-link/1/session", the room name as UTF-8, then the two raw
// device IDs, the smaller first.
func SessionPrologue(room string, a, b []byte) []byte {
	lo, hi := a, b
	if bytes.Compare(a, b) > 0 {
		lo, hi = b, a
	}
	p := field(nil, []byte(sessionLabel))
	p = field(p, []byte(room))
	p = field(p, lo)
	return field(p, hi)
}

// Handshake is one side of an XX handshake.
type Handshake struct {
	state     *noise.HandshakeState
	initiator bool
	send      *noise.CipherState
	recv      *noise.CipherState
	hash      []byte
	peer      []byte
}

// NewHandshake starts one side. ephemeral is a fixed ephemeral private key for test vectors; nil draws a fresh one.
func NewHandshake(initiator bool, prologue []byte, static *linkid.NoiseKey, ephemeral []byte) (*Handshake, error) {
	var rng io.Reader = rand.Reader
	if ephemeral != nil {
		rng = bytes.NewReader(ephemeral)
	}
	state, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Random:        rng,
		Pattern:       noise.HandshakeXX,
		Initiator:     initiator,
		Prologue:      prologue,
		StaticKeypair: noise.DHKey{Private: static.Private(), Public: static.Public()},
	})
	if err != nil {
		return nil, err
	}
	return &Handshake{state: state, initiator: initiator}, nil
}

// Done tells whether the three messages have passed.
func (h *Handshake) Done() bool { return h.send != nil }

// Hash is the final handshake hash h.
func (h *Handshake) Hash() []byte { return h.hash }

// PeerStatic is the peer's static key, known from message 2 on the initiator and message 3 on the responder.
func (h *Handshake) PeerStatic() []byte {
	if h.peer != nil {
		return h.peer
	}
	return bytes.Clone(h.state.PeerStatic())
}

func (h *Handshake) finish(cs1, cs2 *noise.CipherState) {
	if cs1 == nil {
		return
	}
	h.send, h.recv = cs1, cs2
	if !h.initiator {
		h.send, h.recv = cs2, cs1
	}
	h.hash = bytes.Clone(h.state.ChannelBinding())
	h.peer = bytes.Clone(h.state.PeerStatic())
}

// Write writes the next handshake message carrying payload.
func (h *Handshake) Write(payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, linkcodec.Fail(linkcodec.CodeTooLarge, "handshake payload %d bytes", len(payload))
	}
	msg, cs1, cs2, err := h.state.WriteMessage(nil, payload)
	if err != nil {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "handshake out of turn")
	}
	h.finish(cs1, cs2)
	return msg, nil
}

// Read reads the next handshake message and returns its payload.
func (h *Handshake) Read(msg []byte) ([]byte, error) {
	if len(msg) > MaxMessage {
		return nil, linkcodec.Fail(linkcodec.CodeTooLarge, "handshake message %d bytes", len(msg))
	}
	payload, cs1, cs2, err := h.state.ReadMessage(nil, msg)
	if err != nil {
		return nil, linkcodec.Fail(CodeDecryptFailed, "handshake message does not decrypt")
	}
	if len(payload) > MaxPayload {
		return nil, linkcodec.Fail(linkcodec.CodeTooLarge, "handshake payload %d bytes", len(payload))
	}
	h.finish(cs1, cs2)
	return payload, nil
}
