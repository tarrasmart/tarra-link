// Package linknoise holds the Noise setup of Link (pairing, sessions) on flynn/noise.
// It only configures the library; every cryptographic operation is flynn/noise's.
package linknoise

import (
	"bytes"
	"io"

	"github.com/flynn/noise"
)

const (
	// SessionProtocol is the Noise protocol name of every Link session.
	SessionProtocol = "Noise_XX_25519_ChaChaPoly_SHA256"
	// PairingProtocol is the Noise protocol name of pairing and share joins.
	PairingProtocol = "Noise_XXpsk3_25519_ChaChaPoly_SHA256"
	// MaxMessage is the largest Noise message, tag included.
	MaxMessage = 65535
	// DeviceIDLen is the raw device ID length.
	DeviceIDLen = 16

	sessionLabel = "tarra-link/1/session"
	pairingLabel = "tarra-link/1/pair"
)

// Suite is the cipher suite of both protocols.
var Suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// DeviceID is a raw 16-byte device ID.
type DeviceID [DeviceIDLen]byte

// SessionPrologue builds "tarra-link/1/session" || room || min(a, b) || max(a, b).
// Compact encoding: room is the ASCII room name, device IDs are raw bytes sorted bytewise.
func SessionPrologue(room string, a, b DeviceID) []byte {
	lo, hi := a, b
	if bytes.Compare(a[:], b[:]) > 0 {
		lo, hi = b, a
	}
	p := make([]byte, 0, len(sessionLabel)+len(room)+2*DeviceIDLen)
	p = append(p, sessionLabel...)
	p = append(p, room...)
	p = append(p, lo[:]...)
	return append(p, hi[:]...)
}

// PairingPrologue builds "tarra-link/1/pair" || roomHash || deviceId(A) || deviceId(N).
// Compact encoding: roomHash is the 32-character hex string of the room name, IDs are raw bytes.
func PairingPrologue(roomHash string, shower, joiner DeviceID) []byte {
	p := make([]byte, 0, len(pairingLabel)+len(roomHash)+2*DeviceIDLen)
	p = append(p, pairingLabel...)
	p = append(p, roomHash...)
	p = append(p, shower[:]...)
	return append(p, joiner[:]...)
}

// KeypairFromPrivate derives the X25519 key pair of a 32-byte private key through the library.
func KeypairFromPrivate(private []byte) (noise.DHKey, error) {
	return Suite.GenerateKeypair(bytes.NewReader(private))
}

// SessionConfig configures one side of a session handshake. A nil rng uses crypto/rand.
func SessionConfig(initiator bool, prologue []byte, static noise.DHKey, rng io.Reader) noise.Config {
	return noise.Config{
		CipherSuite:   Suite,
		Random:        rng,
		Pattern:       noise.HandshakeXX,
		Initiator:     initiator,
		Prologue:      prologue,
		StaticKeypair: static,
	}
}

// PairingConfig configures one side of a pairing handshake: XX with the pre-shared key after message 3 (psk3).
func PairingConfig(initiator bool, prologue []byte, static noise.DHKey, psk []byte, rng io.Reader) noise.Config {
	cfg := SessionConfig(initiator, prologue, static, rng)
	cfg.PresharedKey = psk
	cfg.PresharedKeyPlacement = 3
	return cfg
}
