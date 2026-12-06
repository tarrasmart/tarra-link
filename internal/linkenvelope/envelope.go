// Package linkenvelope seals and opens the signed, encrypted signalling envelope:
// HPKE (RFC 9180) base mode DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 to the receiver's Noise
// static key, then an Ed25519 signature by the sender's identity key. Every primitive is the Go standard library's.
package linkenvelope

import (
	"crypto/ecdh"
	"crypto/hpke"
	"io"
	"slices"
	"sync"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// Failure codes of opening an envelope, in the order the receiver checks them.
const (
	CodeNotForMe     = "not_for_me"
	CodeStale        = "stale"
	CodeReplay       = "replay"
	CodeDecryptError = "decrypt_failed"
)

// Limits.
const (
	ClockSkewMs    = 2 * 60 * 1000
	ReplayWindowMs = 10 * 60 * 1000
	NonceLen       = 16
	encLen         = 32
	version        = 1
)

// Kinds are the envelope kinds.
var Kinds = []string{"offer", "answer", "candidates", "relay", "bye", "noise", "attention", "share_hello"}

// Header is the clear part of an envelope; HPKE binds it to the ciphertext.
type Header struct {
	Kind  string
	Room  string
	From  string
	To    string
	TS    int64
	Nonce []byte
}

func (h Header) doc() map[string]any {
	return map[string]any{
		"v":     int64(version),
		"kind":  h.Kind,
		"room":  h.Room,
		"from":  h.From,
		"to":    h.To,
		"ts":    h.TS,
		"nonce": linkcodec.B64(h.Nonce),
	}
}

// Info is the HPKE info: "tarra-link/envelope/v1" || 0x00 || JCS(header). Tink's public HPKE API takes no
// associated data, so the header is bound through info on both sides.
func (h Header) Info() []byte {
	return append([]byte(linkid.ContextEnvelope+"\x00"), linkcodec.JCS(h.doc())...)
}

func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.ChaCha20Poly1305() }

// Seal encrypts plaintext to the receiver's Noise key and signs the envelope with the sender's identity key.
func Seal(h Header, plaintext, receiverNoiseKey []byte, sender *linkid.Identity) (map[string]any, error) {
	return SealExtra(h, nil, plaintext, receiverNoiseKey, sender)
}

// SealExtra is Seal with extra header fields that the signature covers and HPKE does not bind: N's first pairing
// envelope carries its `identityKey` and `binding` so A can check its signature.
func SealExtra(h Header, extra map[string]any, plaintext, receiverNoiseKey []byte, sender *linkid.Identity) (map[string]any, error) {
	if !slices.Contains(Kinds, h.Kind) || len(h.Nonce) != NonceLen {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "envelope header")
	}
	pub, err := ecdh.X25519().NewPublicKey(receiverNoiseKey)
	if err != nil {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "receiver key")
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, err
	}
	kdf, aead := suite()
	out, err := hpke.Seal(pk, kdf, aead, h.Info(), plaintext)
	if err != nil {
		return nil, err
	}
	env := h.doc()
	for k, v := range extra {
		if _, clash := env[k]; clash || k == "enc" || k == "ct" || k == "sig" {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "extra header field %q", k)
		}
		env[k] = v
	}
	env["enc"] = linkcodec.B64(out[:encLen])
	env["ct"] = linkcodec.B64(out[encLen:])
	return linkid.SignDoc(sender, linkid.ContextEnvelope, env), nil
}

// ReplayWindow remembers nonces for 10 minutes. Safe for concurrent use.
type ReplayWindow struct {
	mu   sync.Mutex
	seen map[string]int64
}

// NewReplayWindow makes an empty window.
func NewReplayWindow() *ReplayWindow { return &ReplayWindow{seen: map[string]int64{}} }

func (w *ReplayWindow) check(from string, nonce []byte, nowMs int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, at := range w.seen {
		if nowMs-at > ReplayWindowMs {
			delete(w.seen, k)
		}
	}
	key := from + "/" + string(nonce)
	if _, ok := w.seen[key]; ok {
		return linkcodec.Fail(CodeReplay, "nonce seen before")
	}
	w.seen[key] = nowMs
	return nil
}

// Opener holds what a receiver needs.
type Opener struct {
	Self     string
	NoiseKey *linkid.NoiseKey
	// SenderKey resolves an identity key for a sender: listed in the verified device list, a live share grant, or
	// the pairing peer. False refuses the envelope (not_listed).
	SenderKey func(from string) ([]byte, bool)
	Replay    *ReplayWindow
}

// Open checks an envelope in the order of (recipient, sender, signature, time, nonce) and then
// decrypts it.
func (o *Opener) Open(env map[string]any, nowMs int64) (Header, []byte, error) {
	var h Header
	v, err := linkcodec.Int(env, "v")
	if err != nil {
		return h, nil, err
	}
	if v != version {
		return h, nil, linkcodec.Fail(linkcodec.CodeVersionUnsupported, "envelope v%d", v)
	}
	if h.Kind, err = linkcodec.Str(env, "kind"); err != nil {
		return h, nil, err
	}
	if !slices.Contains(Kinds, h.Kind) {
		return h, nil, linkcodec.Fail(linkcodec.CodeMalformed, "kind %q", h.Kind)
	}
	if h.Room, err = linkcodec.Str(env, "room"); err != nil {
		return h, nil, err
	}
	if h.From, err = linkcodec.Str(env, "from"); err != nil {
		return h, nil, err
	}
	if h.To, err = linkcodec.Str(env, "to"); err != nil {
		return h, nil, err
	}
	if h.TS, err = linkcodec.Int(env, "ts"); err != nil {
		return h, nil, err
	}
	if h.Nonce, err = linkcodec.Bin(env, "nonce", NonceLen); err != nil {
		return h, nil, err
	}
	enc, err := linkcodec.Bin(env, "enc", encLen)
	if err != nil {
		return h, nil, err
	}
	ct, err := linkcodec.Bin(env, "ct", -1)
	if err != nil {
		return h, nil, err
	}
	if h.To != o.Self {
		return h, nil, linkcodec.Fail(CodeNotForMe, "envelope for another device")
	}
	key, ok := o.SenderKey(h.From)
	if !ok {
		return h, nil, linkcodec.Fail(linkcodec.CodeNotListed, "unknown sender")
	}
	if err := linkid.VerifyDoc(key, linkid.ContextEnvelope, env); err != nil {
		return h, nil, err
	}
	if d := nowMs - h.TS; d > ClockSkewMs || d < -ClockSkewMs {
		return h, nil, linkcodec.Fail(CodeStale, "envelope time outside 2 minutes")
	}
	if err := o.Replay.check(h.From, h.Nonce, nowMs); err != nil {
		return h, nil, err
	}
	sk, err := hpke.NewDHKEMPrivateKey(o.NoiseKey.ECDH())
	if err != nil {
		return h, nil, err
	}
	kdf, aead := suite()
	plain, err := hpke.Open(sk, kdf, aead, h.Info(), append(enc, ct...))
	if err != nil {
		return h, nil, linkcodec.Fail(CodeDecryptError, "envelope does not decrypt")
	}
	return h, plain, nil
}

// NewNonce reads a fresh envelope nonce.
func NewNonce(rand io.Reader) ([]byte, error) {
	n := make([]byte, NonceLen)
	_, err := io.ReadFull(rand, n)
	return n, err
}
