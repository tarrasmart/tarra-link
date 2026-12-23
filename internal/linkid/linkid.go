// Package linkid holds the keys of a Link device: the Ed25519 identity key, the X25519 Noise static key,
// the signed Noise-key binding, the signing rule for every signed document, the fingerprint and the
// recovery key. Every primitive is the Go standard library's.
package linkid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Signing contexts: one label per document type.
const (
	ContextBinding    = "tarra-link/noise-binding/v1"
	ContextEnvelope   = "tarra-link/envelope/v1"
	ContextDeviceList = "tarra-link/device-list/v1"
	// ContextRecoveryKey is the context of an entry's recoverySig: the published recovery key signs the entry.
	ContextRecoveryKey = "tarra-link/recovery-key/v1"
	ContextGrant       = "tarra-link/grant/v1"

	recoveryInfo = "tarra-link/recovery/v1"
	// RecoveryCodeLen is the byte length of a recovery code (120 bits).
	RecoveryCodeLen = 15
	// KeyLen is the length of every public key and of an X25519 private key.
	KeyLen = 32
	// SigLen is the Ed25519 signature length.
	SigLen = 64
	// BindingLifetimeMs is the life of a Noise-key binding: 30 days.
	BindingLifetimeMs = 30 * 24 * 60 * 60 * 1000
)

// Identity is an Ed25519 identity key.
type Identity struct {
	private ed25519.PrivateKey
}

// IdentityFromSeed makes the identity key of a 32-byte RFC 8032 seed.
func IdentityFromSeed(seed []byte) *Identity {
	return &Identity{private: ed25519.NewKeyFromSeed(seed)}
}

// Public is the 32-byte public key.
func (i *Identity) Public() []byte { return bytes.Clone(i.private.Public().(ed25519.PublicKey)) }

// Sign signs raw bytes.
func (i *Identity) Sign(message []byte) []byte { return ed25519.Sign(i.private, message) }

// NoiseKey is an X25519 Noise static key.
type NoiseKey struct {
	private *ecdh.PrivateKey
}

// NoiseKeyFromPrivate wraps a 32-byte X25519 private key.
func NoiseKeyFromPrivate(private []byte) (*NoiseKey, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "X25519 private key")
	}
	return &NoiseKey{private: k}, nil
}

// Private is the raw private key, for the Noise library.
func (k *NoiseKey) Private() []byte { return k.private.Bytes() }

// Public is the 32-byte public key.
func (k *NoiseKey) Public() []byte { return k.private.PublicKey().Bytes() }

// ECDH is the key for HPKE.
func (k *NoiseKey) ECDH() *ecdh.PrivateKey { return k.private }

// SignedMessage is context || 0x00 || JCS(doc without "sig" and the extra keys).
func SignedMessage(context string, doc map[string]any, extra ...string) []byte {
	m := []byte(context)
	m = append(m, 0)
	return append(m, linkcodec.JCS(linkcodec.Without(doc, append([]string{"sig"}, extra...)...))...)
}

// Verify checks an Ed25519 signature; the key must be 32 bytes.
func Verify(public, message, sig []byte) bool {
	return len(public) == KeyLen && len(sig) == SigLen && ed25519.Verify(public, message, sig)
}

// SignDoc returns a copy of doc with "sig" set under the context.
func SignDoc(id *Identity, context string, doc map[string]any) map[string]any {
	out := linkcodec.Without(doc, "sig")
	out["sig"] = linkcodec.B64(id.Sign(SignedMessage(context, out)))
	return out
}

// VerifyDoc checks the "sig" field of doc under the public key.
func VerifyDoc(public []byte, context string, doc map[string]any, extra ...string) error {
	sig, err := linkcodec.Bin(doc, "sig", SigLen)
	if err != nil {
		return err
	}
	if !Verify(public, SignedMessage(context, doc, extra...), sig) {
		return linkcodec.Fail(linkcodec.CodeBadSignature, "signature does not verify")
	}
	return nil
}

// Binding is the signed Noise-key binding.
type Binding struct {
	DeviceID []byte
	NoiseKey []byte
	NotAfter int64
	Sig      []byte
}

// Doc is the binding as its JSON object.
func (b Binding) Doc() map[string]any {
	d := map[string]any{
		"v":        int64(1),
		"deviceId": linkcodec.EncodeID(b.DeviceID),
		"noiseKey": linkcodec.B64(b.NoiseKey),
		"notAfter": b.NotAfter,
	}
	if b.Sig != nil {
		d["sig"] = linkcodec.B64(b.Sig)
	}
	return d
}

// NewBinding signs a binding of the Noise key to the device, valid until notAfter.
func NewBinding(id *Identity, deviceID, noiseKey []byte, notAfter int64) Binding {
	b := Binding{DeviceID: bytes.Clone(deviceID), NoiseKey: bytes.Clone(noiseKey), NotAfter: notAfter}
	b.Sig = id.Sign(SignedMessage(ContextBinding, b.Doc()))
	return b
}

// ParseBinding reads a binding object; it does not verify it.
func ParseBinding(d map[string]any) (Binding, error) {
	var b Binding
	v, err := linkcodec.Int(d, "v")
	if err != nil {
		return b, err
	}
	if v != 1 {
		return b, linkcodec.Fail(linkcodec.CodeMalformed, "binding version %d", v)
	}
	if b.DeviceID, err = linkcodec.ID(d, "deviceId"); err != nil {
		return b, err
	}
	if b.NoiseKey, err = linkcodec.Bin(d, "noiseKey", KeyLen); err != nil {
		return b, err
	}
	if b.NotAfter, err = linkcodec.Int(d, "notAfter"); err != nil {
		return b, err
	}
	if b.Sig, err = linkcodec.Bin(d, "sig", SigLen); err != nil {
		return b, err
	}
	return b, nil
}

// Verify checks the signature under the identity key and that the binding names the device. Expiry is separate
// (Expired), because device-list entries keep bindings that have since expired.
func (b Binding) Verify(identityKey, deviceID []byte) error {
	if !bytes.Equal(b.DeviceID, deviceID) {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "binding names another device")
	}
	if !Verify(identityKey, SignedMessage(ContextBinding, b.Doc()), b.Sig) {
		return linkcodec.Fail(linkcodec.CodeBadSignature, "binding signature does not verify")
	}
	return nil
}

// Expired tells whether the binding is past notAfter at nowMs.
func (b Binding) Expired(nowMs int64) bool { return nowMs > b.NotAfter }

// Fingerprint is the first 16 bytes of SHA-256(identity key) as 8 groups of 4 lowercase hex digits joined by
// spaces.
func Fingerprint(identityKey []byte) string {
	sum := sha256.Sum256(identityKey)
	h := hex.EncodeToString(sum[:16])
	groups := make([]string, 8)
	for i := range groups {
		groups[i] = h[i*4 : i*4+4]
	}
	return strings.Join(groups, " ")
}

// RecoveryKey derives the recovery identity key from the 15 code bytes:
// seed = HKDF-SHA256(ikm = code, salt = empty, info = "tarra-link/recovery/v1", L = 32).
func RecoveryKey(code []byte) (*Identity, error) {
	if len(code) != RecoveryCodeLen {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "recovery code length")
	}
	seed, err := hkdf.Key(sha256.New, code, nil, recoveryInfo, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return IdentityFromSeed(seed), nil
}
