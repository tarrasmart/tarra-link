// Package linkpair holds the pairing and share-join values of Link: the QR payload, the typed code, the pairing
// room, the secret-derived keys, the confirmation MACs, the commit-reveal and the safety code. Every primitive
// is the Go standard library's.
package linkpair

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// Labels.
const (
	roomLabel    = "tarra-link/pair-room/v1"
	pairPSKInfo  = "tarra-link/pair-psk/v1"
	confirmLabel = "tarra-link/pair-confirm/v1"
	commitLabel  = "tarra-link/pair-commit/v1"
	safetyInfo   = "tarra-link/safety-code/v1"
	sharePSKInfo = "tarra-link/share-psk/v1"
	proofLabel   = "tarra-link/share-proof/v1"
)

// Sizes.
const (
	SecretLen      = 10
	QRLen          = 163
	QRPrefix       = "TCP1:"
	QRVersion      = 1
	NonceLen       = 16
	ShareSecretLen = 16
	RoomHashLen    = 16
	PSKLen         = 32
)

// Failure codes of pairing (the negative vectors name them).
const (
	// CodeConfirmMismatch: the peer's HMAC proof of the secret is wrong (a wrong secret).
	CodeConfirmMismatch = "confirm_mismatch"
	// CodePairAbort: the revealed nonce does not match the commit.
	CodePairAbort = "pair_abort"
)

// QR is the binary pairing payload of the showing device.
type QR struct {
	DeviceID    []byte
	IdentityKey []byte
	NoiseKey    []byte
	BindingSig  []byte
	NotAfter    int64
	Secret      []byte
}

// Bytes is the 163-byte payload.
func (q QR) Bytes() []byte {
	b := make([]byte, 0, QRLen)
	b = append(b, QRVersion)
	b = append(b, q.DeviceID...)
	b = append(b, q.IdentityKey...)
	b = append(b, q.NoiseKey...)
	b = append(b, q.BindingSig...)
	b = binary.BigEndian.AppendUint64(b, uint64(q.NotAfter))
	return append(b, q.Secret...)
}

// String is the QR text: "TCP1:" + base64url of the payload.
func (q QR) String() string { return QRPrefix + linkcodec.B64(q.Bytes()) }

// Binding is the Noise-key binding the payload carries.
func (q QR) Binding() linkid.Binding {
	return linkid.Binding{DeviceID: q.DeviceID, NoiseKey: q.NoiseKey, NotAfter: q.NotAfter, Sig: q.BindingSig}
}

// ParseQR reads the QR text and verifies the binding it carries; it does not check expiry (the QR has no clock;
// the room and the secret expire instead).
func ParseQR(text string) (QR, error) {
	var q QR
	if !strings.HasPrefix(text, QRPrefix) {
		return q, linkcodec.Fail(linkcodec.CodeMalformed, "not a pairing code")
	}
	b, err := linkcodec.FromB64(text[len(QRPrefix):])
	if err != nil {
		return q, err
	}
	if len(b) != QRLen || b[0] != QRVersion {
		return q, linkcodec.Fail(linkcodec.CodeMalformed, "pairing payload version or length")
	}
	q = QR{
		DeviceID:    bytes.Clone(b[1:17]),
		IdentityKey: bytes.Clone(b[17:49]),
		NoiseKey:    bytes.Clone(b[49:81]),
		BindingSig:  bytes.Clone(b[81:145]),
		NotAfter:    int64(binary.BigEndian.Uint64(b[145:153])),
		Secret:      bytes.Clone(b[153:163]),
	}
	if q.NotAfter < 0 || q.NotAfter > linkcodec.MaxSafeInt {
		return q, linkcodec.Fail(linkcodec.CodeMalformed, "notAfter")
	}
	if err := q.Binding().Verify(q.IdentityKey, q.DeviceID); err != nil {
		return q, err
	}
	return q, nil
}

// TypedCode is the secret as 16 Crockford characters in 4 groups.
func TypedCode(secret []byte) string { return linkcodec.EncodeCode(secret) }

// ParseTypedCode reads a typed code back to the 10-byte secret.
func ParseTypedCode(code string) ([]byte, error) { return linkcodec.DecodeCode(code, SecretLen) }

// RoomHash is the first 16 bytes of SHA-256("tarra-link/pair-room/v1" || S).
func RoomHash(secret []byte) []byte {
	sum := sha256.Sum256(append([]byte(roomLabel), secret...))
	return sum[:RoomHashLen]
}

// RoomName is "pair:" + the 32 hex characters of the room hash.
func RoomName(secret []byte) string { return "pair:" + hex.EncodeToString(RoomHash(secret)) }

func hkdf32(ikm []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, nil, info, PSKLen)
	if err != nil {
		panic(err)
	}
	return k
}

// PairPSK is HKDF-SHA256(ikm = S, salt = empty, info = "tarra-link/pair-psk/v1", L = 32).
func PairPSK(secret []byte) []byte { return hkdf32(secret, pairPSKInfo) }

// SharePSK is HKDF-SHA256(ikm = invite secret, salt = empty, info = "tarra-link/share-psk/v1", L = 32).
func SharePSK(secret []byte) []byte { return hkdf32(secret, sharePSKInfo) }

// Side names the two ends of a confirmed handshake: "A" the device that shows the code (or shares), "N" the device
// that joins.
type Side string

// The two sides.
const (
	SideA Side = "A"
	SideN Side = "N"
)

// Confirm is HMAC-SHA256(psk, "tarra-link/pair-confirm/v1" || side || h).
func Confirm(psk []byte, side Side, h []byte) []byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(confirmLabel))
	m.Write([]byte(side))
	m.Write(h)
	return m.Sum(nil)
}

// CheckConfirm compares the peer's MAC in constant time.
func CheckConfirm(psk []byte, side Side, h, got []byte) error {
	if !hmac.Equal(Confirm(psk, side, h), got) {
		return linkcodec.Fail(CodeConfirmMismatch, "proof of the secret does not match")
	}
	return nil
}

// Commit is SHA-256("tarra-link/pair-commit/v1" || nA).
func Commit(nonceA []byte) []byte {
	sum := sha256.Sum256(append([]byte(commitLabel), nonceA...))
	return sum[:]
}

// CheckReveal checks the revealed nonce against the commit seen earlier.
func CheckReveal(commit, nonceA []byte) error {
	if len(nonceA) != NonceLen || !hmac.Equal(Commit(nonceA), commit) {
		return linkcodec.Fail(CodePairAbort, "revealed nonce does not match the commit")
	}
	return nil
}

// SafetyCode is uint64(HKDF-SHA256(ikm = h || nA || nN, salt = empty, info = "tarra-link/safety-code/v1",
// L = 8)) mod 10^6, written as two groups of 3 digits.
func SafetyCode(h, nonceA, nonceN []byte) string {
	ikm := append(append(bytes.Clone(h), nonceA...), nonceN...)
	k, err := hkdf.Key(sha256.New, ikm, nil, safetyInfo, 8)
	if err != nil {
		panic(err)
	}
	v := binary.BigEndian.Uint64(k) % 1_000_000
	return fmt.Sprintf("%03d %03d", v/1000, v%1000)
}

// ShareProof is HMAC-SHA256(secret, "tarra-link/share-proof/v1" || recipient device ID raw bytes).
func ShareProof(secret, recipientDeviceID []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(proofLabel))
	m.Write(recipientDeviceID)
	return m.Sum(nil)
}

// InviteFingerprint is the first 8 bytes of SHA-256(sharer identity key) (`fp`).
func InviteFingerprint(identityKey []byte) []byte {
	sum := sha256.Sum256(identityKey)
	return sum[:8]
}

// InviteBase is the invite page address.
const InviteBase = "https://code.tarrasmart.com/s/"

// InviteLink is https://code.tarrasmart.com/s/{shareId}#{secret}.{fp}, secret and fp in base64url.
func InviteLink(shareID string, secret, sharerIdentityKey []byte) string {
	return InviteBase + shareID + "#" + linkcodec.B64(secret) + "." + linkcodec.B64(InviteFingerprint(sharerIdentityKey))
}

// Invite is a parsed invite link.
type Invite struct {
	ShareID     string
	Secret      []byte
	Fingerprint []byte
}

// ParseInvite reads an invite link.
func ParseInvite(link string) (Invite, error) {
	var inv Invite
	rest, ok := strings.CutPrefix(link, InviteBase)
	if !ok {
		return inv, linkcodec.Fail(linkcodec.CodeMalformed, "not an invite link")
	}
	id, frag, ok := strings.Cut(rest, "#")
	if !ok {
		return inv, linkcodec.Fail(linkcodec.CodeMalformed, "invite has no secret")
	}
	if _, err := linkcodec.DecodeID(id); err != nil {
		return inv, err
	}
	sec, fp, ok := strings.Cut(frag, ".")
	if !ok {
		return inv, linkcodec.Fail(linkcodec.CodeMalformed, "invite fragment")
	}
	var err error
	if inv.Secret, err = linkcodec.FromB64Len(sec, ShareSecretLen); err != nil {
		return inv, err
	}
	if inv.Fingerprint, err = linkcodec.FromB64Len(fp, 8); err != nil {
		return inv, err
	}
	inv.ShareID = id
	return inv, nil
}
