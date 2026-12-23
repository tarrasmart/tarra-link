// Package linkcodec holds the encodings of the Link protocol: base64url without padding, Crockford
// base32 for IDs and typed codes, a strict JSON reader and RFC 8785 canonical JSON (JCS) for signed documents.
// Nothing here is cryptography.
package linkcodec

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Error carries one of the protocol failure codes, so the Kotlin and Go sides can be compared on negative vectors.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// Fail makes an *Error.
func Fail(code, format string, args ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// CodeOf returns the failure code of err, or "internal" for an error that is not an *Error.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "internal"
}

// Failure codes shared by every package (the negative vectors name them).
const (
	CodeMalformed          = "malformed"
	CodeBadSignature       = "bad_signature"
	CodeVerifyFailed       = "verify_failed"
	CodeNotListed          = "not_listed"
	CodeVersionUnsupported = "version_unsupported"
	CodeRoleDenied         = "role_denied"
	CodeTooLarge           = "too_large"
	CodeBusy               = "busy"
	// CodeClockSkew: the other device refused this one's envelope because the two clocks differ by more than the
	// 2-minute window; its error is a *ClockSkewError.
	CodeClockSkew = "clock_skew"
)

// ClockSkewError is a refusal for the clocks: OffsetMs is the other device's clock minus this one's.
type ClockSkewError struct {
	OffsetMs int64
}

func (e *ClockSkewError) Error() string {
	return fmt.Sprintf("%s: clocks differ by about %d minutes", CodeClockSkew, e.Minutes())
}

// Unwrap lets CodeOf read CodeClockSkew.
func (e *ClockSkewError) Unwrap() error {
	return &Error{Code: CodeClockSkew, Detail: "clocks differ"}
}

// Minutes is the difference in whole minutes, rounded, at least 1.
func (e *ClockSkewError) Minutes() int64 {
	d := e.OffsetMs
	if d < 0 {
		d = -d
	}
	return max(1, (d+30_000)/60_000)
}

// B64 encodes binary for JSON: base64url without padding.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// FromB64 decodes canonical base64url without padding; anything else is malformed.
func FromB64(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, Fail(CodeMalformed, "not base64url")
	}
	return b, nil
}

// FromB64Len decodes base64url of exactly n bytes.
func FromB64Len(s string, n int) ([]byte, error) {
	b, err := FromB64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, Fail(CodeMalformed, "want %d bytes, got %d", n, len(b))
	}
	return b, nil
}

const crockford = "0123456789abcdefghjkmnpqrstvwxyz"

// base32Encode writes data as Crockford base32 digits after padBits leading zero bits (16-byte IDs are 26
// digits with 2 leading zero bits, as in ULIDs).
func base32Encode(data []byte, padBits int) string {
	total := padBits + 8*len(data)
	bit := func(k int) byte {
		if k < padBits {
			return 0
		}
		k -= padBits
		return (data[k/8] >> (7 - k%8)) & 1
	}
	out := make([]byte, total/5)
	for i := range out {
		var v byte
		for j := 0; j < 5; j++ {
			v = v<<1 | bit(i*5+j)
		}
		out[i] = crockford[v]
	}
	return string(out)
}

func base32Decode(digits string, n, padBits int) ([]byte, error) {
	if (padBits+8*n)%5 != 0 || len(digits) != (padBits+8*n)/5 {
		return nil, Fail(CodeMalformed, "wrong length")
	}
	out := make([]byte, n)
	for i := 0; i < len(digits); i++ {
		v := strings.IndexByte(crockford, digits[i])
		if v < 0 {
			return nil, Fail(CodeMalformed, "not Crockford base32")
		}
		for j := 0; j < 5; j++ {
			k := i*5 + j
			b := byte(v>>(4-j)) & 1
			if k < padBits {
				if b != 0 {
					return nil, Fail(CodeMalformed, "value too large")
				}
				continue
			}
			k -= padBits
			out[k/8] |= b << (7 - k%8)
		}
	}
	return out, nil
}

// IDLen is the length of account, device and share IDs.
const IDLen = 16

// EncodeID writes a 16-byte ID as 26 lowercase Crockford base32 characters.
func EncodeID(id []byte) string { return base32Encode(id, 2) }

// DecodeID reads the canonical 26-character form (lowercase only, so one ID has one spelling).
func DecodeID(s string) ([]byte, error) { return base32Decode(s, IDLen, 2) }

// EncodeCode writes bytes as an uppercase Crockford code in groups of 4 joined by '-' (typed code,
// Recovery code). The byte count times 8 must be a multiple of 20.
func EncodeCode(b []byte) string {
	digits := strings.ToUpper(base32Encode(b, 0))
	groups := make([]string, 0, len(digits)/4)
	for i := 0; i < len(digits); i += 4 {
		groups = append(groups, digits[i:i+4])
	}
	return strings.Join(groups, "-")
}

// DecodeCode reads a typed code the Crockford way: case-insensitive, '-' and spaces ignored, I and L read as 1,
// O read as 0.
func DecodeCode(s string, n int) ([]byte, error) {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch r {
		case '-', ' ':
		case 'i', 'l':
			b.WriteByte('1')
		case 'o':
			b.WriteByte('0')
		default:
			if r > 0x7f {
				return nil, Fail(CodeMalformed, "not Crockford base32")
			}
			b.WriteRune(r)
		}
	}
	return base32Decode(b.String(), n, 0)
}
