// Package hookbridge is the hook bridge on computers: the server inside
// `tarra-link run` on `run/hook.sock` (Linux, macOS) or the named pipe `\\.\pipe\tarra-link-<SID>-hook` (Windows), and
// the helper `tarra-link hook <agent> <event> [wait|guard]` that agent hook templates call. Frames are a big-endian
// u32 length and that many bytes of JSON.
package hookbridge

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// Limits.
const (
	MaxFrame     = 1 << 20
	MaxPayload   = 256 << 10
	BridgeV      = 1
	maxPerSess   = 32
	HelperName   = "tarra-link"
	codeTooLarge = "too_large"
)

var errTooLarge = errors.New(codeTooLarge)

func writeFrame(w io.Writer, m map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return errTooLarge
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readFrame(r io.Reader) (map[string]any, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > MaxFrame {
		return nil, errTooLarge
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}
