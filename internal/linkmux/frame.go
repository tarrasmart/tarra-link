// Package linkmux holds the mux frame carried in every Noise transport message, stream IDs, credit
// windows, send priority and the role checks of control messages.
package linkmux

import (
	"encoding/binary"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Frame types. 0x07 was REKEY and is never reused.
const (
	TypeData     byte = 0x00
	TypeOpen     byte = 0x01
	TypeClose    byte = 0x02
	TypeReset    byte = 0x03
	TypeCredit   byte = 0x04
	TypePing     byte = 0x05
	TypePong     byte = 0x06
	TypeReserved byte = 0x07
	TypeGoAway   byte = 0x08
)

// Flags.
const (
	FlagFin        byte = 0x01
	FlagCompressed byte = 0x02
)

// Sizes.
const (
	HeaderLen = 8
	// MaxPayload is 65,535 − 16 (tag) − 8 (header).
	MaxPayload = 65511
	// MaxFileChunk is the largest file DATA payload.
	MaxFileChunk = 16 * 1024
	// ControlStream is stream 0.
	ControlStream uint32 = 0
)

// Failure codes of frame decoding.
const (
	CodeReservedType = "reserved_type"
	CodeBadStream    = "bad_stream"
)

// Frame is one mux frame.
type Frame struct {
	Type    byte
	Flags   byte
	Stream  uint32
	Payload []byte
}

// Encode writes the frame; it fails on a payload over the limit or a frame the decoder would refuse.
func (f Frame) Encode() ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	b := make([]byte, HeaderLen, HeaderLen+len(f.Payload))
	b[0], b[1] = f.Type, f.Flags
	binary.BigEndian.PutUint32(b[2:6], f.Stream)
	binary.BigEndian.PutUint16(b[6:8], uint16(len(f.Payload)))
	return append(b, f.Payload...), nil
}

// Decode reads exactly one frame from one decrypted transport message.
func Decode(b []byte) (Frame, error) {
	if len(b) < HeaderLen {
		return Frame{}, linkcodec.Fail(linkcodec.CodeMalformed, "frame shorter than its header")
	}
	n := int(binary.BigEndian.Uint16(b[6:8]))
	if len(b) != HeaderLen+n {
		return Frame{}, linkcodec.Fail(linkcodec.CodeMalformed, "frame length %d, message carries %d", n, len(b)-HeaderLen)
	}
	f := Frame{Type: b[0], Flags: b[1], Stream: binary.BigEndian.Uint32(b[2:6]), Payload: append([]byte(nil), b[HeaderLen:]...)}
	return f, f.validate()
}

func (f Frame) validate() error {
	if len(f.Payload) > MaxPayload {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "payload %d bytes", len(f.Payload))
	}
	if f.Flags&^(FlagFin|FlagCompressed) != 0 {
		return linkcodec.Fail(linkcodec.CodeMalformed, "unknown flags %#x", f.Flags)
	}
	switch f.Type {
	case TypeReserved:
		return linkcodec.Fail(CodeReservedType, "type 0x07 is reserved")
	case TypeData, TypeClose, TypeReset, TypeGoAway:
	case TypeOpen:
		if f.Stream == ControlStream {
			return linkcodec.Fail(CodeBadStream, "stream 0 is never opened")
		}
	case TypeCredit:
		if f.Stream == ControlStream {
			return linkcodec.Fail(CodeBadStream, "stream 0 is not flow-controlled")
		}
		if len(f.Payload) != 4 {
			return linkcodec.Fail(linkcodec.CodeMalformed, "CREDIT carries a u32")
		}
	case TypePing, TypePong:
		if len(f.Payload) != 8 {
			return linkcodec.Fail(linkcodec.CodeMalformed, "PING and PONG carry a u64")
		}
	default:
		return linkcodec.Fail(linkcodec.CodeMalformed, "unknown type %#x", f.Type)
	}
	return nil
}

// Credit makes a CREDIT frame.
func Credit(stream, bytes uint32) Frame {
	return Frame{Type: TypeCredit, Stream: stream, Payload: binary.BigEndian.AppendUint32(nil, bytes)}
}

// CreditBytes reads the u32 of a CREDIT frame.
func (f Frame) CreditBytes() uint32 { return binary.BigEndian.Uint32(f.Payload) }

// Ping makes a PING frame carrying a u64 time.
func Ping(t uint64) Frame {
	return Frame{Type: TypePing, Stream: ControlStream, Payload: binary.BigEndian.AppendUint64(nil, t)}
}

// Pong echoes a PING.
func Pong(ping Frame) Frame {
	return Frame{Type: TypePong, Stream: ControlStream, Payload: append([]byte(nil), ping.Payload...)}
}
