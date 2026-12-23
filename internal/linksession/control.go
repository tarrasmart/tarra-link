package linksession

import (
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
)

// Control operations this package adds on stream 0 (carried as JSON in DATA frames).
const (
	// OpHandshake carries a message of the new handshake.
	OpHandshake = "handshake"
	// OpPairConfirm carries a side's proof of the secret, and A's revealed nonce.
	OpPairConfirm = "pair.confirm"
)

// ControlFrame wraps one control message as a DATA frame on stream 0, written as JCS.
func ControlFrame(msg map[string]any) ([]byte, error) {
	return linkmux.Frame{Type: linkmux.TypeData, Stream: linkmux.ControlStream, Payload: linkcodec.JCS(msg)}.Encode()
}

// ParseControl reads a control message from a decrypted frame.
func ParseControl(frame []byte) (map[string]any, error) {
	f, err := linkmux.Decode(frame)
	if err != nil {
		return nil, err
	}
	if f.Type != linkmux.TypeData || f.Stream != linkmux.ControlStream {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "not a control message")
	}
	return linkcodec.ParseObject(f.Payload)
}

// HandshakeFrame carries a message of the new handshake.
func HandshakeFrame(msg []byte) ([]byte, error) {
	return ControlFrame(map[string]any{"op": OpHandshake, "msg": linkcodec.B64(msg)})
}

// ConfirmFrame carries a side's proof; A also reveals its nonce.
func ConfirmFrame(confirm, reveal []byte) ([]byte, error) {
	m := map[string]any{"op": OpPairConfirm, "confirm": linkcodec.B64(confirm)}
	if reveal != nil {
		m["reveal"] = linkcodec.B64(reveal)
	}
	return ControlFrame(m)
}

// ReadConfirm reads a pair.confirm message; reveal is nil when absent.
func ReadConfirm(frame []byte) (confirm, reveal []byte, err error) {
	m, err := ParseControl(frame)
	if err != nil {
		return nil, nil, err
	}
	if op, _ := m["op"].(string); op != OpPairConfirm {
		return nil, nil, linkcodec.Fail(linkcodec.CodeMalformed, "expected %s", OpPairConfirm)
	}
	if confirm, err = linkcodec.Bin(m, "confirm", 32); err != nil {
		return nil, nil, err
	}
	if _, ok := m["reveal"]; ok {
		if reveal, err = linkcodec.Bin(m, "reveal", linkpair.NonceLen); err != nil {
			return nil, nil, err
		}
	}
	return confirm, reveal, nil
}

// ReadHandshake reads the message of a handshake control frame.
func ReadHandshake(frame []byte) ([]byte, error) {
	m, err := ParseControl(frame)
	if err != nil {
		return nil, err
	}
	if op, _ := m["op"].(string); op != OpHandshake {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "expected %s", OpHandshake)
	}
	return linkcodec.Bin(m, "msg", -1)
}
