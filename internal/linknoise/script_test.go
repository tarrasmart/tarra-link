package linknoise

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/flynn/noise"
)

// handshakeMessages is the number of handshake messages of XX and XXpsk3.
const handshakeMessages = 3

// exchange is one message of a run: the plaintext sent and the bytes on the wire.
type exchange struct {
	payload    []byte
	ciphertext []byte
}

// runResult is what both sides of a run produced.
type runResult struct {
	messages      []exchange
	initHash      []byte
	respHash      []byte
	initPeer      []byte
	respPeer      []byte
	handshakeDone bool
}

// party is one side of a run: its handshake state, then its transport ciphers.
type party struct {
	hs   *noise.HandshakeState
	send *noise.CipherState
	recv *noise.CipherState
}

func newParty(cfg noise.Config) (*party, error) {
	hs, err := noise.NewHandshakeState(cfg)
	if err != nil {
		return nil, err
	}
	return &party{hs: hs}, nil
}

func (p *party) write(initiator bool, payload []byte) ([]byte, error) {
	if p.send != nil {
		return p.send.Encrypt(nil, nil, payload)
	}
	msg, cs1, cs2, err := p.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, err
	}
	p.split(initiator, cs1, cs2)
	return msg, nil
}

func (p *party) read(initiator bool, msg []byte) ([]byte, error) {
	if p.recv != nil {
		return p.recv.Decrypt(nil, nil, msg)
	}
	out, cs1, cs2, err := p.hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, err
	}
	p.split(initiator, cs1, cs2)
	return out, nil
}

// split stores the transport ciphers: cs1 carries initiator-to-responder traffic, cs2 the other way.
func (p *party) split(initiator bool, cs1, cs2 *noise.CipherState) {
	if cs1 == nil {
		return
	}
	if initiator {
		p.send, p.recv = cs1, cs2
	} else {
		p.send, p.recv = cs2, cs1
	}
}

// run drives both sides through the payloads, senders strictly alternating from the initiator, as the
// cacophony vectors do. Every message must decrypt to its payload on the other side.
func run(initCfg, respCfg noise.Config, payloads [][]byte) (runResult, error) {
	var res runResult
	ip, err := newParty(initCfg)
	if err != nil {
		return res, err
	}
	rp, err := newParty(respCfg)
	if err != nil {
		return res, err
	}
	initHS, respHS := ip.hs, rp.hs
	for i, payload := range payloads {
		sender, receiver := ip, rp
		senderIsInit := i%2 == 0
		if !senderIsInit {
			sender, receiver = rp, ip
		}
		ct, err := sender.write(senderIsInit, payload)
		if err != nil {
			return res, fmt.Errorf("message %d write: %w", i, err)
		}
		got, err := receiver.read(!senderIsInit, ct)
		if err != nil {
			return res, fmt.Errorf("message %d read: %w", i, err)
		}
		if !bytes.Equal(got, payload) {
			return res, fmt.Errorf("message %d: payload changed in transit", i)
		}
		res.messages = append(res.messages, exchange{payload: payload, ciphertext: ct})
		if i == handshakeMessages-1 {
			res.handshakeDone = true
			res.initHash = initHS.ChannelBinding()
			res.respHash = respHS.ChannelBinding()
			res.initPeer = initHS.PeerStatic()
			res.respPeer = respHS.PeerStatic()
		}
	}
	if !res.handshakeDone {
		return res, fmt.Errorf("fewer than %d messages", handshakeMessages)
	}
	if !bytes.Equal(res.initHash, res.respHash) {
		return res, fmt.Errorf("handshake hashes differ")
	}
	return res, nil
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func mustKeypair(t *testing.T, private []byte) noise.DHKey {
	t.Helper()
	kp, err := KeypairFromPrivate(private)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return kp
}
