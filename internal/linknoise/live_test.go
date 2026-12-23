package linknoise

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// Live cross-test with the Android app's Kotlin peer.
// Run by hand, Go first:
//
//	LINK_LIVE_LISTEN=127.0.0.1:47812 go test ./internal/linknoise -run TestLivePeer -v
//	LINK_LIVE_PEER=127.0.0.1:47812 gradlew testDebugUnitTest --tests '*LivePeerTest*'
//
// The Kotlin side opens two connections: on the first it is the initiator, on the second the responder.
// Messages are framed with a 2-byte big-endian length. Keys are random on both sides.
const liveTimeout = 5 * time.Minute

// liveGoID and liveKotlinID are the device IDs the live test puts in the session prologue.
var (
	liveGoID     = DeviceID{0x60}
	liveKotlinID = DeviceID{0x4b}
)

const liveRoom = "account:live"

// liveMaxPayload is the largest plaintext of one transport message.
const liveMaxPayload = MaxMessage - 16

// TestLivePeer runs both roles against the Kotlin peer over TCP.
func TestLivePeer(t *testing.T) {
	addr := os.Getenv("LINK_LIVE_LISTEN")
	if addr == "" {
		t.Skip("LINK_LIVE_LISTEN not set: live cross-test runs by hand")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Logf("listening on %s", ln.Addr())
	for _, initiator := range []bool{false, true} {
		if tl, ok := ln.(*net.TCPListener); ok {
			if err := tl.SetDeadline(time.Now().Add(liveTimeout)); err != nil {
				t.Fatal(err)
			}
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(liveTimeout)); err != nil {
			t.Fatal(err)
		}
		err = liveSession(conn, initiator)
		conn.Close()
		if err != nil {
			t.Fatalf("go initiator=%v: %v", initiator, err)
		}
		t.Logf("go initiator=%v: handshake, hash check and %d-byte echo passed", initiator, liveMaxPayload)
	}
}

func writeFrame(w io.Writer, msg []byte) error {
	if len(msg) > MaxMessage {
		return errors.New("message too large")
	}
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(msg)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

type livePayload struct {
	Side     string `json:"side"`
	NoiseKey string `json:"noiseKey"`
}

// liveSession: XX handshake (messages 2 and 3 carry the sender's static key, checked against the key Noise
// authenticated), then the responder and the initiator each send their handshake hash, then the initiator sends
// a maximum-size message that the responder echoes.
func liveSession(conn net.Conn, initiator bool) error {
	static, err := Suite.GenerateKeypair(nil)
	if err != nil {
		return err
	}
	p, err := newParty(SessionConfig(initiator, SessionPrologue(liveRoom, liveGoID, liveKotlinID), static, nil))
	if err != nil {
		return err
	}
	own, err := json.Marshal(livePayload{Side: "go", NoiseKey: hex.EncodeToString(static.Public)})
	if err != nil {
		return err
	}
	send := func(pt []byte) error {
		ct, err := p.write(initiator, pt)
		if err != nil {
			return err
		}
		return writeFrame(conn, ct)
	}
	recv := func() ([]byte, error) {
		ct, err := readFrame(conn)
		if err != nil {
			return nil, err
		}
		return p.read(initiator, ct)
	}
	checkPeer := func(pt []byte) error {
		var peer livePayload
		if err := json.Unmarshal(pt, &peer); err != nil {
			return err
		}
		if peer.Side != "kotlin" || peer.NoiseKey != hex.EncodeToString(p.hs.PeerStatic()) {
			return fmt.Errorf("peer payload does not match the authenticated static key")
		}
		return nil
	}
	if initiator {
		if err := send(nil); err != nil {
			return err
		}
		pt, err := recv()
		if err != nil {
			return err
		}
		if err := checkPeer(pt); err != nil {
			return err
		}
		if err := send(own); err != nil {
			return err
		}
	} else {
		if _, err := recv(); err != nil {
			return err
		}
		if err := send(own); err != nil {
			return err
		}
		pt, err := recv()
		if err != nil {
			return err
		}
		if err := checkPeer(pt); err != nil {
			return err
		}
	}
	hash := p.hs.ChannelBinding()
	if initiator {
		peerHash, err := recv()
		if err != nil {
			return err
		}
		if !bytes.Equal(peerHash, hash) {
			return errors.New("handshake hashes differ")
		}
		if err := send(hash); err != nil {
			return err
		}
		big := bytes.Repeat([]byte{0xa5, 0x5a, 0x00, 0xff}, liveMaxPayload/4+1)[:liveMaxPayload]
		if err := send(big); err != nil {
			return err
		}
		echo, err := recv()
		if err != nil {
			return err
		}
		if !bytes.Equal(echo, big) {
			return errors.New("echo differs")
		}
		return nil
	}
	if err := send(hash); err != nil {
		return err
	}
	peerHash, err := recv()
	if err != nil {
		return err
	}
	if !bytes.Equal(peerHash, hash) {
		return errors.New("handshake hashes differ")
	}
	big, err := recv()
	if err != nil {
		return err
	}
	return send(big)
}
