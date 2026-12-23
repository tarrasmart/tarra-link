package linknoise

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"testing"
)

// interopPath is shared with the Android app's interop test, which must
// reproduce every ciphertext and handshake hash with noise-java.
const interopPath = "testdata/interop.json"

var update = flag.Bool("update", false, "rewrite testdata/interop.json from flynn/noise")

type interopFile struct {
	Description string        `json:"description"`
	Cases       []interopCase `json:"cases"`
}

type interopCase struct {
	Name             string           `json:"name"`
	Protocol         string           `json:"protocol"`
	Room             string           `json:"room,omitempty"`
	Secret           string           `json:"secret,omitempty"`
	RoomHash         string           `json:"roomHash,omitempty"`
	PSK              string           `json:"psk,omitempty"`
	InitDeviceID     string           `json:"initDeviceId"`
	RespDeviceID     string           `json:"respDeviceId"`
	Prologue         string           `json:"prologue"`
	InitStatic       string           `json:"initStatic"`
	InitEphemeral    string           `json:"initEphemeral"`
	RespStatic       string           `json:"respStatic"`
	RespEphemeral    string           `json:"respEphemeral"`
	InitStaticPublic string           `json:"initStaticPublic"`
	RespStaticPublic string           `json:"respStaticPublic"`
	HandshakeHash    string           `json:"handshakeHash"`
	Messages         []interopMessage `json:"messages"`
}

type interopMessage struct {
	Sender     string `json:"sender"`
	Payload    string `json:"payload"`
	Ciphertext string `json:"ciphertext"`
}

// fixedBytes gives deterministic test inputs: SHA-256 of a label, cut to n bytes.
func fixedBytes(label string, n int) []byte {
	sum := sha256.Sum256([]byte("tarra-link/c0.12/" + label))
	return sum[:n]
}

func fixedID(label string) DeviceID {
	var id DeviceID
	copy(id[:], fixedBytes(label, DeviceIDLen))
	return id
}

// muxFrame builds one frame: type, flags, stream (u32), length (u16), payload.
func muxFrame(typ, flags byte, stream uint32, payload []byte) []byte {
	f := make([]byte, 8, 8+len(payload))
	f[0], f[1] = typ, flags
	binary.BigEndian.PutUint32(f[2:6], stream)
	binary.BigEndian.PutUint16(f[6:8], uint16(len(payload)))
	return append(f, payload...)
}

// handshakePayload is a payload; the binding signature is a fixed test value, not a real signature.
func handshakePayload(id DeviceID, noiseKey []byte, kind string, extra map[string]string) []byte {
	b64 := base64.RawURLEncoding.EncodeToString
	p := map[string]any{
		"proto":       map[string]int{"major": 1, "minor": 0, "minMajor": 1},
		"deviceId":    hex.EncodeToString(id[:]),
		"identityKey": b64(fixedBytes("identity/"+hex.EncodeToString(id[:]), 32)),
		"binding": map[string]any{
			"v": 1, "deviceId": hex.EncodeToString(id[:]), "noiseKey": b64(noiseKey),
			"notAfter": 1797992000000, "sig": b64(append(fixedBytes("sig-a", 32), fixedBytes("sig-b", 32)...)),
		},
		"listVersion": 8,
		"client":      map[string]string{"kind": kind, "version": "1.0.0"},
		"caps":        []string{"deflate", "files", "forward", "exec", "attention"},
		"share":       nil,
	}
	for k, v := range extra {
		p[k] = v
	}
	out, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return out
}

func buildSessionCase() (interopCase, error) {
	// The initiator's ID sorts after the responder's, so the prologue's min/max ordering is exercised.
	initID, respID := fixedID("session/init"), fixedID("session/resp")
	if bytes.Compare(initID[:], respID[:]) <= 0 {
		initID, respID = respID, initID
	}
	room := "account:01jd8x4m2q7c9v3k5t6w8y0zab"
	prologue := SessionPrologue(room, initID, respID)
	c := interopCase{Name: "session", Protocol: SessionProtocol, Room: room}
	file := bytes.Repeat([]byte("0123456789abcdef"), 1024)
	payloads := func(initPub, respPub []byte) [][]byte {
		return [][]byte{
			nil,
			handshakePayload(respID, respPub, "connector", nil),
			handshakePayload(initID, initPub, "app", nil),
			muxFrame(0x00, 0, 0, []byte(`{"re":1,"ok":true}`)),
			muxFrame(0x01, 0, 1, []byte(`{"kind":"terminal","session":"01jd8xg8","mode":"input","cols":96,"rows":32}`)),
			muxFrame(0x00, 0, 1, append([]byte{1, 0, 0, 0, 0, 0, 0, 0, 0}, "hello\r\n"...)),
			muxFrame(0x00, 0x01, 3, file),
			muxFrame(0x05, 0, 0, []byte{0, 0, 1, 0x9a, 0x2b, 0x3c, 0x4d, 0x5e}),
		}
	}
	return buildCase(c, initID, respID, prologue, nil, payloads)
}

func buildPairingCase() (interopCase, error) {
	// The new device N initiates, the showing device A responds.
	nID, aID := fixedID("pair/new"), fixedID("pair/shower")
	secret := fixedBytes("pair/secret", 10)
	roomSum := sha256.Sum256(append([]byte("tarra-link/pair-room/v1"), secret...))
	roomHash := hex.EncodeToString(roomSum[:])[:32]
	psk, err := hkdf.Key(sha256.New, secret, nil, "tarra-link/pair-psk/v1", 32)
	if err != nil {
		return interopCase{}, err
	}
	nonceA, nonceN := fixedBytes("pair/nonce-a", 16), fixedBytes("pair/nonce-n", 16)
	commit := sha256.Sum256(append([]byte("tarra-link/pair-commit/v1"), nonceA...))
	prologue := PairingPrologue(roomHash, aID, nID)
	c := interopCase{
		Name: "pairing", Protocol: PairingProtocol,
		Secret: hex.EncodeToString(secret), RoomHash: roomHash, PSK: hex.EncodeToString(psk),
	}
	payloads := func(initPub, respPub []byte) [][]byte {
		b64 := base64.RawURLEncoding.EncodeToString
		return [][]byte{
			nil,
			handshakePayload(aID, respPub, "app", map[string]string{"commit": b64(commit[:])}),
			handshakePayload(nID, initPub, "connector", map[string]string{"nonce": b64(nonceN)}),
			muxFrame(0x00, 0, 0, []byte(`{"op":"pair.reveal","nonce":"`+b64(nonceA)+`"}`)),
		}
	}
	return buildCase(c, nID, aID, prologue, psk, payloads)
}

func buildCase(c interopCase, initID, respID DeviceID, prologue, psk []byte, payloads func(initPub, respPub []byte) [][]byte) (interopCase, error) {
	initStatic, err := KeypairFromPrivate(fixedBytes(c.Name+"/init-static", 32))
	if err != nil {
		return c, err
	}
	respStatic, err := KeypairFromPrivate(fixedBytes(c.Name+"/resp-static", 32))
	if err != nil {
		return c, err
	}
	initEph, respEph := fixedBytes(c.Name+"/init-ephemeral", 32), fixedBytes(c.Name+"/resp-ephemeral", 32)
	initCfg := SessionConfig(true, prologue, initStatic, bytes.NewReader(initEph))
	respCfg := SessionConfig(false, prologue, respStatic, bytes.NewReader(respEph))
	if psk != nil {
		initCfg = PairingConfig(true, prologue, initStatic, psk, bytes.NewReader(initEph))
		respCfg = PairingConfig(false, prologue, respStatic, psk, bytes.NewReader(respEph))
	}
	plain := payloads(initStatic.Public, respStatic.Public)
	res, err := run(initCfg, respCfg, plain)
	if err != nil {
		return c, err
	}
	if !bytes.Equal(res.initPeer, respStatic.Public) || !bytes.Equal(res.respPeer, initStatic.Public) {
		return c, fmt.Errorf("%s: peer static keys not learned", c.Name)
	}
	c.InitDeviceID, c.RespDeviceID = hex.EncodeToString(initID[:]), hex.EncodeToString(respID[:])
	c.Prologue = hex.EncodeToString(prologue)
	c.InitStatic, c.RespStatic = hex.EncodeToString(initStatic.Private), hex.EncodeToString(respStatic.Private)
	c.InitEphemeral, c.RespEphemeral = hex.EncodeToString(initEph), hex.EncodeToString(respEph)
	c.InitStaticPublic, c.RespStaticPublic = hex.EncodeToString(initStatic.Public), hex.EncodeToString(respStatic.Public)
	c.HandshakeHash = hex.EncodeToString(res.initHash)
	for i, m := range res.messages {
		sender := "init"
		if i%2 == 1 {
			sender = "resp"
		}
		c.Messages = append(c.Messages, interopMessage{
			Sender: sender, Payload: hex.EncodeToString(m.payload), Ciphertext: hex.EncodeToString(m.ciphertext),
		})
	}
	return c, nil
}

func buildInterop() (interopFile, error) {
	f := interopFile{Description: "Noise interop vectors. Hex everywhere. Senders " +
		"alternate from the initiator; the first three messages are the handshake. Keys and nonces are fixed test " +
		"values from SHA-256(\"tarra-link/c0.12/\" || label); never use them outside tests."}
	for _, build := range []func() (interopCase, error){buildSessionCase, buildPairingCase} {
		c, err := build()
		if err != nil {
			return f, err
		}
		f.Cases = append(f.Cases, c)
	}
	return f, nil
}

// TestInteropVectors checks that flynn/noise reproduces the shared vector file byte for byte.
func TestInteropVectors(t *testing.T) {
	f, err := buildInterop()
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(interopPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(interopPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from flynn/noise output; rerun with -update and check the Kotlin side", interopPath)
	}
}

// TestInteropVectorsReplay replays the stored file through flynn/noise in each role: the side under test writes
// its own messages, which must equal the stored bytes, and reads the stored messages of the other side.
func TestInteropVectorsReplay(t *testing.T) {
	raw, err := os.ReadFile(interopPath)
	if err != nil {
		t.Fatal(err)
	}
	var f interopFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		for _, initiator := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/initiator=%v", c.Name, initiator), func(t *testing.T) {
				replay(t, c, initiator)
			})
		}
	}
}

func replay(t *testing.T, c interopCase, initiator bool) {
	prologue := mustHex(t, c.Prologue)
	static, eph := c.RespStatic, c.RespEphemeral
	if initiator {
		static, eph = c.InitStatic, c.InitEphemeral
	}
	cfg := SessionConfig(initiator, prologue, mustKeypair(t, mustHex(t, static)), bytes.NewReader(mustHex(t, eph)))
	if c.PSK != "" {
		cfg = PairingConfig(initiator, prologue, cfg.StaticKeypair, mustHex(t, c.PSK), cfg.Random)
	}
	hs, err := newParty(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range c.Messages {
		mine := (m.Sender == "init") == initiator
		if mine {
			ct, err := hs.write(initiator, mustHex(t, m.Payload))
			if err != nil {
				t.Fatalf("message %d: %v", i, err)
			}
			if hex.EncodeToString(ct) != m.Ciphertext {
				t.Fatalf("message %d: ciphertext differs", i)
			}
		} else {
			pt, err := hs.read(initiator, mustHex(t, m.Ciphertext))
			if err != nil {
				t.Fatalf("message %d: %v", i, err)
			}
			if hex.EncodeToString(pt) != m.Payload {
				t.Fatalf("message %d: payload differs", i)
			}
		}
		if i == handshakeMessages-1 && hex.EncodeToString(hs.hs.ChannelBinding()) != c.HandshakeHash {
			t.Fatalf("handshake hash differs")
		}
	}
}
