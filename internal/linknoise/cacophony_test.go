package linknoise

// testdata/cacophony.txt is vectors/cacophony.txt of https://github.com/haskell-cryptography/cacophony at commit
// 8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247, unmodified (sha256
// 3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae). Public domain: testdata/cacophony-LICENSE.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/flynn/noise"
)

const cacophonySHA256 = "3bde7c09a6f349ee11c825c50fcc02649f8f02a47c857a459206b357f9386cae"

type cacophonyVector struct {
	ProtocolName  string   `json:"protocol_name"`
	InitPrologue  string   `json:"init_prologue"`
	InitPSKs      []string `json:"init_psks"`
	InitStatic    string   `json:"init_static"`
	InitEphemeral string   `json:"init_ephemeral"`
	RespPrologue  string   `json:"resp_prologue"`
	RespPSKs      []string `json:"resp_psks"`
	RespStatic    string   `json:"resp_static"`
	RespEphemeral string   `json:"resp_ephemeral"`
	HandshakeHash string   `json:"handshake_hash"`
	Messages      []struct {
		Payload    string `json:"payload"`
		Ciphertext string `json:"ciphertext"`
	} `json:"messages"`
}

func loadCacophony(t *testing.T) []cacophonyVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/cacophony.txt")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != cacophonySHA256 {
		t.Fatalf("testdata/cacophony.txt is not the pinned file")
	}
	var file struct {
		Vectors []cacophonyVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file.Vectors
}

// TestCacophonyVectors runs the official vectors of both Link protocols through flynn/noise.
func TestCacophonyVectors(t *testing.T) {
	found := map[string]bool{}
	for _, v := range loadCacophony(t) {
		if v.ProtocolName != SessionProtocol && v.ProtocolName != PairingProtocol {
			continue
		}
		found[v.ProtocolName] = true
		t.Run(v.ProtocolName, func(t *testing.T) {
			initCfg := SessionConfig(true, mustHex(t, v.InitPrologue), mustKeypair(t, mustHex(t, v.InitStatic)), nil)
			respCfg := SessionConfig(false, mustHex(t, v.RespPrologue), mustKeypair(t, mustHex(t, v.RespStatic)), nil)
			if v.ProtocolName == PairingProtocol {
				initCfg = PairingConfig(true, initCfg.Prologue, initCfg.StaticKeypair, mustHex(t, v.InitPSKs[0]), nil)
				respCfg = PairingConfig(false, respCfg.Prologue, respCfg.StaticKeypair, mustHex(t, v.RespPSKs[0]), nil)
			}
			checkProtocolName(t, initCfg, v.ProtocolName)
			// flynn/noise draws the ephemeral private key from Random, so a reader holding it fixes the key.
			initCfg.Random = bytes.NewReader(mustHex(t, v.InitEphemeral))
			respCfg.Random = bytes.NewReader(mustHex(t, v.RespEphemeral))

			payloads := make([][]byte, len(v.Messages))
			for i, m := range v.Messages {
				payloads[i] = mustHex(t, m.Payload)
			}
			res, err := run(initCfg, respCfg, payloads)
			if err != nil {
				t.Fatal(err)
			}
			for i, m := range v.Messages {
				if !bytes.Equal(res.messages[i].ciphertext, mustHex(t, m.Ciphertext)) {
					t.Errorf("message %d ciphertext differs", i)
				}
			}
			if !bytes.Equal(res.initHash, mustHex(t, v.HandshakeHash)) {
				t.Errorf("handshake hash differs")
			}
		})
	}
	for _, name := range []string{SessionProtocol, PairingProtocol} {
		if !found[name] {
			t.Errorf("no cacophony vector for %s", name)
		}
	}
}

// checkProtocolName confirms the configuration is the named Noise protocol. With an empty prologue the
// handshake hash before any message is SHA-256(h0), where h0 is the name zero-padded to 32 bytes, or its
// SHA-256 when longer (Noise rev 34, InitializeSymmetric then MixHash of the prologue).
func checkProtocolName(t *testing.T, cfg noise.Config, want string) {
	t.Helper()
	cfg.Prologue = nil
	hs, err := noise.NewHandshakeState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h0 := make([]byte, sha256.Size)
	if len(want) <= sha256.Size {
		copy(h0, want)
	} else {
		sum := sha256.Sum256([]byte(want))
		h0 = sum[:]
	}
	h1 := sha256.Sum256(h0)
	if !bytes.Equal(hs.ChannelBinding(), h1[:]) {
		t.Errorf("configuration is not %s", want)
	}
}
