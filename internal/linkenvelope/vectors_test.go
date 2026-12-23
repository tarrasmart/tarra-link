package linkenvelope_test

import (
	"encoding/hex"
	"testing"
	"testing/cryptotest"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkenvelope"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
)

const (
	envelopeFile       = "link-envelope.json"
	kotlinEnvelopeFile = "link-envelope-kotlin.json"
)

type sealed struct {
	Name      string          `json:"name"`
	Sender    string          `json:"sender"`
	Receiver  string          `json:"receiver"`
	Plaintext string          `json:"plaintext"`
	Info      string          `json:"info"`
	Envelope  linkvectors.Doc `json:"envelope"`
}

type openCase struct {
	Name       string          `json:"name"`
	Envelope   linkvectors.Doc `json:"envelope"`
	Receiver   string          `json:"receiver"`
	Known      []string        `json:"known"`
	NowMs      int64           `json:"nowMs"`
	Deliveries int             `json:"deliveries"`
	Error      string          `json:"error"`
}

type envelopeVectors struct {
	Description string     `json:"description"`
	Envelopes   []sealed   `json:"envelopes"`
	Cases       []openCase `json:"cases"`
}

// KotlinEnvelopes is the file :link:protocol writes with Tink, which Go must open.
type kotlinVectors struct {
	Description string   `json:"description"`
	Envelopes   []sealed `json:"envelopes"`
}

func header(kind string, from, to *linkvectors.Device, nonceLabel string) linkenvelope.Header {
	return linkenvelope.Header{
		Kind: kind, Room: "account:" + linkvectors.ID("account"), From: from.IDText(), To: to.IDText(),
		TS: linkvectors.NowMs, Nonce: linkvectors.Fixed(nonceLabel, linkenvelope.NonceLen),
	}
}

func generate(t *testing.T) envelopeVectors {
	cryptotest.SetGlobalRandom(t, 1)
	alice, bob := linkvectors.NewDevice("alice"), linkvectors.NewDevice("bob")
	v := envelopeVectors{
		Description: "Signalling envelopes from Go: HPKE base mode X25519/HKDF-SHA256/ChaCha20-Poly1305 to the " +
			"receiver's Noise key with info = \"tarra-link/envelope/v1\" || 0x00 || JCS(header) and no associated data, " +
			"then Ed25519 by the sender, context tarra-link/envelope/v1. Each case: deliver `deliveries` times to " +
			"`receiver`, which knows the identity keys of `known`; the last delivery gives `error`.",
	}
	plain := map[string]string{
		"offer": `{"caps":{"relay":true,"turn":false},"candidates":["candidate:1 1 udp 2122260223 192.168.1.20 50000 typ host"],"sdp":"v=0\r\na=fingerprint:sha-256 AB:CD\r\n","session":"` + linkvectors.ID("connection") + `"}`,
		"noise": `{"msg":"` + linkcodec.B64(linkvectors.Fixed("noise-msg", 32)) + `"}`,
	}
	for _, kind := range []string{"offer", "noise"} {
		h := header(kind, alice, bob, "envelope/"+kind)
		env, err := linkenvelope.Seal(h, []byte(plain[kind]), bob.Noise.Public(), alice.Identity)
		if err != nil {
			t.Fatal(err)
		}
		v.Envelopes = append(v.Envelopes, sealed{Name: kind, Sender: "alice", Receiver: "bob", Plaintext: plain[kind],
			Info: hex.EncodeToString(h.Info()), Envelope: env})
	}
	offer := map[string]any(v.Envelopes[0].Envelope)
	tamperedCt := linkcodec.Without(offer)
	ct, _ := linkcodec.FromB64(offer["ct"].(string))
	ct[0] ^= 1
	tamperedCt["ct"] = linkcodec.B64(ct)
	otherRoom := linkcodec.Without(offer, "sig")
	otherRoom["room"] = "account:" + linkvectors.ID("account-b")
	otherRoom = linkid.SignDoc(alice.Identity, linkid.ContextEnvelope, otherRoom)
	v2 := linkcodec.Without(offer, "sig")
	v2["v"] = int64(2)
	v2 = linkid.SignDoc(alice.Identity, linkid.ContextEnvelope, v2)
	known := []string{"alice"}
	now := int64(linkvectors.NowMs + 1000)
	v.Cases = []openCase{
		{Name: "valid", Envelope: offer, Receiver: "bob", Known: known, NowMs: now, Deliveries: 1},
		{Name: "replayed", Envelope: offer, Receiver: "bob", Known: known, NowMs: now, Deliveries: 2, Error: linkenvelope.CodeReplay},
		{Name: "stale", Envelope: offer, Receiver: "bob", Known: known, NowMs: linkvectors.NowMs + linkenvelope.ClockSkewMs + 1, Deliveries: 1, Error: linkenvelope.CodeStale},
		{Name: "early", Envelope: offer, Receiver: "bob", Known: known, NowMs: linkvectors.NowMs - linkenvelope.ClockSkewMs - 1, Deliveries: 1, Error: linkenvelope.CodeStale},
		{Name: "other-receiver", Envelope: offer, Receiver: "carol", Known: known, NowMs: now, Deliveries: 1, Error: linkenvelope.CodeNotForMe},
		{Name: "unknown-sender", Envelope: offer, Receiver: "bob", Known: []string{}, NowMs: now, Deliveries: 1, Error: linkcodec.CodeNotListed},
		{Name: "tampered-ciphertext", Envelope: tamperedCt, Receiver: "bob", Known: known, NowMs: now, Deliveries: 1, Error: linkcodec.CodeBadSignature},
		{Name: "header-moved", Envelope: otherRoom, Receiver: "bob", Known: known, NowMs: now, Deliveries: 1, Error: linkenvelope.CodeDecryptError},
		{Name: "newer-format", Envelope: v2, Receiver: "bob", Known: known, NowMs: now, Deliveries: 1, Error: linkcodec.CodeVersionUnsupported},
	}
	return v
}

func open(t *testing.T, receiver string, known []string, env map[string]any, nowMs int64, replay *linkenvelope.ReplayWindow) ([]byte, error) {
	t.Helper()
	r := linkvectors.NewDevice(receiver)
	o := &linkenvelope.Opener{
		Self: r.IDText(), NoiseKey: r.Noise, Replay: replay,
		SenderKey: func(from string) ([]byte, bool) {
			for _, k := range known {
				if d := linkvectors.NewDevice(k); d.IDText() == from {
					return d.Identity.Public(), true
				}
			}
			return nil, false
		},
	}
	_, plain, err := o.Open(env, nowMs)
	return plain, err
}

func checkSealed(t *testing.T, s sealed) {
	t.Helper()
	plain, err := open(t, s.Receiver, []string{s.Sender}, s.Envelope, linkvectors.NowMs, linkenvelope.NewReplayWindow())
	if err != nil || string(plain) != s.Plaintext {
		t.Errorf("%s: %v", s.Name, err)
	}
	// The signature is deterministic: the same signer over the same JCS gives the same bytes.
	resigned := linkid.SignDoc(linkvectors.NewDevice(s.Sender).Identity, linkid.ContextEnvelope, s.Envelope)
	if resigned["sig"] != s.Envelope["sig"] {
		t.Errorf("%s: signature bytes differ", s.Name)
	}
}

func TestEnvelopeVectors(t *testing.T) {
	linkvectors.Check(t, envelopeFile, generate(t))
	var v envelopeVectors
	linkvectors.Load(t, envelopeFile, &v)
	for _, s := range v.Envelopes {
		checkSealed(t, s)
	}
	for _, c := range v.Cases {
		replay := linkenvelope.NewReplayWindow()
		var err error
		for range c.Deliveries {
			_, err = open(t, c.Receiver, c.Known, c.Envelope, c.NowMs, replay)
		}
		if got := linkcodec.CodeOf(err); (c.Error == "" && err != nil) || (c.Error != "" && got != c.Error) {
			t.Errorf("%s: got %v, want %q", c.Name, err, c.Error)
		}
	}
}

func TestKotlinEnvelopes(t *testing.T) {
	var v kotlinVectors
	linkvectors.Load(t, kotlinEnvelopeFile, &v)
	if len(v.Envelopes) == 0 {
		t.Fatal("no Kotlin envelopes")
	}
	for _, s := range v.Envelopes {
		checkSealed(t, s)
	}
}

func TestReplayWindowExpiry(t *testing.T) {
	alice, bob := linkvectors.NewDevice("alice"), linkvectors.NewDevice("bob")
	h := header("bye", alice, bob, "envelope/bye")
	env, err := linkenvelope.Seal(h, []byte(`{"reason":"closed","session":"s"}`), bob.Noise.Public(), alice.Identity)
	if err != nil {
		t.Fatal(err)
	}
	w := linkenvelope.NewReplayWindow()
	if _, err := open(t, "bob", []string{"alice"}, env, linkvectors.NowMs, w); err != nil {
		t.Fatal(err)
	}
	other := linkenvelope.Header{Kind: "bye", Room: h.Room, From: h.From, To: h.To, TS: linkvectors.NowMs + linkenvelope.ReplayWindowMs + 1, Nonce: linkvectors.Fixed("x", 16)}
	env2, _ := linkenvelope.Seal(other, []byte(`{}`), bob.Noise.Public(), alice.Identity)
	if _, err := open(t, "bob", []string{"alice"}, env2, other.TS, w); err != nil {
		t.Fatal(err)
	}
	if _, err := linkenvelope.Seal(linkenvelope.Header{Kind: "unknown", Nonce: make([]byte, 16)}, nil, bob.Noise.Public(), alice.Identity); err == nil {
		t.Error("an unknown kind was sealed")
	}
}
