package linkid_test

import (
	"encoding/hex"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
)

const keysFile = "link-keys.json"

type deviceVector struct {
	Label       string          `json:"label"`
	DeviceID    string          `json:"deviceId"`
	IdentityKey string          `json:"identityKey"`
	NoiseKey    string          `json:"noiseKey"`
	Binding     linkvectors.Doc `json:"binding"`
	Fingerprint string          `json:"fingerprint"`
}

type hexText struct {
	Hex  string `json:"hex"`
	Text string `json:"text"`
}

type jcsVector struct {
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
}

type keysVectors struct {
	Description string           `json:"description"`
	Derivation  string           `json:"derivation"`
	NowMs       int64            `json:"nowMs"`
	NotAfterMs  int64            `json:"notAfterMs"`
	Devices     []deviceVector   `json:"devices"`
	IDs         []hexText        `json:"ids"`
	Codes       []hexText        `json:"codes"`
	JCS         []jcsVector      `json:"jcs"`
	JCSInvalid  []string         `json:"jcsInvalid"`
	Recovery    recoveryVector   `json:"recovery"`
	SignedDoc   signedDocVector  `json:"signedDoc"`
	BadBindings []badBindingCase `json:"badBindings"`
}

type recoveryVector struct {
	CodeLabel string `json:"codeLabel"`
	Code      string `json:"code"`
	PublicKey string `json:"publicKey"`
}

type signedDocVector struct {
	Signer  string          `json:"signer"`
	Context string          `json:"context"`
	Doc     linkvectors.Doc `json:"doc"`
	Message string          `json:"message"`
}

type badBindingCase struct {
	Name     string          `json:"name"`
	Device   string          `json:"device"`
	Binding  linkvectors.Doc `json:"binding"`
	NowMs    int64           `json:"nowMs"`
	Expected string          `json:"error"`
}

var jcsInputs = []string{
	`{"b":2,"a":1,"c":{"z":[true,false,null],"y":"x"}}`,
	`{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}`,
	`{"s":"quote \" backslash \\ slash \/ tab \t nl \n bell \u0007 del \u007f é  "}`,
	`[ -9007199254740991 , 0 , 9007199254740991 , "" , {} , [] ]`,
}

var jcsInvalid = []string{
	`{"a":1,"a":2}`,
	`{"a":1.5}`,
	`{"a":1e3}`,
	`{"a":01}`,
	`{"a":-0}`,
	`{"a":9007199254740992}`,
	`{"a":"\ud800"}`,
	`{"a":"\udc00\ud800"}`,
	`{"a":1} x`,
	`{"a":"tab	inside"}`,
	`{'a':1}`,
}

func generateKeys(t *testing.T) keysVectors {
	v := keysVectors{
		Description: "Link keys, IDs, codes, JCS and the signing rule. Hex for raw bytes; JSON documents as objects.",
		Derivation:  `every private value is SHA-256("tarra-link/vectors/v1/" || label) cut to the length used: "<device>/identity" (Ed25519 seed), "<device>/noise" (X25519 private), "<device>/device-id" (16 bytes); never use them outside tests`,
		NowMs:       linkvectors.NowMs,
		NotAfterMs:  linkvectors.NotAfterMs,
	}
	for _, label := range []string{"alice", "bob"} {
		d := linkvectors.NewDevice(label)
		v.Devices = append(v.Devices, deviceVector{
			Label:       label,
			DeviceID:    d.IDText(),
			IdentityKey: linkcodec.B64(d.Identity.Public()),
			NoiseKey:    linkcodec.B64(d.Noise.Public()),
			Binding:     d.Binding.Doc(),
			Fingerprint: linkid.Fingerprint(d.Identity.Public()),
		})
	}
	for _, b := range [][]byte{make([]byte, 16), bytesOf(0xff, 16), linkvectors.Fixed("id", 16)} {
		v.IDs = append(v.IDs, hexText{Hex: hex.EncodeToString(b), Text: linkcodec.EncodeID(b)})
	}
	for _, b := range [][]byte{linkvectors.Fixed("pairing/secret", 10), linkvectors.Fixed("recovery", 15)} {
		v.Codes = append(v.Codes, hexText{Hex: hex.EncodeToString(b), Text: linkcodec.EncodeCode(b)})
	}
	for _, in := range jcsInputs {
		parsed, err := linkcodec.ParseJSON([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		v.JCS = append(v.JCS, jcsVector{Input: in, Canonical: string(linkcodec.JCS(parsed))})
	}
	v.JCSInvalid = jcsInvalid
	rec, err := linkid.RecoveryKey(linkvectors.Fixed("recovery", 15))
	if err != nil {
		t.Fatal(err)
	}
	v.Recovery = recoveryVector{
		CodeLabel: "recovery",
		Code:      linkcodec.EncodeCode(linkvectors.Fixed("recovery", 15)),
		PublicKey: linkcodec.B64(rec.Public()),
	}
	alice := linkvectors.NewDevice("alice")
	doc := map[string]any{"v": int64(1), "shareId": linkvectors.ID("share"), "role": "view", "expiresAt": int64(linkvectors.NowMs + 3600000),
		"createdAt": int64(linkvectors.NowMs), "scope": map[string]any{"type": "session", "id": linkvectors.ID("session")},
		"recipient": map[string]any{"accountId": linkvectors.ID("account-b"), "deviceId": linkvectors.NewDevice("bob").IDText(),
			"identityKey": linkcodec.B64(linkvectors.NewDevice("bob").Identity.Public())}}
	signed := linkid.SignDoc(alice.Identity, linkid.ContextGrant, doc)
	v.SignedDoc = signedDocVector{
		Signer: "alice", Context: linkid.ContextGrant, Doc: signed,
		Message: hex.EncodeToString(linkid.SignedMessage(linkid.ContextGrant, signed)),
	}

	bob := linkvectors.NewDevice("bob")
	other := linkvectors.NewDeviceKeys("bob", "mallory/identity", "bob/noise")
	tampered := bob.Binding.Doc()
	tampered["notAfter"] = int64(linkvectors.NotAfterMs + 1)
	v.BadBindings = []badBindingCase{
		{Name: "valid", Device: "bob", Binding: bob.Binding.Doc(), NowMs: linkvectors.NowMs, Expected: ""},
		{Name: "tampered", Device: "bob", Binding: tampered, NowMs: linkvectors.NowMs, Expected: linkcodec.CodeBadSignature},
		{Name: "other-identity", Device: "bob", Binding: other.Binding.Doc(), NowMs: linkvectors.NowMs, Expected: linkcodec.CodeBadSignature},
		{Name: "other-device", Device: "alice", Binding: bob.Binding.Doc(), NowMs: linkvectors.NowMs, Expected: linkcodec.CodeVerifyFailed},
		{Name: "expired", Device: "bob", Binding: bob.Binding.Doc(), NowMs: linkvectors.NotAfterMs + 1, Expected: "expired"},
	}
	return v
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// checkBinding is the verifier's view used by the vectors: signature and device, then expiry.
func checkBinding(identityKey, deviceID []byte, doc map[string]any, nowMs int64) string {
	b, err := linkid.ParseBinding(doc)
	if err != nil {
		return linkcodec.CodeOf(err)
	}
	if err := b.Verify(identityKey, deviceID); err != nil {
		return linkcodec.CodeOf(err)
	}
	if b.Expired(nowMs) {
		return "expired"
	}
	return ""
}

func TestKeysVectors(t *testing.T) {
	generated := generateKeys(t)
	linkvectors.Check(t, keysFile, generated)

	var stored keysVectors
	linkvectors.Load(t, keysFile, &stored)
	for _, in := range stored.JCSInvalid {
		if _, err := linkcodec.ParseJSON([]byte(in)); linkcodec.CodeOf(err) != linkcodec.CodeMalformed {
			t.Errorf("%s: accepted", in)
		}
	}
	for _, c := range stored.BadBindings {
		d := linkvectors.NewDevice(c.Device)
		bob := linkvectors.NewDevice("bob")
		if got := checkBinding(bob.Identity.Public(), d.ID, c.Binding, c.NowMs); got != c.Expected {
			t.Errorf("%s: got %q, want %q", c.Name, got, c.Expected)
		}
	}
	signer := linkvectors.NewDevice(stored.SignedDoc.Signer)
	if err := linkid.VerifyDoc(signer.Identity.Public(), stored.SignedDoc.Context, stored.SignedDoc.Doc); err != nil {
		t.Errorf("signed document: %v", err)
	}
	for _, c := range stored.Codes {
		b, _ := hex.DecodeString(c.Hex)
		got, err := linkcodec.DecodeCode(c.Text, len(b))
		if err != nil || hex.EncodeToString(got) != c.Hex {
			t.Errorf("code %s: %x %v", c.Text, got, err)
		}
	}
}

func TestCodeReading(t *testing.T) {
	secret := linkvectors.Fixed("pairing/secret", 10)
	code := linkcodec.EncodeCode(secret)
	for _, typed := range []string{code, "  " + code + " ", replaceOnes(code)} {
		got, err := linkcodec.DecodeCode(typed, 10)
		if err != nil || hex.EncodeToString(got) != hex.EncodeToString(secret) {
			t.Errorf("%q: %x %v", typed, got, err)
		}
	}
	if _, err := linkcodec.DecodeCode("7KQ2-M9XD-4TFH-0RWU", 10); err == nil {
		t.Error("U is not a Crockford digit")
	}
	if _, err := linkcodec.DecodeID("81jd8x4m2q7c9v3k5t6w8y0zab"); err == nil {
		t.Error("an ID over 128 bits was accepted")
	}
	if _, err := linkcodec.DecodeID("01JD8X4M2Q7C9V3K5T6W8Y0ZAB"); err == nil {
		t.Error("an uppercase ID was accepted")
	}
}

func replaceOnes(code string) string {
	out := []byte(code)
	for i, c := range out {
		switch c {
		case '1':
			out[i] = 'l'
		case '0':
			out[i] = 'O'
		default:
			if c >= 'A' && c <= 'Z' {
				out[i] = c + 'a' - 'A'
			}
		}
	}
	return string(out)
}
