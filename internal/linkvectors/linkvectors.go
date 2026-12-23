// Package linkvectors builds the fixtures of the shared Link test vectors and reads and writes
// the vector files. Tests only: every value here is derived from a public label, so it protects nothing.
//
// The files live in internal/linknoise/testdata/ of this module (the documented gitleaks path for Link interop
// keys); the Kotlin tests of :link:protocol read the same files. `go test ./internal/... -args -update` rewrites them.
package linkvectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

var update = flag.Bool("update", false, "rewrite the shared Link vector files")

// Fixed times of every vector: "now" and the bindings' notAfter (now + 30 days), Unix ms.
const (
	NowMs      = 1795400000000
	NotAfterMs = NowMs + linkid.BindingLifetimeMs
)

// Fixed is SHA-256("tarra-link/vectors/v1/" || label), cut to n bytes (n ≤ 32).
func Fixed(label string, n int) []byte {
	sum := sha256.Sum256([]byte("tarra-link/vectors/v1/" + label))
	return sum[:n]
}

// ID is a fixed 16-byte ID as its 26-character text.
func ID(label string) string { return linkcodec.EncodeID(Fixed(label, linkcodec.IDLen)) }

// Device is a fixture device: ID, identity key, Noise key and binding from labels "<label>/device-id",
// "<label>/identity" and "<label>/noise".
type Device struct {
	Label    string
	ID       []byte
	Identity *linkid.Identity
	Noise    *linkid.NoiseKey
	Binding  linkid.Binding
}

// NewDevice builds the fixture device of a label.
func NewDevice(label string) *Device {
	return NewDeviceKeys(label, label+"/identity", label+"/noise")
}

// NewDeviceKeys builds a fixture device with the identity and Noise keys of other labels.
func NewDeviceKeys(label, identityLabel, noiseLabel string) *Device {
	d := &Device{Label: label, ID: Fixed(label+"/device-id", linkcodec.IDLen)}
	d.Identity = linkid.IdentityFromSeed(Fixed(identityLabel, 32))
	noise, err := linkid.NoiseKeyFromPrivate(Fixed(noiseLabel, 32))
	if err != nil {
		panic(err)
	}
	d.Noise = noise
	d.Binding = linkid.NewBinding(d.Identity, d.ID, noise.Public(), NotAfterMs)
	return d
}

// IDText is the device ID as text.
func (d *Device) IDText() string { return linkcodec.EncodeID(d.ID) }

func path(name string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "linknoise", "testdata", name)
}

// Check compares the generated vectors with the stored file, or rewrites the file with -update.
func Check(t *testing.T, name string, generated any) {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(generated); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if *update {
		if err := os.WriteFile(path(name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(path(name))
	if err != nil {
		t.Fatalf("%s: %v (run with -args -update)", name, err)
	}
	if !bytes.Equal(stored, b) {
		t.Fatalf("%s differs from the generated vectors; regenerate with -args -update and check the diff", name)
	}
}

// Load reads a stored vector file into v.
func Load(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(path(name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// Exists tells whether a vector file is present (the Kotlin-written envelope file may come later).
func Exists(name string) bool {
	_, err := os.Stat(path(name))
	return err == nil
}

// Doc is a JSON document inside a vector file, read and written with the protocol's strict JSON (integers stay
// integers).
type Doc map[string]any

// MarshalJSON writes the document as JCS.
func (d Doc) MarshalJSON() ([]byte, error) { return linkcodec.JCS(map[string]any(d)), nil }

// UnmarshalJSON reads the document strictly.
func (d *Doc) UnmarshalJSON(b []byte) error {
	m, err := linkcodec.ParseObject(b)
	if err != nil {
		return err
	}
	*d = m
	return nil
}
