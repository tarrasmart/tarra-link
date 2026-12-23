package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLicenceFileNames(t *testing.T) {
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENCE", "license.txt", "COPYING", "NOTICE", "PATENTS", "LICENSE-MIT"} {
		if !licenceFile.MatchString(name) {
			t.Errorf("%s is a licence file", name)
		}
	}
	for _, name := range []string{"README.md", "go.mod", "licensed.go", "notices.go"} {
		if licenceFile.MatchString(name) {
			t.Errorf("%s is not a licence file", name)
		}
	}
}

func TestSectionCopiesEveryLicenceFileAndRefusesNone(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Copyright 2020 A\r\nMIT terms"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte("notice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := section(&b, "example.com/a v1.0.0", "https://example.com/a", dir); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"example.com/a v1.0.0", "--- LICENSE ---", "Copyright 2020 A\nMIT terms\n", "--- NOTICE ---"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if err := section(&b, "example.com/empty v1.0.0", "https://example.com/empty", t.TempDir()); err == nil {
		t.Error("a module without a licence file must fail")
	}
}

func TestNoticesOfTheRealProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("lists the module graph")
	}
	text, err := notices("github.com/tarrasmart/tarra-link/cmd/tarra-link")
	if err != nil {
		t.Skipf("module cache not available here: %v", err)
	}
	for _, want := range []string{"Go standard library and runtime", "github.com/pion/webrtc/v4", "github.com/flynn/noise", "golang.org/x/crypto"} {
		if !bytes.Contains(text, []byte(want)) {
			t.Errorf("THIRD_PARTY_NOTICES.txt lacks %s", want)
		}
	}
}
