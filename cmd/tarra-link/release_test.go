package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The install scripts and the GoReleaser config agree on the release key, the signature namespace and the artefact
// names; a release build (TARRA_LINK_RELEASE=1) needs the key in both scripts.
func TestReleaseFilesAgree(t *testing.T) {
	sh, ps, gr := read(t, "../../install.sh"), read(t, "../../install.ps1"), read(t, "../../.goreleaser.yaml")
	shKey := regexp.MustCompile(`(?m)^RELEASE_SIGNER='([^']*)'$`).FindStringSubmatch(sh)
	psKey := regexp.MustCompile(`(?m)^\$ReleaseSigner = '([^']*)'$`).FindStringSubmatch(ps)
	if shKey == nil || psKey == nil || shKey[1] != psKey[1] {
		t.Fatalf("release key differs between install.sh and install.ps1")
	}
	if os.Getenv("TARRA_LINK_RELEASE") == "1" && !strings.HasPrefix(shKey[1], "ssh-ed25519 ") {
		t.Fatal("a release needs the release key's ssh-ed25519 line in both install scripts")
	}
	const ns = "tarra-link-release@tarrasmart.com"
	for name, s := range map[string]string{"install.sh": sh, "install.ps1": ps, ".goreleaser.yaml": gr} {
		if !strings.Contains(s, ns) {
			t.Fatalf("%s lacks the signature namespace", name)
		}
	}
	for _, want := range []string{`name_template: "tarra-link_{{ .Version }}_{{ .Os }}_{{ .Arch }}"`, "name_template: SHA256SUMS", "-trimpath", "-buildvcs=false", "CGO_ENABLED=0"} {
		if !strings.Contains(gr, want) {
			t.Fatalf(".goreleaser.yaml lacks %s", want)
		}
	}
	if !strings.Contains(sh, `asset="tarra-link_${version}_${os}_${arch}.tar.gz"`) || !strings.Contains(ps, `$asset = "tarra-link_${version}_windows_${arch}.zip"`) {
		t.Fatal("install scripts download other artefact names")
	}
	if !strings.Contains(sh, "The download doesn't match its checksum. Don't run it.") || !strings.Contains(ps, "The download doesn't match its checksum. Don't run it.") {
		t.Fatal("install scripts lack the checksum mismatch message")
	}
}
