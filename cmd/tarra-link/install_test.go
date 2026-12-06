package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// fakeCurl serves the release from $FIXTURE: -O writes the URL's last part into the working folder, anything else
// prints the latest-release answer. No network is touched.
const fakeCurl = `#!/bin/sh
url=""
out=0
for a in "$@"; do
	case "$a" in
		-*O*) out=1 ;;
		-*) ;;
		*) url=$a ;;
	esac
done
name=${url##*/}
if [ "$out" = 1 ]; then cp "$FIXTURE/$name" "./$name"; else cat "$FIXTURE/latest.json"; fi
`

// release builds a signed release for this machine in a fixture folder and returns the folder, the install script
// with the test's release key, and the asset name. tamper changes the archive after SHA256SUMS was signed.
func release(t *testing.T, tamper bool) (string, string, string) {
	t.Helper()
	for _, tool := range []string{"sh", "ssh-keygen", "tar", "sha256sum", "awk", "install"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s (Linux)", tool)
		}
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("install.sh runs on Linux here")
	}
	dir := t.TempDir()
	fixture := filepath.Join(dir, "release")
	if err := os.MkdirAll(fixture, 0o755); err != nil {
		t.Fatal(err)
	}
	asset := "tarra-link_1.2.3_linux_" + runtime.GOARCH + ".tar.gz"

	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\necho tarra-link\n")
	if err := tw.WriteHeader(&tar.Header{Name: "tarra-link", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive.Bytes())
	sums := hex.EncodeToString(sum[:]) + "  " + asset + "\n"
	data := archive.Bytes()
	if tamper {
		data = append(append([]byte{}, data...), 0)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(fixture, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(asset, data)
	write("SHA256SUMS", []byte(sums))
	write("latest.json", []byte(`{"tag_name": "connector-v1.2.3"}`))

	key := filepath.Join(dir, "key")
	runTool(t, dir, nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key)
	runTool(t, fixture, nil, "ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", "tarra-link-release@tarrasmart.com", "SHA256SUMS")
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(pub))
	signer := fields[0] + " " + fields[1]

	// The committed line carries the real release signer; the fixture swaps in its own throwaway key, whatever
	// the line holds. TestReleaseFilesAgree checks the committed value against the signing session's output.
	script := read(t, "../../install.sh")
	signerLine := regexp.MustCompile(`(?m)^RELEASE_SIGNER='[^']*'$`)
	if len(signerLine.FindAllString(script, -1)) != 1 {
		t.Fatal("install.sh must have exactly one RELEASE_SIGNER='...' line")
	}
	script = signerLine.ReplaceAllLiteralString(script, "RELEASE_SIGNER='"+signer+"'")
	installer := filepath.Join(dir, "install.sh")
	if err := os.WriteFile(installer, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, installer, asset
}

func runTool(t *testing.T, dir string, env []string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func install(t *testing.T, dir, installer string) (string, error) {
	t.Helper()
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", installer)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home,
		"FIXTURE="+filepath.Join(dir, "release"),
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// A changed archive stops the install with the message before anything is unpacked: no binary lands in the
// install folder and the download is deleted with the work folder. The untouched release installs (the control).
func TestInstallScriptRefusesAnArchiveThatDoesNotMatchItsChecksum(t *testing.T) {
	dir, installer, _ := release(t, true)
	out, err := install(t, dir, installer)
	if err == nil {
		t.Fatalf("a tampered archive installed:\n%s", out)
	}
	if !strings.Contains(out, "The download doesn't match its checksum. Don't run it.") {
		t.Fatalf("missing the checksum mismatch message:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "home", ".local", "bin", "tarra-link")); !os.IsNotExist(err) {
		t.Fatal("a binary was installed from a tampered archive")
	}

	good, goodInstaller, _ := release(t, false)
	out, err = install(t, good, goodInstaller)
	if err != nil {
		t.Fatalf("the untouched release did not install: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(good, "home", ".local", "bin", "tarra-link")); err != nil {
		t.Fatalf("no binary after a good install: %v\n%s", err, out)
	}
}
