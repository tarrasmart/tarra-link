// Command notices writes THIRD_PARTY_NOTICES.txt for the tarra-link release archives: the licence and notice files of
// the Go toolchain and of every module linked into cmd/tarra-link on any release target, as MIT, BSD and ISC ask for
// binary distributions. Run from the module root (GoReleaser's before hook):
//
//	go run ./tools/notices -o THIRD_PARTY_NOTICES.txt
//
// The output is sorted and holds no time, so two runs on one commit give the same file. It fails when a linked module
// carries no licence file.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The release targets of .goreleaser.yaml: a module may be linked on one operating system only.
var targets = []string{"linux", "darwin", "windows"}

var licenceFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([._-].*)?$`)

type module struct {
	Path    string
	Version string
	Dir     string
	Main    bool
}

type pkg struct {
	Module *module
}

func main() {
	out := flag.String("o", "THIRD_PARTY_NOTICES.txt", "output file")
	target := flag.String("pkg", "./cmd/tarra-link", "the program whose linked modules are listed")
	flag.Parse()
	text, err := notices(*target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, text, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func notices(target string) ([]byte, error) {
	modules := map[string]module{}
	for _, goos := range targets {
		linked, err := linkedModules(target, goos)
		if err != nil {
			return nil, err
		}
		for _, m := range linked {
			modules[m.Path+"@"+m.Version] = m
		}
	}
	keys := make([]string, 0, len(modules))
	for k := range modules {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b bytes.Buffer
	b.WriteString("Third-party notices for tarra-link\n\n")
	b.WriteString("tarra-link is built with the Go toolchain and links the modules below. Each section holds the\n")
	b.WriteString("licence and notice files the module publishes, unchanged.\n")

	goroot, err := goEnv("GOROOT")
	if err != nil {
		return nil, err
	}
	version, err := goEnv("GOVERSION")
	if err != nil {
		return nil, err
	}
	if err := section(&b, "Go standard library and runtime "+version, "https://go.dev/", goroot); err != nil {
		return nil, err
	}
	for _, k := range keys {
		m := modules[k]
		if err := section(&b, m.Path+" "+m.Version, "https://"+m.Path, m.Dir); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

func linkedModules(target, goos string) ([]module, error) {
	cmd := exec.Command("go", "list", "-deps", "-json=Module", target)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list for %s: %v: %s", goos, err, strings.TrimSpace(stderr.String()))
	}
	var linked []module
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var p pkg
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if p.Module != nil && !p.Module.Main {
			linked = append(linked, *p.Module)
		}
	}
	return linked, nil
}

func goEnv(name string) (string, error) {
	raw, err := exec.Command("go", "env", name).Output()
	if err != nil {
		return "", fmt.Errorf("go env %s: %v", name, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func section(b *bytes.Buffer, title, source, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%s: %v (run go mod download)", title, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && licenceFile.MatchString(e.Name()) {
			files = append(files, e.Name())
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("%s: no licence file in %s", title, dir)
	}
	sort.Strings(files)
	fmt.Fprintf(b, "\n%s\n%s\nSource: %s\n", strings.Repeat("=", 78), title, source)
	for _, name := range files {
		text, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "\n--- %s ---\n\n%s", name, bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n")))
		if !bytes.HasSuffix(text, []byte("\n")) {
			b.WriteString("\n")
		}
	}
	return nil
}
