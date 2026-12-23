package linkxfer

import (
	"path"
	"regexp"
	"strings"
)

// The credential deny list as the phone's `:core:security` CredentialDenyList holds it,
// home-relative, plus the connector's own settings folder. A folder entry covers everything below
// it except the names it keeps.
type denyEntry struct {
	path       []string
	folder     bool
	keepNames  map[string]bool
	keepSuffix string
}

var denyList = []denyEntry{
	{path: seg(".claude/.credentials.json")},
	{path: seg(".codex/auth.json")},
	{path: seg(".gemini/oauth_creds.json")},
	{path: seg(".config/tarra/keys"), folder: true},
	{path: seg(".ssh"), folder: true, keepNames: map[string]bool{"known_hosts": true, "config": true}, keepSuffix: ".pub"},
	{path: seg(".config/gh/hosts.yml")},
	{path: seg(".netrc")},
	{path: seg(".git-credentials")},
	{path: seg(".aws/credentials")},
	{path: seg(".config/gcloud"), folder: true},
	{path: seg(".azure"), folder: true},
	{path: seg(".docker/config.json")},
	{path: seg(".npmrc")},
	{path: seg(".pypirc")},
	{path: seg(".config/.wrangler/config"), folder: true},
	{path: seg(".wrangler/config"), folder: true},
	{path: seg(".local/share/com.vercel.cli/auth.json")},
	{path: seg(".vercel/auth.json")},
	{path: seg(".config/netlify/config.json")},
	{path: seg(".netlify/config.json")},
	{path: seg(".config/configstore/firebase-tools.json")},
	{path: seg(".config/tarra-link"), folder: true},
}

// Names that are credentials wherever they are (the phone's CredentialFiles), and secret files.
var (
	credentialNames = map[string]bool{
		".netrc": true, ".git-credentials": true, ".npmrc": true, ".pypirc": true, ".credentials.json": true,
		"oauth_creds.json": true,
	}
	sshPrivate  = regexp.MustCompile(`^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$`)
	envExamples = map[string]bool{".env.example": true, ".env.sample": true, ".env.template": true, ".env.dist": true}
)

const appFolder = ".tarra"

func seg(p string) []string { return strings.Split(p, "/") }

// Excluded reports whether a relative name must never travel: a credential file, AI Code's keys, a
// project's secret file or `.tarra/` app data. A name is checked as if any of its trailing parts sat in a home folder,
// so a copied home inside a project is covered too.
func Excluded(name string) bool {
	parts := strings.Split(name, "/")
	last := parts[len(parts)-1]
	if credentialNames[last] || sshPrivate.MatchString(last) {
		return true
	}
	if (last == ".env" || strings.HasPrefix(last, ".env.")) && !envExamples[last] {
		return true
	}
	for _, p := range parts[:len(parts)-1] {
		if p == appFolder {
			return true
		}
	}
	for i := range parts {
		if denied(parts[i:]) {
			return true
		}
	}
	return false
}

// ExcludedBy is Excluded joined by extra home-relative globs, the recipe bundle's credential paths
// (Bundle.CredentialPaths). Each part of a glob matches one part of a name (`*`, `?` and classes as
// path.Match); a glob that matches a folder covers everything below it. Like the built-in list, every trailing part of a
// name is checked, so a copied home inside a project is covered too.
func ExcludedBy(name string, extra []string) bool {
	if Excluded(name) {
		return true
	}
	parts := strings.Split(name, "/")
	for _, g := range extra {
		glob := seg(g)
		for i := range parts {
			if globCovers(glob, parts[i:]) {
				return true
			}
		}
	}
	return false
}

func globCovers(glob, rel []string) bool {
	if len(rel) < len(glob) {
		return false
	}
	for i, g := range glob {
		if ok, err := path.Match(g, rel[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

func denied(rel []string) bool {
	for _, e := range denyList {
		if len(rel) < len(e.path) || !equal(rel[:len(e.path)], e.path) {
			continue
		}
		if !e.folder {
			if len(rel) == len(e.path) {
				return true
			}
			continue
		}
		rest := rel[len(e.path):]
		if len(rest) == 0 {
			continue
		}
		if len(rest) == 1 && (e.keepNames[rest[0]] || (e.keepSuffix != "" && strings.HasSuffix(rest[0], e.keepSuffix) && rest[0] != e.keepSuffix)) {
			continue
		}
		return true
	}
	return false
}

func equal(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
