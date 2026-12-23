// Package recipes reads the signed recipe bundle on the connector: it fetches
// `bundle.json` and `bundle.sig`, checks the Ed25519 signature with the pinned release keys over the exact bytes,
// the JCS form, the schema and the sequence number, and exposes what the connector uses: `minLink`, `link`, the
// agents whose health check passes, and their hook templates with `{hook}` = `tarra-link hook`.
package recipes

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Signing context of the bundle.
const contextBundle = "tarra-code/recipe-bundle/v1"

// Limits and schema.
const (
	MaxBundle     = 2 << 20
	SchemaVersion = 1
	maxAgents     = 32
)

// URLs of the bundle, GitHub first, then the mirror.
var URLs = [][2]string{
	{"https://github.com/tarrasmart/ai-code-recipes/releases/latest/download/bundle.json", "https://github.com/tarrasmart/ai-code-recipes/releases/latest/download/bundle.sig"},
	{"https://tarrasmart-code-recipes.pages.dev/bundle.json", "https://tarrasmart-code-recipes.pages.dev/bundle.sig"},
}

// Failure codes of acceptance (table).
const (
	CodeTooLarge     = "too_large"
	CodeBadSignature = "bad_signature"
	CodeBadFormat    = "bad_format"
	CodeSchemaNew    = "schema_new"
	CodeSchemaOld    = "schema_old"
	CodeRollback     = "rollback"
)

// ParseKeys reads pinned release keys written as `kid=<base64url 32 bytes>` items separated by commas (the value the
// release build passes with -ldflags; current and next).
func ParseKeys(s string) (map[string][]byte, error) {
	keys := map[string][]byte{}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		kid, b64, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("release key %q", item)
		}
		k, err := linkcodec.FromB64Len(b64, ed25519.PublicKeySize)
		if err != nil {
			return nil, err
		}
		keys[kid] = k
	}
	return keys, nil
}

// Launch is a recipe's launch block.
type Launch struct {
	Argv []string          `json:"argv"`
	Env  map[string]string `json:"env"`
	Args []string          `json:"args"`
}

// Health is a recipe's health check.
type Health struct {
	Argv           []string `json:"argv"`
	VersionPattern string   `json:"versionPattern"`
	TimeoutMs      int64    `json:"timeoutMs"`
}

// HookFile is one entry of `hooks.files`.
type HookFile struct {
	Target     string          `json:"target"`
	Path       string          `json:"path"`
	Format     string          `json:"format"`
	Content    json.RawMessage `json:"content"`
	LaunchArgs []string        `json:"launchArgs"`
}

// Event is one entry of `hooks.events`.
type Event struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Decide      string `json:"decide"`
	TextPointer string `json:"textPointer"`
}

// Output is one rendered decision (`decisionOutput[event][result]`).
type Output struct {
	Stdout json.RawMessage `json:"stdout"`
	Stderr string          `json:"stderr"`
	Exit   int             `json:"exit"`
}

// Tool maps an agent tool to what the approval shows.
type Tool struct {
	Action  string `json:"action"`
	Command string `json:"command"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Hooks is a recipe's hook block.
type Hooks struct {
	Files          []HookFile                   `json:"files"`
	Events         map[string]Event             `json:"events"`
	DecisionOutput map[string]map[string]Output `json:"decisionOutput"`
	ToolMap        map[string]Tool              `json:"toolMap"`
	TimeoutSeconds int                          `json:"timeoutSeconds"`
}

// SignIn is the part of a recipe's sign-in block the connector reads: where the tool keeps its credentials.
type SignIn struct {
	CredentialPaths []string `json:"credentialPaths"`
}

// Recipe is the part of a recipe the connector reads.
type Recipe struct {
	ID     string  `json:"id"`
	Kind   string  `json:"kind"`
	Launch Launch  `json:"launch"`
	Health Health  `json:"health"`
	Hooks  *Hooks  `json:"hooks"`
	SignIn *SignIn `json:"signIn"`
	// CredentialPaths is a deploy tool's own list.
	CredentialPaths []string `json:"credentialPaths"`
}

// Bundle is an accepted bundle.
type Bundle struct {
	SchemaVersion int64    `json:"schemaVersion"`
	BundleVersion int64    `json:"bundleVersion"`
	CreatedAt     int64    `json:"createdAt"`
	Recipes       []Recipe `json:"recipes"`
	Config        struct {
		MinLink string `json:"minLink"`
		Link    string `json:"link"`
	} `json:"config"`
	GuardRules struct {
		DenyPaths []string `json:"denyPaths"`
	} `json:"guardRules"`
	Raw []byte `json:"-"`
	Sig []byte `json:"-"`
}

// Verify runs the acceptance steps on the received bytes; held is the bundleVersion in use (0: none).
func Verify(raw, sig []byte, keys map[string][]byte, held int64) (*Bundle, error) {
	if len(raw) > MaxBundle || len(sig) > 1024 {
		return nil, linkcodec.Fail(CodeTooLarge, "bundle %d bytes", len(raw))
	}
	var s struct {
		Kid string `json:"kid"`
		Sig string `json:"sig"`
	}
	if err := json.Unmarshal(sig, &s); err != nil {
		return nil, linkcodec.Fail(CodeBadSignature, "bundle.sig")
	}
	key, ok := keys[s.Kid]
	signature, err := linkcodec.FromB64Len(s.Sig, ed25519.SignatureSize)
	if !ok || err != nil || !ed25519.Verify(key, append([]byte(contextBundle+"\x00"), raw...), signature) {
		return nil, linkcodec.Fail(CodeBadSignature, "the signature does not verify")
	}
	doc, err := linkcodec.ParseJSON(raw)
	if err != nil || !bytes.Equal(linkcodec.JCS(doc), raw) {
		return nil, linkcodec.Fail(CodeBadFormat, "bundle.json is not in its JCS form")
	}
	b := &Bundle{Raw: raw, Sig: sig}
	if err := json.Unmarshal(raw, b); err != nil {
		return nil, linkcodec.Fail(CodeBadFormat, "bundle.json: %v", err)
	}
	switch {
	case b.SchemaVersion > SchemaVersion:
		return nil, linkcodec.Fail(CodeSchemaNew, "schema %d", b.SchemaVersion)
	case b.SchemaVersion < SchemaVersion-1:
		return nil, linkcodec.Fail(CodeSchemaOld, "schema %d", b.SchemaVersion)
	case b.BundleVersion <= held:
		return nil, linkcodec.Fail(CodeRollback, "bundle %d is not newer than %d", b.BundleVersion, held)
	}
	for _, r := range b.Recipes {
		if r.ID == "" || (r.Kind == "agent" && len(r.Launch.Argv) == 0) {
			return nil, linkcodec.Fail(CodeBadFormat, "recipe %q", r.ID)
		}
		if r.Hooks != nil {
			for _, f := range r.Hooks.Files {
				for _, p := range append([]string{f.Path}, f.LaunchArgs...) {
					if strings.Contains(p, "..") {
						return nil, linkcodec.Fail(CodeBadFormat, "recipe %q hook path", r.ID)
					}
				}
			}
		}
	}
	return b, nil
}

// Fetch downloads bundle.json and bundle.sig, GitHub first and the mirror when GitHub fails.
func Fetch(ctx context.Context, client *http.Client, userAgent string) (raw, sig []byte, err error) {
	for _, u := range URLs {
		if raw, err = get(ctx, client, u[0], userAgent, MaxBundle); err != nil {
			continue
		}
		if sig, err = get(ctx, client, u[1], userAgent, 1024); err != nil {
			continue
		}
		return raw, sig, nil
	}
	return nil, nil, err
}

func get(ctx context.Context, client *http.Client, u, ua string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, linkcodec.Fail(CodeTooLarge, "%s over %d bytes", u, limit)
	}
	return b, nil
}

// Agent returns the agent recipe with that ID.
func (b *Bundle) Agent(id string) (*Recipe, bool) {
	for i := range b.Recipes {
		if b.Recipes[i].ID == id && b.Recipes[i].Kind == "agent" {
			return &b.Recipes[i], true
		}
	}
	return nil, false
}

// maxCredentialPaths bounds what a bundle adds to the deny list: 200 deny paths plus 16 per recipe.
const maxCredentialPaths = 4096

// CredentialPaths are the bundle's home-relative credential globs for the transfer deny list: guardRules.denyPaths,
// every recipe's signIn.credentialPaths and a deploy tool's credentialPaths, with "~/" removed, sorted and without
// repeats. A path that is not home-relative, is empty or climbs out with ".." is skipped; the built-in list applies
// whatever the bundle holds.
func (b *Bundle) CredentialPaths() []string {
	if b == nil {
		return nil
	}
	all := append([]string(nil), b.GuardRules.DenyPaths...)
	for _, r := range b.Recipes {
		if r.SignIn != nil {
			all = append(all, r.SignIn.CredentialPaths...)
		}
		all = append(all, r.CredentialPaths...)
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range all {
		rel, ok := strings.CutPrefix(p, "~/")
		if !ok || rel == "" || seen[rel] || len(out) >= maxCredentialPaths {
			continue
		}
		bad := false
		for _, part := range strings.Split(rel, "/") {
			if part == "" || part == "." || part == ".." {
				bad = true
			}
		}
		if bad {
			continue
		}
		seen[rel] = true
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// Healthy runs each agent's health check (argv without a shell, its timeout, its version pattern) and returns the IDs
// that pass, at most 32.
func (b *Bundle) Healthy(ctx context.Context) []string {
	var out []string
	for _, r := range b.Recipes {
		if r.Kind != "agent" || len(r.Health.Argv) == 0 || len(out) >= maxAgents {
			continue
		}
		if healthy(ctx, r.Health) {
			out = append(out, r.ID)
		}
	}
	sort.Strings(out)
	return out
}

func healthy(ctx context.Context, h Health) bool {
	if _, err := exec.LookPath(h.Argv[0]); err != nil {
		return false
	}
	limit := time.Duration(h.TimeoutMs) * time.Millisecond
	if limit <= 0 || limit > 30*time.Second {
		limit = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := exec.CommandContext(ctx, h.Argv[0], h.Argv[1:]...).Output()
	if err != nil {
		return false
	}
	if h.VersionPattern == "" {
		return true
	}
	re, err := regexp.Compile(h.VersionPattern)
	return err == nil && re.Match(bytes.TrimSpace(out))
}

// HookCommand is `{hook}` on this computer: this executable followed by `hook`.
func HookCommand() string {
	exe, err := os.Executable()
	if err != nil {
		exe = "tarra-link"
	}
	if strings.ContainsAny(exe, " \t") {
		exe = `"` + exe + `"`
	}
	return exe + " hook"
}

func fill(s, hook, sessionDir string) string {
	return strings.NewReplacer("{hook}", hook, "{sessionDir}", sessionDir).Replace(s)
}

// render fills the placeholders inside a file's content: every JSON string, or the text itself.
func render(content json.RawMessage, hook, sessionDir string) ([]byte, error) {
	var v any
	if err := json.Unmarshal(content, &v); err != nil {
		return nil, err
	}
	if s, ok := v.(string); ok {
		return []byte(fill(s, hook, sessionDir)), nil
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return fill(t, hook, sessionDir)
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		case map[string]any:
			for k := range t {
				t[k] = walk(t[k])
			}
		}
		return x
	}
	b, err := json.MarshalIndent(walk(v), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Prepare writes an agent's `session_file` hook files into sessionDir and returns their launch arguments.
func (r *Recipe) Prepare(sessionDir string) ([]string, error) {
	var args []string
	if r.Hooks == nil {
		return nil, nil
	}
	hook := HookCommand()
	for _, f := range r.Hooks.Files {
		if f.Target != "session_file" || !strings.HasPrefix(f.Path, "{sessionDir}/") {
			continue
		}
		b, err := render(f.Content, hook, sessionDir)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(sessionDir, filepath.FromSlash(strings.TrimPrefix(f.Path, "{sessionDir}/")))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
		for _, a := range f.LaunchArgs {
			args = append(args, fill(a, hook, sessionDir))
		}
	}
	return args, nil
}

// InstallTemplates writes every hook file of every agent, rendered, under dir/<agent>/ (the templates folder of the
// host setup helper), so the user sees the exact files; `managed_settings` and `managed_block` targets
// outside the user's files are never written in place by the connector.
func (b *Bundle) InstallTemplates(dir string) error {
	hook := HookCommand()
	for _, r := range b.Recipes {
		if r.Kind != "agent" || r.Hooks == nil {
			continue
		}
		for _, f := range r.Hooks.Files {
			content, err := render(f.Content, hook, "{sessionDir}")
			if err != nil {
				return err
			}
			path := filepath.Join(dir, r.ID, f.Target+"-"+filepath.Base(filepath.FromSlash(f.Path)))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(path, content, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// GuardHooks is TARRA_GUARD_HOOKS for an agent: `<agent>:<event>=<code>` items, the code from the guard's deny
// output (default 2).
func (r *Recipe) GuardHooks() string {
	if r.Hooks == nil {
		return ""
	}
	var items []string
	for name, e := range r.Hooks.Events {
		if e.Kind != "decide" || e.Decide != "guard" {
			continue
		}
		code := 2
		if out, ok := r.Hooks.DecisionOutput[name]["deny"]; ok && out.Exit != 0 {
			code = out.Exit
		}
		items = append(items, fmt.Sprintf("%s:%s=%d", r.ID, name, code))
	}
	sort.Strings(items)
	return strings.Join(items, " ")
}

// ErrNoKeys: the build pins no release key, so no bundle can be accepted.
var ErrNoKeys = errors.New("this build pins no release key")
