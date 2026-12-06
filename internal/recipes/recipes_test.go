package recipes

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

func signed(t *testing.T, doc map[string]any) ([]byte, []byte, map[string][]byte) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	raw := linkcodec.JCS(doc)
	sig := ed25519.Sign(priv, append([]byte(contextBundle+"\x00"), raw...))
	keys, err := ParseKeys("rel-test=" + linkcodec.B64(pub))
	if err != nil {
		t.Fatal(err)
	}
	return raw, linkcodec.JCS(map[string]any{"kid": "rel-test", "sig": linkcodec.B64(sig)}), keys
}

func bundleDoc(version int64) map[string]any {
	return map[string]any{
		"schemaVersion": int64(1), "bundleVersion": version, "createdAt": int64(1795400000000), "publisher": "Tarrasmart",
		"config": map[string]any{"minLink": "1.0", "link": "on"}, "guardRules": map[string]any{}, "changes": []any{},
		"recipes": []any{map[string]any{
			"id": "claude", "kind": "agent",
			"launch": map[string]any{"argv": []any{"claude"}, "env": map[string]any{}, "args": []any{}},
			"health": map[string]any{"argv": []any{"claude", "--version"}},
			"hooks": map[string]any{
				"files": []any{map[string]any{
					"target": "session_file", "path": "{sessionDir}/claude-settings.json", "format": "json",
					"content":    map[string]any{"hooks": map[string]any{"Stop": []any{map[string]any{"command": "{hook} claude Stop"}}}},
					"launchArgs": []any{"--settings", "{sessionDir}/claude-settings.json"},
				}},
				"events":         map[string]any{"PreToolUse": map[string]any{"kind": "decide", "decide": "guard"}},
				"decisionOutput": map[string]any{"PreToolUse": map[string]any{"deny": map[string]any{"stdout": nil, "stderr": "{reason}", "exit": int64(3)}}},
			},
		}},
	}
}

func TestBundleAcceptance(t *testing.T) {
	raw, sig, keys := signed(t, bundleDoc(5))
	b, err := Verify(raw, sig, keys, 4)
	if err != nil {
		t.Fatal(err)
	}
	if b.Config.MinLink != "1.0" || b.Config.Link != "on" {
		t.Fatalf("config %+v", b.Config)
	}
	if _, err := Verify(raw, sig, keys, 5); linkcodec.CodeOf(err) != CodeRollback {
		t.Fatalf("rollback: %v", err)
	}
	bad := append([]byte(nil), raw...)
	bad[10] ^= 1
	if _, err := Verify(bad, sig, keys, 0); linkcodec.CodeOf(err) != CodeBadSignature {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := Verify(raw, sig, map[string][]byte{}, 0); linkcodec.CodeOf(err) != CodeBadSignature {
		t.Fatalf("unpinned kid: %v", err)
	}
	newer := bundleDoc(6)
	newer["schemaVersion"] = int64(2)
	raw2, sig2, keys2 := signed(t, newer)
	if _, err := Verify(raw2, sig2, keys2, 0); linkcodec.CodeOf(err) != CodeSchemaNew {
		t.Fatalf("schema: %v", err)
	}
}

func TestHookTemplatesUseTheConnectorHelper(t *testing.T) {
	raw, sig, keys := signed(t, bundleDoc(1))
	b, err := Verify(raw, sig, keys, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := b.Agent("claude")
	if !ok {
		t.Fatal("no agent")
	}
	dir := t.TempDir()
	args, err := r.Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "claude-settings.json")
	if len(args) != 2 || args[1] != dir+"/claude-settings.json" {
		t.Fatalf("launch args %v", args)
	}
	content, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), HookCommand()+" claude Stop") {
		t.Fatalf("hook command not filled: %s", content)
	}
	if g := r.GuardHooks(); g != "claude:PreToolUse=3" {
		t.Fatalf("guard hooks %q", g)
	}
	tdir := t.TempDir()
	if err := b.InstallTemplates(tdir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(tdir, "claude", "session_file-claude-settings.json")); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialPathsComeFromEveryRecipeAndTheGuardRules(t *testing.T) {
	doc := bundleDoc(6)
	doc["guardRules"] = map[string]any{"denyPaths": []any{"~/.ssh/id_*", "/etc/shadow", "~/../x"}}
	r := doc["recipes"].([]any)[0].(map[string]any)
	r["signIn"] = map[string]any{"credentialPaths": []any{"~/.claude/.credentials.json", "~/.ssh/id_*"}}
	doc["recipes"] = append(doc["recipes"].([]any), map[string]any{
		"id": "wrangler", "kind": "deploy_tool", "launch": map[string]any{"argv": []any{}}, "health": map[string]any{},
		"credentialPaths": []any{"~/.config/.wrangler/config/default.toml", "~/"},
	})
	raw, sig, keys := signed(t, doc)
	b, err := Verify(raw, sig, keys, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".claude/.credentials.json", ".config/.wrangler/config/default.toml", ".ssh/id_*"}
	if got := b.CredentialPaths(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths %v", got)
	}
	var none *Bundle
	if none.CredentialPaths() != nil {
		t.Fatal("no bundle, no paths")
	}
}
