package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type memKeyring map[string]string

func (m memKeyring) Get(s, u string) (string, error) {
	v, ok := m[s+"/"+u]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}
func (m memKeyring) Set(s, u, v string) error { m[s+"/"+u] = v; return nil }
func (m memKeyring) Delete(s, u string) error { delete(m, s+"/"+u); return nil }

func TestIdentityRoundTripsInFileAndKeychain(t *testing.T) {
	for _, kr := range []Keyring{nil, memKeyring{}} {
		s := &Store{Dir: filepath.Join(t.TempDir(), "tarra-link"), Keyring: kr}
		id, err := NewIdentity(1_795_400_000_000)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SaveIdentity(id); err != nil {
			t.Fatal(err)
		}
		got, err := s.LoadIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if got.ID() != id.ID() || string(got.IdentitySeed) != string(id.IdentitySeed) || got.InKeychain != (kr != nil) {
			t.Fatal("identity differs after a round trip")
		}
		raw, _ := os.ReadFile(s.Path(IdentityFile))
		if kr != nil && (strings.Contains(string(raw), "identitySecret") || strings.Contains(string(raw), "protected")) {
			t.Fatal("secrets in the file although the keychain answered")
		}
		if runtime.GOOS != "windows" {
			if st, _ := os.Stat(s.Path(IdentityFile)); st.Mode().Perm() != 0o600 {
				t.Fatalf("identity.json mode %v", st.Mode().Perm())
			}
			if st, _ := os.Stat(s.Dir); st.Mode().Perm() != 0o700 {
				t.Fatalf("folder mode %v", st.Mode().Perm())
			}
		}
		if err := s.Wipe(got); err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadIdentity(); !errors.Is(err, ErrNoIdentity) {
			t.Fatal("keys still there after Wipe")
		}
		if m, ok := kr.(memKeyring); ok && len(m) != 0 {
			t.Fatal("keychain item still there after Wipe")
		}
	}
}

func TestConfigDefaultsAndName(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	c, err := s.LoadConfig("https://api.example")
	if err != nil || c.APIBase != "https://api.example" || c.V != 1 || c.Name == "" {
		t.Fatalf("defaults %+v %v", c, err)
	}
	if Name("workstation.local") != "workstation" || len([]rune(Name(string(make([]rune, 60))))) > 40 {
		t.Fatal("name")
	}
}

// A config.json with a trailing comma names the file, the line and the fix-or-delete step; a wrong type is placed
// too; a good file still loads.
func TestDamagedConfigNamesFileLineAndFix(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	_ = os.WriteFile(s.Path(ConfigFile), []byte("{\n  \"v\": 1,\n  \"name\": \"box\",\n}\n"), 0o600)
	_, err := s.LoadConfig("https://api.example")
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Line != 4 || !strings.Contains(err.Error(), s.Path(ConfigFile)) ||
		!strings.Contains(err.Error(), "line 4 is not valid JSON") || !strings.Contains(err.Error(), "delete the file") {
		t.Fatalf("trailing comma: %v", err)
	}
	_ = os.WriteFile(s.Path(ConfigFile), []byte("{\n\"name\": 5}\n"), 0o600)
	if _, err := s.LoadConfig("https://api.example"); !errors.As(err, &ce) || ce.Line != 2 {
		t.Fatalf("type: %v", err)
	}
	_ = os.WriteFile(s.Path(ConfigFile), []byte("{\"name\": \"box\"}"), 0o600)
	if c, err := s.LoadConfig("https://api.example"); err != nil || c.Name != "box" {
		t.Fatalf("good file: %+v %v", c, err)
	}
}

// -4: a config.json apiBase that is not HTTPS is refused with the file named; loopback http and https load.
func TestPlainHTTPAPIBaseIsRefusedNamingTheFile(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	_ = os.WriteFile(s.Path(ConfigFile), []byte(`{"apiBase": "http://mirror.example"}`), 0o600)
	_, err := s.LoadConfig("https://api.example")
	var ae *APIBaseError
	if !errors.As(err, &ae) || !strings.Contains(err.Error(), s.Path(ConfigFile)) ||
		!strings.Contains(err.Error(), "https://") {
		t.Fatalf("plain http: %v", err)
	}
	for _, ok := range []string{"https://mirror.example", "http://127.0.0.1:8787", "http://localhost:8787"} {
		_ = os.WriteFile(s.Path(ConfigFile), []byte(`{"apiBase": "`+ok+`"}`), 0o600)
		if c, err := s.LoadConfig("https://api.example"); err != nil || c.APIBase != ok {
			t.Fatalf("%s: %+v %v", ok, c, err)
		}
	}
	for _, bad := range []string{"ws://api.example", "http://127.0.0.1.example", "api.example", "ftp://localhost"} {
		if err := CheckAPIBase(bad, "TARRA_LINK_API"); err == nil || !strings.Contains(err.Error(), "TARRA_LINK_API") {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}
