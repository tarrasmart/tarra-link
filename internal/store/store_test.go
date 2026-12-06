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
