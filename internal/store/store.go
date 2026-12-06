// Package store holds the connector's settings folder: the identity (keys in the OS keychain when one
// answers, else in identity.json readable by the user only), config.json and the verified device-list chain.
package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// File names in the settings folder.
const (
	IdentityFile = "identity.json"
	ConfigFile   = "config.json"
	ListFile     = "list.json"
	BundleFile   = "bundle.json"
	BundleSig    = "bundle.sig"
	RunDir       = "run"
)

// keychainService names the connector's item in the OS keychain.
const keychainService = "tarra-link"

// ErrNoIdentity: the connector has no keys yet.
var ErrNoIdentity = errors.New("no identity")

// Keyring is the OS keychain (zalando/go-keyring); nil keeps the secrets in identity.json.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, secret string) error
	Delete(service, user string) error
}

// Store is one settings folder.
type Store struct {
	Dir     string
	Keyring Keyring
}

// DefaultDir is the settings folder: `$XDG_CONFIG_HOME/tarra-link` (default `~/.config/tarra-link`) on
// Linux, `~/.config/tarra-link` on macOS, `%APPDATA%\tarra-link` on Windows.
func DefaultDir() (string, error) {
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("APPDATA"); d != "" {
			return filepath.Join(d, "tarra-link"), nil
		}
	case "linux":
		if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
			return filepath.Join(d, "tarra-link"), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "tarra-link"), nil
}

// Ensure makes the folder with mode 0700.
func (s *Store) Ensure() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(s.Dir, 0o700)
}

// write replaces a file atomically with mode 0600.
func (s *Store) write(name string, b []byte) error {
	if err := s.Ensure(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.Dir, name))
}

func (s *Store) read(name string) ([]byte, error) { return os.ReadFile(filepath.Join(s.Dir, name)) }

// Path is a file in the folder.
func (s *Store) Path(name string) string { return filepath.Join(s.Dir, name) }

// Identity is this computer's Link identity.
type Identity struct {
	DeviceID     []byte
	IdentitySeed []byte
	NoisePrivate []byte
	Binding      linkid.Binding
	InKeychain   bool
}

// Key is the Ed25519 identity key.
func (i *Identity) Key() *linkid.Identity { return linkid.IdentityFromSeed(i.IdentitySeed) }

// Noise is the X25519 Noise static key.
func (i *Identity) Noise() (*linkid.NoiseKey, error) {
	return linkid.NoiseKeyFromPrivate(i.NoisePrivate)
}

// ID is the device ID as text.
func (i *Identity) ID() string { return linkcodec.EncodeID(i.DeviceID) }

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// NewIdentity makes a device ID, an identity key, a Noise key and its 30-day binding.
func NewIdentity(nowMs int64) (*Identity, error) {
	id := &Identity{DeviceID: random(linkcodec.IDLen), IdentitySeed: random(32)}
	return id, id.Rebind(nowMs)
}

// Rebind makes a fresh Noise key and its binding (the 30-day rotation).
func (i *Identity) Rebind(nowMs int64) error {
	i.NoisePrivate = random(32)
	noise, err := linkid.NoiseKeyFromPrivate(i.NoisePrivate)
	if err != nil {
		return err
	}
	i.Binding = linkid.NewBinding(i.Key(), i.DeviceID, noise.Public(), nowMs+linkid.BindingLifetimeMs)
	return nil
}

type secrets struct {
	IdentitySecret string `json:"identitySecret"`
	NoiseSecret    string `json:"noiseSecret"`
}

// SaveIdentity writes identity.json; the two secrets go to the keychain when one answers, else into the file
// (protected by DPAPI on Windows).
func (s *Store) SaveIdentity(id *Identity) error {
	doc := map[string]any{
		"v":           int64(1),
		"deviceId":    id.ID(),
		"identityKey": linkcodec.B64(id.Key().Public()),
		"noiseKey":    linkcodec.B64(id.Binding.NoiseKey),
		"binding":     id.Binding.Doc(),
	}
	sec := secrets{IdentitySecret: linkcodec.B64(id.IdentitySeed), NoiseSecret: linkcodec.B64(id.NoisePrivate)}
	raw, _ := json.Marshal(sec)
	id.InKeychain = false
	if s.Keyring != nil && s.Keyring.Set(keychainService, id.ID(), string(raw)) == nil {
		id.InKeychain = true
	}
	if !id.InKeychain {
		protected, err := protect(raw)
		if err != nil {
			return err
		}
		if protected != nil {
			doc["protected"] = linkcodec.B64(protected)
		} else {
			doc["identitySecret"] = sec.IdentitySecret
			doc["noiseSecret"] = sec.NoiseSecret
		}
	}
	return s.write(IdentityFile, linkcodec.JCS(doc))
}

// LoadIdentity reads identity.json and the secrets.
func (s *Store) LoadIdentity() (*Identity, error) {
	b, err := s.read(IdentityFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoIdentity
	}
	if err != nil {
		return nil, err
	}
	doc, err := linkcodec.ParseObject(b)
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	if id.DeviceID, err = linkcodec.ID(doc, "deviceId"); err != nil {
		return nil, err
	}
	bd, err := linkcodec.Obj(doc, "binding")
	if err != nil {
		return nil, err
	}
	if id.Binding, err = linkid.ParseBinding(bd); err != nil {
		return nil, err
	}
	var sec secrets
	switch {
	case doc["identitySecret"] != nil:
		sec.IdentitySecret, _ = doc["identitySecret"].(string)
		sec.NoiseSecret, _ = doc["noiseSecret"].(string)
	case doc["protected"] != nil:
		p, err := linkcodec.Bin(doc, "protected", -1)
		if err != nil {
			return nil, err
		}
		raw, err := unprotect(p)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &sec); err != nil {
			return nil, err
		}
	default:
		if s.Keyring == nil {
			return nil, errors.New("keys are in the keychain, which does not answer")
		}
		raw, err := s.Keyring.Get(keychainService, id.ID())
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &sec); err != nil {
			return nil, err
		}
		id.InKeychain = true
	}
	if id.IdentitySeed, err = linkcodec.FromB64Len(sec.IdentitySecret, 32); err != nil {
		return nil, err
	}
	if id.NoisePrivate, err = linkcodec.FromB64Len(sec.NoiseSecret, 32); err != nil {
		return nil, err
	}
	noise, err := id.Noise()
	if err != nil {
		return nil, err
	}
	if err := id.Binding.Verify(id.Key().Public(), id.DeviceID); err != nil || string(noise.Public()) != string(id.Binding.NoiseKey) {
		return nil, errors.New("identity.json does not match its keys")
	}
	return id, nil
}

// Config is config.json.
type Config struct {
	V                 int    `json:"v"`
	Name              string `json:"name"`
	APIBase           string `json:"apiBase"`
	ReceivedDir       string `json:"receivedDir"`
	StartWithComputer bool   `json:"startWithComputer"`
}

// LoadConfig reads config.json; a missing file gives the defaults.
func (s *Store) LoadConfig(defaultAPI string) (Config, error) {
	c := Config{V: 1, APIBase: defaultAPI, ReceivedDir: "~/tarra-link-received"}
	if host, err := os.Hostname(); err == nil {
		c.Name = Name(host)
	}
	b, err := s.read(ConfigFile)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.APIBase == "" {
		c.APIBase = defaultAPI
	}
	return c, nil
}

// Name cuts a host name to a device name of 1 to 40 characters.
func Name(host string) string {
	host = strings.TrimSpace(strings.SplitN(host, ".", 2)[0])
	if host == "" {
		host = "Computer"
	}
	r := []rune(host)
	if len(r) > 40 {
		r = r[:40]
	}
	return string(r)
}

// SaveConfig writes config.json.
func (s *Store) SaveConfig(c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return s.write(ConfigFile, append(b, '\n'))
}

// List is list.json: the verified chain as received, re-verified at every load.
type List struct {
	Head    int64            `json:"head"`
	Entries []map[string]any `json:"entries"`
}

// SaveList writes the chain.
func (s *Store) SaveList(l List) error {
	entries := make([]any, len(l.Entries))
	for i, e := range l.Entries {
		entries[i] = e
	}
	return s.write(ListFile, linkcodec.JCS(map[string]any{"head": l.Head, "entries": entries}))
}

// LoadList reads the chain and verifies it from its start; an unpaired connector gets fs.ErrNotExist.
func (s *Store) LoadList() (List, *devicelist.State, error) {
	var l List
	b, err := s.read(ListFile)
	if err != nil {
		return l, nil, err
	}
	doc, err := linkcodec.ParseObject(b)
	if err != nil {
		return l, nil, err
	}
	if l.Head, err = linkcodec.Int(doc, "head"); err != nil {
		return l, nil, err
	}
	arr, err := linkcodec.Arr(doc, "entries")
	if err != nil {
		return l, nil, err
	}
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return l, nil, linkcodec.Fail(linkcodec.CodeMalformed, "entry")
		}
		l.Entries = append(l.Entries, m)
	}
	state, err := devicelist.Extend(nil, l.Entries, l.Head)
	return l, state, err
}

// Forget deletes this computer's Link identity and its device list (keychain item included) and keeps config.json,
// the bundle and received files: after the account removed the computer, `tarra-link pair` starts with new keys.
func (s *Store) Forget(id *Identity) error {
	keyErr := s.deleteKey(id)
	for _, name := range []string{IdentityFile, ListFile} {
		if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return keyErr
}

// deleteKey removes the keychain item; an item that is not there is fine, a keychain that refuses is an error the
// caller must show, because the secret is still on the computer.
func (s *Store) deleteKey(id *Identity) error {
	if id == nil || s.Keyring == nil {
		return nil
	}
	if err := s.Keyring.Delete(keychainService, id.ID()); err != nil && !errors.Is(err, ErrKeyNotFound) {
		return fmt.Errorf("the keychain item of this computer's Link keys could not be deleted: %w", err)
	}
	return nil
}

// Wipe deletes the keys (keychain item included) and the settings folder.
func (s *Store) Wipe(id *Identity) error {
	keyErr := s.deleteKey(id)
	if err := os.RemoveAll(s.Dir); err != nil {
		return err
	}
	return keyErr
}
