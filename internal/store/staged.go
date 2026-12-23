package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// StagedFile holds a renewed Noise key between its rebind entry and the answer that confirms it, so a lost answer
// or a failed save never leaves the device list naming a key this computer threw away.
const StagedFile = "rebind-staged.json"

// stagedAccount is the keychain entry of the staged Noise secret, beside the identity's own.
func stagedAccount(id *Identity) string { return id.ID() + ".staged" }

// SaveStaged keeps next's binding and Noise secret (the keychain when one answers, else the file, protected by DPAPI
// on Windows) until CommitStaged or DropStaged. The identity key is the current one's and is not stored again.
func (s *Store) SaveStaged(next *Identity) error {
	doc := map[string]any{"v": int64(1), "deviceId": next.ID(), "binding": next.Binding.Doc()}
	secret := linkcodec.B64(next.NoisePrivate)
	if s.Keyring != nil && s.Keyring.Set(keychainService, stagedAccount(next), secret) == nil {
		doc["inKeychain"] = true
	} else {
		protected, err := protect([]byte(secret))
		if err != nil {
			return err
		}
		if protected != nil {
			doc["protected"] = linkcodec.B64(protected)
		} else {
			doc["noiseSecret"] = secret
		}
	}
	return s.write(StagedFile, linkcodec.JCS(doc))
}

// LoadStaged is current with the staged binding and Noise secret, or nil when nothing is staged for it.
func (s *Store) LoadStaged(current *Identity) (*Identity, error) {
	b, err := s.read(StagedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := linkcodec.ParseObject(b)
	if err != nil {
		return nil, err
	}
	if id, _ := doc["deviceId"].(string); id != current.ID() {
		return nil, nil
	}
	bd, err := linkcodec.Obj(doc, "binding")
	if err != nil {
		return nil, err
	}
	binding, err := linkid.ParseBinding(bd)
	if err != nil {
		return nil, err
	}
	var secret string
	switch {
	case doc["noiseSecret"] != nil:
		secret, _ = doc["noiseSecret"].(string)
	case doc["protected"] != nil:
		p, err := linkcodec.Bin(doc, "protected", -1)
		if err != nil {
			return nil, err
		}
		raw, err := unprotect(p)
		if err != nil {
			return nil, err
		}
		secret = string(raw)
	default:
		if s.Keyring == nil {
			return nil, errors.New("the staged key is in the keychain, which does not answer")
		}
		if secret, err = s.Keyring.Get(keychainService, stagedAccount(current)); err != nil {
			return nil, err
		}
	}
	noise, err := linkcodec.FromB64Len(secret, 32)
	if err != nil {
		return nil, err
	}
	next := *current
	next.NoisePrivate = noise
	next.Binding = binding
	key, err := next.Noise()
	if err != nil {
		return nil, err
	}
	if err := binding.Verify(next.Key().Public(), next.DeviceID); err != nil || string(key.Public()) != string(binding.NoiseKey) {
		return nil, errors.New("the staged key does not match its binding")
	}
	return &next, nil
}

// DropStaged forgets the staged key of id.
func (s *Store) DropStaged(id *Identity) {
	if s.Keyring != nil {
		_ = s.Keyring.Delete(keychainService, stagedAccount(id))
	}
	_ = os.Remove(filepath.Join(s.Dir, StagedFile))
}
