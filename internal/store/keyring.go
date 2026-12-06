package store

import (
	"errors"

	"github.com/zalando/go-keyring"
)

var errNoDPAPI = errors.New("identity.json was protected on Windows")

// OSKeyring is the OS keychain through zalando/go-keyring: Secret Service on Linux, the login keychain on macOS,
// Credential Manager on Windows.
type OSKeyring struct{}

// Get implements Keyring.
func (OSKeyring) Get(service, user string) (string, error) { return keyring.Get(service, user) }

// Set implements Keyring.
func (OSKeyring) Set(service, user, secret string) error { return keyring.Set(service, user, secret) }

// Delete implements Keyring.
func (OSKeyring) Delete(service, user string) error { return keyring.Delete(service, user) }

// ErrKeyNotFound is what a Keyring answers for an item that is not there (nothing to delete is not a failure).
var ErrKeyNotFound = keyring.ErrNotFound
