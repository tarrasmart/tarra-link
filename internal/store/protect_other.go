//go:build !windows

package store

// protect keeps the secrets as they are: identity.json is mode 0600 in a 0700 folder.
func protect([]byte) ([]byte, error) { return nil, nil }

func unprotect([]byte) ([]byte, error) { return nil, errNoDPAPI }
