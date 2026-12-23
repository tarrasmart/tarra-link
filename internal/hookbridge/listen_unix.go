//go:build !windows

package hookbridge

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

// Path is the hook socket in the settings folder's run/.
func Path(runDir string) string { return filepath.Join(runDir, "hook.sock") }

// Listen opens the hook socket with mode 0600 in a 0700 folder; a stale socket file is removed first. Connections
// from another user are closed at once (SO_PEERCRED or LOCAL_PEERCRED).
func Listen(runDir string) (net.Listener, error) {
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return nil, err
	}
	path := Path(runDir)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &userOnly{Listener: ln}, nil
}

type userOnly struct{ net.Listener }

func (l *userOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uc, ok := c.(*net.UnixConn); ok && sameUser(uc) {
			return c, nil
		}
		c.Close()
	}
}

// Dial connects the helper to the socket.
func Dial(path string) (net.Conn, error) {
	if path == "" {
		return nil, errors.New("no hook socket")
	}
	return net.Dial("unix", path)
}
