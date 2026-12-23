//go:build windows

package hookbridge

import (
	"errors"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Path is the named pipe of the hook bridge, `\\.\pipe\tarra-link-<user SID>-hook`.
func Path(string) string {
	sid, err := userSID()
	if err != nil {
		return `\\.\pipe\tarra-link-hook`
	}
	return `\\.\pipe\tarra-link-` + sid + `-hook`
}

func userSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Listen opens the named pipe with an ACL for the user only.
func Listen(runDir string) (net.Listener, error) {
	sid, err := userSID()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(Path(runDir), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + sid + ")"})
}

// Dial connects the helper to the pipe.
func Dial(path string) (net.Conn, error) {
	if path == "" {
		return nil, errors.New("no hook pipe")
	}
	return winio.DialPipe(path, nil)
}
