// Package buildinfo holds the values a release build sets with -ldflags -X (connector/.goreleaser.yaml): the version,
// the control-plane base, AI Code's public sign-in client and the pinned release keys. A plain `go build` leaves the
// development values below; such a binary refuses every bundle (no pinned key) and cannot sign in.
package buildinfo

import (
	"fmt"
	"runtime"
)

// Values set at release time.
var (
	Version            = "0.0.0-dev"
	APIBase            = ""
	GoogleClientID     = ""
	GoogleClientSecret = ""
	// GoogleDeviceClientID and GoogleDeviceClientSecret: the "TVs and Limited Input devices" client for computers
	// without a browser.
	GoogleDeviceClientID     = ""
	GoogleDeviceClientSecret = ""
	FirebaseAPIKey           = ""
	// ReleaseKeys are `kid=<base64url Ed25519 public key>` items, current and next.
	ReleaseKeys = ""
)

// Protocol is the Link protocol version this build speaks.
const (
	ProtocolMajor = 1
	ProtocolMinor = 0
)

// OS is the system name of (`linux`, `macos`, `windows`).
func OS() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// UserAgent is `tarra-link/<version> (<os>/<arch>)`.
func UserAgent() string {
	return fmt.Sprintf("tarra-link/%s (%s/%s)", Version, runtime.GOOS, runtime.GOARCH)
}

// VersionLine is what `tarra-link version` prints.
func VersionLine() string {
	return fmt.Sprintf("tarra-link %s (protocol %d.%d, %s/%s)", Version, ProtocolMajor, ProtocolMinor, runtime.GOOS, runtime.GOARCH)
}
