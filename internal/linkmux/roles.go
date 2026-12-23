package linkmux

import (
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Role is what a peer may do on the device that holds the data. The order is the order of rights: each
// role allows everything the roles before it allow.
type Role int

// Roles. Own is the account's own devices, which have Owner rights plus the "Own devices" operations.
const (
	RoleView Role = iota
	RoleInput
	RoleWorkspace
	RoleDeveloper
	RoleOwner
	RoleOwn
)

var roleNames = map[string]Role{
	"view": RoleView, "input": RoleInput, "workspace": RoleWorkspace, "developer": RoleDeveloper, "owner": RoleOwner,
}

// ParseRole reads the role of a share grant; "own" is never a grant role.
func ParseRole(s string) (Role, error) {
	r, ok := roleNames[s]
	if !ok {
		return 0, linkcodec.Fail(linkcodec.CodeMalformed, "role %q", s)
	}
	return r, nil
}

// String is the wire name.
func (r Role) String() string {
	for k, v := range roleNames {
		if v == r {
			return k
		}
	}
	return "own"
}

// AllowedInScope tells whether a share of that scope may carry the role: a session share allows View only or
// Terminal input; a project share all five.
func AllowedInScope(scope string, r Role) bool {
	switch scope {
	case "session":
		return r == RoleView || r == RoleInput
	case "project":
		return r <= RoleOwner
	}
	return false
}

// holderOnly marks operations that only the device holding the data sends; the holder never accepts them from a
// share recipient (`role.changed`, `state`).
const holderOnly Role = RoleOwn

// opRoles is the "Role needed" column, for requests that arrive at the device holding the data.
var opRoles = map[string]Role{
	"hello":             RoleView,
	"session.list":      RoleView,
	"project.list":      RoleView,
	"session.start":     RoleDeveloper,
	"session.stop":      RoleDeveloper,
	"session.signal":    RoleInput,
	"approval.list":     RoleView,
	"approval.answer":   RoleInput,
	"attention.fetch":   RoleOwn,
	"fs.list":           RoleView,
	"fs.stat":           RoleView,
	"fs.read":           RoleView,
	"fs.write":          RoleWorkspace,
	"fs.rename":         RoleWorkspace,
	"fs.delete":         RoleWorkspace,
	"vcs.status":        RoleView,
	"vcs.diff":          RoleView,
	"vcs.savepoint":     RoleWorkspace,
	"vcs.sync":          RoleOwner,
	"ship.deploy":       RoleOwner,
	"transfer.offer":    RoleOwn,
	"transfer.progress": RoleDeveloper,
	"forward.open":      RoleDeveloper,
	"preview.list":      RoleDeveloper,
	"exec.run":          RoleOwn,
	"role.changed":      holderOnly,
	"state":             holderOnly,
	"handshake":         RoleView,
}

// CheckOp decides one control request. Unknown operations are refused (fail closed). `pair_abort`
// belongs to pairing channels, which carry no other request.
func CheckOp(r Role, op string) error {
	need, ok := opRoles[op]
	if !ok || r < need {
		return linkcodec.Fail(linkcodec.CodeRoleDenied, "%s may not %s", r, op)
	}
	return nil
}

// streamRoles is the role an OPEN of each kind needs: a terminal opened for input needs Terminal input,
// a viewing one View only; file streams carry downloads (Developer and Owner); forwards are
// Developer; exec is own devices only.
var streamRoles = map[string]Role{
	"terminal/view":  RoleView,
	"terminal/input": RoleInput,
	"file":           RoleDeveloper,
	"forward":        RoleDeveloper,
	"exec":           RoleOwn,
}

// CheckOpen decides one OPEN; mode is the terminal mode ("input" or "view") and empty for other kinds.
func CheckOpen(r Role, kind, mode string) error {
	key := kind
	if kind == "terminal" {
		key = kind + "/" + mode
	}
	need, ok := streamRoles[key]
	if !ok || r < need {
		return linkcodec.Fail(linkcodec.CodeRoleDenied, "%s may not open %s", r, key)
	}
	return nil
}
