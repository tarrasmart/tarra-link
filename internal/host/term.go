// Package host runs sessions on the computer and serves them over Link: tmux sessions on the `tarra-link` server
// socket on Linux and macOS (attached through a PTY with creack/pty, they survive the connector), ConPTY
// children on Windows (they end with it), terminal streams with credit windows, the control operations an own
// device may send, and approvals from agent hooks.
package host

import (
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// Spec is what a new session runs.
type Spec struct {
	ID   string
	Argv []string
	Dir  string
	Env  map[string]string
	Cols uint16
	Rows uint16
}

// Term is a running terminal: output from Read, input to Write.
type Term interface {
	io.ReadWriter
	Resize(cols, rows uint16) error
	// Signal sends INT or TERM to the session's program.
	Signal(sig string) error
	// Stop ends the session: "stop" asks the program to end, "force" kills it.
	Stop(how string) error
	// Detach closes this connector's view; a tmux session keeps running.
	Detach() error
	// Wait returns when the terminal ends; exit is the program's exit code when known, else -1.
	Wait() (exit int)
	// SurvivesRestart tells whether the session outlives the connector (tmux).
	SurvivesRestart() bool
	// Refresh makes the terminal redraw its whole screen for a new viewer (tmux); a plain PTY does nothing.
	Refresh()
}

// Backend starts and finds terminals.
type Backend interface {
	// Start starts a session.
	Start(s Spec) (Term, error)
	// Adopt lists the sessions left from an earlier run (tmux only) and attaches to them.
	Adopt(cols, rows uint16) map[string]Term
	// TmuxVersion is the tmux version, "" when tmux 3.0 or later is missing.
	TmuxVersion() string
}

// TmuxSession is the tmux session name of a Link session.
func TmuxSession(id string) string { return "tarra-" + id }

// TmuxSocket is the tmux server socket of the connector (`tmux -L tarra-link`).
const TmuxSocket = "tarra-link"

// tmuxVersion reads `tmux -V` and returns the version when it is 3.0 or later.
func tmuxVersion() string {
	out, err := exec.Command("tmux", "-V").Output()
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "tmux"))
	v = strings.TrimPrefix(v, "next-")
	digits := v
	if i := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = v[:i]
	}
	major, err := strconv.Atoi(digits)
	if err != nil || major < 3 {
		return ""
	}
	return v
}
