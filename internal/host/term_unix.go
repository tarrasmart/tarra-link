//go:build !windows

package host

import (
	"errors"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// UnixBackend runs sessions in tmux when tmux 3.0 or later is present, else in a plain PTY.
type UnixBackend struct {
	// NoTmux forces plain PTYs (tests, or a computer without tmux).
	NoTmux bool
}

// NewBackend is the backend of this system.
func NewBackend() Backend { return &UnixBackend{} }

// TmuxVersion implements Backend.
func (b *UnixBackend) TmuxVersion() string {
	if b.NoTmux {
		return ""
	}
	return tmuxVersion()
}

func envList(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

// Start implements Backend.
func (b *UnixBackend) Start(s Spec) (Term, error) {
	if b.TmuxVersion() == "" {
		cmd := exec.Command(s.Argv[0], s.Argv[1:]...)
		cmd.Dir = s.Dir
		cmd.Env = append(os.Environ(), envList(s.Env)...)
		return startPTY(cmd, s.Cols, s.Rows, "")
	}
	args := []string{"-L", TmuxSocket, "new-session", "-d", "-s", TmuxSession(s.ID),
		"-x", strconv.Itoa(int(s.Cols)), "-y", strconv.Itoa(int(s.Rows))}
	if s.Dir != "" {
		args = append(args, "-c", s.Dir)
	}
	for _, kv := range envList(s.Env) {
		args = append(args, "-e", kv)
	}
	args = append(args, "--")
	args = append(args, s.Argv...)
	if out, err := exec.Command("tmux", args...).CombinedOutput(); err != nil {
		return nil, errors.New(strings.TrimSpace(string(out)))
	}
	// -x and -y fix the size; the window follows the attached client from then on, and the phone draws its own
	// status, so tmux's status line is off (a terminal row for the program).
	target := TmuxSession(s.ID)
	for _, opt := range [][]string{{"window-size", "latest"}, {"status", "off"}} {
		_, _ = tmux("set-option", "-t", target, opt[0], opt[1])
	}
	return attachTmux(s.ID, s.Cols, s.Rows)
}

// Adopt implements Backend: tmux sessions `tarra-<id>` on the connector's socket survive its restart.
func (b *UnixBackend) Adopt(cols, rows uint16) map[string]Term {
	out := map[string]Term{}
	if b.TmuxVersion() == "" {
		return out
	}
	list, err := exec.Command("tmux", "-L", TmuxSocket, "list-sessions", "-F", "#{session_name}").Output()
	if err != nil {
		return out
	}
	for _, name := range strings.Fields(string(list)) {
		id, ok := strings.CutPrefix(name, "tarra-")
		if !ok {
			continue
		}
		if t, err := attachTmux(id, cols, rows); err == nil {
			out[id] = t
		}
	}
	return out
}

func attachTmux(id string, cols, rows uint16) (Term, error) {
	cmd := exec.Command("tmux", "-L", TmuxSocket, "attach-session", "-t", TmuxSession(id))
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	return startPTY(cmd, cols, rows, id)
}

// ptyTerm is a program on a PTY; with tmux it is the attached tmux client of session tmuxID.
type ptyTerm struct {
	cmd    *exec.Cmd
	pty    *os.File
	tty    string
	tmuxID string
	done   chan struct{}
	exit   int
	once   sync.Once
}

func startPTY(cmd *exec.Cmd, cols, rows uint16, tmuxID string) (*ptyTerm, error) {
	p, tty, err := pty.Open()
	if err != nil {
		return nil, err
	}
	_ = pty.Setsize(p, &pty.Winsize{Cols: cols, Rows: rows})
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		p.Close()
		tty.Close()
		return nil, err
	}
	t := &ptyTerm{cmd: cmd, pty: p, tty: tty.Name(), tmuxID: tmuxID, done: make(chan struct{}), exit: -1}
	tty.Close()
	go func() {
		err := cmd.Wait()
		var ee *exec.ExitError
		switch {
		case err == nil:
			t.exit = 0
		case errors.As(err, &ee):
			t.exit = ee.ExitCode()
		}
		if tmuxID != "" {
			// The attached client ended with the session; the program's own exit code stays inside tmux.
			t.exit = -1
		}
		close(t.done)
	}()
	return t, nil
}

func (t *ptyTerm) Read(b []byte) (int, error)  { return t.pty.Read(b) }
func (t *ptyTerm) Write(b []byte) (int, error) { return t.pty.Write(b) }

func (t *ptyTerm) Resize(cols, rows uint16) error {
	return pty.Setsize(t.pty, &pty.Winsize{Cols: cols, Rows: rows})
}

func tmux(args ...string) ([]byte, error) {
	return exec.Command("tmux", append([]string{"-L", TmuxSocket}, args...)...).Output()
}

// pid is the program of the session: the tmux pane's process, or the PTY child.
func (t *ptyTerm) pid() int {
	if t.tmuxID == "" {
		if t.cmd.Process == nil {
			return 0
		}
		return t.cmd.Process.Pid
	}
	out, err := tmux("list-panes", "-t", TmuxSession(t.tmuxID), "-F", "#{pane_pid}")
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]))
	return pid
}

func (t *ptyTerm) Signal(sig string) error {
	pid := t.pid()
	if pid <= 0 {
		return errors.New("no process")
	}
	s := syscall.SIGINT
	if sig == "TERM" {
		s = syscall.SIGTERM
	}
	return syscall.Kill(pid, s)
}

func (t *ptyTerm) Stop(how string) error {
	if how != "force" {
		if err := t.Signal("TERM"); err == nil {
			select {
			case <-t.done:
				return nil
			case <-time.After(5 * time.Second):
			}
		}
	}
	if t.tmuxID != "" {
		_, err := tmux("kill-session", "-t", TmuxSession(t.tmuxID))
		return err
	}
	if t.cmd.Process != nil {
		return t.cmd.Process.Kill()
	}
	return nil
}

// Detach ends the attached tmux client only; a plain PTY program is killed (it cannot outlive the connector).
func (t *ptyTerm) Detach() error {
	t.once.Do(func() {
		if t.cmd.Process != nil {
			_ = t.cmd.Process.Signal(syscall.SIGHUP)
		}
		_ = t.pty.Close()
	})
	return nil
}

func (t *ptyTerm) Wait() int {
	<-t.done
	return t.exit
}

func (t *ptyTerm) SurvivesRestart() bool { return t.tmuxID != "" }

// Refresh makes tmux redraw the whole screen for a new viewer.
func (t *ptyTerm) Refresh() {
	if t.tmuxID != "" {
		_, _ = tmux("refresh-client", "-t", t.tty)
	}
}
