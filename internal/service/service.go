// Package service starts the connector with the computer: a systemd user unit on Linux,
// a launch agent on macOS, a Task Scheduler sign-in task on Windows. Every step is printed before it runs.
package service

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Names.
const (
	unitName  = "tarra-link.service"
	agentName = "com.tarrasmart.tarra-link"
	taskName  = "TarraLink"
)

// Step is one thing an action does: write a file, delete one, or run a command.
type Step struct {
	Write   string // path to write Content to
	Content string
	Delete  string
	Argv    []string
	// Optional: a failure of this step does not stop the action.
	Optional bool
}

// String is how the step is shown before it runs.
func (s Step) String() string {
	switch {
	case s.Write != "":
		return "write " + s.Write
	case s.Delete != "":
		return "delete " + s.Delete
	}
	q := make([]string, len(s.Argv))
	for i, a := range s.Argv {
		if strings.ContainsAny(a, " \t\"'") {
			a = strconv.Quote(a)
		}
		q[i] = a
	}
	return strings.Join(q, " ")
}

// Plan is the steps of action ("install", "remove", "status") on goos for the executable exe.
func Plan(goos, action, exe, home string, uid int) ([]Step, error) {
	switch goos {
	case "linux":
		unit := filepath.Join(home, ".config", "systemd", "user", unitName)
		switch action {
		case "install":
			return []Step{
				{Write: unit, Content: systemdUnit(exe)},
				{Argv: []string{"systemctl", "--user", "daemon-reload"}},
				{Argv: []string{"systemctl", "--user", "enable", "--now", unitName}},
			}, nil
		case "remove":
			return []Step{
				{Argv: []string{"systemctl", "--user", "disable", "--now", unitName}, Optional: true},
				{Delete: unit},
				{Argv: []string{"systemctl", "--user", "daemon-reload"}, Optional: true},
			}, nil
		case "status":
			return []Step{{Argv: []string{"systemctl", "--user", "is-active", unitName}}}, nil
		}
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", agentName+".plist")
		domain := "gui/" + strconv.Itoa(uid)
		switch action {
		case "install":
			return []Step{
				{Write: plist, Content: launchAgent(exe)},
				{Argv: []string{"launchctl", "bootstrap", domain, plist}},
			}, nil
		case "remove":
			return []Step{
				{Argv: []string{"launchctl", "bootout", domain + "/" + agentName}, Optional: true},
				{Delete: plist},
			}, nil
		case "status":
			return []Step{{Argv: []string{"launchctl", "print", domain + "/" + agentName}}}, nil
		}
	case "windows":
		switch action {
		case "install":
			return []Step{
				{Argv: []string{"schtasks", "/Create", "/TN", taskName, "/TR", `"` + exe + `" run`, "/SC", "ONLOGON", "/RL", "LIMITED", "/F"}},
				{Argv: []string{"schtasks", "/Run", "/TN", taskName}},
			}, nil
		case "remove":
			return []Step{
				{Argv: []string{"schtasks", "/End", "/TN", taskName}, Optional: true},
				{Argv: []string{"schtasks", "/Delete", "/TN", taskName, "/F"}},
			}, nil
		case "status":
			return []Step{{Argv: []string{"schtasks", "/Query", "/TN", taskName}}}, nil
		}
	}
	return nil, fmt.Errorf("service %s is not supported on %s", action, goos)
}

func systemdUnit(exe string) string {
	return "[Unit]\nDescription=tarra-link, the Tarrasmart AI Code connector\nAfter=network-online.target\n\n" +
		"[Service]\nExecStart=" + strconv.Quote(exe) + " run\nRestart=on-failure\nRestartSec=10\n\n" +
		"[Install]\nWantedBy=default.target\n"
}

func launchAgent(exe string) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(exe)
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + agentName + `</string>
  <key>ProgramArguments</key><array><string>` + esc + `</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
</dict>
</plist>
`
}

// Run prints each step and runs it; it stops at the first required step that fails.
func Run(steps []Step, out io.Writer) error {
	for _, s := range steps {
		fmt.Fprintln(out, "$ "+s.String())
		var err error
		switch {
		case s.Write != "":
			if err = os.MkdirAll(filepath.Dir(s.Write), 0o700); err == nil {
				err = os.WriteFile(s.Write, []byte(s.Content), 0o600)
			}
		case s.Delete != "":
			if err = os.Remove(s.Delete); os.IsNotExist(err) {
				err = nil
			}
		default:
			cmd := exec.Command(s.Argv[0], s.Argv[1:]...)
			cmd.Stdout, cmd.Stderr = out, out
			err = cmd.Run()
		}
		if err != nil && !s.Optional {
			return err
		}
	}
	return nil
}
