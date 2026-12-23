//go:build !windows

package service

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A required step that fails stops the action and the error comes back; an optional one that fails does not; every
// step is printed before it runs.
func TestRunStopsAtARequiredFailureAndSkipsOptionalOnes(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	steps := []Step{
		{Argv: []string{"definitely-not-a-command-xyz"}, Optional: true},
		{Write: marker, Content: "x"},
		{Argv: []string{"false"}},
		{Delete: marker},
	}
	if err := Run(steps, &out); err == nil {
		t.Fatal("a failing required step was ignored")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the step before the failure did not run, or the one after it did")
	}
	if got := strings.Count(out.String(), "$ "); got != 3 {
		t.Fatalf("printed %d steps, want 3 (up to and including the failing one): %q", got, out.String())
	}
}

// A command that is not installed and a target that cannot be written return an error that names the cause.
func TestRunReportsMissingCommandsAndUnwritableTargets(t *testing.T) {
	var out bytes.Buffer
	if err := Run([]Step{{Argv: []string{"definitely-not-a-command-xyz"}}}, &out); err == nil || !strings.Contains(err.Error(), "definitely-not-a-command-xyz") {
		t.Fatalf("missing command: %v", err)
	}
	blocker := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if err := Run([]Step{{Write: filepath.Join(blocker, "unit"), Content: "x"}}, &out); err == nil {
		t.Fatal("a write below a file succeeded")
	}
	if err := Run([]Step{{Delete: filepath.Join(t.TempDir(), "never-there")}}, &out); err != nil {
		t.Fatalf("deleting what is not there must not fail: %v", err)
	}
}

// An action the platform does not know and a platform without a service are refused by the plan, before anything runs.
func TestPlanRefusesUnknownActionsAndPlatforms(t *testing.T) {
	for _, c := range []struct{ goos, action string }{{"linux", "explode"}, {"darwin", ""}, {"windows", "pause"}, {"plan9", "install"}} {
		steps, err := Plan(c.goos, c.action, "/bin/tarra-link", "/home/u", 1000)
		if err == nil || steps != nil || !strings.Contains(err.Error(), "not supported") {
			t.Errorf("%s %q: %v %v", c.goos, c.action, steps, err)
		}
	}
}

// A binary path with spaces, quotes or XML characters is quoted in the unit, the task and the launch agent.
func TestHostileExecutablePathsAreQuoted(t *testing.T) {
	exe := `/opt/My "App" & <co>/tarra-link`
	if u := systemdUnit(exe); !strings.Contains(u, `ExecStart="/opt/My \"App\" & <co>/tarra-link" run`) {
		t.Errorf("systemd: %s", u)
	}
	if p := launchAgent(exe); strings.Contains(p, "& <co>") || !strings.Contains(p, "&amp; &lt;co&gt;") {
		t.Errorf("launchd: %s", p)
	}
}
