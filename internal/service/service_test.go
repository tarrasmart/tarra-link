package service

import (
	"strings"
	"testing"
)

func TestPlansStartWithTheComputer(t *testing.T) {
	cases := map[string]string{
		"linux":   "systemctl --user enable --now tarra-link.service",
		"darwin":  "launchctl bootstrap gui/501 /Users/u/Library/LaunchAgents/com.tarrasmart.tarra-link.plist",
		"windows": "schtasks /Create /TN TarraLink /TR",
	}
	for goos, want := range cases {
		steps, err := Plan(goos, "install", "/opt/tarra link/tarra-link", "/Users/u", 501)
		if err != nil {
			t.Fatal(err)
		}
		var shown []string
		for _, s := range steps {
			shown = append(shown, s.String())
		}
		if !strings.Contains(strings.Join(shown, "\n"), want) {
			t.Fatalf("%s: %v", goos, shown)
		}
		if steps[0].Write != "" && !strings.Contains(steps[0].Content, "tarra link/tarra-link") {
			t.Fatalf("%s: executable missing from %q", goos, steps[0].Content)
		}
		for _, action := range []string{"remove", "status"} {
			if _, err := Plan(goos, action, "/x", "/h", 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := Plan("plan9", "install", "/x", "/h", 1); err == nil {
		t.Fatal("unknown system accepted")
	}
}

// Systemd does not restart `run` when it stopped because Pro ended (11) or the computer is not
// paired or was refused for good (3); a crash or a network exit (1, 9) still restarts, after RestartSec.
func TestUnitDoesNotRestartOnFinalExits(t *testing.T) {
	u := systemdUnit("/opt/tarra-link")
	var prevent string
	for _, line := range strings.Split(u, "\n") {
		if v, ok := strings.CutPrefix(line, "RestartPreventExitStatus="); ok {
			prevent = v
		}
	}
	codes := strings.Fields(prevent)
	has := func(c string) bool {
		for _, x := range codes {
			if x == c {
				return true
			}
		}
		return false
	}
	if !has("11") || !has("3") {
		t.Fatalf("final exits restart: %q", u)
	}
	if has("1") || has("9") || !strings.Contains(u, "Restart=on-failure") || !strings.Contains(u, "RestartSec=10") {
		t.Fatalf("crash and network exits must still restart: %q", u)
	}
}
