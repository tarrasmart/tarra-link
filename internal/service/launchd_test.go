package service

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

// Launchd restarts every exit but 0 (KeepAlive SuccessfulExit false) and cannot skip chosen
// codes, so the launch agent tells `run` it runs under launchd; `run` then ends Pro ended and account deletion with
// exit 0 (app.Run). Before: no EnvironmentVariables, so a Mac connector restarted every 10 s and said its line again.
func TestLaunchAgentTellsRunItIsUnderLaunchd(t *testing.T) {
	p := launchAgent("/opt/tarra-link")
	dec := xml.NewDecoder(strings.NewReader(p))
	dec.Strict = false // the DOCTYPE line
	for {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("plist is not well formed: %v\n%s", err, p)
		}
	}
	env := "<key>EnvironmentVariables</key><dict><key>TARRA_LINK_SERVICE</key><string>launchd</string></dict>"
	if !strings.Contains(p, env) {
		t.Fatalf("launch agent does not name launchd to run: %s", p)
	}
	// A crash or a network exit must still restart: KeepAlive stays "restart unless it exited 0".
	if !strings.Contains(p, "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>") {
		t.Fatalf("KeepAlive changed: %s", p)
	}
}

// Negative case: systemd keeps its own exit-code rule and is not told it is launchd, so `run` keeps exit 3 and 11 there.
func TestSystemdUnitIsNotTreatedAsLaunchd(t *testing.T) {
	u := systemdUnit("/opt/tarra-link")
	if strings.Contains(u, SupervisorEnv) || !strings.Contains(u, "RestartPreventExitStatus=3 11") {
		t.Fatalf("unit: %s", u)
	}
}

// After a final end the agent stays loaded, and bootstrapping a loaded agent fails, so `service install` (the
// step the final lines name) first unloads it, as an optional step; remove is unchanged.
func TestMacInstallStartsAStoppedAgentAgain(t *testing.T) {
	steps, err := Plan("darwin", "install", "/opt/tarra-link", "/Users/u", 501)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 3 || !steps[0].Optional || steps[0].String() != "launchctl bootout gui/501/com.tarrasmart.tarra-link" {
		t.Fatalf("install does not unload a loaded agent first: %v", steps)
	}
	if steps[1].Write == "" || steps[1].Optional || steps[2].Optional || !strings.HasPrefix(steps[2].String(), "launchctl bootstrap gui/501 ") {
		t.Fatalf("write and bootstrap must stay required: %v", steps)
	}
}
