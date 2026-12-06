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
