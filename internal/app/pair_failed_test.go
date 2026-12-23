package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/pairing"
	"github.com/tarrasmart/tarra-link/internal/plane"
)

// Each reason the phone gives for stopping pairing has its own line and exit code; only a mismatch (or no
// reason) says someone may be in between.
func TestPairFailedWordsEachReason(t *testing.T) {
	cases := []struct {
		code string
		want string
		exit int
	}{
		{pairing.CodeExpired, msgExpired, ExitExpired},
		{pairing.CodeUsed, msgUsed, ExitExpired},
		{pairing.CodeDifferentAccount, msgDifferentAccount, ExitDifferentAccount},
		{pairing.CodeDeviceLimit, msgDeviceLimit, ExitError},
		{pairing.CodePlanRequired, msgPlanRequired, ExitError},
		{pairing.CodeAddFailed, msgAddFailed, ExitError},
		{pairing.CodeMismatch, msgMismatch, ExitMismatch},
	}
	for _, c := range cases {
		var out bytes.Buffer
		a := &App{Err: &out}
		if got := a.pairFailed(linkcodec.Fail(c.code, "stopped")); got != c.exit {
			t.Errorf("%s: exit %d, want %d", c.code, got, c.exit)
		}
		if strings.TrimSpace(out.String()) != c.want {
			t.Errorf("%s: printed %q, want %q", c.code, out.String(), c.want)
		}
		if c.code != pairing.CodeMismatch && strings.Contains(out.String(), "in between") {
			t.Errorf("%s reads as an attack: %q", c.code, out.String())
		}
	}
}

// Room refusals and a missing answer print their own line, never the socket's HTTP text and never
// the mismatch line.
func TestPairFailedWordsRoomRefusals(t *testing.T) {
	cases := []struct {
		code string
		want string
		exit int
	}{
		{pairing.CodeBusy, "Tarrasmart is busy", ExitError},
		{pairing.CodeSignIn, "did not accept this computer's sign-in", ExitSignIn},
		{pairing.CodeRemoved, "was removed from your Link", ExitError},
		{pairing.CodeDeleted, "account was deleted", ExitSignIn},
		{pairing.CodeUnreachable, "connection to Tarrasmart broke", ExitNetwork},
		{pairing.CodeRefused, "Tarrasmart refused the pairing", ExitError},
		{pairing.CodeNoAnswer, msgNoInput, ExitUsage},
	}
	for _, c := range cases {
		var out bytes.Buffer
		a := &App{Err: &out}
		if got := a.pairFailed(linkcodec.Fail(c.code, "stopped")); got != c.exit {
			t.Errorf("%s: exit %d, want %d", c.code, got, c.exit)
		}
		if !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), "HTTP") ||
			strings.Contains(out.String(), "in between") {
			t.Errorf("%s: printed %q", c.code, out.String())
		}
	}
}

// `POST /v1/devices/register`'s `429 device_rows` reads its own line, never the bare API code.
func TestPlaneRefusedWordsDeviceRows(t *testing.T) {
	var out bytes.Buffer
	a := &App{Err: &out}
	if got := a.planeRefused("Couldn't register this computer", &plane.Error{Status: 429, Code: "device_rows"}); got != ExitError {
		t.Fatalf("exit %d", got)
	}
	// Guest computers no longer fill the cap; what does is phones (Account > Devices) and Link's devices.
	if !strings.Contains(out.String(), "devices from its Link") {
		t.Fatalf("device_rows line names no step that exists: %s", out.String())
	}
	if !strings.Contains(out.String(), msgDeviceRows) || strings.Contains(out.String(), "429") {
		t.Fatalf("printed %q", out.String())
	}
}
