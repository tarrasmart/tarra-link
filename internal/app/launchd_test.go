//go:build !windows

package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/service"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// Under the macOS launch agent, Pro ended and account deletion end `run` with exit 0 after
// their own line and the step to start Link again, so launchd (which restarts every other exit) does not restart it
// every 10 s. Before: exit 11 and 3, restarted and repeated by launchd.
func TestUnderLaunchdProEndedAndDeletionStopForGood(t *testing.T) {
	cases := map[string]struct {
		end  func(w *linkWorld, id string)
		line string
	}{
		"pro ended": {func(w *linkWorld, _ string) {
			w.srv.Refuse = func(_, room string) error { return transporttest.Refused(403, "plan_required") }
			w.srv.DropRooms()
		}, "this account's Pro has ended"},
		"account deleted": {func(w *linkWorld, id string) {
			w.srv.Kill(id, transport.CloseRoomExpired, "account_deleted")
		}, "AI Code account was deleted"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			w := newLinkWorld(t)
			w.a.Supervisor = service.SupervisorLaunchd
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			id, exit := runUntilJoined(t, w, ctx)
			c.end(w, id)
			select {
			case code := <-exit:
				out := w.errOut.String()
				if code != ExitOK || strings.Count(out, c.line) != 1 {
					t.Fatalf("run exit %d: %s", code, out)
				}
				if !strings.Contains(out, "macOS will not restart tarra-link") || !strings.Contains(out, "tarra-link service install") {
					t.Fatalf("no step to start Link again: %s", out)
				}
			case <-ctx.Done():
				t.Fatalf("run kept going: %s", w.errOut.String())
			}
		})
	}
}

// Negative cases: under launchd an exit that is not final (a damaged config.json, exit 1) keeps its code so launchd
// restarts it after the fix, and from a terminal (no supervisor) the final codes stay 3 and 11 without the macOS line.
func TestUnderLaunchdOtherExitsAndTerminalRunsKeepTheirCode(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	if err := os.WriteFile(w.a.Store.Path(store.ConfigFile), []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.a.Supervisor = service.SupervisorLaunchd
	if code := w.a.Run(context.Background()); code != ExitError || strings.Contains(w.errOut.String(), "macOS") {
		t.Fatalf("damaged config under launchd: exit %d: %s", code, w.errOut.String())
	}

	a, out := cli(t)
	if code := a.Run(context.Background()); code != ExitNotPaired || strings.Contains(out.String(), "macOS") {
		t.Fatalf("terminal run, not paired: exit %d: %s", code, out.String())
	}
	a.Supervisor = service.SupervisorLaunchd
	if code := a.Run(context.Background()); code != ExitOK || !strings.Contains(out.String(), "stop code 3") {
		t.Fatalf("launchd run, not paired: exit %d: %s", code, out.String())
	}
}
