//go:build !windows

package app

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

// runUntilJoined pairs, starts `run` and waits until it holds the account room.
func runUntilJoined(t *testing.T, w *linkWorld, ctx context.Context) (string, chan int) {
	t.Helper()
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	id := w.deviceID()
	exit := make(chan int, 1)
	go func() { exit <- w.a.Run(ctx) }()
	for !w.srv.InRoom("account:"+w.ac.id, id) {
		if ctx.Err() != nil {
			t.Fatalf("run never joined: %s", w.errOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return id, exit
}

// The account's Pro ends while `run` holds the room; the room refuses the rejoin with 403
// plan_required. `run` says Pro ended and how to renew, once, and exits with its own code.
func TestProEndedStopsRunWithItsOwnLineAndCode(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, exit := runUntilJoined(t, w, ctx)
	w.srv.Refuse = func(_, room string) error { return transporttest.Refused(403, "plan_required") }
	w.srv.DropRooms()
	select {
	case code := <-exit:
		out := w.errOut.String()
		if code != ExitPlanEnded || !strings.Contains(out, "this account's Pro has ended") || !strings.Contains(out, "upgrade") {
			t.Fatalf("run exit %d: %s", code, out)
		}
		if strings.Count(out, "Pro has ended") != 1 || strings.Contains(out, "plan_required") {
			t.Fatalf("Pro line must be said once and without the code: %s", out)
		}
	case <-ctx.Done():
		t.Fatalf("run kept going: %s", w.errOut.String())
	}
}

// Negative case of the Pro-ended test: a 403 not_member for a computer still listed keeps the old refused line and exit 3, and a
// plain drop (no refusal) keeps `run` going.
func TestNotMemberAndDropsAreNotProEnded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id, exit := runUntilJoined(t, w, ctx)
	w.srv.DropRooms()
	time.Sleep(300 * time.Millisecond)
	for !w.srv.InRoom("account:"+w.ac.id, id) {
		select {
		case code := <-exit:
			t.Fatalf("a drop ended run with %d: %s", code, w.errOut.String())
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	w.srv.Refuse = func(_, room string) error { return transporttest.Refused(403, "not_member") }
	w.srv.DropRooms()
	select {
	case code := <-exit:
		out := w.errOut.String()
		if code != ExitNotPaired || strings.Contains(out, "Pro has ended") || !strings.Contains(out, "refused this computer") {
			t.Fatalf("run exit %d: %s", code, out)
		}
	case <-ctx.Done():
		t.Fatalf("run kept going: %s", w.errOut.String())
	}
}

// The account is deleted while `run` holds the room (close 4410 account_deleted). `run` says so with the
// next step and exits 3.
func TestAccountDeletedWhileRunningSaysSoAndStops(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id, exit := runUntilJoined(t, w, ctx)
	w.srv.Kill(id, transport.CloseRoomExpired, "account_deleted")
	select {
	case code := <-exit:
		out := w.errOut.String()
		if code != ExitNotPaired || !strings.Contains(out, "AI Code account was deleted") || strings.Contains(out, "4410") {
			t.Fatalf("run exit %d: %s", code, out)
		}
	case <-ctx.Done():
		t.Fatalf("run kept going: %s", w.errOut.String())
	}
}

// After the account deletion, the restart: the device row is gone, so the token route answers 401 unauthenticated. `run` says the keys
// are no longer accepted and stops, and `pair`
// then signs in again instead of answering "already paired".
func TestAfterDeletionRunStopsAndPairSignsInAgain(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	id := w.deviceID()
	w.ac.mu.Lock()
	w.ac.registered[id] = false
	w.ac.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if code := w.a.Run(ctx); code != ExitNotPaired || !strings.Contains(w.errOut.String(), "no longer accepts this computer's Link keys") {
		t.Fatalf("run exit %d: %s", code, w.errOut.String())
	}
	w.a.SignIn = func(context.Context, bool) (string, error) { return "", errors.New("no browser here") }
	if code := w.a.Pair(ctx, "", false); code != ExitSignIn || strings.Contains(w.errOut.String(), "already paired") {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
}

// Negative cases of endCause: a socket's own 401 (an expired token), a network failure and a rate limit are not an
// end of Link; plan_required and account_deleted are, from a socket or from a route.
func TestEndCauseOnlyForFinalAccountAnswers(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&transport.ClosedError{HTTPStatus: 401, APICode: "unauthenticated"}, ""},
		{&transport.ClosedError{Code: transport.CloseRoomExpired, Reason: "share_ended"}, ""},
		{&plane.Error{Status: 429, Code: "rate_limited"}, ""},
		{context.DeadlineExceeded, ""},
		{nil, ""},
		{&transport.ClosedError{HTTPStatus: 403, APICode: "plan_required"}, "plan"},
		{&transport.ClosedError{Code: transport.CloseNotMember, Reason: "plan_required", APICode: "plan_required"}, "plan"},
		{&transport.ClosedError{Code: transport.CloseRoomExpired, Reason: "account_deleted"}, "deleted"},
		{&transport.ClosedError{HTTPStatus: 410, APICode: "account_deleted"}, "deleted"},
		{&plane.Error{Status: 401, Code: "unauthenticated"}, "keys"},
	}
	for _, c := range cases {
		if got := endCause(c.err); got != c.want {
			t.Errorf("endCause(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// `send` of a mistyped path, an empty folder or a folder of names Link can't carry says why, with exit 2.
func TestSendSaysWhyNothingWasSent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	w := newLinkWorld(t)
	if code := w.pair(); code != ExitOK {
		t.Fatalf("pair exit %d: %s", code, w.errOut.String())
	}
	markRunAlive(t, w.a, now())
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "nosuch")
	if code := w.a.Send(ctx, missing, w.phone.ID()); code != ExitUsage || !strings.Contains(w.errOut.String(), "Couldn't find "+missing+". Check the path") || strings.Contains(w.errOut.String(), "lstat") {
		t.Fatalf("typo: exit %d: %s", code, w.errOut.String())
	}
	empty := t.TempDir()
	if code := w.a.Send(ctx, empty, w.phone.ID()); code != ExitUsage || !strings.Contains(w.errOut.String(), "Nothing to send: "+empty) {
		t.Fatalf("empty: exit %d: %s", code, w.errOut.String())
	}
	odd := t.TempDir()
	_ = os.WriteFile(filepath.Join(odd, "bad\\name.txt"), []byte("x"), 0o600)
	_ = os.Symlink("/etc/hostname", filepath.Join(odd, "out"))
	if code := w.a.Send(ctx, odd, w.phone.ID()); code != ExitUsage || !strings.Contains(w.errOut.String(), "2 skipped") {
		t.Fatalf("skipped: exit %d: %s", code, w.errOut.String())
	}
}

// Negative cases of the send test above: a folder with a file Link can send is collected with nothing skipped, and a read failure
// that is not a missing path keeps its own cause instead of "Couldn't find".
func TestCollectCountsOnlyRealSkips(t *testing.T) {
	a, _ := cli(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("x"), 0o600)
	files, _, skipped, err := a.collectAll(dir)
	if err != nil || len(files) != 1 || skipped != 0 {
		t.Fatalf("files %v skipped %d err %v", files, skipped, err)
	}
	if line := collectLine("x", fs.ErrPermission); !strings.Contains(line, "doesn't allow it") {
		t.Fatalf("permission: %q", line)
	}
	if line := collectLine("x", errors.New("disk read error")); strings.Contains(line, "Couldn't find") || !strings.Contains(line, "disk read error") {
		t.Fatalf("other: %q", line)
	}
}

// An `expired` answer from the token or register route says to check the date and time; a rate limit does not.
func TestExpiredAnswerSaysCheckTheClock(t *testing.T) {
	a, out := cli(t)
	a.planeRefused("Couldn't get a device token", &plane.Error{Status: 410, Code: "expired"})
	if !strings.Contains(out.String(), "Check this computer's date and time") || strings.Contains(out.String(), "HTTP 410") {
		t.Fatalf("expired: %q", out.String())
	}
	b, out2 := cli(t)
	b.planeRefused("Couldn't get a device token", &plane.Error{Status: 429, Code: "rate_limited"})
	if strings.Contains(out2.String(), "date and time") {
		t.Fatalf("rate limit said clock: %q", out2.String())
	}
	c, out3 := cli(t)
	w := &roomWatch{a: c, n: &node{a: c}, removed: make(chan struct{}, 1)}
	w.joined(&plane.Error{Status: 410, Code: "expired"})
	if !strings.Contains(out3.String(), "date and time") {
		t.Fatalf("room: %q", out3.String())
	}
}
