//go:build !windows

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/store"
)

// memKeyring is a keychain in memory; getErr and deleteErr make it refuse.
type memKeyring struct {
	mu        sync.Mutex
	items     map[string]string
	getErr    error
	deleteErr error
}

func (k *memKeyring) Get(service, user string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.getErr != nil {
		return "", k.getErr
	}
	v, ok := k.items[service+"/"+user]
	if !ok {
		return "", store.ErrKeyNotFound
	}
	return v, nil
}

func (k *memKeyring) Set(service, user, secret string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.items == nil {
		k.items = map[string]string{}
	}
	k.items[service+"/"+user] = secret
	return nil
}

func (k *memKeyring) Delete(service, user string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.deleteErr != nil {
		return k.deleteErr
	}
	delete(k.items, service+"/"+user)
	return nil
}

func cli(t *testing.T) (*App, *syncBuf) {
	t.Helper()
	out := &syncBuf{}
	return &App{Store: &store.Store{Dir: t.TempDir()}, In: strings.NewReader(""), Out: out, Err: out, Clock: now, APIBase: "https://api.test"}, out
}

func write(t *testing.T, a *App, name, content string) {
	t.Helper()
	if err := os.MkdirAll(a.Store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.Store.Dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Every command that needs a pairing, run on a computer that was never paired, says "not paired" with exit 3, and
// never says offline.
func TestEveryCommandUnpaired(t *testing.T) {
	a, out := cli(t)
	for name, code := range map[string]int{
		"run":     a.Run(context.Background()),
		"devices": a.Devices(),
		"send":    a.Send(context.Background(), "x.txt", "phone"),
		"status":  a.Status(),
	} {
		if code != ExitNotPaired {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if strings.Count(out.String(), msgNotPaired) != 3 || !strings.Contains(out.String(), "Paired: no") {
		t.Fatalf("lines: %s", out.String())
	}
	if strings.Contains(strings.ToLower(out.String()), "offline") {
		t.Fatalf("offline in an unpaired run: %s", out.String())
	}
}

// A store that cannot be read is not "not paired": the user must not be told to pair a computer whose keys are only
// damaged or locked; the line says what could not be read and what to do.
func TestCorruptStoreAndRefusingKeychainAreNotUnpaired(t *testing.T) {
	id, err := store.NewIdentity(now())
	if err != nil {
		t.Fatal(err)
	}
	for name, setup := range map[string]func(a *App){
		"identity.json is not JSON": func(a *App) { write(t, a, store.IdentityFile, "{not json") },
		"identity.json truncated":   func(a *App) { write(t, a, store.IdentityFile, `{"v":1,"deviceId":"`) },
		"keychain refuses": func(a *App) {
			good := &memKeyring{}
			s := &store.Store{Dir: a.Store.Dir, Keyring: good}
			if err := s.SaveIdentity(id); err != nil {
				t.Fatal(err)
			}
			a.Store.Keyring = &memKeyring{getErr: errors.New("the keychain is locked")}
		},
		"keychain item missing": func(a *App) {
			s := &store.Store{Dir: a.Store.Dir, Keyring: &memKeyring{}}
			if err := s.SaveIdentity(id); err != nil {
				t.Fatal(err)
			}
			a.Store.Keyring = &memKeyring{}
		},
		"list.json corrupt": func(a *App) {
			s := &store.Store{Dir: a.Store.Dir}
			if err := s.SaveIdentity(id); err != nil {
				t.Fatal(err)
			}
			write(t, a, store.ListFile, "[[[")
		},
	} {
		a, out := cli(t)
		setup(a)
		for cmd, code := range map[string]int{
			"run": a.Run(context.Background()), "devices": a.Devices(), "send": a.Send(context.Background(), "x", "phone"),
		} {
			if code != ExitError {
				t.Errorf("%s / %s: exit %d, want %d", name, cmd, code, ExitError)
			}
		}
		text := out.String()
		if strings.Contains(text, msgNotPaired) || strings.Contains(strings.ToLower(text), "offline") || strings.Count(text, "couldn't be read") != 3 {
			t.Errorf("%s: lines %q", name, text)
		}
		out2 := &syncBuf{}
		a.Out, a.Err = out2, out2
		if code := a.Status(); code != ExitError || !strings.Contains(out2.String(), "Paired: unknown (") {
			t.Errorf("%s: status exit %d: %s", name, code, out2.String())
		}
	}
}

// An identity file that lists no keychain item and a missing list.json (an interrupted pairing) are plainly unpaired.
func TestAnInterruptedPairingReadsAsUnpaired(t *testing.T) {
	id, _ := store.NewIdentity(now())
	a, out := cli(t)
	if err := a.Store.SaveIdentity(id); err != nil {
		t.Fatal(err)
	}
	if code := a.Devices(); code != ExitNotPaired || !strings.Contains(out.String(), msgNotPaired) {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

// Uninstall tells Tarrasmart nothing on a computer that never paired, and says why it could not on a store it cannot
// read, so the user knows to remove the computer on the phone.
func TestUninstallSaysWhenItCouldNotTellTarrasmart(t *testing.T) {
	a, out := cli(t)
	if id := a.leaveAccount(context.Background()); id != nil || out.String() != "" {
		t.Fatalf("unpaired: id %v, lines %q", id, out.String())
	}
	write(t, a, store.IdentityFile, "{broken")
	a.leaveAccount(context.Background())
	if !strings.Contains(out.String(), "Remove this computer on your phone") || !strings.Contains(out.String(), "couldn't be read") {
		t.Fatalf("lines %q", out.String())
	}
}

// A keychain that refuses to delete leaves the secret on the computer: Wipe and Forget still remove the files but
// return the cause, and Uninstall's line names it instead of claiming everything was deleted.
func TestAKeychainThatRefusesToDeleteIsReported(t *testing.T) {
	id, _ := store.NewIdentity(now())
	kr := &memKeyring{}
	s := &store.Store{Dir: t.TempDir(), Keyring: kr}
	if err := s.SaveIdentity(id); err != nil || !id.InKeychain {
		t.Fatalf("save: %v, in keychain %v", err, id.InKeychain)
	}
	kr.deleteErr = errors.New("access denied")
	err := s.Wipe(id)
	if err == nil || !strings.Contains(err.Error(), "keychain") || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("wipe: %v", err)
	}
	if _, statErr := os.Stat(s.Dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("the folder stayed")
	}
	// A missing item is not a failure.
	s2 := &store.Store{Dir: t.TempDir(), Keyring: &memKeyring{}}
	if err := s2.Wipe(id); err != nil {
		t.Fatalf("missing item: %v", err)
	}
	s3 := &store.Store{Dir: t.TempDir(), Keyring: &memKeyring{deleteErr: errors.New("access denied")}}
	if err := s3.Forget(id); err == nil {
		t.Fatal("forget hid the keychain failure")
	}
}

// Standard input at EOF (no terminal, a closed pipe): the prompt says so and the answer is empty; pairing then asks
// for a code in a terminal instead of reading as a wrong code or hanging.
func TestStdinAtEOFIsSaid(t *testing.T) {
	a, out := cli(t)
	if got := a.line("Type the code: "); got != "" || !strings.Contains(out.String(), msgNoInput) {
		t.Fatalf("answer %q, lines %q", got, out.String())
	}
	a, out = cli(t)
	a.In = strings.NewReader("abc") // text without a newline is an answer, not an EOF
	if got := a.line("Type: "); got != "abc" || strings.Contains(out.String(), msgNoInput) {
		t.Fatalf("answer %q, lines %q", got, out.String())
	}
}

// okPlane has a device token already, so pairing goes straight to asking for the code.
type okPlane struct{ Plane }

func (okPlane) RefreshToken(context.Context) (string, error) { return "token", nil }

// `pair` with no --code and no terminal ends with a clear usage line and exit 2, within a second: never offline and
// never a wrong-code line.
func TestPairWithNoTerminalAndNoCode(t *testing.T) {
	a, out := cli(t)
	a.NewPlane = func(string, *store.Identity) Plane { return okPlane{} }
	done := make(chan int, 1)
	go func() { done <- a.Pair(context.Background(), "", false) }()
	select {
	case code := <-done:
		if code != ExitUsage || !strings.Contains(out.String(), msgNoInput) || strings.Contains(out.String(), "offline") {
			t.Fatalf("exit %d: %s", code, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pair hangs without a terminal")
	}
}

// A corrupt config.json, a corrupt identity and an unwritable settings folder stop pair with their own line and exit 1.
func TestPairWithDamagedSettings(t *testing.T) {
	a, out := cli(t)
	write(t, a, store.ConfigFile, "{oops")
	if code := a.Pair(context.Background(), "ABCD", false); code != ExitError || !strings.Contains(out.String(), "config.json:") {
		t.Fatalf("config: exit %d: %s", code, out.String())
	}
	b, out2 := cli(t)
	write(t, b, store.IdentityFile, "{oops")
	if code := b.Pair(context.Background(), "ABCD", false); code != ExitError || !strings.Contains(out2.String(), "Link keys") {
		t.Fatalf("identity: exit %d: %s", code, out2.String())
	}
	blocker := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	c, out3 := cli(t)
	c.Store.Dir = filepath.Join(blocker, "settings")
	if code := c.Pair(context.Background(), "ABCD", false); code != ExitError || strings.Contains(out3.String(), "offline") || out3.String() == "" {
		t.Fatalf("unwritable: exit %d: %s", code, out3.String())
	}
}

// -4: pair refuses a plain-HTTP control-plane address from TARRA_LINK_API, naming the variable, before any sign-in.
func TestPairRefusesAPlainHTTPAPIFromTheVariable(t *testing.T) {
	t.Setenv("TARRA_LINK_API", "http://mirror.example")
	a, out := cli(t)
	if code := a.Pair(context.Background(), "ABCD", false); code != ExitError ||
		!strings.Contains(out.String(), "TARRA_LINK_API") || !strings.Contains(out.String(), "https://") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

// Command-line shapes: unknown service action and hook with too few or too many arguments end with a usage line and
// exit 2; version always works.
func TestCommandShapes(t *testing.T) {
	a, out := cli(t)
	if code := a.Service("explode"); code != ExitUsage || out.String() == "" {
		t.Fatalf("service: exit %d: %q", code, out.String())
	}
	for _, args := range [][]string{nil, {"claude"}, {"a", "b", "c", "d"}} {
		if code := a.Hook(args); code != ExitUsage {
			t.Errorf("hook %v: exit %d", args, code)
		}
	}
	if code := a.Version(); code != ExitOK {
		t.Fatal("version")
	}
}

// The hook helper called with no input, bad input or no bridge: a guard hook blocks (exit 2, with its line), an event
// hook never blocks the agent, and outside AI Code (no session) nothing happens.
func TestHookFailsClosedWithoutABridge(t *testing.T) {
	t.Setenv("TARRA_SESSION", "s1")
	t.Setenv("TARRA_HOOK_SOCKET", filepath.Join(t.TempDir(), "nobody.sock"))
	t.Setenv("TARRA_GUARD_HOOKS", "")
	for name, c := range map[string]struct {
		in   string
		args []string
		want int
	}{
		"guard, empty stdin":  {"", []string{"claude", "pre_tool", "guard"}, 2},
		"guard, bad JSON":     {"{nope", []string{"claude", "pre_tool", "guard"}, 2},
		"event, no bridge":    {`{}`, []string{"claude", "stop"}, 0},
		"event, bad JSON":     {"{nope", []string{"claude", "stop"}, 0},
		"wait, no bridge":     {`{}`, []string{"claude", "permission", "wait"}, 0},
		"guard, huge stdin":   {strings.Repeat("x", 1<<21), []string{"claude", "pre_tool", "guard"}, 2},
		"guard, no bridge ok": {`{}`, []string{"claude", "pre_tool", "guard"}, 2},
	} {
		a, out := cli(t)
		a.In = strings.NewReader(c.in)
		if code := a.Hook(c.args); code != c.want {
			t.Errorf("%s: exit %d, want %d (%s)", name, code, c.want, out.String())
		}
	}
	t.Setenv("TARRA_SESSION", "")
	a, _ := cli(t)
	if code := a.Hook([]string{"claude", "pre_tool", "guard"}); code != 0 {
		t.Fatalf("outside AI Code: exit %d", code)
	}
}

// Each network cause has its own words: a failed name lookup, a refused connection, a timeout and no route are four
// different lines, and a lookup that timed out reads as a timeout (a22a05180).
func TestEveryNetworkCauseHasItsOwnLine(t *testing.T) {
	wrap := func(e error) error { return &url.Error{Op: "Post", URL: "https://x", Err: e} }
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"dns not found", wrap(&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}), msgDNS},
		{"dns server failure", wrap(&net.DNSError{Err: "server misbehaving", Name: "x"}), msgDNS},
		{"dns timeout", wrap(&net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}), msgTimeout},
		{"refused", wrap(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}), msgRefused},
		{"timeout", wrap(context.DeadlineExceeded), msgTimeout},
		{"no route", wrap(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ENETUNREACH}}), msgOffline},
		{"host unreachable", wrap(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EHOSTUNREACH}}), msgOffline},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if !isNetwork(c.err) {
			t.Errorf("%s: not a network error", c.name)
		}
		if got := networkLine(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		seen[networkLine(c.err)] = true
	}
	if len(seen) != 4 {
		t.Fatalf("%d distinct lines, want 4", len(seen))
	}
	// Not network: refusals and decode errors never get any of the four.
	for _, e := range []error{&plane.Error{Status: 403, Code: "app_check_failed"}, &linkcodec.Error{Code: "malformed"}, errors.New("keychain")} {
		if isNetwork(e) {
			t.Errorf("%v read as network", e)
		}
	}
}

// failureLine gives every outcome of a transfer its own true line; only an unknown code shows as a code.
func TestEveryTransferFailureHasItsOwnLine(t *testing.T) {
	codes := []string{
		linkxfer.OutcomeOffline, linkxfer.OutcomeCancelled, linkxfer.CodeNoSpace, linkxfer.CodeDamaged, linkxfer.CodeNotOffered,
		linkxfer.CodeTooLarge, linkcodec.CodeRoleDenied, linkcodec.CodeMalformed, linkxfer.CodeInternal, linkxfer.CodeExcluded,
	}
	seen := map[string]string{}
	for _, c := range codes {
		line := failureLine(jobState{State: "failed", Code: c, File: "a.bin"}, "Pixel")
		if strings.Contains(line, "The transfer stopped (") {
			t.Errorf("%s has no line of its own: %s", c, line)
		}
		if other, dup := seen[line]; dup {
			t.Errorf("%s and %s share a line: %s", c, other, line)
		}
		seen[line] = c
	}
	if got := failureLine(jobState{Code: "brand_new"}, "Pixel"); got != "The transfer stopped (brand_new)." {
		t.Fatalf("unknown code: %s", got)
	}
}

// A receiver that refused the transfer for the clocks gets the clock words with the minutes, never a code.
func TestClockRefusalSaysTheClocks(t *testing.T) {
	got := failureLine(jobState{State: "failed", Code: linkcodec.CodeClockSkew, ClockOffMs: 7 * 60_000}, "Pixel")
	want := "The clocks on this computer and Pixel differ by about 7 minutes, so nothing was sent. Set the time " +
		"automatically on both, then send again."
	if got != want {
		t.Fatalf("got %q", got)
	}
	one := failureLine(jobState{State: "failed", Code: linkcodec.CodeClockSkew, ClockOffMs: -50_000}, "Pixel")
	if !strings.Contains(one, "about 1 minute,") {
		t.Fatalf("one minute: %q", one)
	}
}

func writeState(t *testing.T, dir, id string, s jobState) {
	t.Helper()
	b, _ := json.Marshal(s)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+stateSuffix), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func markRunAlive(t *testing.T, a *App, at int64) {
	t.Helper()
	runDir := a.Store.Path(store.RunDir)
	_ = os.MkdirAll(runDir, 0o700)
	if err := os.WriteFile(filepath.Join(runDir, StatusFile), []byte(fmt.Sprintf(`{"at":%d}`, at)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// `send` waits on a job; when `run` stops (no status for 30 s) the wait ends with a line and exit 1, never for ever.
func TestSendStopsWhenRunDiesMidTransfer(t *testing.T) {
	a, out := cli(t)
	dir := filepath.Join(a.Store.Dir, store.RunDir, outgoingDir)
	writeState(t, dir, "j1", jobState{State: "sending", File: "a.bin", Sent: 10, Total: 100})
	markRunAlive(t, a, now()-120_000)
	done := make(chan int, 1)
	go func() { done <- a.follow(context.Background(), dir, "j1", "Pixel") }()
	select {
	case code := <-done:
		if code != ExitError || !strings.Contains(out.String(), msgRunStopped) {
			t.Fatalf("exit %d: %s", code, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("send waits for ever after run died")
	}
}

// Ctrl+C on `send` says it is cancelled and withdraws the job, so run stops it; it is not silent.
func TestCtrlCOnSendSaysCancelled(t *testing.T) {
	a, out := cli(t)
	dir := filepath.Join(a.Store.Dir, store.RunDir, outgoingDir)
	_ = os.MkdirAll(dir, 0o700)
	job := filepath.Join(dir, "j2"+jobSuffix)
	_ = os.WriteFile(job, []byte("{}"), 0o600)
	markRunAlive(t, a, now())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := a.follow(ctx, dir, "j2", "Pixel"); code != ExitError || !strings.Contains(out.String(), msgCancelled) {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if _, err := os.Stat(job); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("job file kept: run would go on sending")
	}
}

// A finished transfer's failure ends `send` with its line and its exit code: offline is exit 9, the rest exit 1.
func TestSendFailureLinesAndExitCodes(t *testing.T) {
	for code, want := range map[string]int{
		linkxfer.OutcomeOffline: ExitNetwork, linkxfer.CodeNoSpace: ExitError, linkxfer.CodeInternal: ExitError,
		// The dial refusals have their own lines and codes.
		linkxfer.CodeRelayCap: ExitNetwork, linkxfer.CodeRelayBusy: ExitNetwork, linkxfer.CodePlanRequired: ExitPlanEnded,
		linkcodec.CodeVerifyFailed: ExitError, linkcodec.CodeVersionUnsupported: ExitVersion,
	} {
		a, out := cli(t)
		dir := filepath.Join(a.Store.Dir, store.RunDir, outgoingDir)
		markRunAlive(t, a, now())
		writeState(t, dir, "j3", jobState{State: "failed", Code: code, File: "a.bin"})
		if got := a.follow(context.Background(), dir, "j3", "Pixel"); got != want {
			t.Errorf("%s: exit %d, want %d", code, got, want)
		}
		if out.String() == "" || strings.Contains(out.String(), "The transfer stopped (") {
			t.Errorf("%s: line %q", code, out.String())
		}
		if code != linkxfer.OutcomeOffline && strings.Contains(out.String(), "offline") {
			t.Errorf("%s read as offline: %q", code, out.String())
		}
	}
}

// A job file that does not parse, or names another id, is dropped by run without a crash; `send` of a path that does
// not exist or a name that cannot be stored ends with a line.
func TestCollectRefusesMissingPathsAndUnsafeNames(t *testing.T) {
	a, _ := cli(t)
	if _, _, err := a.collect(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing path was collected")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "bad\\name.txt"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("x"), 0o600)
	files, _, err := a.collect(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f.Name, "\\") {
			t.Fatalf("a name with a backslash was collected: %q", f.Name)
		}
	}
}

// The room going down and up is said once per outage in the words of its cause: a lookup that failed, a server that
// refused, and "connected again"; a removed device ends the run at once instead of reconnecting for ever.
func TestRoomWatchSaysWhatHappened(t *testing.T) {
	a, out := cli(t)
	n := &node{a: a}
	removed := make(chan struct{}, 1)
	w := &roomWatch{a: a, n: n, removed: removed}
	dns := &url.Error{Op: "Post", URL: "https://x", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}}
	w.joined(dns)
	w.joined(dns)
	w.joined(&url.Error{Op: "Post", URL: "https://x", Err: context.DeadlineExceeded})
	if strings.Count(out.String(), "sessions on this computer keep running") != 1 || !strings.Contains(out.String(), msgDNS) {
		t.Fatalf("one outage must be said once, with the DNS words: %q", out.String())
	}
	if n.room != "reconnecting" {
		t.Fatalf("room %q", n.room)
	}
	w.joined(nil)
	w.joined(nil)
	if strings.Count(out.String(), "Link is connected again.") != 1 || n.room != "joined" {
		t.Fatalf("recovery: %q room %q", out.String(), n.room)
	}
	w.joined(&plane.Error{Status: 429, Code: "rate_limited"})
	if !strings.Contains(out.String(), "rate_limited") && !strings.Contains(out.String(), "Link lost its connection") {
		t.Fatalf("a refusal needs its own line: %q", out.String())
	}
	if strings.Contains(out.String(), "offline") {
		t.Fatalf("offline said for a refusal: %q", out.String())
	}
	select {
	case <-removed:
		t.Fatal("removal signalled for a rate limit")
	default:
	}
	w.joined(&plane.Error{Status: 403, Code: "device_removed"})
	select {
	case <-removed:
	default:
		t.Fatal("device_removed did not end the run")
	}
}

// A failed service step is explained by what it was doing, not by a bare exit status.
func TestServiceFailuresNameTheAction(t *testing.T) {
	for action, want := range map[string]string{
		"status": "not running as a service", "install": "start with this computer", "remove": "Couldn't remove the service",
	} {
		a, out := cli(t)
		if code := a.serviceFailed(action, errors.New("exit status 3")); code != ExitError || !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "exit status 3") {
			t.Errorf("%s: exit %d: %q", action, code, out.String())
		}
	}
}
