// Package app is the `tarra-link` command: pair, run, status, devices, hook, service, uninstall and
// version, wired from the transport, pairing, host, hook bridge and recipe packages.
package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"

	"github.com/tarrasmart/tarra-link/internal/buildinfo"
	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// Exit codes.
const (
	ExitOK               = 0
	ExitError            = 1
	ExitUsage            = 2
	ExitNotPaired        = 3
	ExitSignIn           = 4
	ExitDifferentAccount = 5
	ExitExpired          = 6
	ExitMismatch         = 7
	ExitVersion          = 8
	ExitNetwork          = 9
	ExitTmux             = 10
	// ExitPlanEnded: the account's Pro ended, so the account room refuses this computer. The
	// service unit does not restart on it (service.go RestartPreventExitStatus), so no tight restart loop.
	ExitPlanEnded = 11
)

// Messages: the app's English copy (strings table, errors).
const (
	msgExpired          = "This code expired. Show a new one on your phone."
	msgDifferentAccount = "This code belongs to another account. Sign in with the same Google account on both devices."
	msgMismatch         = "The codes didn't match, so pairing stopped. Someone may be in between."
	msgUsed             = "This code was already used. Show a new one on your phone."
	msgDeviceLimit      = "Link holds up to 10 devices. Remove one in the AI Code app, then run tarra-link pair again."
	msgPlanRequired     = "Link is part of Pro. Upgrade in the AI Code app on your phone, then run tarra-link pair again."
	msgAddFailed        = "Your phone couldn't add this computer. See the message on your phone, then run tarra-link pair again."
	msgDeviceRows       = "This account has too many devices. Remove unused phones in the AI Code app (Account > Devices) or devices from its Link, then run tarra-link pair again."
	// A guest computer row is not listed anywhere; the server replaces old ones by itself, so only a computer
	// the other account's Link lists needs removing, and that is done from Link in the AI Code app.
	msgNewKeys        = "Made new Link keys for this computer. If the other account's Link lists it, remove it there in the AI Code app; otherwise nothing is left to do."
	msgOffline        = "You're offline. Pairing needs the internet."
	msgNotPaired      = "This computer is not paired. Run: tarra-link pair"
	msgPaused         = "Link is paused by Tarrasmart. Local work is not affected."
	msgUpdate         = "A newer tarra-link is available: %s. Update with the command on code.tarrasmart.com/link."
	msgTooOld         = "This tarra-link is too old for Link. Update with the command on code.tarrasmart.com/link."
	msgDNS            = "Can't find Tarrasmart's server (the name lookup failed). Check this computer's network and DNS settings."
	msgRefused        = "Tarrasmart's server refused the connection. Try again in a few minutes."
	msgTimeout        = "Tarrasmart's server didn't answer in time. Check the connection and try again."
	msgNoInput        = "No input: standard input ended, so nothing could be typed. Run this command in a terminal."
	msgKeysUnreadable = "This computer's Link keys or device list couldn't be read (%v). Run tarra-link status; if it stays, run tarra-link uninstall, then tarra-link pair."
	// The account itself ended Link on this computer; `run` stops instead of retrying.
	msgProEnded = "Link is part of Pro, and this account's Pro has ended, so Link stopped on this computer. To renew, " +
		"open AI Code on your phone and upgrade, then start Link again with tarra-link service install (or tarra-link run)."
	msgAccountDeleted = "This computer's AI Code account was deleted, so Link stopped on this computer. To use Link " +
		"again, run tarra-link pair with the Google account your phone uses, or remove Link with tarra-link uninstall."
	msgKeysRefused = "Tarrasmart no longer accepts this computer's Link keys, which happens when its AI Code account " +
		"was deleted, so Link stopped on this computer. To use Link again, run tarra-link pair with the Google account " +
		"your phone uses, or remove Link with tarra-link uninstall."
	// An `expired` answer from `POST /v1/devices/register` and `POST /v1/device/token` when this computer's clock is far off.
	msgClock = "Tarrasmart saw this computer's request as expired, which happens when its date and time are far off. " +
		"Check this computer's date and time, then try again."
	// Said after a final line when the macOS launch agent runs `run`, which then exits 0 so launchd
	// does not restart it every 10 s.
	msgLaunchdStopped = "macOS will not restart tarra-link by itself now (stop code %d). After the step above, start " +
		"Link again with: tarra-link service install"
	msgNoAccount = "This Google account has no AI Code account yet. Sign in in the AI Code app on your phone first, then pair again."
)

// Plane is what the command needs from the control plane (plane.Client; tests use an in-memory one).
type Plane interface {
	transport.ControlPlane
	AccountSession(ctx context.Context, firebaseIDToken string) (plane.Session, error)
	Register(ctx context.Context, accountSession string, identityKey []byte, binding linkid.Binding) error
	RefreshToken(ctx context.Context) (string, error)
	Devices(ctx context.Context, from int64) (plane.Chain, error)
	Append(ctx context.Context, expectedVersion int64, entry map[string]any) error
	Wake(ctx context.Context, to, room, wakeID string) error
}

// App holds the command's surroundings, so tests can run it in memory.
type App struct {
	Store   *store.Store
	In      io.Reader
	Out     io.Writer
	Err     io.Writer
	Clock   func() int64
	Dialer  transport.Dialer
	Peers   transport.PeerFactory
	Backend host.Backend
	HTTP    *http.Client
	Timing  transport.Timing
	// NewPlane makes the control-plane client for this computer's identity.
	NewPlane func(base string, id *store.Identity) Plane
	// SignIn signs in to Google and returns a Firebase ID token.
	SignIn func(ctx context.Context, browser bool) (string, error)
	// APIBase is the built-in control-plane base; config.json may name another.
	APIBase string
	// Supervisor is the service manager that started this process (service.SupervisorEnv), "" from a terminal.
	Supervisor string

	in *bufio.Reader
}

func (a *App) printf(format string, args ...any) { fmt.Fprintf(a.Err, format, args...) }

// line prompts and reads one line. When the input has ended with nothing read (no terminal, a closed or empty pipe)
// it says so once, so a caller's later "wrong code" line is not the only thing the user sees.
func (a *App) line(prompt string) string {
	s, ok := a.read(prompt)
	if !ok {
		a.printf("\n%s\n", msgNoInput)
	}
	return s
}

// read prints prompt and reads one line; false when standard input ended with nothing read.
func (a *App) read(prompt string) (string, bool) {
	if a.in == nil {
		a.in = bufio.NewReader(a.In)
	}
	fmt.Fprint(a.Err, prompt)
	s, err := a.in.ReadString('\n')
	if err != nil && s == "" {
		return "", false
	}
	return strings.TrimSpace(s), true
}

func (a *App) config() (store.Config, error) {
	base := a.APIBase
	env := os.Getenv("TARRA_LINK_API")
	if env != "" {
		base = env
	}
	// -4: config.json's apiBase is checked where it is read; the variable is checked when it is the one in use.
	c, err := a.Store.LoadConfig(base)
	if err == nil && env != "" && c.APIBase == env {
		err = store.CheckAPIBase(env, "TARRA_LINK_API")
	}
	return c, err
}

// configLine words a config.json that can't be read: a damaged file names itself and the fix; any other
// read failure keeps its cause.
func configLine(err error) string {
	var ce *store.ConfigError
	if errors.As(err, &ce) {
		return ce.Error()
	}
	var ae *store.APIBaseError
	if errors.As(err, &ae) {
		return ae.Error()
	}
	return fmt.Sprintf("config.json: %v", err)
}

// local is this computer as a Link device (payload).
func (a *App) local(id *store.Identity, listVersion func() int64) (*transport.Local, error) {
	noise, err := id.Noise()
	if err != nil {
		return nil, err
	}
	return &transport.Local{
		DeviceID: id.DeviceID, Identity: id.Key(), Noise: noise, Binding: id.Binding, ListVersion: listVersion,
		ClientKind: "connector", ClientVersion: buildinfo.Version, Caps: []string{"forward", "attention"},
	}, nil
}

// paired loads the identity and the verified chain that lists this computer.
func (a *App) paired() (*store.Identity, store.List, *devicelist.State, error) {
	id, err := a.Store.LoadIdentity()
	if err != nil {
		return nil, store.List{}, nil, err
	}
	l, state, err := a.Store.LoadList()
	if err != nil {
		return id, l, nil, err
	}
	if _, ok := state.Listed(id.ID()); !ok {
		return id, l, state, errNotListed
	}
	return id, l, state, nil
}

var errNotListed = errors.New("this computer is not in the device list")

// networkLine is the true line for a network failure, one word for each cause: a name lookup that failed, a
// connection the server refused, no answer in time, or no route at all (offline). Only call it for isNetwork errors.
func networkLine(err error) string {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns) && !dns.IsTimeout:
		return msgDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		return msgRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return msgTimeout
	}
	return msgOffline
}

// notPaired says why paired() failed: no keys or no list is "not paired"; anything else (a corrupt file, a keychain that
// refuses) is shown as that, not as "not paired", so the user is not sent to pair a computer that is paired.
func (a *App) notPaired(err error) int {
	if errors.Is(err, store.ErrNoIdentity) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotListed) {
		a.printf("%s\n", msgNotPaired)
		return ExitNotPaired
	}
	a.printf(msgKeysUnreadable+"\n", err)
	return ExitError
}

// isNetwork is true only for a real network failure (no route, refused connection, DNS, or a timeout), so the user sees
// "offline" only when the internet is the problem; every other error is shown with its own words (2026-12-05 a
// non-network failure after the Google sign-in was reported as "You're offline").
func isNetwork(err error) bool {
	if err == nil {
		return false
	}
	var pe *plane.Error
	var le *linkcodec.Error
	if errors.As(err, &pe) || errors.As(err, &le) {
		return false
	}
	var op *net.OpError
	var dns *net.DNSError
	if errors.As(err, &op) || errors.As(err, &dns) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
