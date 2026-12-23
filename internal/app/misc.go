package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/tarrasmart/tarra-link/internal/buildinfo"
	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/hookbridge"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/service"
	"github.com/tarrasmart/tarra-link/internal/store"
)

// Version is `tarra-link version`.
func (a *App) Version() int {
	fmt.Fprintln(a.Out, buildinfo.VersionLine())
	return ExitOK
}

// Status is `tarra-link status`: paired or not, the account room, the path to each connected device,
// connector and protocol versions.
func (a *App) Status() int {
	fmt.Fprintln(a.Out, buildinfo.VersionLine())
	id, _, state, err := a.paired()
	switch {
	case errors.Is(err, store.ErrNoIdentity), errors.Is(err, fs.ErrNotExist), errors.Is(err, errNotListed):
		fmt.Fprintln(a.Out, "Paired: no")
		return ExitNotPaired
	case err != nil:
		fmt.Fprintf(a.Out, "Paired: unknown (%v)\n", err)
		return ExitError
	}
	keys := "identity.json, readable by this user only"
	if id.InKeychain {
		keys = "the OS keychain"
	}
	fmt.Fprintf(a.Out, "Paired: yes, device %s, device list version %d\n", id.ID(), state.Version)
	fmt.Fprintf(a.Out, "Fingerprint: %s\n", linkid.Fingerprint(id.Key().Public()))
	fmt.Fprintf(a.Out, "Keys: %s\n", keys)
	fmt.Fprintf(a.Out, "Settings: %s\n", a.Store.Dir)
	b, err := os.ReadFile(filepath.Join(a.Store.Path(store.RunDir), StatusFile))
	var live struct {
		Room    string `json:"room"`
		At      int64  `json:"at"`
		Devices []struct {
			DeviceID    string `json:"deviceId"`
			Path        string `json:"path"`
			SameNetwork bool   `json:"sameNetwork"`
		} `json:"devices"`
	}
	if err != nil || json.Unmarshal(b, &live) != nil || a.Clock()-live.At > 3*statusEvery.Milliseconds() {
		fmt.Fprintln(a.Out, "Running: no (start it with: tarra-link run)")
		return ExitOK
	}
	fmt.Fprintf(a.Out, "Running: yes, account room %s\n", live.Room)
	for _, d := range live.Devices {
		where := map[string]string{"direct": "Direct", "turn": "Relay", "relay": "Relay"}[d.Path]
		if d.SameNetwork {
			where += ", same network"
		}
		fmt.Fprintf(a.Out, "  %s: %s\n", d.DeviceID, where)
	}
	return ExitOK
}

// Devices is `tarra-link devices`: the verified device list. Names are sealed to the devices' keys, so
// the computer shows IDs, kinds and fingerprints.
func (a *App) Devices() int {
	id, _, state, err := a.paired()
	if err != nil {
		return a.notPaired(err)
	}
	ids := make([]string, 0, len(state.Devices))
	for k := range state.Devices {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	for _, k := range ids {
		d := state.Devices[k]
		mark := ""
		if k == id.ID() {
			mark = "  (this computer)"
		}
		fmt.Fprintf(a.Out, "%s  %-8s  %s%s\n", k, d.Kind, linkid.Fingerprint(d.IdentityKey), mark)
	}
	return ExitOK
}

// Hook is `tarra-link hook <agent> <event> [wait|guard]`.
func (a *App) Hook(args []string) int {
	if len(args) < 2 || len(args) > 3 {
		a.printf("usage: tarra-link hook <agent> <event> [wait|guard]\n")
		return ExitUsage
	}
	h := &hookbridge.Helper{
		Agent: args[0], Event: args[1], Version: buildinfo.Version, Env: os.LookupEnv,
		Stdin: a.In, Stdout: a.Out, Stderr: a.Err, Dial: hookbridge.Dial,
	}
	if len(args) == 3 {
		h.Mode = args[2]
	}
	return h.Run()
}

// Service is `tarra-link service install|remove|status`.
func (a *App) Service(action string) int {
	exe, err := os.Executable()
	if err != nil {
		a.printf("%v\n", err)
		return ExitError
	}
	home, _ := os.UserHomeDir()
	steps, err := service.Plan(runtime.GOOS, action, exe, home, os.Getuid())
	if err != nil {
		a.printf("%v\n", err)
		return ExitUsage
	}
	if err := service.Run(steps, a.Err); err != nil {
		return a.serviceFailed(action, err)
	}
	return ExitOK
}

// serviceFailed says what a failed service step means for the action, not just the command's exit status: `status`
// failing is "not running", the others name the action ("exit status 3" alone told nothing).
func (a *App) serviceFailed(action string, err error) int {
	switch action {
	case "status":
		a.printf("tarra-link is not running as a service (%v). Start it with: tarra-link service install\n", err)
	case "install":
		a.printf("Couldn't set tarra-link up to start with this computer (%v). Nothing else changed; fix the cause above and run tarra-link service install again.\n", err)
	default:
		a.printf("Couldn't %s the service (%v).\n", action, err)
	}
	return ExitError
}

// Uninstall is `tarra-link uninstall`: remove the service, send a signed `remove` entry for this
// computer when the control plane answers (`POST /v1/devices/revoke`), then delete the keys and settings.
func (a *App) Uninstall(ctx context.Context) int {
	if exe, err := os.Executable(); err == nil {
		home, _ := os.UserHomeDir()
		if steps, err := service.Plan(runtime.GOOS, "remove", exe, home, os.Getuid()); err == nil {
			for i := range steps {
				steps[i].Optional = true
			}
			_ = service.Run(steps, a.Err)
		}
	}
	id := a.leaveAccount(ctx)
	if id == nil {
		id, _ = a.Store.LoadIdentity()
	}
	if err := a.Store.Wipe(id); err != nil {
		a.printf("Couldn't finish deleting this computer's Link data in %s: %v\n", a.Store.Dir, err)
		return ExitError
	}
	a.printf("Link keys and settings deleted from %s.\n", a.Store.Dir)
	if exe, err := os.Executable(); err == nil {
		a.printf("Delete %s to finish.\n", exe)
	}
	return ExitOK
}

// leaveAccount tells Tarrasmart this computer left, when the keys and list can be read, and says so when it can't be
// done; it returns the identity when one was read.
func (a *App) leaveAccount(ctx context.Context) *store.Identity {
	id, l, state, err := a.paired()
	switch {
	case err == nil:
		if err := a.removeSelf(ctx, id, l, state); err != nil {
			a.printf("Couldn't tell Tarrasmart (%v). Remove this computer on your phone: Devices > Link.\n", err)
		} else {
			a.printf("This computer was removed from your Link.\n")
		}
	case errors.Is(err, store.ErrNoIdentity), errors.Is(err, fs.ErrNotExist), errors.Is(err, errNotListed):
		// Never paired: nothing to tell Tarrasmart.
	default:
		a.printf("Couldn't tell Tarrasmart: this computer's Link keys or device list couldn't be read (%v). "+
			"Remove this computer on your phone: Devices > Link.\n", err)
	}
	return id
}

func (a *App) removeSelf(ctx context.Context, id *store.Identity, l store.List, state *devicelist.State) error {
	cfg, err := a.config()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	n := &node{a: a, p: a.NewPlane(cfg.APIBase, id), id: id, list: l, state: state}
	if err := n.refresh(ctx); err != nil {
		return err
	}
	held := n.chain()
	entry := devicelist.Sign(id.Key(), map[string]any{
		"v": int64(1), "accountId": held.AccountID, "version": held.Version + 1, "prev": linkcodec.B64(held.Head),
		"op": "remove", "createdAt": a.Clock(), "signer": id.ID(), "deviceId": id.ID(), "reason": "left",
	})
	return n.p.Append(ctx, held.Version, entry)
}
