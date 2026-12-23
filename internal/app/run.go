package app

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/buildinfo"
	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/hookbridge"
	"github.com/tarrasmart/tarra-link/internal/host"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkfwd"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/recipes"
	"github.com/tarrasmart/tarra-link/internal/service"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/update"
)

// Intervals of `run` (binding life).
const (
	bundleEvery  = 6 * time.Hour
	updateEvery  = 24 * time.Hour
	rebindBefore = 7 * 24 * time.Hour
	// renewRetry is how soon a renewal that failed is tried again, instead of the next daily check.
	renewRetry  = 5 * time.Minute
	wakeGap     = 10 * time.Second
	statusEvery = 10 * time.Second
	// StatusFile is where `run` reports its live state for `status` (in the settings folder's run/).
	StatusFile = "status.json"
)

// node is the live state of `run`: the verified chain and the bundle in use.
type node struct {
	a     *App
	p     Plane
	id    *store.Identity
	mu    sync.Mutex
	list  store.List
	state *devicelist.State
	bdl   *recipes.Bundle
	agent []string
	woken map[string]time.Time
	room  string
	// renewFailed is set while the last key renewal failed: it is tried again after renewRetry.
	renewFailed bool
}

func (n *node) chain() *devicelist.State {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state
}

// Lookup implements transport.Peers: the account's listed devices in the account room, never this computer.
func (n *node) Lookup(room, device string) (transport.PeerKeys, bool) {
	s := n.chain()
	if room != "account:"+s.AccountID || device == n.id.ID() {
		return transport.PeerKeys{}, false
	}
	d, ok := s.Listed(device)
	if !ok {
		return transport.PeerKeys{}, false
	}
	return transport.PeerKeys{IdentityKey: d.IdentityKey, NoiseKey: d.Binding.NoiseKey}, true
}

// refresh fetches the entries after the held version and keeps them once they verify.
func (n *node) refresh(ctx context.Context) error {
	held := n.chain()
	c, err := n.p.Devices(ctx, held.Version)
	if err != nil {
		return err
	}
	next, err := devicelist.Extend(held, c.Entries, c.Head)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.list.Entries = append(n.list.Entries, c.Entries...)
	n.list.Head = c.Head
	n.state = next
	l := n.list
	n.mu.Unlock()
	return n.a.Store.SaveList(l)
}

// rebind renews the Noise key and its binding a week before it expires, with a `rebind` entry.
func (n *node) rebind(ctx context.Context) (bool, error) {
	if done, err := n.resumeRebind(ctx); done || err != nil {
		return done, err
	}
	if time.Duration(n.id.Binding.NotAfter-n.a.Clock())*time.Millisecond > rebindBefore {
		return false, nil
	}
	if err := n.refresh(ctx); err != nil {
		return false, err
	}
	next := *n.id
	if err := next.Rebind(n.a.Clock()); err != nil {
		return false, err
	}
	// The new key is kept on disk before the entry leaves: if the answer is lost or the save fails, the next try
	// finds it and keeps whichever key the device list names.
	if err := n.a.Store.SaveStaged(&next); err != nil {
		return false, err
	}
	held := n.chain()
	entry := devicelist.Sign(next.Key(), map[string]any{
		"v": int64(1), "accountId": held.AccountID, "version": held.Version + 1, "prev": linkcodec.B64(held.Head),
		"op": "rebind", "createdAt": n.a.Clock(), "signer": n.id.ID(), "deviceId": n.id.ID(), "binding": next.Binding.Doc(),
	})
	if err := n.p.Append(ctx, held.Version, entry); err != nil {
		if done, rerr := n.resumeRebind(ctx); done || rerr != nil {
			return done, rerr
		}
		return false, err
	}
	return true, n.commitRebind(ctx, &next)
}

// resumeRebind settles a key staged by an earlier rebind: kept when the device list names it, forgotten when it does
// not. True when the staged key became this computer's.
func (n *node) resumeRebind(ctx context.Context) (bool, error) {
	staged, err := n.a.Store.LoadStaged(n.id)
	if err != nil || staged == nil {
		return false, nil
	}
	if err := n.refresh(ctx); err != nil {
		return false, err
	}
	d, ok := n.chain().Listed(n.id.ID())
	if !ok || string(d.Binding.NoiseKey) != string(staged.Binding.NoiseKey) {
		n.a.Store.DropStaged(n.id)
		return false, nil
	}
	return true, n.commitRebind(ctx, staged)
}

// commitRebind makes next this computer's key once the device list names it; the staged copy goes only after the
// identity file holds it.
func (n *node) commitRebind(ctx context.Context, next *store.Identity) error {
	*n.id = *next
	if err := n.a.Store.SaveIdentity(next); err != nil {
		return err
	}
	n.a.Store.DropStaged(next)
	return n.refresh(ctx)
}

// loadBundle reads the kept bundle, then fetches a newer one; only a bundle that passes is used.
func (n *node) loadBundle(ctx context.Context, fetch bool) {
	keys, err := recipes.ParseKeys(buildinfo.ReleaseKeys)
	if err != nil || len(keys) == 0 {
		return
	}
	var held int64
	if n.bdl == nil {
		raw, err1 := os.ReadFile(n.a.Store.Path(store.BundleFile))
		sig, err2 := os.ReadFile(n.a.Store.Path(store.BundleSig))
		if err1 == nil && err2 == nil {
			if b, err := recipes.Verify(raw, sig, keys, 0); err == nil {
				n.use(ctx, b)
			}
		}
	}
	if n.bdl != nil {
		held = n.bdl.BundleVersion
	}
	if !fetch {
		return
	}
	raw, sig, err := recipes.Fetch(ctx, n.a.HTTP, buildinfo.UserAgent())
	if err != nil {
		return
	}
	b, err := recipes.Verify(raw, sig, keys, held)
	if err != nil {
		return
	}
	_ = os.WriteFile(n.a.Store.Path(store.BundleFile), raw, 0o600)
	_ = os.WriteFile(n.a.Store.Path(store.BundleSig), sig, 0o600)
	n.use(ctx, b)
}

func (n *node) use(ctx context.Context, b *recipes.Bundle) {
	healthy := b.Healthy(ctx)
	_ = b.InstallTemplates(filepath.Join(n.a.Store.Path(store.RunDir), "templates"))
	n.mu.Lock()
	n.bdl, n.agent = b, healthy
	n.mu.Unlock()
}

// credentials are the credential globs of the bundle in use (Bundle.CredentialPaths); none without a bundle.
func (n *node) credentials() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.bdl.CredentialPaths()
}

func (n *node) recipe(agent string) (*recipes.Recipe, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.bdl == nil {
		return nil, false
	}
	return n.bdl.Agent(agent)
}

// agents are the recipes whose health check passed, as host agents with their hook templates.
func (n *node) agents() []host.Agent {
	n.mu.Lock()
	ids := n.agent
	n.mu.Unlock()
	var out []host.Agent
	for _, id := range ids {
		r, ok := n.recipe(id)
		if !ok {
			continue
		}
		env := map[string]string{"TARRA_GUARD_HOOKS": r.GuardHooks()}
		for k, v := range r.Launch.Env {
			env[k] = v
		}
		out = append(out, host.Agent{ID: id, Argv: append(append([]string(nil), r.Launch.Argv...), r.Launch.Args...), Env: env, Prepare: r.Prepare})
	}
	return out
}

func (n *node) linkOff() (paused, tooOld bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.bdl == nil {
		return false, false
	}
	own := fmt.Sprintf("%d.%d.0", buildinfo.ProtocolMajor, buildinfo.ProtocolMinor)
	return n.bdl.Config.Link == "off", n.bdl.Config.MinLink != "" && update.Less(own, n.bdl.Config.MinLink+".0")
}

// wake asks a push for each phone or tablet of the account, at most once per session in 10 s.
func (n *node) wake(session string) {
	n.mu.Lock()
	if t, ok := n.woken[session]; ok && time.Since(t) < wakeGap {
		n.mu.Unlock()
		return
	}
	n.woken[session] = time.Now()
	state := n.state
	n.mu.Unlock()
	for id, d := range state.Devices {
		if id == n.id.ID() || d.Kind == "computer" {
			continue
		}
		b := make([]byte, linkcodec.IDLen)
		_, _ = rand.Read(b)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = n.p.Wake(ctx, id, transport.AccountRoom, linkcodec.EncodeID(b))
		cancel()
	}
}

// hello is the connector's `hello`.
func (n *node) hello(h *host.Host, name string) map[string]any {
	n.mu.Lock()
	agents := make([]any, 0, len(n.agent))
	for _, a := range n.agent {
		agents = append(agents, a)
	}
	n.mu.Unlock()
	var tmux any
	if v := h.Backend.TmuxVersion(); v != "" {
		tmux = v
	}
	shells := []any{}
	for _, s := range host.Shells() {
		shells = append(shells, s)
	}
	return map[string]any{
		"name": name, "kind": "computer", "version": buildinfo.Version, "os": buildinfo.OS(), "arch": runtime.GOARCH,
		"tmux": tmux, "shells": shells, "agents": agents,
	}
}

func (n *node) setRoom(s string) {
	n.mu.Lock()
	n.room = s
	n.mu.Unlock()
}

// writeStatus reports the live state for `status`: the room and each connected device's path.
func (n *node) writeStatus(conns map[*transport.Conn]bool) {
	n.mu.Lock()
	room := n.room
	n.mu.Unlock()
	devices := []map[string]any{}
	for c := range conns {
		kind, same := c.Path()
		devices = append(devices, map[string]any{"deviceId": c.Device, "path": kind, "sameNetwork": same})
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i]["deviceId"].(string) < devices[j]["deviceId"].(string) })
	b, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "room": room, "devices": devices, "at": n.a.Clock()})
	// The run folder is made here: on Windows the hook bridge is a named pipe and never creates it, so without this
	// `status` and `send` saw no `run`.
	runDir := n.a.Store.Path(store.RunDir)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(runDir, StatusFile), b, 0o600)
}

// Run is `tarra-link run`: hold the account room, host sessions, answer hooks.
//
// Under the macOS launch agent the final ends, Pro ended (11) and not paired or refused for good (3),
// exit 0 after their own line and one more saying how to start Link again: launchd restarts every other exit after
// 10 s and cannot skip chosen codes as systemd's RestartPreventExitStatus=3 11 does.
func (a *App) Run(ctx context.Context) int {
	code := a.run(ctx)
	if a.Supervisor == service.SupervisorLaunchd && (code == ExitNotPaired || code == ExitPlanEnded) {
		a.printf(msgLaunchdStopped+"\n", code)
		return ExitOK
	}
	return code
}

func (a *App) run(ctx context.Context) int {
	id, l, state, err := a.paired()
	if err != nil {
		return a.notPaired(err)
	}
	cfg, err := a.config()
	if err != nil {
		a.printf("%s\n", configLine(err))
		return ExitError
	}
	n := &node{a: a, p: a.NewPlane(cfg.APIBase, id), id: id, list: l, state: state, woken: map[string]time.Time{}}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	n.loadBundle(ctx, true)
	if paused, tooOld := n.linkOff(); tooOld {
		a.printf("%s\n", msgTooOld)
		return ExitVersion
	} else if paused {
		a.printf("%s\n", msgPaused)
	}
	checker := &update.Checker{HTTP: a.HTTP, UserAgent: buildinfo.UserAgent()}
	if v, err := checker.Newer(ctx, buildinfo.Version); err == nil && v != "" {
		a.printf(msgUpdate+"\n", v)
	}
	if err := n.refresh(ctx); err != nil && isNetwork(err) {
		a.printf("%s Sessions on this computer keep running.\n", networkLine(err))
	} else if code, ok := a.accountEnded(err); ok {
		// After an account deletion the device row is gone, so `POST /v1/device/token` refuses this computer on restart.
		return code
	}

	runDir := a.Store.Path(store.RunDir)
	approvals := host.NewApprovals()
	approvals.Attention = func(session string) { go n.wake(session) }
	h := &host.Host{
		Backend: a.Backend, Name: cfg.Name, Version: buildinfo.Version, Agents: n.agents, RunDir: runDir,
		HookPath: hookbridge.Path(runDir), Approvals: approvals, Clock: a.Clock,
	}
	// Link previews reach this computer's loopback only.
	h.Previews = &linkfwd.Loopback{Printed: h.PrintedPorts}
	// Files from the account's own devices land in receivedDir; each arrival is printed with it.
	h.Inbox = a.inbox(cfg, func(device string) string { return device })
	// The bundle's credential paths join the built-in deny list for what arrives.
	h.Inbox.Credentials = n.credentials
	h.Start()
	defer h.Detach()
	ln, err := hookbridge.Listen(runDir)
	if err != nil {
		a.printf("Couldn't open the hook bridge: %v\n", err)
		return ExitError
	}
	defer ln.Close()
	go func() { _ = (&hookbridge.Server{Host: h, Recipe: n.recipe, Clock: a.Clock}).Serve(ln) }()
	defer os.Remove(filepath.Join(runDir, StatusFile))
	a.printf("tarra-link is running as %s. Sessions started from your phone run here.\n", cfg.Name)
	for {
		// A renewed Noise key takes a new endpoint; sessions and the hook bridge stay.
		_, err := n.rebind(ctx)
		if err != nil {
			a.printf("Couldn't renew this computer's Link key: %v. It is tried again in a few minutes.\n", err)
		}
		n.renewFailed = err != nil
		if _, ok := n.chain().Listed(id.ID()); !ok {
			return a.removedHere(id)
		}
		code, again := a.link(ctx, n, h, cfg.Name, checker)
		if !again {
			return code
		}
	}
}

// link holds the account room with one endpoint until ctx ends, the room refuses this computer, or the daily
// check renewed the Noise key (again).
func (a *App) link(ctx context.Context, n *node, h *host.Host, name string, checker *update.Checker) (int, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	local, err := a.local(n.id, func() int64 { return n.chain().Version })
	if err != nil {
		a.printf("%v\n", err)
		return ExitError, false
	}
	ep := transport.NewEndpoint(a.Dialer, n.p, n, local, a.Peers, a.Clock, a.Timing)
	defer ep.Close()
	// The account room's welcome must name the held chain's account.
	ep.AccountID = func() string { return n.chain().AccountID }
	ep.OnListChanged = func(int64) { go func() { _ = n.refresh(ctx) }() }
	a.startOutbox(ctx, ep)
	removed := make(chan struct{}, 1)
	ep.OnRemoved = func(device string) {
		if device == n.id.ID() {
			select {
			case removed <- struct{}{}:
			default:
			}
		}
	}
	ended := make(chan error, 1)
	listenErr := make(chan error, 1)
	go func() {
		if paused, _ := n.linkOff(); paused {
			<-ctx.Done()
			listenErr <- ctx.Err()
			return
		}
		watch := &roomWatch{a: a, n: n, removed: removed, ended: ended}
		listenErr <- ep.Listen(ctx, transport.AccountRoom, watch.joined)
	}()
	var cmu sync.Mutex
	conns := map[*transport.Conn]bool{}
	go func() {
		for {
			select {
			case c := <-ep.Incoming():
				cmu.Lock()
				conns[c] = true
				cmu.Unlock()
				go func(c *transport.Conn) {
					h.Serve(ctx, c, n.hello(h, name))
					cmu.Lock()
					delete(conns, c)
					cmu.Unlock()
				}(c)
			case <-ctx.Done():
				return
			}
		}
	}()
	status := time.NewTicker(statusEvery)
	defer status.Stop()
	bundle := time.NewTicker(bundleEvery)
	defer bundle.Stop()
	daily := time.NewTicker(updateEvery)
	renew := time.NewTicker(renewRetry)
	defer renew.Stop()
	defer daily.Stop()
	for {
		cmu.Lock()
		snapshot := map[*transport.Conn]bool{}
		for c := range conns {
			snapshot[c] = true
		}
		cmu.Unlock()
		n.writeStatus(snapshot)
		select {
		case <-ctx.Done():
			return ExitOK, false
		case <-removed:
			return a.removedHere(n.id), false
		case err := <-ended:
			code, _ := a.accountEnded(err)
			return code, false
		case err := <-listenErr:
			if ctx.Err() != nil {
				return ExitOK, false
			}
			if code, ok := a.accountEnded(err); ok {
				return code, false
			}
			var ce *transport.ClosedError
			if errors.As(err, &ce) && (ce.HTTPStatus == 403 || ce.Code == transport.CloseNotMember) {
				if a.removedOnServer(ctx, n) {
					return a.removedHere(n.id), false
				}
				a.printf("Tarrasmart refused this computer (%s). Run tarra-link pair; it asks for a new code when "+
					"this computer is no longer on your Link.\n", ce.APICode)
				return ExitNotPaired, false
			}
			a.printf("Link stopped: %v\n", err)
			return ExitError, false
		case <-status.C:
		case <-bundle.C:
			go n.loadBundle(ctx, true)
		case <-renew.C:
			if n.renewFailed {
				return ExitOK, true
			}
		case <-daily.C:
			if v, err := checker.Newer(ctx, buildinfo.Version); err == nil && v != "" {
				a.printf(msgUpdate+"\n", v)
			}
			if time.Duration(n.id.Binding.NotAfter-a.Clock())*time.Millisecond <= rebindBefore {
				return ExitOK, true
			}
		}
	}
}

// roomWatch reports the account room's ups and downs once each, in the words of the cause: a network that is
// gone, a server that refuses, and the end of it. A computer the server says was removed ends the run at once,
// instead of retrying for ever behind a "reconnecting" status.
type roomWatch struct {
	a       *App
	n       *node
	removed chan struct{}
	// ended gets the refusal that ends Link here for good (Pro ended, account deleted).
	ended chan error
	mu    sync.Mutex
	down  bool
}

func (w *roomWatch) joined(err error) {
	if err == nil {
		w.n.setRoom("joined")
		w.mu.Lock()
		was := w.down
		w.down = false
		w.mu.Unlock()
		if was {
			w.a.printf("Link is connected again.\n")
		}
		return
	}
	w.n.setRoom("reconnecting")
	if plane.CodeOf(err) == "device_removed" {
		select {
		case w.removed <- struct{}{}:
		default:
		}
		return
	}
	if endCause(err) != "" && w.ended != nil {
		select {
		case w.ended <- err:
		default:
		}
		return
	}
	w.mu.Lock()
	was := w.down
	w.down = true
	w.mu.Unlock()
	if was {
		return
	}
	const keep = " Link keeps trying; sessions on this computer keep running."
	if isNetwork(err) {
		w.a.printf("%s%s\n", networkLine(err), keep)
		return
	}
	if plane.CodeOf(err) == "expired" {
		w.a.printf("%s%s\n", msgClock, keep)
		return
	}
	w.a.printf("Link lost its connection to Tarrasmart (%v).%s\n", err, keep)
}

// endCause names why the account itself ended Link on this computer, or "": "plan" when the
// account room refuses with plan_required (Pro ended), "deleted" when the room or a route says account_deleted (close
// 4410 or HTTP 410), "keys" when the device token route answers unauthenticated (the device row is gone, which for a
// paired computer means its account was deleted). A socket's own 401 is not one: an expired token is renewed.
func endCause(err error) string {
	if err == nil {
		return ""
	}
	var ce *transport.ClosedError
	if errors.As(err, &ce) {
		switch {
		case ce.APICode == "plan_required" || ce.Reason == "plan_required":
			return "plan"
		case ce.APICode == "account_deleted" || ce.Reason == "account_deleted":
			return "deleted"
		}
		return ""
	}
	switch plane.CodeOf(err) {
	case "plan_required":
		return "plan"
	case "account_deleted":
		return "deleted"
	case "unauthenticated":
		return "keys"
	}
	return ""
}

// accountEnded says why Link stopped for good and gives the exit code, when [endCause] names one. The service unit
// does not restart on these codes, so the line is printed once instead of every 10 s.
func (a *App) accountEnded(err error) (int, bool) {
	switch endCause(err) {
	case "plan":
		a.printf("%s\n", msgProEnded)
		return ExitPlanEnded, true
	case "deleted":
		a.printf("%s\n", msgAccountDeleted)
		return ExitNotPaired, true
	case "keys":
		a.printf("%s\n", msgKeysRefused)
		return ExitNotPaired, true
	}
	return 0, false
}

// removedOnServer asks the control plane whether the account removed this computer: the device token
// route answers device_removed, or the chain no longer lists it.
func (a *App) removedOnServer(ctx context.Context, n *node) bool {
	if _, err := n.p.RefreshToken(ctx); plane.CodeOf(err) == "device_removed" {
		return true
	}
	if err := n.refresh(ctx); err != nil {
		return false
	}
	_, ok := n.chain().Listed(n.id.ID())
	return !ok
}

// removedHere erases the removed computer's keys and device list, so `tarra-link pair` makes
// new keys without `uninstall`, and says so.
func (a *App) removedHere(id *store.Identity) int {
	if err := a.Store.Forget(id); err != nil {
		a.printf("This computer was removed from your Link, but its old Link keys could not be deleted (%v). "+
			"Run tarra-link uninstall, then tarra-link pair.\n", err)
		return ExitNotPaired
	}
	a.printf("This computer was removed from your Link, so its Link keys were deleted. To use it again, run " +
		"tarra-link pair with a new code from your phone.\n")
	return ExitNotPaired
}
