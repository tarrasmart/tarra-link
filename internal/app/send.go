package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/buildinfo"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkxfer"
	"github.com/tarrasmart/tarra-link/internal/recipes"
	"github.com/tarrasmart/tarra-link/internal/store"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// File transfer from the command line. `tarra-link send` prepares the list and hands it
// to the running `tarra-link run`, which holds this computer's place in the account room (one socket per device), as
// a job file in run/outgoing/; `run` sends it over Link and writes the job's state next to it, which `send` prints.
const (
	outgoingDir   = "outgoing"
	jobSuffix     = ".job.json"
	stateSuffix   = ".state.json"
	runAliveAfter = 3 * statusEvery
	reconnectFor  = 10 * time.Minute
	receivedPerm  = 0o700

	msgRunNotRunning = "tarra-link run isn't running on this computer. Start it (or: tarra-link service install), then send again."
	msgUnknownDevice = "No paired device matches %q. See: tarra-link devices"
	msgExcluded      = "%s holds sign-in data or secrets, so it isn't sent."
	msgLargeRelay    = "This file is large. It sends when a direct connection is available."
	msgReceiverOff   = "%s is offline. Run the command again when it is online."
	msgSent          = "Sent."
	msgNoSpace       = "%s doesn't have enough space for %s."
	msgDamaged       = "%s arrived damaged and was deleted. Sending it again."
	msgReceived      = "Received %s from %s. Files received land in %s"
	msgCancelled     = "Canceled. Nothing more is sent."
	msgRunStopped    = "tarra-link run stopped, so the transfer stopped. Start it again (tarra-link run), then send again."
	msgDamagedStop   = "%s kept arriving damaged, so it was deleted and sending stopped. Send it again."
	msgNotReadable   = "%s changed or could not be read on this computer while it was sent. Send it again."
	msgTooLarge      = "%s can't take this transfer: it is too large or has too many files. Send fewer or smaller files."
	msgRoleDenied    = "%s only has access to a shared session, so it can't receive files from this computer."
	msgNameRefused   = "%s refused the file list: a name in it can't be stored there. Rename the files and send again."
	// A path that can't be read and a folder with nothing Link can send.
	msgNoPath        = "Couldn't find %s. Check the path, then send again."
	msgPathDenied    = "Couldn't read %s: this computer doesn't allow it. Check its permissions, then send again."
	msgPathUnread    = "Couldn't read %s (%v). Check the path, then send again."
	msgNothingToSend = "Nothing to send: %s has no files Link can send."
	msgSkipped       = "%d skipped: names Link can't carry, or links that point outside the folder."
	// The dial refusals, in the app's words.
	msgRelayUsed   = "Today's relay allowance is used up. Put both devices on the same Wi-Fi to connect directly, or try again tomorrow."
	msgRelayBusy   = "The relay is busy. Try again in a few minutes."
	msgSendPro     = "Link is part of Pro, and this account's Pro has ended. Upgrade in the AI Code app on your phone, then send again."
	msgSendVerify  = "Couldn't verify %s, so nothing was sent to keep you safe. Check that both devices show the same devices in Link, then send again."
	msgSendVersion = "%s runs an AI Code that is too old or too new for this tarra-link. Update both, then send again."
	msgSendClock   = "The clocks on this computer and %s differ by about %d %s, so nothing was sent. Set the time automatically on both, then send again."
	msgNotSaved    = "%s couldn't save the file (its folder or disk can't be written). Free space or check its folder, then send again."
)

// job is what `send` hands to `run`.
type job struct {
	ID    string            `json:"id"`
	To    string            `json:"to"`
	Files []linkxfer.Source `json:"files"`
}

// jobState is what `run` reports back.
type jobState struct {
	State    string   `json:"state"` // sending, waiting, large, sent, failed
	File     string   `json:"file,omitempty"`
	Sent     int64    `json:"sent"`
	Total    int64    `json:"total"`
	Code     string   `json:"code,omitempty"`
	Excluded []string `json:"excluded,omitempty"`
	Damaged  string   `json:"damaged,omitempty"`
	// ClockOffMs is the receiver's clock minus this computer's for a clock_skew failure.
	ClockOffMs int64 `json:"clockOffMs,omitempty"`
	UpdatedAt  int64 `json:"at"`
}

// Send is `tarra-link send <path> --to <device>`.
func (a *App) Send(ctx context.Context, path, to string) int {
	id, _, state, err := a.paired()
	if err != nil {
		return a.notPaired(err)
	}
	device := ""
	for k := range state.Devices {
		if k != id.ID() && (k == to || (len(to) >= 4 && strings.HasPrefix(k, to))) {
			if device != "" {
				device = ""
				break
			}
			device = k
		}
	}
	if device == "" {
		a.printf(msgUnknownDevice+"\n", to)
		return ExitUsage
	}
	if !a.runAlive() {
		a.printf("%s\n", msgRunNotRunning)
		return ExitError
	}
	files, excluded, skipped, err := a.collectAll(path)
	if err != nil {
		a.printf("%s\n", collectLine(path, err))
		return ExitUsage
	}
	for _, e := range excluded {
		a.printf(msgExcluded+"\n", e)
	}
	if len(files) == 0 {
		// Nothing left to send is said, never a silent exit 0.
		a.printf(msgNothingToSend+"\n", path)
		if skipped > 0 {
			a.printf(msgSkipped+"\n", skipped)
		}
		return ExitUsage
	}
	j := job{ID: newTransferID(), To: device, Files: files}
	dir := a.Store.Path(filepath.Join(store.RunDir, outgoingDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.printf("%v\n", err)
		return ExitError
	}
	b, _ := json.Marshal(j)
	if err := writeAtomic(filepath.Join(dir, j.ID+jobSuffix), b); err != nil {
		a.printf("%v\n", err)
		return ExitError
	}
	return a.follow(ctx, dir, j.ID, device)
}

// follow prints the job's state until it ends; leaving early (Ctrl+C) cancels the job.
func (a *App) follow(ctx context.Context, dir, id, device string) int {
	statePath := filepath.Join(dir, id+stateSuffix)
	last := ""
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = os.Remove(filepath.Join(dir, id+jobSuffix))
			a.printf("%s\n", msgCancelled)
			return ExitError
		case <-t.C:
		}
		var s jobState
		if b, err := os.ReadFile(statePath); err != nil || json.Unmarshal(b, &s) != nil {
			s = jobState{}
		}
		// `run` ended (or crashed) while the job was open: nobody will ever finish it.
		if s.State != "sent" && s.State != "failed" && !a.runAlive() {
			_ = os.Remove(filepath.Join(dir, id+jobSuffix))
			_ = os.Remove(statePath)
			a.printf("%s\n", msgRunStopped)
			return ExitError
		}
		if s.State == "" {
			continue
		}
		line := ""
		switch s.State {
		case "sending":
			line = fmt.Sprintf("Sending %s: %s of %s", s.File, size(s.Sent), size(s.Total))
		case "waiting":
			line = fmt.Sprintf("Waiting for %s…", device)
		case "large":
			line = msgLargeRelay
		}
		if s.Damaged != "" {
			line = fmt.Sprintf(msgDamaged, s.Damaged)
		}
		if line != "" && line != last {
			a.printf("%s\n", line)
			last = line
		}
		switch s.State {
		case "sent":
			for _, e := range s.Excluded {
				a.printf(msgExcluded+"\n", e)
			}
			a.printf("%s\n", msgSent)
			_ = os.Remove(statePath)
			return ExitOK
		case "failed":
			_ = os.Remove(statePath)
			a.printf("%s\n", failureLine(s, device))
			switch s.Code {
			case linkxfer.OutcomeOffline, linkxfer.CodeRelayCap, linkxfer.CodeRelayBusy:
				return ExitNetwork
			case linkxfer.CodePlanRequired:
				return ExitPlanEnded
			case linkcodec.CodeVersionUnsupported:
				return ExitVersion
			}
			return ExitError
		}
	}
}

// failureLine says why a transfer failed, in the words of that cause: the receiver offline, no space, a name it
// cannot store, a file that changed, and so on; only an unknown code is shown as a code.
func failureLine(s jobState, device string) string {
	switch s.Code {
	case linkxfer.OutcomeOffline:
		return fmt.Sprintf(msgReceiverOff, device)
	case linkxfer.OutcomeCancelled:
		return msgRunStopped
	case linkxfer.CodeNoSpace:
		return fmt.Sprintf(msgNoSpace, device, s.File)
	case linkxfer.CodeDamaged:
		return fmt.Sprintf(msgDamagedStop, s.File)
	case linkxfer.CodeNotOffered:
		return fmt.Sprintf(msgNotReadable, s.File)
	case linkxfer.CodeTooLarge:
		return fmt.Sprintf(msgTooLarge, device)
	case linkcodec.CodeRoleDenied:
		return fmt.Sprintf(msgRoleDenied, device)
	case linkcodec.CodeMalformed:
		return fmt.Sprintf(msgNameRefused, device)
	case linkxfer.CodeInternal:
		return fmt.Sprintf(msgNotSaved, device)
	case linkxfer.CodeExcluded:
		return fmt.Sprintf(msgExcluded, s.File)
	case linkxfer.CodeRelayCap:
		return msgRelayUsed
	case linkxfer.CodeRelayBusy:
		return msgRelayBusy
	case linkxfer.CodePlanRequired:
		return msgSendPro
	case linkcodec.CodeVerifyFailed, linkcodec.CodeBadSignature, linkcodec.CodeNotListed:
		return fmt.Sprintf(msgSendVerify, device)
	case linkcodec.CodeVersionUnsupported:
		return fmt.Sprintf(msgSendVersion, device)
	case linkcodec.CodeClockSkew:
		m := (&linkcodec.ClockSkewError{OffsetMs: s.ClockOffMs}).Minutes()
		unit := "minutes"
		if m == 1 {
			unit = "minute"
		}
		return fmt.Sprintf(msgSendClock, device, m, unit)
	}
	return fmt.Sprintf("The transfer stopped (%s).", s.Code)
}

// runAlive is true when `run` wrote its status recently (`status`).
func (a *App) runAlive() bool {
	b, err := os.ReadFile(filepath.Join(a.Store.Path(store.RunDir), StatusFile))
	if err != nil {
		return false
	}
	var s struct {
		At int64 `json:"at"`
	}
	if json.Unmarshal(b, &s) != nil {
		return false
	}
	return a.Clock()-s.At < runAliveAfter.Milliseconds()
}

// collect lists the files of path with their hashes. Credential files, the connector's own folder, secret files and
// `.tarra/` app data are left out; links are followed only to files inside the sent folder.
func (a *App) collect(path string) ([]linkxfer.Source, []string, error) {
	files, excluded, _, err := a.collectAll(path)
	return files, excluded, err
}

// collectLine words a failure of [collect]: the path is missing, not allowed, or could not be read.
func collectLine(path string, err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Sprintf(msgNoPath, path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Sprintf(msgPathDenied, path)
	}
	return fmt.Sprintf(msgPathUnread, path, err)
}

// collectAll is [collect] plus the count of files skipped for a name Link can't carry or a link leaving the folder.
func (a *App) collectAll(path string) ([]linkxfer.Source, []string, int, error) {
	skipped := 0
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, 0, err
	}
	root := filepath.Dir(abs)
	home, _ := os.UserHomeDir()
	settings, _ := filepath.Abs(a.Store.Dir)
	creds := a.keptCredentials()
	var files []linkxfer.Source
	var excluded []string
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			if p == settings || strings.HasPrefix(p, settings+string(filepath.Separator)) {
				excluded = append(excluded, name+"/")
				return filepath.SkipDir
			}
			return nil
		}
		target := p
		if d.Type()&fs.ModeSymlink != 0 {
			real, err := filepath.EvalSymlinks(p)
			if err != nil || !(real == abs || strings.HasPrefix(real, abs+string(filepath.Separator))) {
				skipped++
				return nil
			}
			if st, err := os.Stat(real); err != nil || !st.Mode().IsRegular() {
				skipped++
				return nil
			}
			target = real
		} else if !d.Type().IsRegular() {
			return nil
		}
		if !linkxfer.ValidName(name) {
			skipped++
			return nil
		}
		if linkxfer.ExcludedBy(name, creds) || deniedAt(p, home, creds) || strings.HasPrefix(p, settings+string(filepath.Separator)) {
			excluded = append(excluded, name)
			return nil
		}
		sum, n, err := hashFile(target)
		if err != nil {
			return err
		}
		files = append(files, linkxfer.Source{Name: name, Path: target, Size: n, SHA256: sum})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, excluded, skipped, err
}

// keptCredentials are the credential globs of the bundle `run` kept. `send` is its own process, so it reads
// the kept bundle and accepts it only when it verifies with the release keys; without one the built-in list applies.
func (a *App) keptCredentials() []string {
	keys, err := recipes.ParseKeys(buildinfo.ReleaseKeys)
	if err != nil || len(keys) == 0 {
		return nil
	}
	raw, err1 := os.ReadFile(a.Store.Path(store.BundleFile))
	sig, err2 := os.ReadFile(a.Store.Path(store.BundleSig))
	if err1 != nil || err2 != nil {
		return nil
	}
	b, err := recipes.Verify(raw, sig, keys, 0)
	if err != nil {
		return nil
	}
	return b.CredentialPaths()
}

// deniedAt checks a path below the home folder by its home-relative name.
func deniedAt(p, home string, creds []string) bool {
	if home == "" {
		return false
	}
	rel, err := filepath.Rel(home, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	return linkxfer.ExcludedBy(filepath.ToSlash(rel), creds)
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func newTransferID() string {
	b := make([]byte, linkcodec.IDLen)
	_, _ = rand.Read(b)
	return linkcodec.EncodeID(b)
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// outbox runs the jobs `send` leaves in run/outgoing/ over ep until ctx ends.
type outbox struct {
	a      *App
	ep     *transport.Endpoint
	dir    string
	mu     sync.Mutex
	active map[string]context.CancelFunc
}

func (a *App) startOutbox(ctx context.Context, ep *transport.Endpoint) {
	o := &outbox{a: a, ep: ep, dir: a.Store.Path(filepath.Join(store.RunDir, outgoingDir)), active: map[string]context.CancelFunc{}}
	go o.loop(ctx)
}

func (o *outbox) loop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		o.scan(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (o *outbox) scan(ctx context.Context) {
	entries, _ := os.ReadDir(o.dir)
	present := map[string]bool{}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), jobSuffix)
		if !ok {
			continue
		}
		present[id] = true
		o.mu.Lock()
		_, running := o.active[id]
		o.mu.Unlock()
		if running {
			continue
		}
		b, err := os.ReadFile(filepath.Join(o.dir, e.Name()))
		var j job
		if err != nil || json.Unmarshal(b, &j) != nil || j.ID != id {
			_ = os.Remove(filepath.Join(o.dir, e.Name()))
			continue
		}
		jctx, cancel := context.WithCancel(ctx)
		o.mu.Lock()
		o.active[id] = cancel
		o.mu.Unlock()
		go o.run(jctx, j)
	}
	// A job file `send` removed (Ctrl+C) cancels its transfer.
	o.mu.Lock()
	for id, cancel := range o.active {
		if !present[id] {
			cancel()
		}
	}
	o.mu.Unlock()
}

func (o *outbox) run(ctx context.Context, j job) {
	defer func() {
		o.mu.Lock()
		delete(o.active, j.ID)
		o.mu.Unlock()
		_ = os.Remove(filepath.Join(o.dir, j.ID+jobSuffix))
	}()
	var total int64
	for _, f := range j.Files {
		total += f.Size
	}
	st := jobState{State: "waiting", Total: total}
	var done int64
	write := func() {
		st.UpdatedAt = o.a.Clock()
		b, _ := json.Marshal(st)
		_ = writeAtomic(filepath.Join(o.dir, j.ID+stateSuffix), b)
	}
	write()
	sizes := map[string]int64{}
	for _, f := range j.Files {
		sizes[f.Name] = f.Size
	}
	s := &linkxfer.Sender{
		TransferID: j.ID, Files: j.Files, Window: reconnectFor, Delay: transport.ReconnectDelay,
		Dial: func(ctx context.Context) (linkxfer.Conn, error) {
			return o.ep.Connect(ctx, transport.AccountRoom, j.To)
		},
		Events: linkxfer.Events{
			Offered: func(answers []linkxfer.Answer) {
				st.Excluded, done = nil, 0
				for _, an := range answers {
					if an.Refused != "" {
						st.Excluded = append(st.Excluded, an.Name)
					} else if an.Done {
						done += sizes[an.Name]
					}
				}
				write()
			},
			Progress: func(name string, sent, _ int64) {
				st.State, st.File, st.Sent, st.Damaged = "sending", name, done+sent, ""
				write()
			},
			Done:         func(name string) { done += sizes[name] },
			Damaged:      func(name string) { st.Damaged = name; write() },
			WaitDirect:   func(name string) { st.State, st.File = "large", name; write() },
			Interrupted:  func() { st.State = "waiting"; write() },
			Reconnecting: func(int) { st.State = "waiting"; write() },
		},
	}
	out := s.Run(ctx)
	if out.Code == "" {
		st.State, st.Sent = "sent", total
	} else {
		st.State, st.Code, st.ClockOffMs = "failed", out.Code, out.ClockOffMs
		if out.Name != "" {
			st.File = out.Name
		}
	}
	write()
}

// receivedDir is the folder files land in (`receivedDir`), with `~` expanded.
func receivedDir(cfg store.Config) string {
	d := cfg.ReceivedDir
	if d == "" {
		d = "~/tarra-link-received"
	}
	if d == "~" || strings.HasPrefix(d, "~/") {
		home, _ := os.UserHomeDir()
		d = filepath.Join(home, strings.TrimPrefix(d, "~"))
	}
	return d
}

// inbox receives files from the account's own devices; `run` prints each arrival.
func (a *App) inbox(cfg store.Config, names func(string) string) *linkxfer.Inbox {
	dir := receivedDir(cfg)
	return &linkxfer.Inbox{
		Dir: dir, Parts: a.Store.Path(filepath.Join(store.RunDir, "parts")), Clock: a.Clock,
		Free: func() int64 {
			_ = os.MkdirAll(dir, receivedPerm)
			return linkxfer.FreeSpace(dir)
		},
		Arrived: func(r linkxfer.Received) { a.printf(msgReceived+"\n", r.Name, names(r.Device), dir) },
	}
}
