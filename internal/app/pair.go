package app

import (
	"context"
	"errors"
	"strings"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/pairing"
	"github.com/tarrasmart/tarra-link/internal/plane"
	"github.com/tarrasmart/tarra-link/internal/signin"
	"github.com/tarrasmart/tarra-link/internal/store"
)

// Pair is `tarra-link pair`: sign in and register when the computer has no
// device token yet, take the 16-character code, confirm the safety code with `y`, keep the verified device list.
func (a *App) Pair(ctx context.Context, code string, browser bool) int {
	cfg, err := a.config()
	if err != nil {
		a.printf("%s\n", configLine(err))
		return ExitError
	}
	if cfg.APIBase == "" {
		a.printf("This build has no control-plane address. Set apiBase in %s.\n", a.Store.Path(store.ConfigFile))
		return ExitError
	}
	id, err := a.Store.LoadIdentity()
	if errors.Is(err, store.ErrNoIdentity) {
		if id, err = store.NewIdentity(a.Clock()); err == nil {
			err = a.Store.SaveIdentity(id)
		}
	}
	if err != nil {
		a.printf("Couldn't read or make this computer's Link keys: %v\n", err)
		return ExitError
	}
	p := a.NewPlane(cfg.APIBase, id)
	// A computer the account removed keeps a refused identity: device_removed is final for a device ID.
	// Its keys and list are erased and pairing goes on with new keys, so `pair` never needs `uninstall` first.
	_, tokenErr := p.RefreshToken(ctx)
	if plane.CodeOf(tokenErr) == "device_removed" {
		if err := a.Store.Forget(id); err != nil {
			a.printf("This computer was removed from your Link and its old keys could not be deleted (%v). Run "+
				"tarra-link uninstall, then tarra-link pair.\n", err)
			return ExitError
		}
		a.printf("This computer was removed from your Link before. Pairing it again with new keys.\n")
		if id, err = store.NewIdentity(a.Clock()); err == nil {
			err = a.Store.SaveIdentity(id)
		}
		if err != nil {
			a.printf("Couldn't make this computer's new Link keys: %v\n", err)
			return ExitError
		}
		p = a.NewPlane(cfg.APIBase, id)
	} else if _, _, _, err := a.paired(); err == nil {
		if c := plane.CodeOf(tokenErr); c == "unauthenticated" || c == "account_deleted" {
			// Tarrasmart no longer knows this paired computer (its account was deleted), so it is not
			// "already paired": sign in and register again below.
			a.printf("Tarrasmart no longer knows this computer (its AI Code account was deleted). Pairing it again.\n")
		} else {
			a.printf("%s is already paired.\n", cfg.Name)
			if isNetwork(tokenErr) {
				a.printf("Tarrasmart is not reachable now, so this was checked only on this computer.\n")
			}
			return ExitOK
		}
	}
	if err := a.Store.SaveConfig(cfg); err != nil {
		a.printf("config.json: %v\n", err)
		return ExitError
	}
	var registered int
	if p, id, registered = a.registerAs(ctx, cfg.APIBase, p, id, browser); registered != ExitOK {
		return registered
	}
	if code == "" {
		typed, ok := a.read("Type the 16-character code shown on your phone: ")
		if !ok {
			// No input is not a wrong code.
			a.printf("\n%s\n", msgNoInput)
			return ExitUsage
		}
		code = typed
	}
	res, err := a.join(ctx, p, id, cfg.Name, code)
	if linkcodec.CodeOf(err) == pairing.CodeDifferentAccount {
		// This computer's token belongs to another Google account than the phone's. Every rerun would reuse
		// it, so the user is offered a fresh sign-in (never silently); a yes makes new keys for the account picked.
		var again int
		if p, id, again = a.signInAgain(ctx, cfg.APIBase, id, browser); again != ExitOK {
			return again
		}
		res, err = a.join(ctx, p, id, cfg.Name, code)
	}
	if err != nil {
		return a.pairFailed(err)
	}
	if err := a.Store.SaveList(store.List{Head: res.Head, Entries: res.Entries}); err != nil {
		a.printf("Couldn't keep the device list: %v\n", err)
		return ExitError
	}
	if _, err := p.RefreshToken(ctx); err != nil {
		a.printf("Paired, but the device token is not ready yet; tarra-link run asks again.\n")
	}
	a.printf("%s is paired.\n", cfg.Name)
	a.printf("To start tarra-link with this computer, run: tarra-link service install\n")
	return ExitOK
}

// join runs the joining side of pairing with [code] and returns the verified device list.
func (a *App) join(ctx context.Context, p Plane, id *store.Identity, name, code string) (pairing.Result, error) {
	local, err := a.local(id, func() int64 { return 0 })
	if err != nil {
		return pairing.Result{}, err
	}
	j := &pairing.Join{
		Dialer: a.Dialer, Plane: p, Local: local, Clock: a.Clock, Code: code, Name: name,
		// Standard input at its end is no answer, kept apart from a typed "n" (which is a mismatch).
		Answer: func(safety string) (bool, error) {
			answer, ok := a.read("Safety code: " + safety + "\nDoes your phone show the same code? [y/n] ")
			if !ok {
				return false, linkcodec.Fail(pairing.CodeNoAnswer, "standard input ended")
			}
			return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
		},
		Waiting: func() { a.printf("Connected to your phone. Checking the code...\n") },
	}
	return j.Run(ctx)
}

// signInAgain asks whether to sign in with the Google account the phone uses after the room said different_account
// On yes the old keys go (the other account keeps a stale computer row the user can remove there), new
// keys are made and registered after a fresh sign-in; on no, or no answer, the different-account line says what helps.
func (a *App) signInAgain(ctx context.Context, apiBase string, old *store.Identity, browser bool) (Plane, *store.Identity, int) {
	a.printf("%s\n", msgDifferentAccount)
	if !a.yes("This computer is signed in to another Google account. Sign in again with the one your phone uses? [y/n] ") {
		a.printf("Nothing was changed. To pair with your phone's account later, run tarra-link pair and answer y.\n")
		return nil, nil, ExitDifferentAccount
	}
	id, ok := a.newKeys(old)
	if !ok {
		return nil, nil, ExitError
	}
	a.printf("%s\n", msgNewKeys)
	return a.registerAs(ctx, apiBase, a.NewPlane(apiBase, id), id, browser)
}

// newKeys forgets this computer's keys and makes new ones; false after printing why it could not.
func (a *App) newKeys(old *store.Identity) (*store.Identity, bool) {
	if err := a.Store.Forget(old); err != nil {
		a.printf("Couldn't delete this computer's old Link keys (%v). Run tarra-link uninstall, then tarra-link pair.\n", err)
		return nil, false
	}
	id, err := store.NewIdentity(a.Clock())
	if err == nil {
		err = a.Store.SaveIdentity(id)
	}
	if err != nil {
		a.printf("Couldn't make this computer's new Link keys: %v\n", err)
		return nil, false
	}
	return id, true
}

// yes asks [question] and reports whether the answer was y or yes; no input is no.
func (a *App) yes(question string) bool {
	answer, ok := a.read(question)
	return ok && (strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"))
}

// register is [registerAs] for a caller that keeps its keys (a refused register is its answer).
func (a *App) register(ctx context.Context, p Plane, id *store.Identity, browser bool) int {
	_, _, code := a.registerAs(ctx, "", p, id, browser)
	return code
}

// registerAs gets a device token, signing in and registering first when the control plane does not know this
// computer yet. It returns the plane and keys to go on with: new ones when `POST /v1/devices/register` answered
// `conflict` (this computer's ID is registered under another Google account) and the user said yes.
func (a *App) registerAs(ctx context.Context, apiBase string, p Plane, id *store.Identity, browser bool) (Plane, *store.Identity, int) {
	fail := func(code int) (Plane, *store.Identity, int) { return nil, nil, code }
	_, err := p.RefreshToken(ctx)
	if err == nil {
		return p, id, ExitOK
	}
	if isNetwork(err) {
		a.printf("%s\n", networkLine(err))
		return fail(ExitNetwork)
	}
	if plane.CodeOf(err) != "unauthenticated" {
		return fail(a.planeRefused("Couldn't get a device token", err))
	}
	a.printf("Sign in with the same Google account as on your phone.\n")
	idToken, err := a.SignIn(ctx, browser)
	if err != nil {
		if errors.Is(err, signin.ErrNotConfigured) {
			a.printf("This build cannot sign in to Google. Use a release build from code.tarrasmart.com/link.\n")
		} else if errors.Is(err, signin.ErrNoDeviceSignIn) {
			// Say what to do, not Google's OAuth word.
			a.printf("Google refused the sign-in without a browser on this build. Run tarra-link pair where a browser can " +
				"open (on the desktop, not over SSH), or install the newest tarra-link from code.tarrasmart.com/link.\n")
		} else {
			a.printf("Sign-in failed: %v\n", err)
		}
		return fail(ExitSignIn)
	}
	session, err := p.AccountSession(ctx, idToken)
	if plane.CodeOf(err) == "not_found" {
		// The connector joins an account the app made; it never creates one (the server refuses it).
		a.printf("%s\n", msgNoAccount)
		return fail(ExitSignIn)
	}
	if err != nil {
		return fail(a.planeRefused("Sign-in failed", err))
	}
	err = p.Register(ctx, session.AccountSession, id.Key().Public(), id.Binding)
	if plane.CodeOf(err) == "conflict" {
		// This computer's ID belongs to another Google account; never reused silently.
		a.printf("This computer's Link keys belong to another Google account than the one you just signed in with.\n")
		if apiBase == "" || !a.yes("Make new keys for the account you just signed in with? [y/n] ") {
			a.printf("Nothing was changed. To pair with this account later, run tarra-link pair and answer y.\n")
			return fail(ExitDifferentAccount)
		}
		next, ok := a.newKeys(id)
		if !ok {
			return fail(ExitError)
		}
		a.printf("%s\n", msgNewKeys)
		id, p = next, a.NewPlane(apiBase, next)
		err = p.Register(ctx, session.AccountSession, id.Key().Public(), id.Binding)
	}
	if err != nil {
		return fail(a.planeRefused("Couldn't register this computer", err))
	}
	if _, err := p.RefreshToken(ctx); err != nil {
		return fail(a.planeRefused("Couldn't get a device token", err))
	}
	return p, id, ExitOK
}

// planeRefused says why the control plane refused a pairing step and what to do: the API code's own
// line, never a bare "HTTP 410 account_deleted".
func (a *App) planeRefused(step string, err error) int {
	if isNetwork(err) {
		a.printf("%s\n", networkLine(err))
		return ExitNetwork
	}
	switch plane.CodeOf(err) {
	case "unauthenticated", "reauth_required":
		a.printf("%s: Tarrasmart did not accept the Google sign-in. Run tarra-link pair again.\n", step)
		return ExitSignIn
	case "account_deleted":
		a.printf("%s: this Google account's AI Code account was deleted. Run tarra-link pair again and sign in with "+
			"the Google account your phone uses.\n", step)
		return ExitSignIn
	case "not_found":
		a.printf("%s: %s\n", step, msgNoAccount)
		return ExitSignIn
	case "device_removed":
		// Pair erases a removed identity before it registers, so this is a removal during this very run.
		a.printf("%s: this computer was removed from your Link while pairing. Run tarra-link pair again.\n", step)
		return ExitError
	case "expired":
		a.printf("%s: %s\n", step, msgClock)
		return ExitError
	case "rate_limited", "capacity":
		a.printf("%s: Tarrasmart is busy or saw too many tries. Wait a few minutes, then run tarra-link pair again.\n", step)
		return ExitError
	case "device_rows":
		// `POST /v1/devices/register` refuses a new device for an account with 30 device rows.
		a.printf("%s: %s\n", step, msgDeviceRows)
		return ExitError
	}
	a.printf("%s: %v. Try again in a few minutes; if it keeps failing, send this line to code@tarrasmart.com.\n", step, err)
	return ExitError
}

func (a *App) pairFailed(err error) int {
	switch linkcodec.CodeOf(err) {
	case pairing.CodeDifferentAccount:
		a.printf("%s\n", msgDifferentAccount)
		return ExitDifferentAccount
	case pairing.CodeExpired:
		a.printf("%s\n", msgExpired)
		return ExitExpired
	case pairing.CodeMismatch:
		a.printf("%s\n", msgMismatch)
		return ExitMismatch
	case pairing.CodeUsed:
		a.printf("%s\n", msgUsed)
		return ExitExpired
	case pairing.CodeDeviceLimit:
		a.printf("%s\n", msgDeviceLimit)
		return ExitError
	case pairing.CodePlanRequired:
		a.printf("%s\n", msgPlanRequired)
		return ExitError
	case pairing.CodeAddFailed:
		a.printf("%s\n", msgAddFailed)
		return ExitError
	case pairing.CodeNoAnswer:
		a.printf("\n%s\n", msgNoInput)
		return ExitUsage
	case pairing.CodeBusy:
		a.printf("Tarrasmart is busy or saw too many tries. Wait a few minutes, then run tarra-link pair again.\n")
		return ExitError
	case pairing.CodeSignIn:
		a.printf("Tarrasmart did not accept this computer's sign-in. Run tarra-link pair again.\n")
		return ExitSignIn
	case pairing.CodeRemoved:
		a.printf("This computer was removed from your Link while pairing. Run tarra-link pair again.\n")
		return ExitError
	case pairing.CodeDeleted:
		a.printf("This Google account's AI Code account was deleted. Run tarra-link pair again and sign in with the " +
			"Google account your phone uses.\n")
		return ExitSignIn
	case pairing.CodeUnreachable:
		a.printf("The connection to Tarrasmart broke during pairing. Check the internet, then run tarra-link pair " +
			"again with a new code.\n")
		return ExitNetwork
	case pairing.CodeRefused:
		a.printf("Tarrasmart refused the pairing (%v). Update tarra-link with the command on code.tarrasmart.com/link, "+
			"then try again; if it keeps failing, send this line to code@tarrasmart.com.\n", err)
		return ExitError
	case linkcodec.CodeVersionUnsupported:
		a.printf("%s\n", msgTooOld)
		return ExitVersion
	case linkcodec.CodeMalformed:
		a.printf("That is not a pairing code. It has 16 letters and digits, like 7KQ2-M9XD-4TFH-0RWP.\n")
		return ExitUsage
	}
	if isNetwork(err) {
		a.printf("%s\n", networkLine(err))
		return ExitNetwork
	}
	a.printf("Pairing stopped: %v\n", err)
	return ExitError
}
