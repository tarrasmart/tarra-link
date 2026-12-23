package pairing_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/pairing"
	"github.com/tarrasmart/tarra-link/internal/transport"
	"github.com/tarrasmart/tarra-link/internal/transport/transporttest"
)

func now() int64 { return time.Now().UnixMilli() }

func local(label, kind string) *transport.Local {
	d := linkvectors.NewDevice(label)
	return &transport.Local{
		DeviceID: d.ID, Identity: d.Identity, Noise: d.Noise,
		Binding:    linkid.NewBinding(d.Identity, d.ID, d.Noise.Public(), now()+linkid.BindingLifetimeMs),
		ClientKind: kind, ClientVersion: "1.0.0", Caps: []string{},
	}
}

func deviceDoc(l *transport.Local, kind string) map[string]any {
	return map[string]any{
		"deviceId": l.ID(), "kind": kind, "nameSealed": linkcodec.B64([]byte("sealed name")),
		"identityKey": linkcodec.B64(l.Identity.Public()), "binding": l.Binding.Doc(),
	}
}

// Phone is device A of an account with a one-entry chain; Chain grows when it adds a device.
type phone struct {
	local   *transport.Local
	account string
	entries []map[string]any
	// addFn replaces the add when set: a control plane that refuses it.
	addFn func(context.Context, string, linksession.Payload) (int64, []map[string]any, error)
}

func newPhone() *phone {
	p := &phone{local: local("phone", "app"), account: linkvectors.ID("account")}
	p.entries = append(p.entries, devicelist.Sign(p.local.Identity, map[string]any{
		"v": int64(1), "accountId": p.account, "version": int64(1), "op": "genesis", "createdAt": now(),
		"signer": p.local.ID(), "device": deviceDoc(p.local, "phone"),
	}))
	return p
}

func (p *phone) add(ctx context.Context, name string, n linksession.Payload) (int64, []map[string]any, error) {
	if p.addFn != nil {
		return p.addFn(ctx, name, n)
	}
	nl := &transport.Local{DeviceID: n.DeviceID, Binding: n.Binding}
	doc := map[string]any{
		"deviceId": linkcodec.EncodeID(n.DeviceID), "kind": "computer", "nameSealed": linkcodec.B64([]byte(name)),
		"identityKey": linkcodec.B64(n.IdentityKey), "binding": nl.Binding.Doc(),
	}
	v := int64(len(p.entries) + 1)
	p.entries = append(p.entries, devicelist.Sign(p.local.Identity, map[string]any{
		"v": int64(1), "accountId": p.account, "version": v, "op": "add", "createdAt": now(),
		"prev": linkcodec.B64(devicelist.Hash(p.entries[len(p.entries)-1])), "signer": p.local.ID(), "device": doc,
	}))
	return v, p.entries, nil
}

type run struct {
	srv          *transporttest.Server
	ph           *phone
	comp         *transport.Local
	codeA, codeN string
	answerA      bool
	answerN      bool
	errA         chan error
	secret       []byte
}

func setup(t *testing.T, sameAccount bool) *run {
	t.Helper()
	r := &run{srv: transporttest.NewServer(), ph: newPhone(), comp: local("computer", "connector"), answerA: true, answerN: true, errA: make(chan error, 1)}
	r.srv.AddDevice(r.ph.local.ID(), "acct", map[string]any{"identityKey": linkcodec.B64(r.ph.local.Identity.Public()), "binding": r.ph.local.Binding.Doc()})
	acct := "acct"
	if !sameAccount {
		acct = "other"
	}
	r.srv.AddDevice(r.comp.ID(), acct, nil)
	r.secret = pairing.NewSecret()
	return r
}

func (r *run) show(t *testing.T) {
	t.Helper()
	show := &pairing.Show{
		Dialer: r.srv, Plane: r.srv.Plane(r.ph.local.ID()), Local: r.ph.local, Clock: now, Secret: r.secret,
		Confirm: func(code string) bool { r.codeA = code; return r.answerA },
		Add:     r.ph.add,
	}
	joined := make(chan struct{})
	go func() { r.errA <- show.Run(context.Background(), func() { close(joined) }) }()
	select {
	case <-joined:
	case err := <-r.errA:
		t.Fatal(err)
	}
}

func (r *run) join(code string) (pairing.Result, error) {
	j := &pairing.Join{
		Dialer: r.srv, Plane: r.srv.Plane(r.comp.ID()), Local: r.comp, Clock: now, Code: code, Name: "Workstation",
		Confirm: func(c string) bool { r.codeN = c; return r.answerN },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return j.Run(ctx)
}

func TestTypedCodePairingListsTheComputer(t *testing.T) {
	r := setup(t, true)
	r.show(t)
	res, err := r.join(linkpair.TypedCode(r.secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := <-r.errA; err != nil {
		t.Fatal(err)
	}
	if r.codeA == "" || r.codeA != r.codeN || len(r.codeA) != 7 {
		t.Fatalf("safety codes %q %q", r.codeA, r.codeN)
	}
	if _, ok := res.State.Listed(r.comp.ID()); !ok || res.Peer != r.ph.local.ID() || res.Head != 2 {
		t.Fatalf("chain %+v", res)
	}
	// The room saw only ciphertext: no handshake payload, binding signature or name in clear.
	for _, f := range r.srv.RoomFrames {
		for _, secret := range []string{"Workstation", "listVersion", "pair.match", "\"commit\""} {
			if strings.Contains(f, secret) {
				t.Fatalf("%s readable by the room", secret)
			}
		}
	}
}

func TestCodesDontMatchStopsAndAddsNothing(t *testing.T) {
	for _, side := range []string{"computer", "phone"} {
		r := setup(t, true)
		if side == "computer" {
			r.answerN = false
		} else {
			r.answerA = false
		}
		r.show(t)
		_, err := r.join(linkpair.TypedCode(r.secret))
		if linkcodec.CodeOf(err) != pairing.CodeMismatch {
			t.Fatalf("%s said no: want codes_mismatch, got %v", side, err)
		}
		<-r.errA
		if len(r.ph.entries) != 1 {
			t.Fatal("a device was added although the codes did not match")
		}
	}
}

func TestWrongOrExpiredCodeIsRefused(t *testing.T) {
	r := setup(t, true)
	r.show(t)
	other := pairing.NewSecret()
	if _, err := r.join(linkpair.TypedCode(other)); linkcodec.CodeOf(err) != pairing.CodeExpired {
		t.Fatalf("want expired, got %v", err)
	}
	if _, err := r.join("not-a-code"); err == nil {
		t.Fatal("a malformed code was accepted")
	}
}

func TestDifferentAccountIsRefused(t *testing.T) {
	r := setup(t, false)
	r.show(t)
	if _, err := r.join(linkpair.TypedCode(r.secret)); linkcodec.CodeOf(err) != pairing.CodeDifferentAccount {
		t.Fatalf("want different_account, got %v", err)
	}
}

// The phone's pair_abort after a failed add carries the control plane's reason; the computer reads that
// reason, never "the codes didn't match", and nothing is added.
func TestAFailedAddSaysItsOwnReason(t *testing.T) {
	cases := []struct {
		refusal error
		want    string
	}{
		{linkcodec.Fail("device_limit", "the list holds 10 devices"), pairing.CodeDeviceLimit},
		{linkcodec.Fail("plan_required", "free plan"), pairing.CodePlanRequired},
		{linkcodec.Fail("not_member", "another account"), pairing.CodeDifferentAccount},
		{errors.New("connection reset"), pairing.CodeAddFailed},
		{linkcodec.Fail("list_conflict", "the list changed"), pairing.CodeAddFailed},
	}
	for _, c := range cases {
		r := setup(t, true)
		refusal := c.refusal
		r.ph.addFn = func(context.Context, string, linksession.Payload) (int64, []map[string]any, error) {
			return 0, nil, refusal
		}
		r.show(t)
		_, err := r.join(linkpair.TypedCode(r.secret))
		if got := linkcodec.CodeOf(err); got != c.want {
			t.Fatalf("add failed with %v: want %s, got %v", c.refusal, c.want, err)
		}
		<-r.errA
		if len(r.ph.entries) != 1 {
			t.Fatal("a device was added although the add failed")
		}
	}
}

// No answer typed (standard input at its end) is not a mismatch on either side; a typed "n" still is.
func TestNoAnswerIsNotAMismatch(t *testing.T) {
	r := setup(t, true)
	r.show(t)
	j := &pairing.Join{
		Dialer: r.srv, Plane: r.srv.Plane(r.comp.ID()), Local: r.comp, Clock: now, Code: linkpair.TypedCode(r.secret),
		Name: "Workstation",
		Answer: func(string) (bool, error) {
			return false, linkcodec.Fail(pairing.CodeNoAnswer, "standard input ended")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := j.Run(ctx); linkcodec.CodeOf(err) != pairing.CodeNoAnswer {
		t.Fatalf("want no_answer, got %v", err)
	}
	if err := <-r.errA; linkcodec.CodeOf(err) == pairing.CodeMismatch {
		t.Fatalf("the phone read no answer as a mismatch: %v", err)
	}
	if len(r.ph.entries) != 1 {
		t.Fatal("a device was added without an answer")
	}
}

// Every refusal of the pairing room has its own code; none is left as the socket's HTTP text.
func TestRoomErrorWordsEveryRefusal(t *testing.T) {
	cases := []struct {
		err  *transport.ClosedError
		want string
	}{
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 403, APICode: "plan_required"}, pairing.CodePlanRequired},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 403, APICode: "not_member"}, pairing.CodeUsed},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 503, APICode: "capacity"}, pairing.CodeBusy},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 429, APICode: "rate_limited"}, pairing.CodeBusy},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 401, APICode: "unauthenticated"}, pairing.CodeSignIn},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 403, APICode: "device_removed"}, pairing.CodeRemoved},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 410, APICode: "account_deleted"}, pairing.CodeDeleted},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 500, APICode: "internal"}, pairing.CodeUnreachable},
		{&transport.ClosedError{Code: transport.CloseAbnormal, Reason: "connection reset"}, pairing.CodeUnreachable},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 400, APICode: "bad_request"}, pairing.CodeRefused},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 404, APICode: "not_found"}, pairing.CodeExpired},
		{&transport.ClosedError{Code: transport.CloseAbnormal, HTTPStatus: 403, APICode: "different_account"}, pairing.CodeDifferentAccount},
	}
	for _, c := range cases {
		if got := linkcodec.CodeOf(pairing.RoomError(c.err)); got != c.want {
			t.Errorf("%v: got %s, want %s", c.err, got, c.want)
		}
	}
}
