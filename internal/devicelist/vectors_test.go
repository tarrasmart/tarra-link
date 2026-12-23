package devicelist_test

import (
	"slices"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
)

const chainFile = "link-devicelist.json"

type summary struct {
	Version     int64    `json:"version"`
	Head        string   `json:"head"`
	Devices     []string `json:"devices"`
	Removed     []string `json:"removed"`
	RecoveryKey string   `json:"recoveryKey"`
}

type extendCase struct {
	Name    string            `json:"name"`
	Held    []linkvectors.Doc `json:"held"`
	Entries []linkvectors.Doc `json:"entries"`
	Head    int64             `json:"head"`
	Error   string            `json:"error,omitempty"`
	Result  *summary          `json:"result,omitempty"`
}

type chainVectors struct {
	Description string            `json:"description"`
	AccountID   string            `json:"accountId"`
	Valid       []linkvectors.Doc `json:"valid"`
	Cases       []extendCase      `json:"cases"`
}

// builder writes entries of one chain. Every value is fixed, so the Kotlin side writes the same bytes.
type builder struct {
	account string
	entries []map[string]any
}

func (b *builder) entry(op, signer string, body map[string]any) map[string]any {
	version := int64(len(b.entries) + 1)
	e := map[string]any{
		"v":         int64(1),
		"accountId": b.account,
		"version":   version,
		"op":        op,
		"createdAt": int64(linkvectors.NowMs + version*1000),
	}
	if signer != "" {
		e["signer"] = signer
	}
	if len(b.entries) > 0 {
		e["prev"] = linkcodec.B64(devicelist.Hash(b.entries[len(b.entries)-1]))
	}
	for k, v := range body {
		e[k] = v
	}
	return e
}

func (b *builder) push(e map[string]any) map[string]any {
	b.entries = append(b.entries, e)
	return e
}

func deviceDoc(d *linkvectors.Device, kind string) map[string]any {
	return devicelist.Device{
		ID: d.IDText(), Kind: kind, NameSealed: linkcodec.B64(linkvectors.Fixed(d.Label+"/name", 24)),
		IdentityKey: d.Identity.Public(), Binding: d.Binding,
	}.Doc()
}

func recoveryKey(label string) *linkid.Identity {
	k, err := linkid.RecoveryKey(linkvectors.Fixed(label, linkid.RecoveryCodeLen))
	if err != nil {
		panic(err)
	}
	return k
}

func recoveryBody(label string) map[string]any {
	return map[string]any{
		"recoveryKey": linkcodec.B64(recoveryKey(label).Public()),
		"codeId":      linkcodec.B64(linkvectors.Fixed(label+"/code-id", 8)),
	}
}

var (
	alice  = linkvectors.NewDevice("alice")
	bob    = linkvectors.NewDevice("bob")
	carol  = linkvectors.NewDevice("carol")
	dave   = linkvectors.NewDevice("dave")
	erin   = linkvectors.NewDevice("erin")
	mallor = linkvectors.NewDevice("mallory")
	bob2   = linkvectors.NewDeviceKeys("bob", "bob/identity", "bob/noise2")
	carol2 = linkvectors.NewDeviceKeys("carol", "carol/identity2", "carol/noise")
)

// validChain is the chain with every op: genesis, add, rename, rebind, rotate, remove, recovery, block,
// recover, checkpoint.
func validChain() []map[string]any {
	b := &builder{account: linkvectors.ID("account")}
	b.push(devicelist.Sign(alice.Identity, b.entry("genesis", alice.IDText(), map[string]any{
		"device": deviceDoc(alice, "phone"), "recovery": recoveryBody("recovery"),
	})))
	b.push(devicelist.Sign(alice.Identity, b.entry("add", alice.IDText(), map[string]any{"device": deviceDoc(bob, "computer")})))
	b.push(devicelist.Sign(bob.Identity, b.entry("add", bob.IDText(), map[string]any{"device": deviceDoc(carol, "tablet")})))
	b.push(devicelist.Sign(alice.Identity, b.entry("rename", alice.IDText(), map[string]any{
		"deviceId": carol.IDText(), "nameSealed": linkcodec.B64(linkvectors.Fixed("carol/name2", 24)),
	})))
	b.push(devicelist.Sign(bob.Identity, b.entry("rebind", bob.IDText(), map[string]any{
		"deviceId": bob.IDText(), "binding": bob2.Binding.Doc(),
	})))
	b.push(devicelist.SignRotate(carol2.Identity, carol.Identity, b.entry("rotate", carol.IDText(), map[string]any{
		"deviceId": carol.IDText(), "identityKey": linkcodec.B64(carol2.Identity.Public()), "binding": carol2.Binding.Doc(),
	})))
	b.push(devicelist.Sign(bob.Identity, b.entry("remove", bob.IDText(), map[string]any{"deviceId": bob.IDText(), "reason": "left"})))
	b.push(devicelist.Sign(alice.Identity, b.entry("recovery", alice.IDText(), recoveryBody("recovery2"))))
	b.push(b.entry("block", "", map[string]any{"deviceId": carol.IDText()}))
	recover := recoveryBody("recovery3")
	recover["device"] = deviceDoc(dave, "phone")
	recover["remove"] = []any{alice.IDText()}
	b.push(devicelist.Sign(recoveryKey("recovery2"), b.entry("recover", devicelist.RecoverySigner, recover)))
	hashes := make([]any, 0, len(b.entries))
	for _, e := range b.entries {
		hashes = append(hashes, linkcodec.B64(devicelist.Hash(e)))
	}
	b.push(devicelist.Sign(dave.Identity, b.entry("checkpoint", dave.IDText(), map[string]any{
		"devices": []any{deviceDoc(dave, "phone")}, "entries": hashes, "recovery": recoveryBody("recovery3"),
	})))
	return b.entries
}

// recoverySigned is entry 8 of a chain whose recovery entry carries the published key's own recoverySig.
func recoverySigned(chain []map[string]any) map[string]any {
	b := &builder{account: linkvectors.ID("account"), entries: slices.Clone(chain[:7])}
	return devicelist.Sign(alice.Identity, devicelist.SignRecovery(recoveryKey("recovery2"),
		b.entry("recovery", alice.IDText(), recoveryBody("recovery2"))))
}

func docs(entries []map[string]any) []linkvectors.Doc {
	out := make([]linkvectors.Doc, len(entries))
	for i, e := range entries {
		out[i] = e
	}
	return out
}

func with(entries []map[string]any, extra ...map[string]any) []map[string]any {
	return append(slices.Clone(entries), extra...)
}

// rebuilt re-signs entry i of a copy of the chain after change(e), keeping the other entries unchanged.
func rebuilt(chain []map[string]any, i int, id *linkid.Identity, change func(map[string]any)) []map[string]any {
	out := slices.Clone(chain[:i])
	e := linkcodec.Without(chain[i], "sig")
	change(e)
	if id != nil {
		e = devicelist.Sign(id, e)
	}
	return append(out, e)
}

func negativeCases(chain []map[string]any) []extendCase {
	b := &builder{account: linkvectors.ID("account"), entries: slices.Clone(chain[:3])}
	fork3 := devicelist.Sign(bob.Identity, (&builder{account: b.account, entries: slices.Clone(chain[:2])}).entry(
		"add", bob.IDText(), map[string]any{"device": deviceDoc(erin, "phone")}))
	forkB := &builder{account: b.account, entries: append(slices.Clone(chain[:2]), fork3)}
	fork4 := devicelist.Sign(alice.Identity, forkB.entry("rename", alice.IDText(), map[string]any{
		"deviceId": erin.IDText(), "nameSealed": linkcodec.B64(linkvectors.Fixed("erin/name2", 24)),
	}))

	limit := &builder{account: b.account}
	limit.push(devicelist.Sign(alice.Identity, limit.entry("genesis", alice.IDText(), map[string]any{"device": deviceDoc(alice, "phone")})))
	for i := 1; i <= devicelist.MaxDevices; i++ {
		d := linkvectors.NewDevice("extra" + string(rune('a'+i)))
		limit.push(devicelist.Sign(alice.Identity, limit.entry("add", alice.IDText(), map[string]any{"device": deviceDoc(d, "phone")})))
	}

	gap := (&builder{account: b.account, entries: slices.Clone(chain[:2])}).entry("rename", alice.IDText(), map[string]any{
		"deviceId": alice.IDText(), "nameSealed": linkcodec.B64(linkvectors.Fixed("alice/name2", 24)),
	})
	gap["prev"] = linkcodec.B64(devicelist.Hash(chain[0]))
	gap = devicelist.Sign(alice.Identity, linkcodec.Without(gap, "sig"))

	afterRemove := &builder{account: b.account, entries: slices.Clone(chain[:7])}
	readd := devicelist.Sign(alice.Identity, afterRemove.entry("add", alice.IDText(), map[string]any{"device": deviceDoc(bob2, "computer")}))
	removedSigns := devicelist.Sign(bob.Identity, afterRemove.entry("rename", bob.IDText(), map[string]any{
		"deviceId": alice.IDText(), "nameSealed": linkcodec.B64(linkvectors.Fixed("alice/name2", 24)),
	}))

	rotateBad := linkcodec.Without(chain[5], "sig", "oldSig")
	rotateBad = devicelist.SignRotate(carol2.Identity, mallor.Identity, rotateBad)

	// A recovery entry whose recoverySig was made by another key than the one it publishes (an own device's bad entry;
	// the server checks only the length).
	afterRemoveR := &builder{account: b.account, entries: slices.Clone(chain[:7])}
	recoverySigBad := devicelist.Sign(alice.Identity, devicelist.SignRecovery(recoveryKey("recovery"),
		afterRemoveR.entry("recovery", alice.IDText(), recoveryBody("recovery2"))))

	checkpointBad := rebuilt(chain, 10, dave.Identity, func(e map[string]any) {
		e["devices"] = []any{deviceDoc(dave, "phone"), deviceDoc(erin, "phone")}
	})

	return []extendCase{
		{Name: "tampered-signature", Entries: docs(rebuilt(chain[:3], 2, nil, func(e map[string]any) {
			d := linkcodec.Without(e["device"].(map[string]any))
			d["nameSealed"] = linkcodec.B64(linkvectors.Fixed("mallory/name", 24))
			e["device"] = d
			e["sig"] = chain[2]["sig"]
		})), Head: 3, Error: linkcodec.CodeBadSignature},
		{Name: "bad-prev", Entries: docs(rebuilt(chain[:3], 2, bob.Identity, func(e map[string]any) {
			e["prev"] = linkcodec.B64(devicelist.Hash(chain[0]))
		})), Head: 3, Error: devicelist.CodeBadPrev},
		{Name: "unlisted-signer", Entries: docs(rebuilt(chain[:3], 2, mallor.Identity, func(e map[string]any) {
			e["signer"] = mallor.IDText()
		})), Head: 3, Error: devicelist.CodeSignerNotListed},
		{Name: "removed-signer", Entries: docs(with(chain[:7], removedSigns)), Head: 8, Error: devicelist.CodeSignerNotListed},
		{Name: "forked", Held: docs(chain[:3]), Entries: docs(with(chain[:2], fork3, fork4)), Head: 4, Error: devicelist.CodeFork},
		{Name: "forked-link", Held: docs(chain[:3]), Entries: docs([]map[string]any{fork4}), Head: 4, Error: devicelist.CodeFork},
		{Name: "rolled-back", Held: docs(chain[:4]), Entries: docs(chain[:3]), Head: 3, Error: devicelist.CodeRollback},
		{Name: "device-limit", Entries: docs(limit.entries), Head: int64(len(limit.entries)), Error: devicelist.CodeDeviceLimit},
		{Name: "unsigned-add", Entries: docs(with(chain[:1], linkcodec.Without(chain[1], "sig"))), Head: 2, Error: linkcodec.CodeMalformed},
		{Name: "version-gap", Entries: docs(with(chain[:1], gap)), Head: 3, Error: devicelist.CodeBadVersion},
		{Name: "other-account", Entries: docs(rebuilt(chain[:2], 1, alice.Identity, func(e map[string]any) {
			e["accountId"] = linkvectors.ID("account-b")
		})), Head: 2, Error: devicelist.CodeAccountMismatch},
		{Name: "re-add-removed", Entries: docs(with(chain[:7], readd)), Head: 8, Error: devicelist.CodeDuplicateDevice},
		{Name: "rotate-wrong-old-key", Entries: docs(with(chain[:5], rotateBad)), Head: 6, Error: linkcodec.CodeBadSignature},
		{Name: "recover-old-recovery-key", Entries: docs(rebuilt(chain[:10], 9, recoveryKey("recovery"), func(map[string]any) {})), Head: 10, Error: linkcodec.CodeBadSignature},
		{Name: "recovery-sig-other-key", Entries: docs(with(chain[:7], recoverySigBad)), Head: 8, Error: linkcodec.CodeBadSignature},
		{Name: "checkpoint-other-devices", Held: docs(chain[:10]), Entries: docs(checkpointBad[10:]), Head: 11, Error: devicelist.CodeFork},
	}
}

func summarize(s *devicelist.State) *summary {
	out := &summary{Version: s.Version, Head: linkcodec.B64(s.Head), RecoveryKey: linkcodec.B64(s.RecoveryKey)}
	for id := range s.Devices {
		out.Devices = append(out.Devices, id)
	}
	for id := range s.Removed {
		out.Removed = append(out.Removed, id)
	}
	slices.Sort(out.Devices)
	slices.Sort(out.Removed)
	if out.Removed == nil {
		out.Removed = []string{}
	}
	return out
}

func maps(d []linkvectors.Doc) []map[string]any {
	out := make([]map[string]any, len(d))
	for i, e := range d {
		out[i] = e
	}
	return out
}

// run verifies a case the way a device does: the held chain first, then the server's entries against it.
func run(c extendCase) (*devicelist.State, error) {
	var held *devicelist.State
	if len(c.Held) > 0 {
		var err error
		if held, err = devicelist.Extend(nil, maps(c.Held), int64(len(c.Held))); err != nil {
			return nil, err
		}
	}
	return devicelist.Extend(held, maps(c.Entries), c.Head)
}

func generateChain() chainVectors {
	chain := validChain()
	positive := []extendCase{
		{Name: "full", Entries: docs(chain), Head: 11},
		{Name: "incremental", Held: docs(chain[:5]), Entries: docs(chain[5:]), Head: 11},
		{Name: "refetch-all", Held: docs(chain[:5]), Entries: docs(chain), Head: 11},
		{Name: "from-checkpoint", Entries: docs(chain[10:]), Head: 11},
		{Name: "recovery-signed", Entries: docs(with(chain[:7], recoverySigned(chain))), Head: 8},
	}
	for i := range positive {
		s, err := run(positive[i])
		if err != nil {
			panic(positive[i].Name + ": " + err.Error())
		}
		positive[i].Result = summarize(s)
	}
	return chainVectors{
		Description: "Device-list chains. `valid` is written byte for byte by both sides. Each case: " +
			"verify `held` (the chain the device holds; head = its length), then `entries` (what the server sends) against it with `head`; " +
			"`error` is the failure code, `result` the state after success. Keys from link-keys.json labels.",
		AccountID: linkvectors.ID("account"),
		Valid:     docs(chain),
		Cases:     append(positive, negativeCases(chain)...),
	}
}

func TestChainVectors(t *testing.T) {
	linkvectors.Check(t, chainFile, generateChain())
	var stored chainVectors
	linkvectors.Load(t, chainFile, &stored)
	for _, c := range stored.Cases {
		s, err := run(c)
		switch {
		case c.Error != "":
			if got := linkcodec.CodeOf(err); got != c.Error {
				t.Errorf("%s: got %q (%v), want %q", c.Name, got, err, c.Error)
			}
		case err != nil:
			t.Errorf("%s: %v", c.Name, err)
		default:
			got := summarize(s)
			if !slices.Equal(got.Devices, c.Result.Devices) || got.Head != c.Result.Head || got.Version != c.Result.Version ||
				!slices.Equal(got.Removed, c.Result.Removed) || got.RecoveryKey != c.Result.RecoveryKey {
				t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Result)
			}
		}
	}
}
