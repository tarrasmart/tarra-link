package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/store"
)

// lostAnswer appends the entry, then loses the server's answer, as a dropped connection does.
type lostAnswer struct{ *fakePlane }

func (p lostAnswer) Append(ctx context.Context, expected int64, entry map[string]any) error {
	if err := p.fakePlane.Append(ctx, expected, entry); err != nil {
		return err
	}
	return errors.New("connection reset before the answer")
}

// renewalNode is a computer alone on its account, whose key is due for renewal.
func renewalNode(t *testing.T, plane func(*fakePlane) Plane) (*node, *account, *store.Identity) {
	t.Helper()
	start := int64(1_800_000_000_000)
	id, err := store.NewIdentity(start)
	if err != nil {
		t.Fatal(err)
	}
	accountID := linkvectors.ID("account")
	ac := &account{registered: map[string]bool{id.ID(): true}, id: accountID}
	ac.entries = append(ac.entries, devicelist.Sign(id.Key(), map[string]any{
		"v": int64(1), "accountId": accountID, "version": int64(1), "op": "genesis", "createdAt": start,
		"signer": id.ID(), "device": map[string]any{
			"deviceId": id.ID(), "kind": "computer", "nameSealed": linkcodec.B64([]byte("sealed")),
			"identityKey": linkcodec.B64(id.Key().Public()), "binding": id.Binding.Doc(),
		},
	}))
	state, err := devicelist.Extend(nil, ac.chain(), 1)
	if err != nil {
		t.Fatal(err)
	}
	clock := start + linkid.BindingLifetimeMs - 24*60*60*1000
	a := &App{Store: &store.Store{Dir: filepath.Join(t.TempDir(), "tl")}, Clock: func() int64 { return clock }}
	if err := a.Store.SaveIdentity(id); err != nil {
		t.Fatal(err)
	}
	n := &node{a: a, p: plane(&fakePlane{ac: ac, device: id.ID()}), id: id, list: store.List{Head: 1, Entries: ac.chain()}, state: state}
	return n, ac, id
}

func TestARenewalWhoseAnswerIsLostKeepsTheKeyTheListNames(t *testing.T) {
	n, _, old := renewalNode(t, func(p *fakePlane) Plane { return lostAnswer{p} })
	oldNoise := append([]byte(nil), old.Binding.NoiseKey...)

	_, err := n.rebind(context.Background())
	if err != nil {
		t.Fatalf("the chain names the new key, yet the renewal failed: %v", err)
	}

	listed, _ := n.chain().Listed(n.id.ID())
	if string(listed.Binding.NoiseKey) == string(oldNoise) {
		t.Fatal("the rebind entry was not appended")
	}
	if string(n.id.Binding.NoiseKey) != string(listed.Binding.NoiseKey) {
		t.Fatal("the computer runs with a key the device list does not name")
	}
	saved, err := n.a.Store.LoadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if string(saved.Binding.NoiseKey) != string(listed.Binding.NoiseKey) {
		t.Fatal("the saved identity is not the key the device list names")
	}
	if staged, _ := n.a.Store.LoadStaged(saved); staged != nil {
		t.Fatal("the staged key outlived its commit")
	}
}

// refused never reaches the server.
type refused struct{ *fakePlane }

func (refused) Append(context.Context, int64, map[string]any) error { return errors.New("offline") }

func TestARenewalTheServerNeverGotKeepsTheOldKey(t *testing.T) {
	n, _, old := renewalNode(t, func(p *fakePlane) Plane { return refused{p} })
	oldNoise := append([]byte(nil), old.Binding.NoiseKey...)

	if _, err := n.rebind(context.Background()); err == nil {
		t.Fatal("a renewal the server never got was reported done")
	}

	if string(n.id.Binding.NoiseKey) != string(oldNoise) {
		t.Fatal("the key changed though the device list still names the old one")
	}
	if staged, _ := n.a.Store.LoadStaged(n.id); staged != nil {
		t.Fatal("a staged key the list does not name was kept")
	}
}
