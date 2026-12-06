package transport_test

import (
	"context"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/transport"
)

// Two pion peers in one process, host candidates only: the full SDP carries the fingerprint and candidates (no
// trickle), the data channel opens and carries messages both ways.
func TestPionPeerOpensTheDataChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a, err := transport.NewPionPeer(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := transport.NewPionPeer(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	offer, err := a.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Fingerprint(offer); err != nil {
		t.Fatal(err)
	}
	if len(transport.Candidates(offer)) == 0 {
		t.Fatal("offer without candidates")
	}
	answer, err := b.Answer(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Accept(answer); err != nil {
		t.Fatal(err)
	}
	ca, err := a.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := b.Channel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.Send(ctx, []byte("ping over pion")); err != nil {
		t.Fatal(err)
	}
	got, err := cb.Recv(ctx)
	if err != nil || string(got) != "ping over pion" {
		t.Fatalf("recv %q %v", got, err)
	}
	if err := cb.Send(ctx, []byte("pong")); err != nil {
		t.Fatal(err)
	}
	if got, err := ca.Recv(ctx); err != nil || string(got) != "pong" {
		t.Fatalf("recv %q %v", got, err)
	}
	if kind, same := a.Path(); kind != transport.PathDirect || !same {
		t.Fatalf("path %s %v", kind, same)
	}
}
