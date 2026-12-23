package linkxfer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

func partsInbox(t *testing.T, free int64) *Inbox {
	root := t.TempDir()
	return &Inbox{
		Dir:   filepath.Join(root, "in"),
		Parts: filepath.Join(root, "parts"),
		Clock: func() int64 { return time.Now().UnixMilli() },
		Free:  func() int64 { return free },
	}
}

func offered(name string, size int64) Offered {
	return Offered{Name: name, Size: size, SHA256: strings.Repeat("a", 64)}
}

// A large transfer comes in several offers: the space check counts the bytes still owed by the same transfer's earlier
// offers, so a second offer that no longer fits is refused for space, and it leaves no record a later offer would
// count again (the phone's inbox does the same).
func TestASecondOfferThatNoLongerFitsIsRefusedForSpace(t *testing.T) {
	const mb = int64(1) << 20
	in := partsInbox(t, SpareBytes+100*mb)
	if _, err := in.Offer("phone", "t1", []Offered{offered("a.bin", 60*mb)}); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	_, err := in.Offer("phone", "t1", []Offered{offered("b.bin", 60*mb)})
	if linkcodec.CodeOf(err) != CodeNoSpace {
		t.Fatalf("second offer: %v, want %s", err, CodeNoSpace)
	}
	if r := in.read(key("phone", "t1", "b.bin")); r != nil {
		t.Fatal("a refused offer left a record")
	}
	// Another transfer is not counted, and the same transfer's file offered again is not counted twice.
	if _, err := in.Offer("phone", "t2", []Offered{offered("c.bin", 60*mb)}); err != nil {
		t.Fatalf("another transfer: %v", err)
	}
	if _, err := in.Offer("phone", "t1", []Offered{offered("a.bin", 60*mb)}); err != nil {
		t.Fatalf("the same file again: %v", err)
	}
}

// The 10000-file cap counts every offer of one transfer, not each offer alone.
func TestTheFileCapCountsEveryOfferOfTheTransfer(t *testing.T) {
	in := partsInbox(t, -1)
	first := make([]Offered, 6000)
	for i := range first {
		first[i] = offered(fmt.Sprintf("a%05d", i), 1)
	}
	if _, err := in.Offer("phone", "t1", first); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	second := make([]Offered, MaxFiles-len(first)+1)
	for i := range second {
		second[i] = offered(fmt.Sprintf("b%05d", i), 1)
	}
	if _, err := in.Offer("phone", "t1", second); linkcodec.CodeOf(err) != CodeTooLarge {
		t.Fatalf("second offer: %v, want %s", err, CodeTooLarge)
	}
	if _, err := os.Stat(in.record(key("phone", "t1", "b00000"))); err == nil {
		t.Fatal("a refused offer left a record")
	}
	if _, err := in.Offer("phone", "t1", second[1:]); err != nil {
		t.Fatalf("an offer that brings the transfer to the cap: %v", err)
	}
}
