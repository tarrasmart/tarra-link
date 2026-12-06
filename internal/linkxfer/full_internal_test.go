//go:build linux

package linkxfer

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// A disk that fills up while a file is written (writes to /dev/full fail with ENOSPC) resets the stream with
// `internal`, keeps the part for a resume and never reports the file as received.
func TestDiskFullWhileWritingResetsTheStream(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no /dev/full here: ", err)
	}
	defer full.Close()
	root := t.TempDir()
	inbox := &Inbox{Dir: filepath.Join(root, "in"), Parts: filepath.Join(root, "parts"), Clock: func() int64 { return time.Now().UnixMilli() }}
	var sent []linkmux.Frame
	r := &Receiver{Inbox: inbox, Device: "phone", Send: func(f linkmux.Frame) error { sent = append(sent, f); return nil }}
	data := []byte("some content")
	sum := sha256.Sum256(data)
	o := Offered{Name: "a.txt", Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	if _, err := r.Offer(map[string]any{"transferId": "t", "files": []any{o.Doc()}}); err != nil {
		t.Fatal(err)
	}
	open := o.Doc()
	open["transferId"], open["offset"] = "t", int64(0)
	r.Open(1, open)
	r.mu.Lock()
	in := r.open[1].in
	r.mu.Unlock()
	_ = in.f.Close()
	in.f = full
	r.Data(1, data)
	var code string
	for _, f := range sent {
		if f.Type == linkmux.TypeReset && f.Stream == 1 {
			m, _ := linkcodec.ParseObject(f.Payload)
			code, _ = m["code"].(string)
		}
	}
	if code != CodeInternal {
		t.Fatalf("reset code %q, frames %d", code, len(sent))
	}
	if _, err := os.Stat(filepath.Join(inbox.Dir, "a.txt")); err == nil {
		t.Fatal("a file that could not be written arrived")
	}
	if r.Owns(1) {
		t.Fatal("the failed stream stayed open")
	}
}
