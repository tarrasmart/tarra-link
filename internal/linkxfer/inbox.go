package linkxfer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// partKeep is how long parts and records of finished files stay after their last use.
const partKeep = 7 * 24 * time.Hour

// Received is a file that arrived whole and checked.
type Received struct {
	Device     string
	TransferID string
	Name       string
	Path       string
	Size       int64
}

// Inbox keeps what arrives: parts in the private Parts folder keyed by device, transfer and
// name with a record of the offer next to each, moved into Dir only after the SHA-256 matched. A name already there
// gets " (2)", " (3)" and so on. Credential files and app data are refused by name (Excluded), whatever the sender did.
type Inbox struct {
	Dir   string
	Parts string
	Clock func() int64
	// Free answers the bytes left for parts; nil or -1 means unknown (no check).
	Free func() int64
	// Arrived is called for each checked file.
	Arrived func(Received)
	// Credentials answers the recipe bundle's credential globs (ExcludedBy); nil means the built-in list only.
	Credentials func() []string

	mu sync.Mutex
}

type record struct {
	Device     string `json:"device"`
	TransferID string `json:"transferId"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	At         int64  `json:"at"`
	Done       bool   `json:"done"`
}

func (in *Inbox) excluded(name string) bool {
	if in.Credentials == nil {
		return Excluded(name)
	}
	return ExcludedBy(name, in.Credentials())
}

func (r *record) matches(o Offered) bool { return r.Size == o.Size && r.SHA256 == o.SHA256 }

func key(device, transferID, name string) string {
	h := sha256.Sum256([]byte(device + "\n" + transferID + "\n" + name))
	return hex.EncodeToString(h[:])[:32]
}

func (in *Inbox) part(k string) string   { return filepath.Join(in.Parts, k+".part") }
func (in *Inbox) record(k string) string { return filepath.Join(in.Parts, k+".json") }

func (in *Inbox) read(k string) *record {
	b, err := os.ReadFile(in.record(k))
	if err != nil {
		return nil
	}
	var r record
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	return &r
}

func (in *Inbox) write(k string, r record) error {
	b, _ := json.Marshal(r)
	tmp := in.record(k) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, in.record(k))
}

func (in *Inbox) prune() {
	before := in.Clock() - partKeep.Milliseconds()
	entries, _ := os.ReadDir(in.Parts)
	for _, e := range entries {
		k, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		if r := in.read(k); r == nil || r.At < before {
			_ = os.Remove(in.part(k))
			_ = os.Remove(in.record(k))
		}
	}
}

// Offer decides an offer from device: per file, where its sender resumes, or a refusal.
func (in *Inbox) Offer(device, transferID string, files []Offered) ([]Answer, error) {
	if len(files) > MaxFiles {
		return nil, linkcodec.Fail(CodeTooLarge, "%d files", len(files))
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Name] {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "a name twice")
		}
		seen[f.Name] = true
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if err := os.MkdirAll(in.Parts, 0o700); err != nil {
		return nil, linkcodec.Fail(CodeInternal, "parts folder")
	}
	in.prune()
	// A large transfer comes in several offers: the file cap and the free space are checked for the whole transfer,
	// the files of its earlier offers (their records are written) counted too.
	names := make(map[string]bool, len(files))
	for _, f := range files {
		names[f.Name] = true
	}
	earlierFiles, earlierNeed := in.earlier(device, transferID, names)
	if len(files)+earlierFiles > MaxFiles {
		return nil, linkcodec.Fail(CodeTooLarge, "%d files", len(files)+earlierFiles)
	}
	// Decided first and written only once the whole transfer fits: a refused offer leaves no record that a later
	// offer or a resume would count again.
	var writes []func() error
	answers := make([]Answer, len(files))
	var need int64
	for i, f := range files {
		if in.excluded(f.Name) {
			answers[i] = Answer{Name: f.Name, Refused: CodeExcluded}
			continue
		}
		k := key(device, transferID, f.Name)
		r := in.read(k)
		switch {
		case r != nil && r.matches(f) && r.Done:
			answers[i] = Answer{Name: f.Name, Confirmed: f.Size, Done: true}
		case r != nil && r.matches(f):
			touched := *r
			touched.At = in.Clock()
			writes = append(writes, func() error { _ = in.write(k, touched); return nil })
			held := int64(0)
			if st, err := os.Stat(in.part(k)); err == nil {
				held = min(st.Size(), f.Size)
			}
			answers[i] = Answer{Name: f.Name, Confirmed: held}
			need += f.Size - held
		default:
			fresh := record{Device: device, TransferID: transferID, Name: f.Name, Size: f.Size, SHA256: f.SHA256, At: in.Clock()}
			writes = append(writes, func() error {
				_ = os.Remove(in.part(k))
				return in.write(k, fresh)
			})
			answers[i] = Answer{Name: f.Name}
			need += f.Size
		}
	}
	if in.Free != nil {
		if free := in.Free(); free >= 0 && need > 0 && need+earlierNeed+SpareBytes > free {
			return nil, linkcodec.Fail(CodeNoSpace, "%d bytes", need+earlierNeed)
		}
	}
	for _, w := range writes {
		if err := w(); err != nil {
			return nil, linkcodec.Fail(CodeInternal, "record")
		}
	}
	return answers, nil
}

// earlier counts the files of transfer from device offered before, except names, and the bytes they still owe.
func (in *Inbox) earlier(device, transferID string, except map[string]bool) (files int, need int64) {
	entries, _ := os.ReadDir(in.Parts)
	for _, e := range entries {
		k, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		r := in.read(k)
		if r == nil || r.Device != device || r.TransferID != transferID || except[r.Name] {
			continue
		}
		files++
		if r.Done {
			continue
		}
		held := int64(0)
		if st, err := os.Stat(in.part(k)); err == nil {
			held = min(st.Size(), r.Size)
		}
		need += max(r.Size-held, 0)
	}
	return files, need
}

// Incoming is one file being written.
type Incoming struct {
	in      *Inbox
	k       string
	r       record
	f       *os.File
	Written int64
}

// Open opens an offered file for writing at offset.
func (in *Inbox) Open(device, transferID string, o Offered, offset int64) (*Incoming, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.excluded(o.Name) {
		return nil, linkcodec.Fail(CodeExcluded, "excluded")
	}
	k := key(device, transferID, o.Name)
	r := in.read(k)
	if r == nil || !r.matches(o) || r.Done {
		return nil, linkcodec.Fail(CodeNotOffered, "not offered")
	}
	held := int64(0)
	if st, err := os.Stat(in.part(k)); err == nil {
		held = st.Size()
	}
	if offset < 0 || offset > held || offset > o.Size {
		return nil, linkcodec.Fail(CodeNotOffered, "offset %d", offset)
	}
	f, err := os.OpenFile(in.part(k), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, linkcodec.Fail(CodeInternal, "part")
	}
	if err := f.Truncate(offset); err != nil {
		f.Close()
		return nil, linkcodec.Fail(CodeInternal, "part")
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return nil, linkcodec.Fail(CodeInternal, "part")
	}
	r.At = in.Clock()
	_ = in.write(k, *r)
	return &Incoming{in: in, k: k, r: *r, f: f, Written: offset}, nil
}

// Write appends bytes; more than offered is refused.
func (c *Incoming) Write(p []byte) error {
	if c.Written+int64(len(p)) > c.r.Size {
		return linkcodec.Fail(CodeTooLarge, "more than offered")
	}
	if _, err := c.f.Write(p); err != nil {
		return linkcodec.Fail(CodeInternal, "write")
	}
	c.Written += int64(len(p))
	return nil
}

// Sync flushes the part to disk and answers the confirmed bytes.
func (c *Incoming) Sync() int64 {
	if c.f != nil {
		_ = c.f.Sync()
	}
	return c.Written
}

// Pause keeps the part for a resume.
func (c *Incoming) Pause() {
	if c.f == nil {
		return
	}
	_ = c.f.Sync()
	_ = c.f.Close()
	c.f = nil
}

// Finish checks the SHA-256 and moves the file into place; false when it was damaged and deleted.
func (c *Incoming) Finish() (bool, error) {
	c.Pause()
	in := c.in
	sum, err := fileSHA256(in.part(c.k))
	if err != nil || c.Written != c.r.Size || sum != c.r.SHA256 {
		in.mu.Lock()
		_ = os.Remove(in.part(c.k))
		_ = os.Remove(in.record(c.k))
		in.mu.Unlock()
		return false, nil
	}
	in.mu.Lock()
	target, err := in.place(c.r.Name, in.part(c.k))
	if err == nil {
		c.r.At, c.r.Done = in.Clock(), true
		_ = in.write(c.k, c.r)
	}
	in.mu.Unlock()
	if err != nil {
		return false, err
	}
	if in.Arrived != nil {
		in.Arrived(Received{Device: c.r.Device, TransferID: c.r.TransferID, Name: c.r.Name, Path: target, Size: c.r.Size})
	}
	return true, nil
}

// place moves a checked part to a free name below Dir, folder by folder, never through a link.
func (in *Inbox) place(name, part string) (string, error) {
	if err := os.MkdirAll(in.Dir, 0o700); err != nil {
		return "", err
	}
	segs := strings.Split(name, "/")
	folder := in.Dir
	for _, s := range segs[:len(segs)-1] {
		next := filepath.Join(folder, s)
		st, err := os.Lstat(next)
		switch {
		case err == nil && st.Mode()&os.ModeSymlink != 0, err == nil && !st.IsDir():
			return "", errors.New("the received folder holds another kind of entry at that name")
		case errors.Is(err, os.ErrNotExist):
			if err := os.Mkdir(next, 0o700); err != nil {
				return "", err
			}
		case err != nil:
			return "", err
		}
		folder = next
	}
	target := free(folder, segs[len(segs)-1])
	return target, os.Rename(part, target)
}

func free(folder, name string) string {
	first := filepath.Join(folder, name)
	if _, err := os.Lstat(first); errors.Is(err, os.ErrNotExist) {
		return first
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base, ext = name, ""
	}
	for n := 2; ; n++ {
		f := filepath.Join(folder, fmt.Sprintf("%s (%d)%s", base, n, ext))
		if _, err := os.Lstat(f); errors.Is(err, os.ErrNotExist) {
			return f
		}
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
