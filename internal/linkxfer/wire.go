// Package linkxfer is file transfer between paired devices over Link: the offer, one stream per
// file in 16 KB DATA frames within the credit window, the receiver's `transfer.progress` every 1 MB and after the
// SHA-256 check, and the resume from the last confirmed byte. The phone's `:link:transport` speaks the same wire.
package linkxfer

import (
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Operations and the stream kind.
const (
	OpOffer    = "transfer.offer"
	OpProgress = "transfer.progress"
	KindFile   = "file"
)

// Codes (plus the additive no_space, damaged and not_offered, as on the phone).
const (
	CodeExcluded   = "excluded"
	CodeTooLarge   = linkcodec.CodeTooLarge
	CodeNoSpace    = "no_space"
	CodeDamaged    = "damaged"
	CodeNotOffered = "not_offered"
	CodeInternal   = "internal"
)

// Limits.
const (
	ConfirmEvery   = int64(1) << 20
	RelayMax       = int64(100 * 1000 * 1000)
	Chunk          = 16 * 1024
	MaxFiles       = 10000
	MaxNameBytes   = 4096
	MaxSegment     = 255
	DamagedRetries = 2
	SpareBytes     = int64(64) << 20
	maxTransferID  = 64
)

// Offered is one file of an offer.
type Offered struct {
	Name   string
	Size   int64
	SHA256 string
}

// Doc is the file's JSON object in the offer and in the stream's OPEN.
func (o Offered) Doc() map[string]any {
	return map[string]any{"name": o.Name, "size": o.Size, "sha256": o.SHA256}
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseOffered reads one offered file and refuses a name that could leave the received folder.
func ParseOffered(m map[string]any) (Offered, error) {
	name, _ := m["name"].(string)
	size, err := linkcodec.Int(m, "size")
	sha, _ := m["sha256"].(string)
	if err != nil || size < 0 || !ValidName(name) || !sha256Hex.MatchString(sha) {
		return Offered{}, linkcodec.Fail(linkcodec.CodeMalformed, "offered file")
	}
	return Offered{Name: name, Size: size, SHA256: sha}, nil
}

// Answer is the receiver's answer for one offered file.
type Answer struct {
	Name      string
	Confirmed int64
	Done      bool
	Refused   string
}

// Doc is the answer's JSON object.
func (a Answer) Doc() map[string]any {
	m := map[string]any{"name": a.Name}
	if a.Refused != "" {
		m["refused"] = a.Refused
		return m
	}
	m["confirmed"] = a.Confirmed
	if a.Done {
		m["done"] = true
	}
	return m
}

// ParseAnswer reads one answer.
func ParseAnswer(m map[string]any) (Answer, bool) {
	name, ok := m["name"].(string)
	if !ok {
		return Answer{}, false
	}
	confirmed, _ := linkcodec.Int(m, "confirmed")
	if confirmed < 0 {
		confirmed = 0
	}
	refused, _ := m["refused"].(string)
	done, _ := m["done"].(bool)
	return Answer{Name: name, Confirmed: confirmed, Done: done, Refused: refused}, true
}

// Progress is a `transfer.progress` report.
type Progress struct {
	TransferID string
	Name       string
	Confirmed  int64
	Done       bool
	Damaged    bool
}

// Doc is the report's control message.
func (p Progress) Doc() map[string]any {
	m := map[string]any{"op": OpProgress, "transferId": p.TransferID, "name": p.Name, "confirmed": p.Confirmed}
	if p.Done {
		m["done"] = true
	}
	if p.Damaged {
		m["damaged"] = true
	}
	return m
}

// ParseProgress reads a report.
func ParseProgress(m map[string]any) (Progress, bool) {
	id, ok1 := m["transferId"].(string)
	name, ok2 := m["name"].(string)
	confirmed, err := linkcodec.Int(m, "confirmed")
	if !ok1 || !ok2 || err != nil {
		return Progress{}, false
	}
	done, _ := m["done"].(bool)
	damaged, _ := m["damaged"].(bool)
	return Progress{TransferID: id, Name: name, Confirmed: confirmed, Done: done, Damaged: damaged}, true
}

// strictNames makes ValidName also refuse what Windows cannot hold (windowsUnsafe); a variable so a test can set it.
var strictNames = runtime.GOOS == "windows"

var windowsReserved = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)

// windowsUnsafe is true for a name Windows cannot store as written: a segment that is a device name (with or without
// an extension), holds a colon (a drive or an alternate data stream) or ends in a dot or a space.
func windowsUnsafe(name string) bool {
	for _, s := range strings.Split(name, "/") {
		if windowsReserved.MatchString(s) || strings.Contains(s, ":") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
			return true
		}
	}
	return false
}

// ValidName reports whether a relative name is safe: `/`-separated segments, none empty, `.` or `..`, no backslash,
// NUL or control character, not absolute; on Windows also nothing windowsUnsafe.
func ValidName(name string) bool {
	if strictNames && windowsUnsafe(name) {
		return false
	}
	if name == "" || strings.HasPrefix(name, "/") || len(name) > MaxNameBytes || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, s := range strings.Split(name, "/") {
		if s == "" || s == "." || s == ".." || len(s) > MaxSegment {
			return false
		}
	}
	return true
}
