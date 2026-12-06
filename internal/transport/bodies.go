package transport

import (
	"regexp"
	"strings"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Envelope kinds this package sends and reads.
const (
	KindOffer      = "offer"
	KindAnswer     = "answer"
	KindCandidates = "candidates"
	KindRelay      = "relay"
	KindBye        = "bye"
	KindNoise      = "noise"
)

// Description is the plaintext of an offer or answer envelope.
type Description struct {
	SDP     string
	Session string
	Relay   bool
	TURN    bool
}

// Body is the envelope plaintext: `candidates` repeats the SDP's candidate lines; the SDP stays authoritative
func (d Description) Body() map[string]any {
	cands := []any{}
	for _, c := range Candidates(d.SDP) {
		cands = append(cands, c)
	}
	return map[string]any{
		"sdp":        d.SDP,
		"candidates": cands,
		"session":    d.Session,
		"caps":       map[string]any{"relay": d.Relay, "turn": d.TURN},
	}
}

// ParseDescription reads an offer or answer; the SDP must carry exactly one SHA-256 DTLS fingerprint.
func ParseDescription(body map[string]any) (Description, error) {
	var d Description
	var err error
	if d.SDP, err = linkcodec.Str(body, "sdp"); err != nil {
		return d, err
	}
	if _, err = Fingerprint(d.SDP); err != nil {
		return d, err
	}
	if d.Session, err = linkcodec.Str(body, "session"); err != nil {
		return d, err
	}
	if caps, ok := body["caps"].(map[string]any); ok {
		d.Relay = caps["relay"] == true
		d.TURN = caps["turn"] == true
	}
	return d, nil
}

const (
	fingerprintPrefix = "a=fingerprint:sha-256 "
	candidatePrefix   = "a=candidate:"
)

var hexPairs = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){31}$`)

func sdpLines(sdp string) []string {
	lines := strings.Split(sdp, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, "\r")
	}
	return lines
}

// Fingerprint is the SHA-256 DTLS fingerprint the signed SDP commits to; pion refuses a DTLS certificate that
// does not match it. An SDP without exactly one is refused here first (verify_failed).
func Fingerprint(sdp string) (string, error) {
	values := map[string]bool{}
	for _, l := range sdpLines(sdp) {
		if len(l) >= len(fingerprintPrefix) && strings.EqualFold(l[:len(fingerprintPrefix)], fingerprintPrefix) {
			values[strings.TrimSpace(l[len(fingerprintPrefix):])] = true
		}
	}
	if len(values) != 1 {
		return "", linkcodec.Fail(linkcodec.CodeVerifyFailed, "SDP must carry one SHA-256 fingerprint")
	}
	for v := range values {
		if !hexPairs.MatchString(v) {
			return "", linkcodec.Fail(linkcodec.CodeVerifyFailed, "malformed SDP fingerprint")
		}
		return strings.ToUpper(v), nil
	}
	return "", nil
}

// Candidates are the SDP's candidate lines without the `a=` prefix.
func Candidates(sdp string) []string {
	var out []string
	for _, l := range sdpLines(sdp) {
		if strings.HasPrefix(l, candidatePrefix) {
			out = append(out, strings.TrimPrefix(l, "a="))
		}
	}
	return out
}
