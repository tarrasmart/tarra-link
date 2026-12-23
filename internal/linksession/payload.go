package linksession

import (
	"bytes"

	"github.com/tarrasmart/tarra-link/internal/devicelist"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
)

// CodeListBehind: the peer is not in the held list but says the list is newer; fetch entries and check again.
const CodeListBehind = "list_behind"

// Proto is a protocol version range: this side speaks major.minor and still accepts minMajor.
type Proto struct {
	Major    int64
	Minor    int64
	MinMajor int64
}

// Current is protocol 1.0.
var Current = Proto{Major: 1, Minor: 0, MinMajor: 1}

// Negotiate picks the highest common major.minor.
func Negotiate(local, peer Proto) (int64, int64, error) {
	major := min(local.Major, peer.Major)
	if major < max(local.MinMajor, peer.MinMajor) {
		return 0, 0, linkcodec.Fail(linkcodec.CodeVersionUnsupported, "no common major version")
	}
	var minor int64
	switch {
	case local.Major == peer.Major:
		minor = min(local.Minor, peer.Minor)
	case local.Major == major:
		minor = local.Minor
	default:
		minor = peer.Minor
	}
	return major, minor, nil
}

// Pair carries the commit-reveal values of a confirmed handshake: Commit in message 2 (A), Nonce
// in message 3 (N).
type Pair struct {
	Commit []byte
	Nonce  []byte
}

// Payload is the handshake payload of messages 2 and 3.
type Payload struct {
	Proto         Proto
	DeviceID      []byte
	IdentityKey   []byte
	Binding       linkid.Binding
	ListVersion   int64
	ClientKind    string
	ClientVersion string
	Caps          []string
	ShareID       string
	Pair          *Pair
}

// Bytes is the payload as JCS, so both implementations write the same bytes.
func (p Payload) Bytes() []byte {
	caps := make([]any, len(p.Caps))
	for i, c := range p.Caps {
		caps[i] = c
	}
	d := map[string]any{
		"proto":       map[string]any{"major": p.Proto.Major, "minor": p.Proto.Minor, "minMajor": p.Proto.MinMajor},
		"deviceId":    linkcodec.EncodeID(p.DeviceID),
		"identityKey": linkcodec.B64(p.IdentityKey),
		"binding":     p.Binding.Doc(),
		"listVersion": p.ListVersion,
		"client":      map[string]any{"kind": p.ClientKind, "version": p.ClientVersion},
		"caps":        caps,
		"share":       nil,
	}
	if p.ShareID != "" {
		d["share"] = map[string]any{"shareId": p.ShareID}
	}
	if p.Pair != nil {
		pair := map[string]any{}
		if p.Pair.Commit != nil {
			pair["commit"] = linkcodec.B64(p.Pair.Commit)
		}
		if p.Pair.Nonce != nil {
			pair["nonce"] = linkcodec.B64(p.Pair.Nonce)
		}
		d["pair"] = pair
	}
	return linkcodec.JCS(d)
}

// ParsePayload reads a handshake payload; unknown fields are ignored (additive changes inside a major).
func ParsePayload(b []byte) (Payload, error) {
	var p Payload
	if len(b) > MaxPayload {
		return p, linkcodec.Fail(linkcodec.CodeTooLarge, "payload %d bytes", len(b))
	}
	d, err := linkcodec.ParseObject(b)
	if err != nil {
		return p, err
	}
	proto, err := linkcodec.Obj(d, "proto")
	if err != nil {
		return p, err
	}
	for k, dst := range map[string]*int64{"major": &p.Proto.Major, "minor": &p.Proto.Minor, "minMajor": &p.Proto.MinMajor} {
		if *dst, err = linkcodec.Int(proto, k); err != nil {
			return p, err
		}
	}
	if p.DeviceID, err = linkcodec.ID(d, "deviceId"); err != nil {
		return p, err
	}
	if p.IdentityKey, err = linkcodec.Bin(d, "identityKey", linkid.KeyLen); err != nil {
		return p, err
	}
	bd, err := linkcodec.Obj(d, "binding")
	if err != nil {
		return p, err
	}
	if p.Binding, err = linkid.ParseBinding(bd); err != nil {
		return p, err
	}
	if p.ListVersion, err = linkcodec.Int(d, "listVersion"); err != nil {
		return p, err
	}
	client, err := linkcodec.Obj(d, "client")
	if err != nil {
		return p, err
	}
	if p.ClientKind, err = linkcodec.Str(client, "kind"); err != nil {
		return p, err
	}
	if p.ClientVersion, err = linkcodec.Str(client, "version"); err != nil {
		return p, err
	}
	caps, err := linkcodec.Arr(d, "caps")
	if err != nil {
		return p, err
	}
	for _, c := range caps {
		s, ok := c.(string)
		if !ok {
			return p, linkcodec.Fail(linkcodec.CodeMalformed, "caps")
		}
		p.Caps = append(p.Caps, s)
	}
	switch share := d["share"].(type) {
	case nil:
	case map[string]any:
		if p.ShareID, err = linkcodec.Str(share, "shareId"); err != nil {
			return p, err
		}
	default:
		return p, linkcodec.Fail(linkcodec.CodeMalformed, "share")
	}
	if pd, ok := d["pair"]; ok {
		pm, ok := pd.(map[string]any)
		if !ok {
			return p, linkcodec.Fail(linkcodec.CodeMalformed, "pair")
		}
		p.Pair = &Pair{}
		if _, ok := pm["commit"]; ok {
			if p.Pair.Commit, err = linkcodec.Bin(pm, "commit", 32); err != nil {
				return p, err
			}
		}
		if _, ok := pm["nonce"]; ok {
			if p.Pair.Nonce, err = linkcodec.Bin(pm, "nonce", linkpair.NonceLen); err != nil {
				return p, err
			}
		}
	}
	return p, nil
}

// VerifyKeys checks what every handshake checks: the static key received equals binding.noiseKey, the
// binding names the device and verifies under identityKey, and it is not past notAfter.
func (p Payload) VerifyKeys(peerStatic []byte, nowMs int64) error {
	if !bytes.Equal(peerStatic, p.Binding.NoiseKey) {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "static key is not the bound Noise key")
	}
	if err := p.Binding.Verify(p.IdentityKey, p.DeviceID); err != nil {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "binding: %v", err)
	}
	if p.Binding.Expired(nowMs) {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "binding expired")
	}
	return nil
}

// CheckListed checks the peer against the verified device list (own devices).
func (p Payload) CheckListed(list *devicelist.State) error {
	d, ok := list.Listed(linkcodec.EncodeID(p.DeviceID))
	if !ok {
		if p.ListVersion > list.Version {
			return linkcodec.Fail(CodeListBehind, "peer lists version %d, held %d", p.ListVersion, list.Version)
		}
		return linkcodec.Fail(linkcodec.CodeNotListed, "peer is not in the device list")
	}
	if !bytes.Equal(d.IdentityKey, p.IdentityKey) || !bytes.Equal(d.Binding.NoiseKey, p.Binding.NoiseKey) {
		if p.ListVersion > list.Version {
			return linkcodec.Fail(CodeListBehind, "peer keys are newer than the held list")
		}
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "peer keys differ from the device list")
	}
	return nil
}

// CheckExpected checks the peer against keys known beforehand: the QR or `peer_key` on the joining device, a share
// grant's recipient on the sharing device, or the current peer on a new handshake.
func (p Payload) CheckExpected(deviceID, identityKey []byte) error {
	if !bytes.Equal(p.DeviceID, deviceID) || !bytes.Equal(p.IdentityKey, identityKey) {
		return linkcodec.Fail(linkcodec.CodeVerifyFailed, "peer is not the expected device")
	}
	return nil
}
