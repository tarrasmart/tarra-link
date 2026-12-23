// Package devicelist verifies the signed device-list chain of an account: every device
// checks each entry before it trusts a key, so the server that stores the chain cannot forge it.
package devicelist

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
)

// Failure codes of chain verification (shared with the Kotlin side through the negative vectors).
const (
	CodeBadPrev         = "bad_prev"
	CodeBadVersion      = "bad_version"
	CodeFork            = "fork"
	CodeRollback        = "rollback"
	CodeSignerNotListed = "signer_not_listed"
	CodeDeviceLimit     = "device_limit"
	CodeAccountMismatch = "account_mismatch"
	CodeDuplicateDevice = "duplicate_device"
	CodeUnknownDevice   = "unknown_device"
)

// MaxDevices is the most listed devices an account may hold.
const MaxDevices = 10

// RecoverySigner is the "signer" of a recover entry, which the recovery key signs.
const RecoverySigner = "recovery"

// RecoverySig is the entry field that holds the recovery key's own signature.
const RecoverySig = "recoverySig"

// CheckpointHashes is how many entry hashes before a checkpoint it carries (checkpoint).
const CheckpointHashes = 50

var kinds = []string{"phone", "tablet", "computer"}
var reasons = []string{"removed", "left", "lost"}

// Device is one listed device.
type Device struct {
	ID          string
	Kind        string
	NameSealed  string
	IdentityKey []byte
	Binding     linkid.Binding
}

// Doc is the device as its JSON object.
func (d Device) Doc() map[string]any {
	return map[string]any{
		"deviceId":    d.ID,
		"kind":        d.Kind,
		"nameSealed":  d.NameSealed,
		"identityKey": linkcodec.B64(d.IdentityKey),
		"binding":     d.Binding.Doc(),
	}
}

// State is what a device holds after verifying a chain.
type State struct {
	AccountID      string
	Version        int64
	Head           []byte
	Devices        map[string]Device
	Removed        map[string]bool
	RecoveryKey    []byte
	RecoveryCodeID []byte
	// Hashes of the entries this device has verified, by version.
	Hashes map[int64][]byte
}

func (s *State) clone() *State {
	c := *s
	c.Head = bytes.Clone(s.Head)
	c.Devices = make(map[string]Device, len(s.Devices))
	for k, v := range s.Devices {
		c.Devices[k] = v
	}
	c.Removed = make(map[string]bool, len(s.Removed))
	for k, v := range s.Removed {
		c.Removed[k] = v
	}
	c.Hashes = make(map[int64][]byte, len(s.Hashes))
	for k, v := range s.Hashes {
		c.Hashes[k] = v
	}
	return &c
}

// Listed returns the listed device with that ID.
func (s *State) Listed(id string) (Device, bool) {
	d, ok := s.Devices[id]
	return d, ok
}

// Hash is SHA-256 of an entry's JCS bytes, sig included (`prev`).
func Hash(entry map[string]any) []byte {
	sum := sha256.Sum256(linkcodec.JCS(entry))
	return sum[:]
}

// Sign signs an entry with a device's identity key (or the recovery key for recover).
func Sign(id *linkid.Identity, entry map[string]any) map[string]any {
	return linkid.SignDoc(id, linkid.ContextDeviceList, linkcodec.Without(entry, "oldSig"))
}

// SignRecovery adds recoverySig: the recovery key the entry publishes signs it, over the entry without "sig" and
// "recoverySig". Call before Sign.
func SignRecovery(recovery *linkid.Identity, entry map[string]any) map[string]any {
	base := linkcodec.Without(entry, "sig", RecoverySig)
	base[RecoverySig] = linkcodec.B64(recovery.Sign(linkid.SignedMessage(linkid.ContextRecoveryKey, base, RecoverySig)))
	return base
}

// SignRotate signs a rotate entry with the new key in "sig" and the old key in "oldSig", both over the entry
// without either signature.
func SignRotate(newID, oldID *linkid.Identity, entry map[string]any) map[string]any {
	base := linkcodec.Without(entry, "sig", "oldSig")
	msg := linkid.SignedMessage(linkid.ContextDeviceList, base)
	base["sig"] = linkcodec.B64(newID.Sign(msg))
	base["oldSig"] = linkcodec.B64(oldID.Sign(msg))
	return base
}

// Extend verifies entries against what the device holds and returns the new state. held is nil on a device that
// holds no chain yet (it then trusts the first entry: genesis, or a checkpoint received inside the Noise channel at
// pairing). head is the version the server says is newest; it must not be below the held version (rollback) and the
// entries must reach it.
func Extend(held *State, entries []map[string]any, head int64) (*State, error) {
	var s *State
	var heldVersion int64
	if held != nil {
		heldVersion = held.Version
		if head < held.Version {
			return nil, linkcodec.Fail(CodeRollback, "head %d below held version %d", head, held.Version)
		}
		s = held.clone()
	}
	for _, e := range entries {
		version, err := linkcodec.Int(e, "version")
		if err != nil {
			return nil, err
		}
		if s != nil && version <= s.Version {
			if known, ok := s.Hashes[version]; ok && !bytes.Equal(known, Hash(e)) {
				return nil, linkcodec.Fail(CodeFork, "entry %d differs from the held one", version)
			}
			if _, ok := s.Hashes[version]; ok {
				continue
			}
			return nil, linkcodec.Fail(CodeBadVersion, "entry %d is older than the held chain", version)
		}
		if s, err = apply(s, heldVersion, e); err != nil {
			return nil, err
		}
	}
	if s == nil {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "empty chain")
	}
	if s.Version != head {
		return nil, linkcodec.Fail(CodeBadVersion, "chain ends at %d, head is %d", s.Version, head)
	}
	return s, nil
}

func parseDevice(d map[string]any) (Device, error) {
	var dev Device
	id, err := linkcodec.ID(d, "deviceId")
	if err != nil {
		return dev, err
	}
	dev.ID = linkcodec.EncodeID(id)
	if dev.Kind, err = linkcodec.Str(d, "kind"); err != nil {
		return dev, err
	}
	if !slices.Contains(kinds, dev.Kind) {
		return dev, linkcodec.Fail(linkcodec.CodeMalformed, "device kind %q", dev.Kind)
	}
	if dev.NameSealed, err = linkcodec.Str(d, "nameSealed"); err != nil {
		return dev, err
	}
	if sealed, err := linkcodec.FromB64(dev.NameSealed); err != nil || len(sealed) == 0 {
		return dev, linkcodec.Fail(linkcodec.CodeMalformed, "nameSealed")
	}
	if dev.IdentityKey, err = linkcodec.Bin(d, "identityKey", linkid.KeyLen); err != nil {
		return dev, err
	}
	bd, err := linkcodec.Obj(d, "binding")
	if err != nil {
		return dev, err
	}
	if dev.Binding, err = linkid.ParseBinding(bd); err != nil {
		return dev, err
	}
	if err := dev.Binding.Verify(dev.IdentityKey, id); err != nil {
		return dev, err
	}
	return dev, nil
}

func (s *State) count() int { return len(s.Devices) }

func (s *State) addDevice(d Device) error {
	if _, ok := s.Devices[d.ID]; ok || s.Removed[d.ID] {
		return linkcodec.Fail(CodeDuplicateDevice, "device %s was already in the list", d.ID)
	}
	if s.count()+1 > MaxDevices {
		return linkcodec.Fail(CodeDeviceLimit, "more than %d devices", MaxDevices)
	}
	s.Devices[d.ID] = d
	return nil
}

func (s *State) listedID(e map[string]any, k string) (string, error) {
	id, err := linkcodec.ID(e, k)
	if err != nil {
		return "", err
	}
	text := linkcodec.EncodeID(id)
	if _, ok := s.Devices[text]; !ok {
		return "", linkcodec.Fail(CodeUnknownDevice, "device %s is not listed", text)
	}
	return text, nil
}

// signerKey resolves the "signer" of an entry to the key that must have signed it.
func (s *State) signerKey(e map[string]any, op string) (string, []byte, error) {
	signer, err := linkcodec.Str(e, "signer")
	if err != nil {
		return "", nil, err
	}
	if op == "recover" {
		if signer != RecoverySigner || s.RecoveryKey == nil {
			return "", nil, linkcodec.Fail(CodeSignerNotListed, "recover needs the recovery key")
		}
		return signer, s.RecoveryKey, nil
	}
	if _, err := linkcodec.DecodeID(signer); err != nil {
		return "", nil, err
	}
	d, ok := s.Devices[signer]
	if !ok {
		return "", nil, linkcodec.Fail(CodeSignerNotListed, "signer %s is not listed", signer)
	}
	return signer, d.IdentityKey, nil
}

func apply(s *State, heldVersion int64, e map[string]any) (*State, error) {
	v, err := linkcodec.Int(e, "v")
	if err != nil {
		return nil, err
	}
	if v != 1 {
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "entry format %d", v)
	}
	op, err := linkcodec.Str(e, "op")
	if err != nil {
		return nil, err
	}
	version, _ := linkcodec.Int(e, "version")
	account, err := linkcodec.ID(e, "accountId")
	if err != nil {
		return nil, err
	}
	if _, err := linkcodec.Int(e, "createdAt"); err != nil {
		return nil, err
	}
	accountID := linkcodec.EncodeID(account)

	if s == nil {
		return start(op, version, accountID, e)
	}
	if accountID != s.AccountID {
		return nil, linkcodec.Fail(CodeAccountMismatch, "entry of another account")
	}
	if version != s.Version+1 {
		return nil, linkcodec.Fail(CodeBadVersion, "entry %d after %d", version, s.Version)
	}
	prev, err := linkcodec.Bin(e, "prev", sha256.Size)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(prev, s.Head) {
		if heldVersion > 0 && s.Version == heldVersion {
			return nil, linkcodec.Fail(CodeFork, "entry %d does not extend the held chain", version)
		}
		return nil, linkcodec.Fail(CodeBadPrev, "entry %d: prev is not the hash of entry %d", version, s.Version)
	}

	if op == "block" {
		if _, ok := e["sig"]; ok {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "a block entry carries no signature")
		}
		id, err := linkcodec.ID(e, "deviceId")
		if err != nil {
			return nil, err
		}
		text := linkcodec.EncodeID(id)
		if _, ok := s.Devices[text]; ok {
			delete(s.Devices, text)
			s.Removed[text] = true
		}
		return s.advance(version, e), nil
	}

	signer, key, err := s.signerKey(e, op)
	if err != nil {
		return nil, err
	}
	switch op {
	case "rotate":
		// Checked below with both keys.
	default:
		if err := linkid.VerifyDoc(key, linkid.ContextDeviceList, e); err != nil {
			return nil, err
		}
	}

	switch op {
	case "add":
		dd, err := linkcodec.Obj(e, "device")
		if err != nil {
			return nil, err
		}
		d, err := parseDevice(dd)
		if err != nil {
			return nil, err
		}
		if err := s.addDevice(d); err != nil {
			return nil, err
		}
	case "rename":
		id, err := s.listedID(e, "deviceId")
		if err != nil {
			return nil, err
		}
		sealed, err := linkcodec.Str(e, "nameSealed")
		if err != nil {
			return nil, err
		}
		if b, err := linkcodec.FromB64(sealed); err != nil || len(b) == 0 {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "nameSealed")
		}
		d := s.Devices[id]
		d.NameSealed = sealed
		s.Devices[id] = d
	case "remove":
		id, err := s.listedID(e, "deviceId")
		if err != nil {
			return nil, err
		}
		reason, err := linkcodec.Str(e, "reason")
		if err != nil {
			return nil, err
		}
		if !slices.Contains(reasons, reason) {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "reason %q", reason)
		}
		delete(s.Devices, id)
		s.Removed[id] = true
	case "rotate":
		id, err := s.listedID(e, "deviceId")
		if err != nil {
			return nil, err
		}
		if id != signer {
			return nil, linkcodec.Fail(CodeSignerNotListed, "a device rotates only its own key")
		}
		newKey, err := linkcodec.Bin(e, "identityKey", linkid.KeyLen)
		if err != nil {
			return nil, err
		}
		if err := linkid.VerifyDoc(newKey, linkid.ContextDeviceList, e, "oldSig"); err != nil {
			return nil, err
		}
		oldSig, err := linkcodec.Bin(e, "oldSig", linkid.SigLen)
		if err != nil {
			return nil, err
		}
		msg := linkid.SignedMessage(linkid.ContextDeviceList, e, "oldSig")
		if !linkid.Verify(key, msg, oldSig) {
			return nil, linkcodec.Fail(linkcodec.CodeBadSignature, "old key signature does not verify")
		}
		b, err := bindingOf(e, newKey, id)
		if err != nil {
			return nil, err
		}
		d := s.Devices[id]
		d.IdentityKey, d.Binding = newKey, b
		s.Devices[id] = d
	case "rebind":
		id, err := s.listedID(e, "deviceId")
		if err != nil {
			return nil, err
		}
		if id != signer {
			return nil, linkcodec.Fail(CodeSignerNotListed, "a device rebinds only its own key")
		}
		b, err := bindingOf(e, key, id)
		if err != nil {
			return nil, err
		}
		d := s.Devices[id]
		d.Binding = b
		s.Devices[id] = d
	case "recovery":
		if err := s.setRecovery(e, e); err != nil {
			return nil, err
		}
	case "recover":
		removeList, err := linkcodec.Arr(e, "remove")
		if err != nil {
			return nil, err
		}
		for _, r := range removeList {
			text, ok := r.(string)
			if !ok {
				return nil, linkcodec.Fail(linkcodec.CodeMalformed, "remove list")
			}
			if _, ok := s.Devices[text]; !ok {
				return nil, linkcodec.Fail(CodeUnknownDevice, "device %s is not listed", text)
			}
			delete(s.Devices, text)
			s.Removed[text] = true
		}
		dd, err := linkcodec.Obj(e, "device")
		if err != nil {
			return nil, err
		}
		d, err := parseDevice(dd)
		if err != nil {
			return nil, err
		}
		if err := s.addDevice(d); err != nil {
			return nil, err
		}
		if err := s.setRecovery(e, e); err != nil {
			return nil, err
		}
	case "checkpoint":
		if err := s.checkCheckpoint(e); err != nil {
			return nil, err
		}
	default:
		return nil, linkcodec.Fail(linkcodec.CodeMalformed, "op %q", op)
	}
	return s.advance(version, e), nil
}

func bindingOf(e map[string]any, identityKey []byte, id string) (linkid.Binding, error) {
	bd, err := linkcodec.Obj(e, "binding")
	if err != nil {
		return linkid.Binding{}, err
	}
	b, err := linkid.ParseBinding(bd)
	if err != nil {
		return b, err
	}
	raw, _ := linkcodec.DecodeID(id)
	return b, b.Verify(identityKey, raw)
}

// setRecovery takes the recovery key in holder (the entry, or genesis's "recovery"). When entry carries a
// recoverySig, the key it publishes must have signed the entry (the same check the phones make); the server checks
// its length only.
func (s *State) setRecovery(holder, entry map[string]any) error {
	key, err := linkcodec.Bin(holder, "recoveryKey", linkid.KeyLen)
	if err != nil {
		return err
	}
	codeID, err := linkcodec.Bin(holder, "codeId", 8)
	if err != nil {
		return err
	}
	if _, signed := entry[RecoverySig]; signed {
		sig, err := linkcodec.Bin(entry, RecoverySig, linkid.SigLen)
		if err != nil {
			return err
		}
		if !linkid.Verify(key, linkid.SignedMessage(linkid.ContextRecoveryKey, entry, RecoverySig), sig) {
			return linkcodec.Fail(linkcodec.CodeBadSignature, "the recovery key's own signature does not verify")
		}
	}
	s.RecoveryKey, s.RecoveryCodeID = key, codeID
	return nil
}

func (s *State) advance(version int64, e map[string]any) *State {
	s.Version = version
	s.Head = Hash(e)
	s.Hashes[version] = s.Head
	return s
}

// start trusts the first entry a device sees: genesis (signed by its own device) or a checkpoint.
func start(op string, version int64, accountID string, e map[string]any) (*State, error) {
	s := &State{
		AccountID: accountID,
		Devices:   map[string]Device{},
		Removed:   map[string]bool{},
		Hashes:    map[int64][]byte{},
	}
	switch op {
	case "genesis":
		if version != 1 {
			return nil, linkcodec.Fail(CodeBadVersion, "genesis at version %d", version)
		}
		if _, ok := e["prev"]; ok {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "genesis has no prev")
		}
		dd, err := linkcodec.Obj(e, "device")
		if err != nil {
			return nil, err
		}
		d, err := parseDevice(dd)
		if err != nil {
			return nil, err
		}
		signer, err := linkcodec.Str(e, "signer")
		if err != nil {
			return nil, err
		}
		if signer != d.ID {
			return nil, linkcodec.Fail(CodeSignerNotListed, "genesis is signed by its own device")
		}
		if err := linkid.VerifyDoc(d.IdentityKey, linkid.ContextDeviceList, e); err != nil {
			return nil, err
		}
		s.Devices[d.ID] = d
		if rd, ok := e["recovery"]; ok {
			r, ok := rd.(map[string]any)
			if !ok {
				return nil, linkcodec.Fail(linkcodec.CodeMalformed, "recovery")
			}
			if err := s.setRecovery(r, e); err != nil {
				return nil, err
			}
		}
	case "checkpoint":
		devs, err := checkpointDevices(e)
		if err != nil {
			return nil, err
		}
		for _, d := range devs {
			s.Devices[d.ID] = d
		}
		_, key, err := s.signerKey(e, op)
		if err != nil {
			return nil, err
		}
		if err := linkid.VerifyDoc(key, linkid.ContextDeviceList, e); err != nil {
			return nil, err
		}
		if err := checkpointRecovery(s, e, true); err != nil {
			return nil, err
		}
		if _, err := linkcodec.Bin(e, "prev", sha256.Size); err != nil {
			return nil, err
		}
	default:
		return nil, linkcodec.Fail(CodeBadVersion, "a chain starts with genesis or a checkpoint")
	}
	return s.advance(version, e), nil
}

func checkpointDevices(e map[string]any) ([]Device, error) {
	list, err := linkcodec.Arr(e, "devices")
	if err != nil {
		return nil, err
	}
	if len(list) == 0 || len(list) > MaxDevices {
		return nil, linkcodec.Fail(CodeDeviceLimit, "checkpoint lists %d devices", len(list))
	}
	out := make([]Device, 0, len(list))
	for i, item := range list {
		dd, ok := item.(map[string]any)
		if !ok {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "checkpoint device")
		}
		d, err := parseDevice(dd)
		if err != nil {
			return nil, err
		}
		if i > 0 && d.ID <= out[i-1].ID {
			return nil, linkcodec.Fail(linkcodec.CodeMalformed, "checkpoint devices are sorted by ID, once each")
		}
		out = append(out, d)
	}
	return out, nil
}

func checkpointRecovery(s *State, e map[string]any, set bool) error {
	rd, ok := e["recovery"]
	if !ok {
		if s.RecoveryKey != nil {
			return linkcodec.Fail(CodeFork, "checkpoint drops the recovery key")
		}
		return nil
	}
	r, ok := rd.(map[string]any)
	if !ok {
		return linkcodec.Fail(linkcodec.CodeMalformed, "recovery")
	}
	key, err := linkcodec.Bin(r, "recoveryKey", linkid.KeyLen)
	if err != nil {
		return err
	}
	codeID, err := linkcodec.Bin(r, "codeId", 8)
	if err != nil {
		return err
	}
	if set {
		s.RecoveryKey, s.RecoveryCodeID = key, codeID
		return nil
	}
	if !bytes.Equal(key, s.RecoveryKey) || !bytes.Equal(codeID, s.RecoveryCodeID) {
		return linkcodec.Fail(CodeFork, "checkpoint recovery key differs from the chain")
	}
	return nil
}

// checkCheckpoint checks a checkpoint against the chain the device holds: the same devices, the same recovery key
// and the hashes of the entries before it.
func (s *State) checkCheckpoint(e map[string]any) error {
	devs, err := checkpointDevices(e)
	if err != nil {
		return err
	}
	if len(devs) != len(s.Devices) {
		return linkcodec.Fail(CodeFork, "checkpoint device set differs from the chain")
	}
	for _, d := range devs {
		held, ok := s.Devices[d.ID]
		if !ok || !bytes.Equal(linkcodec.JCS(held.Doc()), linkcodec.JCS(d.Doc())) {
			return linkcodec.Fail(CodeFork, "checkpoint device set differs from the chain")
		}
	}
	if err := checkpointRecovery(s, e, false); err != nil {
		return err
	}
	hashes, err := linkcodec.Arr(e, "entries")
	if err != nil {
		return err
	}
	first := max(1, s.Version+1-CheckpointHashes)
	if int64(len(hashes)) != s.Version+1-first {
		return linkcodec.Fail(linkcodec.CodeMalformed, "checkpoint carries %d hashes", len(hashes))
	}
	for i, h := range hashes {
		text, ok := h.(string)
		if !ok {
			return linkcodec.Fail(linkcodec.CodeMalformed, "checkpoint hash")
		}
		b, err := linkcodec.FromB64Len(text, sha256.Size)
		if err != nil {
			return err
		}
		if known, ok := s.Hashes[first+int64(i)]; ok && !bytes.Equal(known, b) {
			return linkcodec.Fail(CodeFork, "checkpoint hash of entry %d differs", first+int64(i))
		}
	}
	return nil
}
