package linksession_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linkpair"
	"github.com/tarrasmart/tarra-link/internal/linksession"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
)

const (
	pairingFile = "link-pairing.json"
	sessionFile = "link-session.json"
)

type message struct {
	Sender  string `json:"sender"`
	Payload string `json:"payload"`
	Message string `json:"message"`
}

type transcript struct {
	Prologue      string    `json:"prologue"`
	Initiator     string    `json:"initiator"`
	Responder     string    `json:"responder"`
	Ephemerals    []string  `json:"ephemerals"`
	Messages      []message `json:"messages"`
	HandshakeHash string    `json:"handshakeHash"`
}

type confirmed struct {
	transcript
	PSK        string `json:"psk"`
	NonceA     string `json:"nonceA"`
	NonceN     string `json:"nonceN"`
	Commit     string `json:"commit"`
	ConfirmN   string `json:"confirmN"`
	ConfirmA   string `json:"confirmA"`
	SafetyCode string `json:"safetyCode"`
}

type pairingVectors struct {
	Description string    `json:"description"`
	Secret      string    `json:"secret"`
	TypedCode   string    `json:"typedCode"`
	RoomHash    string    `json:"roomHash"`
	RoomName    string    `json:"roomName"`
	QRBytes     string    `json:"qrBytes"`
	QRText      string    `json:"qrText"`
	Pairing     confirmed `json:"pairing"`
	WrongSecret struct {
		Secret   string `json:"secret"`
		ConfirmN string `json:"confirmN"`
		Error    string `json:"error"`
	} `json:"wrongSecret"`
	Grinding struct {
		Reveal string `json:"reveal"`
		Error  string `json:"error"`
	} `json:"grinding"`
	Share shareVectors `json:"share"`
}

type shareVectors struct {
	ShareID string          `json:"shareId"`
	Room    string          `json:"room"`
	Secret  string          `json:"secret"`
	Invite  string          `json:"invite"`
	Proof   string          `json:"proof"`
	Grant   linkvectors.Doc `json:"grant"`
	Join    confirmed       `json:"join"`
}

type sessionVectors struct {
	Description string        `json:"description"`
	Room        string        `json:"room"`
	Handshake   transcript    `json:"handshake"`
	Transport   []message     `json:"transport"`
	Rehandshake transcript    `json:"rehandshake"`
	After       []message     `json:"after"`
	Replay      replayCase    `json:"replay"`
	Peers       []peerCase    `json:"peers"`
	Versions    []versionCase `json:"versions"`
}

type replayCase struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

type peerCase struct {
	Name       string `json:"name"`
	Payload    string `json:"payload"`
	PeerStatic string `json:"peerStatic"`
	NowMs      int64  `json:"nowMs"`
	Error      string `json:"error"`
}

type versionCase struct {
	Local []int64 `json:"local"`
	Peer  []int64 `json:"peer"`
	Major int64   `json:"major"`
	Minor int64   `json:"minor"`
	Error string  `json:"error,omitempty"`
}

var caps = []string{"deflate", "files", "forward", "exec", "attention"}

func payload(d *linkvectors.Device, kind string, listVersion int64, shareID string, pair *linksession.Pair) linksession.Payload {
	return linksession.Payload{
		Proto: linksession.Current, DeviceID: d.ID, IdentityKey: d.Identity.Public(), Binding: d.Binding,
		ListVersion: listVersion, ClientKind: kind, ClientVersion: "1.0.0", Caps: caps, ShareID: shareID, Pair: pair,
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// side is one end of a handshake in a generator.
type side struct {
	name string
	hs   *linksession.Handshake
	ch   *linksession.Channel
}

// xx runs the three messages with the payloads given and checks each payload's keys on the reading side.
func xx(t *testing.T, prologue []byte, init, resp *linkvectors.Device, ephInit, ephResp string, p2, p3 linksession.Payload) (*side, *side, transcript) {
	i := &side{name: "init", hs: must(linksession.NewHandshake(true, prologue, init.Noise, linkvectors.Fixed(ephInit, 32)))}
	r := &side{name: "resp", hs: must(linksession.NewHandshake(false, prologue, resp.Noise, linkvectors.Fixed(ephResp, 32)))}
	tr := transcript{Prologue: hx(prologue), Initiator: init.Label, Responder: resp.Label, Ephemerals: []string{ephInit, ephResp}}
	step := func(from, to *side, body []byte) []byte {
		msg := must(from.hs.Write(body))
		got := must(to.hs.Read(msg))
		if !bytes.Equal(got, body) {
			t.Fatalf("payload changed in transit")
		}
		tr.Messages = append(tr.Messages, message{Sender: from.name, Payload: hx(body), Message: hx(msg)})
		return got
	}
	step(i, r, nil)
	got2 := must(linksession.ParsePayload(step(r, i, p2.Bytes())))
	if err := got2.VerifyKeys(i.hs.PeerStatic(), linkvectors.NowMs); err != nil {
		t.Fatal(err)
	}
	got3 := must(linksession.ParsePayload(step(i, r, p3.Bytes())))
	if err := got3.VerifyKeys(r.hs.PeerStatic(), linkvectors.NowMs); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(i.hs.Hash(), r.hs.Hash()) {
		t.Fatal("handshake hashes differ")
	}
	tr.HandshakeHash = hx(i.hs.Hash())
	i.ch = linksession.NewChannel(i.hs, linkvectors.NowMs)
	r.ch = linksession.NewChannel(r.hs, linkvectors.NowMs)
	return i, r, tr
}

// send seals a frame on one side and opens it on the other.
func send(t *testing.T, from, to *side, frame []byte) message {
	msg := must(from.ch.Seal(frame))
	got := must(to.ch.Open(msg))
	if !bytes.Equal(got, frame) {
		t.Fatal("frame changed in transit")
	}
	return message{Sender: from.name, Payload: hx(frame), Message: hx(msg)}
}

// confirmedJoin runs a pairing or share join: XX with A responding and N initiating, the commit in message 2, nN in
// message 3, then N's proof and A's proof with the reveal.
func confirmedJoin(t *testing.T, prologue, psk []byte, a, n *linkvectors.Device, label, shareID string, aList, nList int64) confirmed {
	nonceA := linkvectors.Fixed(label+"/nonce-a", 16)
	nonceN := linkvectors.Fixed(label+"/nonce-n", 16)
	commit := linkpair.Commit(nonceA)
	ns, as, tr := xx(t, prologue, n, a, label+"/N/ephemeral", label+"/A/ephemeral",
		payload(a, "app", aList, shareID, &linksession.Pair{Commit: commit}),
		payload(n, "connector", nList, shareID, &linksession.Pair{Nonce: nonceN}))
	ns.name, as.name = "N", "A"
	for i := range tr.Messages {
		tr.Messages[i].Sender = map[string]string{"init": "N", "resp": "A"}[tr.Messages[i].Sender]
	}
	confN := &linksession.Confirmation{Side: linkpair.SideN, PSK: psk, Hash: ns.hs.Hash(), Commit: commit, NonceN: nonceN}
	confA := &linksession.Confirmation{Side: linkpair.SideA, PSK: psk, Hash: as.hs.Hash(), NonceA: nonceA, NonceN: nonceN}
	frameN := must(confN.Frame())
	tr.Messages = append(tr.Messages, send(t, ns, as, frameN))
	if err := confA.Accept(frameN); err != nil {
		t.Fatal(err)
	}
	frameA := must(confA.Frame())
	tr.Messages = append(tr.Messages, send(t, as, ns, frameA))
	if err := confN.Accept(frameA); err != nil {
		t.Fatal(err)
	}
	if confN.SafetyCode() != confA.SafetyCode() {
		t.Fatal("safety codes differ")
	}
	return confirmed{
		transcript: tr, PSK: hx(psk), NonceA: hx(nonceA), NonceN: hx(nonceN), Commit: hx(commit),
		ConfirmN:   hx(linkpair.Confirm(psk, linkpair.SideN, ns.hs.Hash())),
		ConfirmA:   hx(linkpair.Confirm(psk, linkpair.SideA, as.hs.Hash())),
		SafetyCode: confA.SafetyCode(),
	}
}

func generatePairing(t *testing.T) pairingVectors {
	alice, nina := linkvectors.NewDevice("alice"), linkvectors.NewDevice("nina")
	secret := linkvectors.Fixed("pairing/secret", linkpair.SecretLen)
	qr := linkpair.QR{
		DeviceID: alice.ID, IdentityKey: alice.Identity.Public(), NoiseKey: alice.Noise.Public(),
		BindingSig: alice.Binding.Sig, NotAfter: alice.Binding.NotAfter, Secret: secret,
	}
	v := pairingVectors{
		Description: "Pairing and a share join. Hex for bytes. " +
			"Messages: the three XX messages (payload = handshake payload), then N's and A's first transport messages " +
			"(payload = the mux frame with pair.confirm). Keys and nonces from link-keys.json labels; ephemerals are " +
			"the labels listed.",
		Secret: hx(secret), TypedCode: linkpair.TypedCode(secret), RoomHash: hx(linkpair.RoomHash(secret)),
		RoomName: linkpair.RoomName(secret), QRBytes: hx(qr.Bytes()), QRText: qr.String(),
	}
	psk := linkpair.PairPSK(secret)
	prologue := linksession.PairingPrologue(linkpair.RoomHash(secret), alice.ID, nina.ID)
	v.Pairing = confirmedJoin(t, prologue, psk, alice, nina, "pairing", "", 1, 0)

	wrong := linkvectors.Fixed("pairing/wrong-secret", linkpair.SecretLen)
	h := must(hex.DecodeString(v.Pairing.HandshakeHash))
	v.WrongSecret.Secret = hx(wrong)
	v.WrongSecret.ConfirmN = hx(linkpair.Confirm(linkpair.PairPSK(wrong), linkpair.SideN, h))
	v.WrongSecret.Error = linkcodec.CodeOf(linkpair.CheckConfirm(psk, linkpair.SideN, h, must(hex.DecodeString(v.WrongSecret.ConfirmN))))
	v.Grinding.Reveal = hx(linkvectors.Fixed("pairing/ground-nonce", 16))
	v.Grinding.Error = linkcodec.CodeOf(linkpair.CheckReveal(linkpair.Commit(linkvectors.Fixed("pairing/nonce-a", 16)),
		linkvectors.Fixed("pairing/ground-nonce", 16)))

	bob := linkvectors.NewDevice("bob")
	shareID := linkvectors.ID("share")
	shareSecret := linkvectors.Fixed("share/secret", linkpair.ShareSecretLen)
	room := "share:" + shareID
	grant := linkid.SignDoc(alice.Identity, linkid.ContextGrant, map[string]any{
		"v": int64(1), "shareId": shareID, "role": "developer",
		"scope":     map[string]any{"type": "project", "id": linkvectors.ID("project")},
		"recipient": map[string]any{"accountId": linkvectors.ID("account-b"), "deviceId": bob.IDText(), "identityKey": linkcodec.B64(bob.Identity.Public())},
		"expiresAt": int64(linkvectors.NowMs + 3600000), "createdAt": int64(linkvectors.NowMs),
	})
	v.Share = shareVectors{
		ShareID: shareID, Room: room, Secret: hx(shareSecret),
		Invite: linkpair.InviteLink(shareID, shareSecret, alice.Identity.Public()),
		Proof:  hx(linkpair.ShareProof(shareSecret, bob.ID)),
		Grant:  grant,
		Join: confirmedJoin(t, linksession.SessionPrologue(room, alice.ID, bob.ID), linkpair.SharePSK(shareSecret),
			alice, bob, "share", shareID, 1, 0),
	}
	v.Share.Join.PSK = hx(linkpair.SharePSK(shareSecret))
	return v
}

func control(t *testing.T, m map[string]any) []byte { return must(linksession.ControlFrame(m)) }

func frame(f linkmux.Frame) []byte { return must(f.Encode()) }

func generateSession(t *testing.T) sessionVectors {
	alice, bob := linkvectors.NewDevice("alice"), linkvectors.NewDevice("bob")
	room := "account:" + linkvectors.ID("account")
	prologue := linksession.SessionPrologue(room, bob.ID, alice.ID)
	pi, pr := payload(bob, "connector", 8, "", nil), payload(alice, "app", 8, "", nil)
	i, r, tr := xx(t, prologue, bob, alice, "session/init/ephemeral", "session/resp/ephemeral", pr, pi)
	v := sessionVectors{
		Description: "A session: XX, transport messages each carrying one mux frame, a new " +
			"handshake inside the channel (control op `handshake`, sealed with the old keys), then messages under the " +
			"new keys. `replay`: the transport message at `index` delivered a second time. `peers`: handshake payload " +
			"checks. Hex for bytes.",
		Room: room, Handshake: tr,
	}
	session := linkvectors.ID("session")
	output := append([]byte{1}, binary.BigEndian.AppendUint64(nil, 0)...)
	output = append(output, "hello\r\n"...)
	file := bytes.Repeat(linkvectors.Fixed("file", 32), linkmux.MaxFileChunk/32)
	steps := []struct {
		from, to *side
		frame    []byte
	}{
		{i, r, control(t, map[string]any{"id": int64(1), "op": "hello", "name": "Laptop", "kind": "computer", "version": "1.0.0"})},
		{r, i, control(t, map[string]any{"re": int64(1), "ok": true})},
		{i, r, frame(linkmux.Frame{Type: linkmux.TypeOpen, Stream: 1, Payload: linkcodec.JCS(map[string]any{
			"kind": "terminal", "session": session, "mode": "input", "cols": int64(96), "rows": int64(32)})})},
		{r, i, frame(linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: output})},
		{i, r, frame(linkmux.Credit(1, 4096))},
		{i, r, frame(linkmux.Ping(uint64(linkvectors.NowMs)))},
		{r, i, frame(linkmux.Pong(linkmux.Ping(uint64(linkvectors.NowMs))))},
		{i, r, frame(linkmux.Frame{Type: linkmux.TypeOpen, Stream: 3, Payload: linkcodec.JCS(map[string]any{
			"kind": "file", "transferId": linkvectors.ID("transfer"), "name": "app.zip", "size": int64(len(file)), "sha256": "", "offset": int64(0)})})},
		{i, r, frame(linkmux.Frame{Type: linkmux.TypeData, Flags: linkmux.FlagFin, Stream: 3, Payload: file})},
	}
	for _, s := range steps {
		v.Transport = append(v.Transport, send(t, s.from, s.to, s.frame))
	}

	// The new handshake: same prologue and payloads, fresh ephemerals, carried inside the channel.
	ni := must(linksession.NewHandshake(true, prologue, bob.Noise, linkvectors.Fixed("rehandshake/init/ephemeral", 32)))
	nr := must(linksession.NewHandshake(false, prologue, alice.Noise, linkvectors.Fixed("rehandshake/resp/ephemeral", 32)))
	rh := transcript{Prologue: tr.Prologue, Initiator: "bob", Responder: "alice",
		Ephemerals: []string{"rehandshake/init/ephemeral", "rehandshake/resp/ephemeral"}}
	m1 := must(ni.Write(nil))
	rh.Messages = append(rh.Messages, send(t, i, r, must(linksession.HandshakeFrame(m1))))
	must(nr.Read(m1))
	m2 := must(nr.Write(pr.Bytes()))
	rh.Messages = append(rh.Messages, send(t, r, i, must(linksession.HandshakeFrame(m2))))
	r.ch.PauseSend()
	if _, err := r.ch.Seal([]byte{0}); linkcodec.CodeOf(err) != linkcodec.CodeBusy {
		t.Fatal("responder sent between messages 2 and 3")
	}
	got2 := must(linksession.ParsePayload(must(ni.Read(m2))))
	if err := got2.CheckExpected(alice.ID, alice.Identity.Public()); err != nil {
		t.Fatal(err)
	}
	m3 := must(ni.Write(pi.Bytes()))
	msg3 := must(i.ch.Seal(must(linksession.HandshakeFrame(m3))))
	if err := i.ch.Install(ni, linkvectors.NowMs); err != nil {
		t.Fatal(err)
	}
	f3 := must(r.ch.Open(msg3))
	rh.Messages = append(rh.Messages, message{Sender: "init", Payload: hx(f3), Message: hx(msg3)})
	must(nr.Read(must(linksession.ReadHandshake(f3))))
	if err := r.ch.Install(nr, linkvectors.NowMs); err != nil {
		t.Fatal(err)
	}
	rh.HandshakeHash = hx(ni.Hash())
	v.Rehandshake = rh
	v.After = []message{
		send(t, i, r, control(t, map[string]any{"id": int64(2), "op": "session.list"})),
		send(t, r, i, control(t, map[string]any{"re": int64(2), "ok": true, "sessions": []any{}})),
	}
	v.Replay = replayCase{Index: 3, Error: linksession.CodeDecryptFailed}

	mallory := linkvectors.NewDevice("mallory")
	foreign := payload(alice, "app", 8, "", nil)
	foreign.Binding = linkvectors.NewDeviceKeys("alice", "mallory/identity", "alice/noise").Binding
	v.Peers = []peerCase{
		{Name: "valid", Payload: hx(pr.Bytes()), PeerStatic: hx(alice.Noise.Public()), NowMs: linkvectors.NowMs},
		{Name: "static-not-bound", Payload: hx(pr.Bytes()), PeerStatic: hx(mallory.Noise.Public()), NowMs: linkvectors.NowMs, Error: linkcodec.CodeVerifyFailed},
		{Name: "binding-expired", Payload: hx(pr.Bytes()), PeerStatic: hx(alice.Noise.Public()), NowMs: linkvectors.NotAfterMs + 1, Error: linkcodec.CodeVerifyFailed},
		{Name: "binding-of-another-identity", Payload: hx(foreign.Bytes()), PeerStatic: hx(alice.Noise.Public()), NowMs: linkvectors.NowMs, Error: linkcodec.CodeVerifyFailed},
	}
	v.Versions = []versionCase{
		{Local: []int64{1, 0, 1}, Peer: []int64{1, 0, 1}, Major: 1, Minor: 0},
		{Local: []int64{1, 2, 1}, Peer: []int64{1, 1, 1}, Major: 1, Minor: 1},
		{Local: []int64{2, 0, 1}, Peer: []int64{1, 3, 1}, Major: 1, Minor: 3},
		{Local: []int64{3, 0, 2}, Peer: []int64{1, 4, 1}, Error: linkcodec.CodeVersionUnsupported},
	}
	return v
}

func TestPairingVectors(t *testing.T) {
	linkvectors.Check(t, pairingFile, generatePairing(t))
	var v pairingVectors
	linkvectors.Load(t, pairingFile, &v)

	qr, err := linkpair.ParseQR(v.QRText)
	if err != nil || hx(qr.Bytes()) != v.QRBytes || len(qr.Bytes()) != linkpair.QRLen {
		t.Fatalf("QR: %v", err)
	}
	if got := must(linkpair.ParseTypedCode(v.TypedCode)); hx(got) != v.Secret {
		t.Error("typed code")
	}
	if len(must(hex.DecodeString(v.Pairing.Prologue))) != 73 {
		t.Error("pairing prologue is 73 bytes")
	}
	h := must(hex.DecodeString(v.Pairing.HandshakeHash))
	psk := must(hex.DecodeString(v.Pairing.PSK))
	if got := linkcodec.CodeOf(linkpair.CheckConfirm(psk, linkpair.SideN, h, must(hex.DecodeString(v.WrongSecret.ConfirmN)))); got != v.WrongSecret.Error || got != linkpair.CodeConfirmMismatch {
		t.Errorf("wrong secret: %s", got)
	}
	if got := linkcodec.CodeOf(linkpair.CheckReveal(must(hex.DecodeString(v.Pairing.Commit)), must(hex.DecodeString(v.Grinding.Reveal)))); got != v.Grinding.Error || got != linkpair.CodePairAbort {
		t.Errorf("grinding: %s", got)
	}
	inv, err := linkpair.ParseInvite(v.Share.Invite)
	if err != nil || inv.ShareID != v.Share.ShareID || hx(inv.Secret) != v.Share.Secret {
		t.Errorf("invite: %v", err)
	}
	alice := linkvectors.NewDevice("alice")
	if err := linkid.VerifyDoc(alice.Identity.Public(), linkid.ContextGrant, v.Share.Grant); err != nil {
		t.Errorf("grant: %v", err)
	}
}

func TestPairingFailures(t *testing.T) {
	alice, nina, mallory := linkvectors.NewDevice("alice"), linkvectors.NewDevice("nina"), linkvectors.NewDevice("mallory")
	secret := linkvectors.Fixed("pairing/secret", linkpair.SecretLen)
	prologue := linksession.PairingPrologue(linkpair.RoomHash(secret), alice.ID, nina.ID)
	n := must(linksession.NewHandshake(true, prologue, nina.Noise, nil))
	a := must(linksession.NewHandshake(false, prologue, mallory.Noise, nil))
	must(a.Read(must(n.Write(nil))))
	p2 := payload(alice, "app", 1, "", &linksession.Pair{Commit: linkpair.Commit(make([]byte, 16))})
	got := must(linksession.ParsePayload(must(n.Read(must(a.Write(p2.Bytes()))))))
	if err := got.VerifyKeys(n.PeerStatic(), linkvectors.NowMs); linkcodec.CodeOf(err) != linkcodec.CodeVerifyFailed {
		t.Errorf("a static key that is not the QR's bound key passed: %v", err)
	}

	// A wrong secret on N: A's check of N's proof fails, and so does N's check of A's.
	confA := &linksession.Confirmation{Side: linkpair.SideA, PSK: linkpair.PairPSK(secret), Hash: []byte("h"), NonceA: make([]byte, 16)}
	confN := &linksession.Confirmation{Side: linkpair.SideN, PSK: linkpair.PairPSK(make([]byte, 10)), Hash: []byte("h"), Commit: linkpair.Commit(make([]byte, 16))}
	if err := confA.Accept(must(confN.Frame())); linkcodec.CodeOf(err) != linkpair.CodeConfirmMismatch {
		t.Errorf("A accepted a wrong proof: %v", err)
	}
	if err := confN.Accept(must(confA.Frame())); linkcodec.CodeOf(err) != linkpair.CodeConfirmMismatch {
		t.Errorf("N accepted a wrong proof: %v", err)
	}
}

func TestSessionVectors(t *testing.T) {
	linkvectors.Check(t, sessionFile, generateSession(t))
	var v sessionVectors
	linkvectors.Load(t, sessionFile, &v)

	// Replay: rebuild the receiving side from the stored handshake and deliver one message twice.
	alice, bob := linkvectors.NewDevice("alice"), linkvectors.NewDevice("bob")
	prologue := must(hex.DecodeString(v.Handshake.Prologue))
	i := must(linksession.NewHandshake(true, prologue, bob.Noise, linkvectors.Fixed(v.Handshake.Ephemerals[0], 32)))
	r := must(linksession.NewHandshake(false, prologue, alice.Noise, linkvectors.Fixed(v.Handshake.Ephemerals[1], 32)))
	must(r.Read(must(i.Write(nil))))
	must(i.Read(must(r.Write(must(hex.DecodeString(v.Handshake.Messages[1].Payload))))))
	must(r.Read(must(i.Write(must(hex.DecodeString(v.Handshake.Messages[2].Payload))))))
	ri := map[string]*linksession.Channel{"init": linksession.NewChannel(r, linkvectors.NowMs), "resp": linksession.NewChannel(i, linkvectors.NowMs)}
	for k, m := range v.Transport {
		msg := must(hex.DecodeString(m.Message))
		rx := ri[m.Sender]
		if got, err := rx.Open(msg); err != nil || hx(got) != m.Payload {
			t.Fatalf("transport %d: %v", k, err)
		}
		if k == v.Replay.Index {
			if _, err := rx.Open(msg); linkcodec.CodeOf(err) != v.Replay.Error {
				t.Fatalf("replayed message: %v", err)
			}
			break
		}
	}

	for _, c := range v.Peers {
		p := must(linksession.ParsePayload(must(hex.DecodeString(c.Payload))))
		if got := linkcodec.CodeOf(p.VerifyKeys(must(hex.DecodeString(c.PeerStatic)), c.NowMs)); got != c.Error && !(got == "internal" && c.Error == "") {
			t.Errorf("%s: got %q, want %q", c.Name, got, c.Error)
		}
	}
	for _, c := range v.Versions {
		major, minor, err := linksession.Negotiate(linksession.Proto{Major: c.Local[0], Minor: c.Local[1], MinMajor: c.Local[2]},
			linksession.Proto{Major: c.Peer[0], Minor: c.Peer[1], MinMajor: c.Peer[2]})
		if c.Error != "" {
			if linkcodec.CodeOf(err) != c.Error {
				t.Errorf("%v %v: %v", c.Local, c.Peer, err)
			}
		} else if err != nil || major != c.Major || minor != c.Minor {
			t.Errorf("%v %v: %d.%d %v", c.Local, c.Peer, major, minor, err)
		}
	}
}

func TestRekeyTriggers(t *testing.T) {
	alice, bob := linkvectors.NewDevice("alice"), linkvectors.NewDevice("bob")
	prologue := linksession.SessionPrologue("account:x", bob.ID, alice.ID)
	i := must(linksession.NewHandshake(true, prologue, bob.Noise, nil))
	r := must(linksession.NewHandshake(false, prologue, alice.Noise, nil))
	must(r.Read(must(i.Write(nil))))
	must(i.Read(must(r.Write(nil))))
	must(r.Read(must(i.Write(nil))))
	ci, cr := linksession.NewChannel(i, 0), linksession.NewChannel(r, 0)
	if ci.RekeyDue(linksession.RekeyAfterMs-1) || cr.RekeyDue(linksession.RekeyAfterMs) {
		t.Error("due too early, or due on the side that did not open the channel")
	}
	if !ci.RekeyDue(linksession.RekeyAfterMs) {
		t.Error("not due after one hour")
	}
	if cr.Overdue(linksession.RekeyAfterMs) || !cr.Overdue(linksession.OverdueAfterMs) {
		t.Error("overdue limit")
	}
	big := make([]byte, linksession.MaxPlaintext)
	for sent := 0; sent < linksession.RekeyBytes; sent += len(big) + linksession.TagLen {
		must(cr.Open(must(ci.Seal(big))))
	}
	if !ci.RekeyDue(0) {
		t.Error("not due after 1 GiB")
	}
	if _, err := ci.Seal(make([]byte, linksession.MaxPlaintext+1)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Error("frame over the limit sealed")
	}
}
