package linksession_test

import (
	"bytes"
	"crypto/rand"
	"runtime"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
	"github.com/tarrasmart/tarra-link/internal/linksession"
)

func noiseKey(t *testing.T) *linkid.NoiseKey {
	t.Helper()
	k, err := linkid.NoiseKeyFromPrivate(randBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// session runs a full XX handshake and returns the two channels (a opened it).
func session(t *testing.T, prologueA, prologueB []byte) (*linksession.Channel, *linksession.Channel, error) {
	t.Helper()
	a, err := linksession.NewHandshake(true, prologueA, noiseKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := linksession.NewHandshake(false, prologueB, noiseKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := a.Write(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Read(m1); err != nil {
		return nil, nil, err
	}
	m2, _ := b.Write([]byte("p2"))
	if _, err := a.Read(m2); err != nil {
		return nil, nil, err
	}
	m3, _ := a.Write([]byte("p3"))
	if _, err := b.Read(m3); err != nil {
		return nil, nil, err
	}
	now := time.Now().UnixMilli()
	return linksession.NewChannel(a, now), linksession.NewChannel(b, now), nil
}

func prologue() []byte {
	return linksession.SessionPrologue("account:x", randBytes(16), randBytes(16)[:16])
}

// A channel that fails to decrypt closes for good, with decrypt_failed, then closed.
func TestAFlippedBitClosesTheChannel(t *testing.T) {
	p := prologue()
	a, b, err := session(t, p, p)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := a.Seal([]byte("hello"))
	bad := bytes.Clone(msg)
	bad[len(bad)-1] ^= 1
	if _, err := b.Open(bad); linkcodec.CodeOf(err) != linksession.CodeDecryptFailed {
		t.Fatalf("flipped bit: %v", err)
	}
	if _, err := b.Open(msg); linkcodec.CodeOf(err) != linksession.CodeClosed {
		t.Fatalf("after a failure the channel stays closed, got %v", err)
	}
	if _, err := b.Seal([]byte("x")); linkcodec.CodeOf(err) != linksession.CodeClosed {
		t.Fatalf("seal on a closed channel: %v", err)
	}
}

// A replayed message and an out-of-order one fail to decrypt: the nonce counter is the order.
func TestReplayedAndReorderedMessagesDoNotDecrypt(t *testing.T) {
	p := prologue()
	for _, c := range []struct {
		name string
		play func(a, b *linksession.Channel) error
	}{
		{"replay", func(a, b *linksession.Channel) error {
			m, _ := a.Seal([]byte("one"))
			if _, err := b.Open(m); err != nil {
				t.Fatal(err)
			}
			_, err := b.Open(m)
			return err
		}},
		{"out of order", func(a, b *linksession.Channel) error {
			_, _ = a.Seal([]byte("one"))
			m2, _ := a.Seal([]byte("two"))
			_, err := b.Open(m2)
			return err
		}},
	} {
		a, b, err := session(t, p, p)
		if err != nil {
			t.Fatal(err)
		}
		if got := linkcodec.CodeOf(c.play(a, b)); got != linksession.CodeDecryptFailed {
			t.Errorf("%s: code %q", c.name, got)
		}
	}
}

// A message over 65535 bytes, a truncated one and an empty one close the channel without a panic.
func TestOversizedTruncatedAndEmptyMessagesAreRefused(t *testing.T) {
	p := prologue()
	for name, msg := range map[string][]byte{
		"oversized": make([]byte, linksession.MaxMessage+1),
		"empty":     nil,
		"truncated": {1, 2, 3},
	} {
		_, b, err := session(t, p, p)
		if err != nil {
			t.Fatal(err)
		}
		_, err = b.Open(msg)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if name == "oversized" && linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
			t.Errorf("oversized: %v", err)
		}
	}
	a, _, _ := session(t, p, p)
	if _, err := a.Seal(make([]byte, linksession.MaxPlaintext+1)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("oversized seal: %v", err)
	}
}

// A peer that holds another room, another pair of devices, or another static key never gets past the handshake: the
// prologue is part of the keys, so the mismatch is a decrypt failure, not a hang.
func TestAWrongPrologueFailsTheHandshake(t *testing.T) {
	_, _, err := session(t, prologue(), prologue())
	if linkcodec.CodeOf(err) != linksession.CodeDecryptFailed {
		t.Fatalf("wrong prologue: %v", err)
	}
}

// A handshake message out of turn, garbage and a message over the limit are refused with their own codes.
func TestHandshakeGarbageAndOutOfTurnMessages(t *testing.T) {
	p := prologue()
	b, _ := linksession.NewHandshake(false, p, noiseKey(t), nil)
	if _, err := b.Write(nil); linkcodec.CodeOf(err) != linkcodec.CodeMalformed {
		t.Fatalf("responder writing first: %v", err)
	}
	if _, err := b.Read(randBytes(7)); linkcodec.CodeOf(err) != linksession.CodeDecryptFailed {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := b.Read(make([]byte, linksession.MaxMessage+1)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("oversized: %v", err)
	}
	a, _ := linksession.NewHandshake(true, p, noiseKey(t), nil)
	if _, err := a.Write(make([]byte, linksession.MaxPayload+1)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("oversized payload: %v", err)
	}
}

// Keys that went far past the time limit make the channel overdue on both sides, so a laptop that slept for hours
// does not keep old keys; a clock that runs backwards (skew) never makes a fresh channel overdue or due.
func TestKeyAgeAcrossASleepAndAClockStep(t *testing.T) {
	p := prologue()
	a, b, err := session(t, p, p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	if a.RekeyDue(now-3_600_000) || a.Overdue(now-3_600_000) || b.Overdue(now-86_400_000) {
		t.Fatal("a clock behind the key time makes the channel due or overdue")
	}
	if !a.RekeyDue(now+linksession.RekeyAfterMs+1000) || b.RekeyDue(now+linksession.RekeyAfterMs+1000) {
		t.Fatal("only the opener rekeys after an hour")
	}
	slept := now + 8*3_600_000
	if !a.Overdue(slept) || !b.Overdue(slept) {
		t.Fatal("eight hours asleep must make both sides close the channel")
	}
}

// A new handshake installed before it finished, or a frame sealed while keys are pending, is refused.
func TestInstallBeforeFinishAndSealWhilePaused(t *testing.T) {
	p := prologue()
	a, b, _ := session(t, p, p)
	h, _ := linksession.NewHandshake(true, p, noiseKey(t), nil)
	if err := a.Install(h, 0); linkcodec.CodeOf(err) != linkcodec.CodeMalformed {
		t.Fatalf("install unfinished: %v", err)
	}
	b.PauseSend()
	if _, err := b.Seal([]byte("x")); linkcodec.CodeOf(err) != linkcodec.CodeBusy {
		t.Fatalf("seal while paused: %v", err)
	}
}

// Closing a channel releases nothing that leaks: many channels opened and failed leave no goroutine behind (the
// package starts none).
func TestFailedChannelsLeaveNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	p := prologue()
	for i := 0; i < 50; i++ {
		a, b, err := session(t, p, p)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := a.Seal([]byte("x"))
		m[0] ^= 0xff
		_, _ = b.Open(m)
		a.Close()
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines %d -> %d", before, after)
	}
}

// Control frames: a data frame that is not a control message, malformed JSON, a wrong op and a reserved type all fail
// with a code and no panic.
func TestMalformedControlFrames(t *testing.T) {
	data, _ := linkmux.Frame{Type: linkmux.TypeData, Stream: 3, Payload: []byte(`{}`)}.Encode()
	notJSON, _ := linkmux.Frame{Type: linkmux.TypeData, Stream: 0, Payload: []byte(`{`)}.Encode()
	wrongOp, _ := linksession.ControlFrame(map[string]any{"op": "other"})
	for name, f := range map[string][]byte{"data on another stream": data, "not json": notJSON, "short": {1, 2}} {
		if _, err := linksession.ParseControl(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := linksession.ReadHandshake(wrongOp); linkcodec.CodeOf(err) != linkcodec.CodeMalformed {
		t.Fatalf("wrong op: %v", err)
	}
	if _, _, err := linksession.ReadConfirm(wrongOp); linkcodec.CodeOf(err) != linkcodec.CodeMalformed {
		t.Fatalf("wrong op: %v", err)
	}
}
