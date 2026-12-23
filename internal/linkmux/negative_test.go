package linkmux_test

import (
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// A frame whose declared length is not the bytes carried, a reserved type, unknown flags and a stream-0 OPEN are all
// refused with their own code.
func TestMalformedFramesAreRefused(t *testing.T) {
	ok := func(f linkmux.Frame) []byte { b, _ := f.Encode(); return b }
	long := ok(linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: []byte("abc")})
	short := append([]byte(nil), long[:len(long)-1]...)
	extra := append(append([]byte(nil), long...), 0)
	reserved := append([]byte(nil), long...)
	reserved[0] = linkmux.TypeReserved
	flags := append([]byte(nil), long...)
	flags[1] = 0x80
	open0 := append([]byte(nil), long...)
	open0[0] = linkmux.TypeOpen
	binary.BigEndian.PutUint32(open0[2:6], 0)
	for name, c := range map[string]struct {
		b    []byte
		code string
	}{
		"truncated": {short, linkcodec.CodeMalformed}, "trailing byte": {extra, linkcodec.CodeMalformed},
		"header only short": {long[:5], linkcodec.CodeMalformed}, "reserved": {reserved, linkmux.CodeReservedType},
		"flags": {flags, linkcodec.CodeMalformed}, "open on 0": {open0, linkmux.CodeBadStream},
	} {
		if _, err := linkmux.Decode(c.b); linkcodec.CodeOf(err) != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
	if _, err := (linkmux.Frame{Type: linkmux.TypeData, Payload: make([]byte, linkmux.MaxPayload+1)}).Encode(); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("oversized: %v", err)
	}
}

// Random bytes never panic the decoder, and a frame it accepts re-encodes to the same bytes.
func TestRandomBytesNeverPanicTheDecoder(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		b := make([]byte, r.Intn(40))
		r.Read(b)
		if r.Intn(2) == 0 && len(b) >= 8 {
			binary.BigEndian.PutUint16(b[6:8], uint16(len(b)-8))
			b[0] %= 10
			b[1] &= 3
		}
		f, err := linkmux.Decode(b)
		if err != nil {
			continue
		}
		back, err := f.Encode()
		if err != nil || string(back) != string(b) {
			t.Fatalf("accepted %x but re-encodes to %x (%v)", b, back, err)
		}
	}
}

// Stream IDs: a reused, lower, wrong-parity or zero ID from the peer is refused, the 65th open stream is busy, and a
// closed ID is never accepted again.
func TestStreamIDReplayAndLimits(t *testing.T) {
	s := linkmux.NewStreams(false) // peer opened the channel: its IDs are odd
	for _, id := range []uint32{0, 2} {
		if linkcodec.CodeOf(s.AcceptRemote(id)) != linkmux.CodeBadStream {
			t.Errorf("id %d accepted", id)
		}
	}
	if err := s.AcceptRemote(5); err != nil {
		t.Fatal(err)
	}
	s.Close(5)
	for _, id := range []uint32{5, 3, 1} {
		if linkcodec.CodeOf(s.AcceptRemote(id)) != linkmux.CodeBadStream {
			t.Errorf("replayed or lower id %d accepted", id)
		}
	}
	for i := 0; i < linkmux.MaxOpenStreams; i++ {
		if err := s.AcceptRemote(uint32(7 + 2*i)); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	if linkcodec.CodeOf(s.AcceptRemote(1001)) != linkcodec.CodeBusy {
		t.Fatal("65th stream not busy")
	}
	if _, err := s.OpenLocal(); linkcodec.CodeOf(err) != linkcodec.CodeBusy {
		t.Fatal("local open past the limit")
	}
}

// A peer that sends past its window, or credits past 2^31, is refused.
func TestCreditOverrunAndOverflow(t *testing.T) {
	w := linkmux.NewWindow()
	if err := w.Consume(linkmux.InitialWindow + 1); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("overrun: %v", err)
	}
	if err := w.Add(1 << 30); err != nil {
		t.Fatal(err)
	}
	if err := w.Add(^uint32(0)); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("overflow: %v", err)
	}
	var q linkmux.Queue
	if err := q.Push(linkmux.ClassFile, linkmux.Frame{Type: linkmux.TypeData, Stream: 1, Payload: make([]byte, linkmux.MaxFileChunk+1)}); linkcodec.CodeOf(err) != linkcodec.CodeTooLarge {
		t.Fatalf("file chunk: %v", err)
	}
}
