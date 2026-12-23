package linksession

import (
	"sync"

	"github.com/flynn/noise"
	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// New keys: after 1 GiB in either direction or 1 hour, the side that opened the channel
// runs a new XX handshake on it. The other side closes a channel that went far past either limit.
const (
	RekeyBytes     = 1 << 30
	RekeyAfterMs   = 60 * 60 * 1000
	OverdueBytes   = 2 * RekeyBytes
	OverdueAfterMs = RekeyAfterMs + 5*60*1000
)

// CodeClosed: the channel ended (a decryption failure, or limits overrun).
const CodeClosed = "closed"

// Channel is the transport after a handshake: one Noise transport message per mux frame. Safe for concurrent use.
//
// The new handshake runs inside the channel as control messages (`{"op":"handshake","msg":…}` on stream 0), each
// sealed with the current keys:
//  1. the opener sends message 1; 2. the other side answers message 2 and calls PauseSend until message 3 arrives;
//  3. the opener seals message 3 with the old keys and then calls Install; 4. the other side reads message 3 with the
//     old keys and calls Install. No message is ever sealed with keys the peer has not switched to.
type Channel struct {
	mu       sync.Mutex
	opener   bool
	send     *noise.CipherState
	recv     *noise.CipherState
	sent     int64
	received int64
	keysAtMs int64
	paused   bool
	closed   bool
	hash     []byte
	peer     []byte
}

// NewChannel starts the transport of a finished handshake; opener is the handshake initiator.
func NewChannel(h *Handshake, nowMs int64) *Channel {
	c := &Channel{opener: h.initiator}
	c.install(h, nowMs)
	return c
}

func (c *Channel) install(h *Handshake, nowMs int64) {
	c.send, c.recv = h.send, h.recv
	c.sent, c.received, c.keysAtMs = 0, 0, nowMs
	c.paused = false
	c.hash, c.peer = h.hash, h.peer
}

// Hash is the handshake hash of the keys in use.
func (c *Channel) Hash() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hash
}

// Seal encrypts one frame.
func (c *Channel) Seal(frame []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return nil, linkcodec.Fail(CodeClosed, "channel closed")
	case c.paused:
		return nil, linkcodec.Fail(linkcodec.CodeBusy, "new keys pending")
	case len(frame) > MaxPlaintext:
		return nil, linkcodec.Fail(linkcodec.CodeTooLarge, "frame %d bytes", len(frame))
	}
	msg, err := c.send.Encrypt(nil, nil, frame)
	if err != nil {
		c.closed = true
		return nil, linkcodec.Fail(CodeClosed, "nonces used up")
	}
	c.sent += int64(len(msg))
	return msg, nil
}

// Open decrypts one transport message. A failure closes the channel.
func (c *Channel) Open(msg []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, linkcodec.Fail(CodeClosed, "channel closed")
	}
	if len(msg) > MaxMessage {
		c.closed = true
		return nil, linkcodec.Fail(linkcodec.CodeTooLarge, "message %d bytes", len(msg))
	}
	frame, err := c.recv.Decrypt(nil, nil, msg)
	if err != nil {
		c.closed = true
		return nil, linkcodec.Fail(CodeDecryptFailed, "transport message does not decrypt")
	}
	c.received += int64(len(msg))
	return frame, nil
}

// RekeyDue tells the opener that a new handshake is due.
func (c *Channel) RekeyDue(nowMs int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opener && (c.sent >= RekeyBytes || c.received >= RekeyBytes || nowMs-c.keysAtMs >= RekeyAfterMs)
}

// Overdue tells either side to close a channel whose keys went far past the limits.
func (c *Channel) Overdue(nowMs int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent >= OverdueBytes || c.received >= OverdueBytes || nowMs-c.keysAtMs >= OverdueAfterMs
}

// PauseSend holds outgoing messages between answering message 2 and reading message 3.
func (c *Channel) PauseSend() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paused = true
}

// Install switches both directions to the keys of a finished new handshake.
func (c *Channel) Install(h *Handshake, nowMs int64) error {
	if !h.Done() {
		return linkcodec.Fail(linkcodec.CodeMalformed, "handshake not finished")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.install(h, nowMs)
	return nil
}

// Close ends the channel.
func (c *Channel) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
}
