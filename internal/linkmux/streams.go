package linkmux

import (
	"sync"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Stream limits.
const (
	MaxOpenStreams = 64
	// InitialWindow is the credit each stream starts with: 256 KB.
	InitialWindow = 256 * 1024
	// MaxWindow bounds a window, so a peer cannot overflow the counter with credits.
	MaxWindow = 1 << 31
)

// Streams tracks the stream IDs of one connection: odd IDs from the side that opened the channel, even from the
// other, never reused (each side's IDs only grow), at most 64 open at once (`busy`).
// Safe for concurrent use.
type Streams struct {
	mu         sync.Mutex
	opener     bool
	nextLocal  uint32
	lastRemote uint32
	open       map[uint32]bool
}

// NewStreams starts the stream table; opener is true on the side that opened the channel.
func NewStreams(opener bool) *Streams {
	next := uint32(2)
	if opener {
		next = 1
	}
	return &Streams{opener: opener, nextLocal: next, open: map[uint32]bool{}}
}

func (s *Streams) isLocal(id uint32) bool { return (id%2 == 1) == s.opener }

// OpenLocal allocates the next local stream ID.
func (s *Streams) OpenLocal() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) >= MaxOpenStreams {
		return 0, linkcodec.Fail(linkcodec.CodeBusy, "%d streams open", len(s.open))
	}
	if s.nextLocal > ^uint32(0)-2 {
		return 0, linkcodec.Fail(linkcodec.CodeBusy, "stream IDs used up")
	}
	id := s.nextLocal
	s.nextLocal += 2
	s.open[id] = true
	return id, nil
}

// AcceptRemote checks the ID of a stream the peer opens.
func (s *Streams) AcceptRemote(id uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == ControlStream || s.isLocal(id) {
		return linkcodec.Fail(CodeBadStream, "stream %d has the wrong parity", id)
	}
	if id <= s.lastRemote {
		return linkcodec.Fail(CodeBadStream, "stream %d reused", id)
	}
	if len(s.open) >= MaxOpenStreams {
		return linkcodec.Fail(linkcodec.CodeBusy, "%d streams open", len(s.open))
	}
	s.lastRemote = id
	s.open[id] = true
	return nil
}

// IsOpen tells whether a stream is open.
func (s *Streams) IsOpen(id uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return id == ControlStream || s.open[id]
}

// Close forgets a stream; its ID is never used again.
func (s *Streams) Close(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, id)
}

// Window is a credit window of one stream: the sender never exceeds it.
type Window struct {
	mu        sync.Mutex
	available int64
}

// NewWindow starts a window at 256 KB.
func NewWindow() *Window { return &Window{available: InitialWindow} }

// Available is the bytes that may be sent now.
func (w *Window) Available() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.available
}

// Consume takes n bytes of credit; a sender asks first, a receiver uses it to refuse a peer that overran.
func (w *Window) Consume(n int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if int64(n) > w.available {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "%d bytes over a window of %d", n, w.available)
	}
	w.available -= int64(n)
	return nil
}

// Add applies a CREDIT frame.
func (w *Window) Add(n uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.available+int64(n) > MaxWindow {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "window over 2^31")
	}
	w.available += int64(n)
	return nil
}

// Class is the send priority of a frame: lower goes first.
type Class int

// Classes in send order.
const (
	ClassControl Class = iota
	ClassTerminal
	ClassForward
	ClassFile
)

// Queue holds frames waiting to be sent and hands them out by class, first in first out inside a class.
// Safe for concurrent use.
type Queue struct {
	mu      sync.Mutex
	classes [ClassFile + 1][]Frame
}

// Push adds a frame. A file frame over 16 KB is refused: file data is cut to 16 KB.
func (q *Queue) Push(c Class, f Frame) error {
	if c == ClassFile && f.Type == TypeData && len(f.Payload) > MaxFileChunk {
		return linkcodec.Fail(linkcodec.CodeTooLarge, "file chunk over 16 KB")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.classes[c] = append(q.classes[c], f)
	return nil
}

// Pop returns the next frame to send.
func (q *Queue) Pop() (Frame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for c := range q.classes {
		if len(q.classes[c]) > 0 {
			f := q.classes[c][0]
			q.classes[c] = q.classes[c][1:]
			return f, true
		}
	}
	return Frame{}, false
}
