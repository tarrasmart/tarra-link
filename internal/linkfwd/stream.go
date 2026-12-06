// Package linkfwd serves Link previews from this computer: `preview.list`, `forward.open` and forward
// streams. It speaks the same wire as the phone's `ForwardStream` and
// `LinkSessionHost` in `:link:transport`: `OPEN {"kind":"forward","port":N}` carries one TCP connection to this
// computer's loopback inside the end-to-end encrypted channel. Nothing here listens on a socket.
package linkfwd

import (
	"errors"
	"io"
	"sync"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// Wire names (`preview.list` is additive, Developer like `forward.open`).
const (
	Kind       = "forward"
	OpOpen     = "forward.open"
	OpPreviews = "preview.list"
	// Chunk is the largest DATA body of a forward stream: keystrokes in other streams stay quick behind it.
	Chunk = 16 << 10
	// CodeNotFound answers a port where nothing answers.
	CodeNotFound = "not_found"
	// CodeInternal resets a stream whose socket failed.
	CodeInternal = "internal"
)

// PortOf is the port of an `OPEN` or a `forward.open`, or false when it is missing or out of range.
func PortOf(m map[string]any) (int, bool) {
	v, err := linkcodec.Int(m, "port")
	if err != nil || v < 1 || v > 65535 {
		return 0, false
	}
	return int(v), true
}

// Stream is one forward stream on the side that holds the server. Bytes read from the socket go out as DATA within
// the peer's credit window, at most [Chunk] a frame; DATA from the peer is written to the socket in order by one
// writer and only then credited back, so a slow socket slows the sender instead of growing a buffer. CLOSE or RESET
// from the peer ends the stream once what arrived before it is written; the end of the socket sends CLOSE. A peer
// that sends more than the window it was given is reset with `too_large`. Ended runs once.
type Stream struct {
	id    uint32
	send  func(linkmux.Frame) error
	ended func()

	window  *linkmux.Window
	credits chan struct{}

	mu       sync.Mutex
	queue    [][]byte
	queued   int
	inClosed bool
	wake     chan struct{}
	sock     io.ReadWriteCloser
	finished bool
	done     chan struct{}
}

// NewStream makes the stream for stream ID id; send writes one frame to the peer.
func NewStream(id uint32, send func(linkmux.Frame) error, ended func()) *Stream {
	return &Stream{
		id: id, send: send, ended: ended, window: linkmux.NewWindow(), credits: make(chan struct{}, 1),
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
}

// Start connects and then carries bytes both ways; a nil socket or an error resets the stream with `not_found`.
func (s *Stream) Start(connect func() (io.ReadWriteCloser, error)) {
	go func() {
		sock, err := connect()
		if err != nil || sock == nil {
			_ = s.send(s.reset(CodeNotFound))
			s.finish()
			return
		}
		s.mu.Lock()
		if s.finished {
			s.mu.Unlock()
			_ = sock.Close()
			return
		}
		s.sock = sock
		s.mu.Unlock()
		go s.up(sock)
		go s.down(sock)
	}()
}

// OnFrame takes one frame of this stream from the peer; it never blocks.
func (s *Stream) OnFrame(f linkmux.Frame) {
	switch f.Type {
	case linkmux.TypeData:
		if len(f.Payload) == 0 {
			return
		}
		s.mu.Lock()
		if s.inClosed || s.finished {
			s.mu.Unlock()
			return
		}
		over := s.queued+len(f.Payload) > linkmux.InitialWindow
		if !over {
			s.queue = append(s.queue, f.Payload)
			s.queued += len(f.Payload)
		}
		s.mu.Unlock()
		if over {
			_ = s.send(s.reset(linkcodec.CodeTooLarge))
			s.finish()
			return
		}
		s.signal()
	case linkmux.TypeCredit:
		if len(f.Payload) != 4 || s.window.Add(f.CreditBytes()) != nil {
			return
		}
		select {
		case s.credits <- struct{}{}:
		default:
		}
	case linkmux.TypeClose, linkmux.TypeReset:
		// What came before the end is still written, then the stream ends.
		s.mu.Lock()
		s.inClosed = true
		// Bytes that came before the end wait for the connection; with none, there is nothing left to do.
		pending := s.sock != nil || len(s.queue) > 0
		s.mu.Unlock()
		if pending {
			s.signal()
		} else {
			s.finish()
		}
	}
}

// Down ends the stream now: the channel dropped, and a TCP connection cannot continue on a new Noise session.
func (s *Stream) Down() { s.finish() }

// Done is closed when the stream has ended.
func (s *Stream) Done() <-chan struct{} { return s.done }

func (s *Stream) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// up sends what the socket gives within the peer's window, then CLOSE at its end.
func (s *Stream) up(sock io.ReadWriteCloser) {
	buf := make([]byte, Chunk)
	for {
		n, err := sock.Read(buf)
		for at := 0; at < n; {
			for s.window.Available() < 1 {
				select {
				case <-s.credits:
				case <-s.done:
					return
				}
			}
			k := int(min(int64(n-at), s.window.Available()))
			if s.window.Consume(k) != nil {
				continue
			}
			if s.send(linkmux.Frame{Type: linkmux.TypeData, Stream: s.id, Payload: append([]byte(nil), buf[at:at+k]...)}) != nil {
				s.finish()
				return
			}
			at += k
		}
		if err != nil {
			if s.isFinished() {
				return
			}
			if errors.Is(err, io.EOF) {
				_ = s.send(linkmux.Frame{Type: linkmux.TypeClose, Stream: s.id})
			} else {
				_ = s.send(s.reset(CodeInternal))
			}
			// The peer's bytes already received are still written; then the stream ends.
			s.mu.Lock()
			s.inClosed = true
			s.mu.Unlock()
			s.signal()
			return
		}
	}
}

// down writes the peer's DATA in order and credits each chunk after it is written.
func (s *Stream) down(sock io.ReadWriteCloser) {
	defer s.finish()
	for {
		s.mu.Lock()
		if s.finished {
			s.mu.Unlock()
			return
		}
		if len(s.queue) == 0 {
			closed := s.inClosed
			s.mu.Unlock()
			if closed {
				return
			}
			select {
			case <-s.wake:
			case <-s.done:
				return
			}
			continue
		}
		chunk := s.queue[0]
		s.queue = s.queue[1:]
		s.mu.Unlock()
		if _, err := sock.Write(chunk); err != nil {
			if !s.isFinished() {
				_ = s.send(s.reset(CodeInternal))
			}
			return
		}
		s.mu.Lock()
		s.queued -= len(chunk)
		s.mu.Unlock()
		_ = s.send(linkmux.Credit(s.id, uint32(len(chunk))))
	}
}

func (s *Stream) isFinished() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finished
}

func (s *Stream) finish() {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.finished = true
	sock := s.sock
	s.queue = nil
	s.mu.Unlock()
	close(s.done)
	if sock != nil {
		_ = sock.Close()
	}
	s.ended()
}

func (s *Stream) reset(code string) linkmux.Frame {
	return linkmux.Frame{Type: linkmux.TypeReset, Stream: s.id, Payload: linkcodec.JCS(map[string]any{"code": code})}
}
