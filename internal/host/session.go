package host

import (
	"sync"
	"time"
)

// Session states on the wire: the words in lower case, `needs_you` for "Needs you".
const (
	StateRunning  = "running"
	StateWorking  = "working"
	StateNeedsYou = "needs_you"
	StateIdle     = "idle"
	StateStopped  = "stopped"
)

// RingSize bounds the output a session keeps for viewers that reconnect.
const RingSize = 1 << 20

// workingFor is how long after output a session reads Working.
const workingFor = 3 * time.Second

// Session is one terminal session on this computer.
type Session struct {
	ID        string
	Kind      string
	Agent     string
	Project   string
	CreatedAt int64
	// Token is TARRA_TOKEN, which the hook helper presents (hello).
	Token string
	term  Term

	mu       sync.Mutex
	ring     []byte
	end      uint64 // absolute output offset after the last byte
	changed  chan struct{}
	lastOut  time.Time
	ended    bool
	exit     int
	needsYou int
}

func newSession(id, kind, agent, project, token string, t Term, now int64) *Session {
	return &Session{ID: id, Kind: kind, Agent: agent, Project: project, Token: token, term: t, CreatedAt: now, changed: make(chan struct{})}
}

// pump copies the terminal's output into the ring until it ends.
func (s *Session) pump(onEnd func(*Session)) {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.term.Read(buf)
		if n > 0 {
			s.mu.Lock()
			s.ring = append(s.ring, buf[:n]...)
			if over := len(s.ring) - RingSize; over > 0 {
				s.ring = append(s.ring[:0:0], s.ring[over:]...)
			}
			s.end += uint64(n)
			s.lastOut = time.Now()
			close(s.changed)
			s.changed = make(chan struct{})
			s.mu.Unlock()
		}
		if err != nil {
			break
		}
	}
	exit := s.term.Wait()
	s.mu.Lock()
	s.ended, s.exit = true, exit
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	onEnd(s)
}

// since returns output from seq on (clamped to what the ring holds), the offset it starts at, and a channel closed on
// the next change.
func (s *Session) since(seq uint64, max int) ([]byte, uint64, bool, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := s.end - uint64(len(s.ring))
	behind := seq < start
	if seq < start {
		seq = start
	}
	if seq > s.end {
		seq = s.end
	}
	off := int(seq - start)
	n := min(len(s.ring)-off, max)
	return append([]byte(nil), s.ring[off:off+n]...), seq, behind, s.changed
}

// Offsets are the oldest offset the ring holds and the current end.
func (s *Session) Offsets() (start, end uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end - uint64(len(s.ring)), s.end
}

// Ended tells whether the program ended.
func (s *Session) Ended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended
}

// waitEnded waits up to d for the session to end and tells whether it did.
func (s *Session) waitEnded(d time.Duration) bool {
	deadline := time.After(d)
	for {
		s.mu.Lock()
		ended, changed := s.ended, s.changed
		s.mu.Unlock()
		if ended {
			return true
		}
		select {
		case <-changed:
		case <-deadline:
			return false
		}
	}
}

// State is the session's state word.
func (s *Session) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.ended:
		return StateStopped
	case s.needsYou > 0:
		return StateNeedsYou
	case time.Since(s.lastOut) < workingFor:
		return StateWorking
	case s.Kind == "agent":
		return StateIdle
	}
	return StateRunning
}

// Waiting counts requests the agent waits on (Needs you).
func (s *Session) Waiting(delta int) {
	s.mu.Lock()
	s.needsYou += delta
	s.mu.Unlock()
}

// Doc is the session as session.list shows it.
func (s *Session) Doc() map[string]any {
	d := map[string]any{
		"session": s.ID, "kind": s.Kind, "state": s.State(), "createdAt": s.CreatedAt,
		"survivesRestart": s.term.SurvivesRestart(),
	}
	if s.Agent != "" {
		d["agent"] = s.Agent
	}
	if s.Project != "" {
		d["project"] = s.Project
	}
	return d
}
