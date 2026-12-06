package host

import (
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
)

// Approval decisions: approve → allow, deny → deny, no answer → none or the guard's timeout deny.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
	CodeAnswerLate  = "answer_late"
	// HoldFor is how long a decide is held (decide rule 1).
	HoldFor = 30 * time.Second
	// maxEvents bounds the attention events kept for attention.fetch.
	maxEvents = 50
)

type held struct {
	req    map[string]any
	answer chan string
}

// Approvals holds agent requests until a paired device answers and the attention events the phones fetch
// after a wake (`attention.fetch`).
type Approvals struct {
	mu      sync.Mutex
	pending map[string]*held
	order   []string
	events  []map[string]any
	// Attention is told about each new request or event (the host wakes the phones).
	Attention func(session string)
}

// NewApprovals makes an empty queue.
func NewApprovals() *Approvals { return &Approvals{pending: map[string]*held{}} }

// Hold queues an ApprovalRequest (its `requestId` set) and waits at most for its expiry; "" means no answer.
func (a *Approvals) Hold(req map[string]any, wait time.Duration) string {
	id, _ := req["requestId"].(string)
	h := &held{req: req, answer: make(chan string, 1)}
	a.mu.Lock()
	a.pending[id] = h
	a.order = append(a.order, id)
	attention := a.Attention
	a.mu.Unlock()
	if attention != nil {
		session, _ := req["sessionId"].(string)
		attention(session)
	}
	defer a.drop(id)
	select {
	case d := <-h.answer:
		return d
	case <-time.After(wait):
		return ""
	}
}

func (a *Approvals) drop(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, id)
	for i, x := range a.order {
		if x == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
}

// List returns the pending requests of a session ("" for every session), in arrival order.
func (a *Approvals) List(session string) []any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []any{}
	for _, id := range a.order {
		r := a.pending[id].req
		if session == "" || r["sessionId"] == session {
			out = append(out, r)
		}
	}
	return out
}

// Answer delivers the first answer; a later one, or one for a request no longer held, is answer_late.
func (a *Approvals) Answer(id, decision string) error {
	if decision != DecisionApprove && decision != DecisionDeny {
		return linkcodec.Fail(linkcodec.CodeMalformed, "decision %q", decision)
	}
	a.mu.Lock()
	h, ok := a.pending[id]
	if ok {
		delete(a.pending, id)
	}
	a.mu.Unlock()
	if !ok {
		return linkcodec.Fail(CodeAnswerLate, "request no longer waits")
	}
	h.answer <- decision
	return nil
}

// Event records an attention event (Needs you or Done) for attention.fetch.
func (a *Approvals) Event(e map[string]any) {
	a.mu.Lock()
	a.events = append(a.events, e)
	if len(a.events) > maxEvents {
		a.events = a.events[len(a.events)-maxEvents:]
	}
	attention := a.Attention
	a.mu.Unlock()
	if attention != nil {
		session, _ := e["sessionId"].(string)
		attention(session)
	}
}

// Fetch returns the pending requests and the events not fetched yet (the events are then cleared).
func (a *Approvals) Fetch() (requests, events []any) {
	requests = a.List("")
	a.mu.Lock()
	defer a.mu.Unlock()
	events = []any{}
	for _, e := range a.events {
		events = append(events, e)
	}
	a.events = nil
	return requests, events
}
