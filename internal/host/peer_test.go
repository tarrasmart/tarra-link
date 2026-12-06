package host

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// fakePeer is the phone's end of a connection in memory.
type fakePeer struct {
	in   chan linkmux.Frame // to the host
	out  chan linkmux.Frame // from the host
	done chan struct{}
}

func newPeer() *fakePeer {
	return &fakePeer{in: make(chan linkmux.Frame, 256), out: make(chan linkmux.Frame, 4096), done: make(chan struct{})}
}

func (p *fakePeer) Frames() <-chan linkmux.Frame { return p.in }
func (p *fakePeer) Done() <-chan struct{}        { return p.done }
func (p *fakePeer) Send(_ context.Context, f linkmux.Frame) error {
	p.out <- f
	return nil
}

func (p *fakePeer) control(m map[string]any) {
	p.in <- linkmux.Frame{Type: linkmux.TypeData, Stream: 0, Payload: linkcodec.JCS(m)}
}

// answer waits for the control answer to request id, skipping other frames.
func (p *fakePeer) answer(t *testing.T, id int64) map[string]any {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-p.out:
			if f.Stream != 0 || f.Type != linkmux.TypeData {
				continue
			}
			m, _ := linkcodec.ParseObject(f.Payload)
			if re, err := linkcodec.Int(m, "re"); err == nil && re == id {
				return m
			}
		case <-deadline:
			t.Fatalf("no answer to %d", id)
		}
	}
}

// output collects terminal output on stream until want appears.
func (p *fakePeer) output(t *testing.T, stream uint32, want string) {
	t.Helper()
	var got bytes.Buffer
	deadline := time.After(15 * time.Second)
	for !strings.Contains(got.String(), want) {
		select {
		case f := <-p.out:
			if f.Stream == stream && f.Type == linkmux.TypeData && len(f.Payload) > 9 && f.Payload[0] == subOutput {
				got.Write(f.Payload[9:])
				p.in <- linkmux.Credit(stream, uint32(len(f.Payload)))
			}
		case <-deadline:
			t.Fatalf("%q never appeared; got %q", want, got.String())
		}
	}
}

func input(stream uint32, s string) linkmux.Frame {
	return linkmux.Frame{Type: linkmux.TypeData, Stream: stream, Payload: append([]byte{subInput}, s...)}
}

func newHost(t *testing.T, backend Backend) (*Host, *fakePeer) {
	t.Helper()
	t.Setenv("SHELL", "/bin/sh")
	h := &Host{Backend: backend, Name: "test", Version: "1.0.0", Approvals: NewApprovals(), Clock: func() int64 { return time.Now().UnixMilli() }, RunDir: t.TempDir()}
	h.Start()
	p := newPeer()
	ctx, cancel := context.WithCancel(context.Background())
	go h.Serve(ctx, p, map[string]any{"name": "test", "kind": "computer"})
	t.Cleanup(func() {
		cancel()
		for _, s := range h.Sessions() {
			_ = s.term.Stop("force")
		}
	})
	return h, p
}
