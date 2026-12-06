package host

import (
	"context"
	"io"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkfwd"
	"github.com/tarrasmart/tarra-link/internal/linkmux"
)

// roled is a Peer that carries its role (a share connection); every other peer is one of the account's own
// devices.
type roled interface {
	Role() linkmux.Role
}

func roleOf(p Peer) linkmux.Role {
	if r, ok := p.(roled); ok {
		return r.Role()
	}
	return linkmux.RoleOwn
}

// forwardCheck bounds `preview.list` and `forward.open`: each is a few loopback connections of 300 ms.
const forwardCheck = 5 * time.Second

func (c *conn) forward(id uint32) *linkfwd.Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.forwards[id]
}

func (c *conn) downForwards() {
	c.mu.Lock()
	all := c.forwards
	c.forwards = map[uint32]*linkfwd.Stream{}
	c.mu.Unlock()
	for _, f := range all {
		f.Down()
	}
}

// release forgets a terminal stream this side ended (CLOSE with `ended`, or `resync`), so its ID is free again.
func (c *conn) release(v *viewer) {
	c.mu.Lock()
	if c.views[v.stream] == v {
		delete(c.views, v.stream)
	}
	c.mu.Unlock()
	c.streams.Close(v.stream)
}

// onPreviewOp answers `preview.list` and `forward.open`. The role was checked by the caller.
func (c *conn) onPreviewOp(id any, op string, m map[string]any) {
	if id == nil {
		return
	}
	served := c.h.Previews
	if served == nil {
		c.fail(id, linkcodec.Fail(CodeInternal, "no previews here"))
		return
	}
	switch op {
	case linkfwd.OpPreviews:
		go func() {
			ctx, cancel := context.WithTimeout(c.ctx, forwardCheck)
			defer cancel()
			list := []any{}
			for _, s := range served.Servers(ctx) {
				d := map[string]any{"port": int64(s.Port)}
				if s.Name != "" {
					d["name"] = s.Name
				}
				list = append(list, d)
			}
			c.reply(id, map[string]any{"servers": list})
		}()
	case linkfwd.OpOpen:
		port, ok := linkfwd.PortOf(m)
		if !ok {
			c.fail(id, linkcodec.Fail(linkcodec.CodeMalformed, "port"))
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(c.ctx, forwardCheck)
			defer cancel()
			sock, err := served.Connect(ctx, port)
			if err != nil {
				c.fail(id, linkcodec.Fail(linkfwd.CodeNotFound, "nothing answers at %d", port))
				return
			}
			_ = sock.Close()
			c.reply(id, nil)
		}()
	}
}

// openForward starts a forward stream: Developer, a port in range, then one connection to this computer's
// loopback. The stream ID was accepted by the caller.
func (c *conn) openForward(stream uint32, m map[string]any) {
	if err := linkmux.CheckOpen(c.role, linkfwd.Kind, ""); err != nil {
		c.reset(stream, linkcodec.CodeRoleDenied)
		c.streams.Close(stream)
		return
	}
	served := c.h.Previews
	port, ok := linkfwd.PortOf(m)
	if served == nil || !ok {
		code := CodeInternal
		if !ok {
			code = linkcodec.CodeMalformed
		}
		c.reset(stream, code)
		c.streams.Close(stream)
		return
	}
	var f *linkfwd.Stream
	f = linkfwd.NewStream(stream, c.send, func() {
		c.mu.Lock()
		if c.forwards[stream] == f {
			delete(c.forwards, stream)
		}
		c.mu.Unlock()
		c.streams.Close(stream)
	})
	c.mu.Lock()
	c.forwards[stream] = f
	c.mu.Unlock()
	f.Start(func() (io.ReadWriteCloser, error) {
		ctx, cancel := context.WithTimeout(c.ctx, forwardCheck)
		defer cancel()
		return served.Connect(ctx, port)
	})
}

// PrintedPorts are the loopback ports this computer's live sessions printed, each with
// the session's agent when it is an agent session.
func (h *Host) PrintedPorts() []linkfwd.Server {
	var out []linkfwd.Server
	for _, s := range h.Sessions() {
		if s.Ended() {
			continue
		}
		for _, p := range linkfwd.PortsIn(s.tail(printedTail)) {
			out = append(out, linkfwd.Server{Port: p, Name: s.Agent})
		}
	}
	return out
}

// printedTail is how much of each session's latest output is searched for printed servers.
const printedTail = 256 << 10

// tail is the last n bytes of output the ring holds.
func (s *Session) tail(n int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	from := max(len(s.ring)-n, 0)
	return append([]byte(nil), s.ring[from:]...)
}
