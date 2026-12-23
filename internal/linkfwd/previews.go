package linkfwd

import (
	"context"
	"errors"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Server is a server this computer's detection found: its port and, when known, the name of what
// printed it.
type Server struct {
	Port int
	Name string
}

// Previews is this computer's servers as Link previews reach them. Only loopback is ever connected to: the asking
// device names a port, never an address.
type Previews interface {
	// Servers is what the detection finds now (`preview.list`).
	Servers(ctx context.Context) []Server
	// Connect opens a connection to this computer's loopback at port; an error when nothing answers there.
	Connect(ctx context.Context, port int) (io.ReadWriteCloser, error)
}

// CommonPorts are the common development ports, the same set as the phone's `LoopbackPreviews`.
var CommonPorts = []int{3000, 3001, 4173, 4200, 5000, 5173, 8000, 8080, 8888}

// CheckTimeout is one check: a TCP connection within 300 ms.
const CheckTimeout = 300 * time.Millisecond

// maxPrinted bounds the printed ports checked per `preview.list`.
const maxPrinted = 32

// loopbacks are the only addresses a forward reaches: 127.0.0.1 first, then ::1, because dev servers that bind
// "localhost" listen on ::1 only on some systems (Node 17+ on macOS).
var loopbacks = []string{"127.0.0.1", "::1"}

// Loopback answers previews from this computer's loopback: the common ports and the ports that [Printed] found in
// session output, each kept when it accepts a TCP connection within [CheckTimeout].
type Loopback struct {
	// Printed returns ports that sessions printed, with the session's name when it has one; nil for none.
	Printed func() []Server
	// Timeout overrides CheckTimeout in tests.
	Timeout time.Duration
}

func (l *Loopback) timeout() time.Duration {
	if l.Timeout > 0 {
		return l.Timeout
	}
	return CheckTimeout
}

// Servers checks the common and printed ports at once and returns those that answer, by port.
func (l *Loopback) Servers(ctx context.Context) []Server {
	names := map[int]string{}
	for _, p := range CommonPorts {
		names[p] = ""
	}
	if l.Printed != nil {
		n := 0
		for _, s := range l.Printed() {
			if s.Port < 1 || s.Port > 65535 {
				continue
			}
			if _, seen := names[s.Port]; !seen {
				if n >= maxPrinted {
					continue
				}
				n++
			}
			if names[s.Port] == "" {
				names[s.Port] = s.Name
			}
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := []Server{}
	for port, name := range names {
		wg.Add(1)
		go func(port int, name string) {
			defer wg.Done()
			c, err := l.Connect(ctx, port)
			if err != nil {
				return
			}
			_ = c.Close()
			mu.Lock()
			out = append(out, Server{Port: port, Name: name})
			mu.Unlock()
		}(port, name)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Connect dials 127.0.0.1:port, then [::1]:port; never another address.
func (l *Loopback) Connect(ctx context.Context, port int) (io.ReadWriteCloser, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("port out of range")
	}
	d := net.Dialer{Timeout: l.timeout()}
	var last error
	for _, host := range loopbacks {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// ansi matches terminal escape sequences, which servers print around their port numbers.
var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)

// printedURL matches a loopback address with a port as dev servers print it.
var printedURL = regexp.MustCompile(`(?i)\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]):(\d{2,5})\b`)

// PortsIn returns the loopback ports printed in output, in the order first seen, without duplicates.
func PortsIn(output []byte) []int {
	text := ansi.ReplaceAll(output, nil)
	seen := map[int]bool{}
	var out []int
	for _, m := range printedURL.FindAllSubmatch(text, -1) {
		p, err := strconv.Atoi(string(m[1]))
		if err != nil || p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
