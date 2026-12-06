// Package transport is Link's transport on the connector: the signalling room
// client with signed, encrypted envelopes, the pion WebRTC peer, the relay carrier, the Noise session on whichever
// carrier won (heartbeats, new keys, carrier moves) and the connection logic of both sides. It matches the Kotlin
// `:link:transport` message for message.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/coder/websocket"
)

// Close codes of the signalling room and the relay.
const (
	CloseNormal       = 1000
	CloseGoingAway    = 1001
	CloseAbnormal     = 1006
	CloseTooBig       = 1009
	CloseTokenExpired = 4401
	CloseNotMember    = 4403
	CloseRoomExpired  = 4410
	CloseRateLimited  = 4429
)

// MaxSocketFrame is the largest frame either socket reads: one Noise message on the relay, more than the
// 16 KB room frame.
const MaxSocketFrame = 65535

// ClosedError reports a socket that closed or was refused: Code is the WebSocket close code (CloseAbnormal when the
// connection broke), HTTPStatus and APICode the refused upgrade's status and error code.
type ClosedError struct {
	Code       int
	Reason     string
	HTTPStatus int
	APICode    string
}

func (e *ClosedError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("socket refused: HTTP %d %s", e.HTTPStatus, e.APICode)
	}
	return fmt.Sprintf("socket closed: %d %s", e.Code, e.Reason)
}

// Socket is one WebSocket: text frames for the room, binary frames for the relay.
type Socket interface {
	// Read returns the next frame; binary tells its type. A closed socket returns a *ClosedError.
	Read(ctx context.Context) (binary bool, data []byte, err error)
	Write(ctx context.Context, binary bool, data []byte) error
	Close(code int, reason string)
}

// Dialer opens sockets with a device token (`Authorization: Bearer`). The connector uses WSDialer; tests use
// an in-memory server.
type Dialer interface {
	Dial(ctx context.Context, url, token string) (Socket, error)
}

// WSDialer dials real WebSockets with coder/websocket.
type WSDialer struct {
	UserAgent string
}

// Dial opens url; a refused upgrade returns a *ClosedError with the HTTP status and API error code.
func (d WSDialer) Dial(ctx context.Context, url, token string) (Socket, error) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	if d.UserAgent != "" {
		h.Set("User-Agent", d.UserAgent)
	}
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			return nil, &ClosedError{Code: CloseAbnormal, HTTPStatus: resp.StatusCode, APICode: apiCode(resp)}
		}
		return nil, &ClosedError{Code: CloseAbnormal, Reason: err.Error()}
	}
	c.SetReadLimit(MaxSocketFrame + 1)
	return &wsSocket{c: c}, nil
}

type wsSocket struct {
	c *websocket.Conn
}

func (s *wsSocket) Read(ctx context.Context) (bool, []byte, error) {
	typ, b, err := s.c.Read(ctx)
	if err != nil {
		if code := websocket.CloseStatus(err); code != -1 {
			var ce websocket.CloseError
			reason := ""
			if errors.As(err, &ce) {
				reason = ce.Reason
			}
			return false, nil, &ClosedError{Code: int(code), Reason: reason}
		}
		if ctx.Err() != nil {
			return false, nil, ctx.Err()
		}
		return false, nil, &ClosedError{Code: CloseAbnormal, Reason: err.Error()}
	}
	return typ == websocket.MessageBinary, b, nil
}

func (s *wsSocket) Write(ctx context.Context, binary bool, data []byte) error {
	typ := websocket.MessageText
	if binary {
		typ = websocket.MessageBinary
	}
	if err := s.c.Write(ctx, typ, data); err != nil {
		return &ClosedError{Code: CloseAbnormal, Reason: err.Error()}
	}
	return nil
}

func (s *wsSocket) Close(code int, reason string) {
	_ = s.c.Close(websocket.StatusCode(code), reason)
}
