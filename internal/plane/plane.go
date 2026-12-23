// Package plane is the connector's client of the control plane: account session, registration,
// device tokens by signed challenge, the device-list chain, relay tickets, TURN and wakes. Only public values cross
// it.
package plane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

// ContextDeviceToken is the signing context of a device-token challenge (`POST /v1/device/challenge` and `POST /v1/device/token`).
const ContextDeviceToken = "tarra-code/device-token/v1"

// Error is a refused call.
type Error struct {
	Status       int
	Code         string
	RetryAfterMs int64
}

func (e *Error) Error() string { return fmt.Sprintf("HTTP %d %s", e.Status, e.Code) }

// CodeOf is the API error code of err, or "".
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Client calls one control plane. Timeouts as: connect 15 s, call 30 s.
type Client struct {
	Base      string
	UserAgent string
	HTTP      *http.Client

	// Device identity, for device tokens.
	DeviceID string
	Identity *linkid.Identity

	mu        sync.Mutex
	token     string
	expiresAt int64
	// Listed and Plan come with the last device token.
	Listed bool
	Plan   string
}

// New makes a client for base (`https://…`).
func New(base, userAgent string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), UserAgent: userAgent, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

func (c *Client) call(ctx context.Context, method, path, bearer string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		code, retry := transport.ReadAPIError(resp)
		return &Error{Status: resp.StatusCode, Code: code, RetryAfterMs: retry}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(out)
}

// Session is `POST /v1/account/session`'s answer.
type Session struct {
	AccountSession string `json:"accountSession"`
	ExpiresAt      int64  `json:"expiresAt"`
	AccountID      string `json:"accountId"`
}

// AccountSession is `POST /v1/account/session` for the connector: the Firebase ID token, body `{"client":"connector"}`, no App Check
func (c *Client) AccountSession(ctx context.Context, firebaseIDToken string) (Session, error) {
	var s Session
	err := c.call(ctx, http.MethodPost, "/v1/account/session", firebaseIDToken, map[string]any{"client": "connector"}, &s)
	return s, err
}

// Register is `POST /v1/devices/register` with kind computer.
func (c *Client) Register(ctx context.Context, accountSession string, identityKey []byte, binding linkid.Binding) error {
	body := map[string]any{
		"deviceId":    c.DeviceID,
		"kind":        "computer",
		"identityKey": linkcodec.B64(identityKey),
		"binding":     binding.Doc(),
		"protocol":    map[string]any{"major": 1, "minor": 0},
		"client":      "connector",
	}
	return c.call(ctx, http.MethodPost, "/v1/devices/register", accountSession, body, nil)
}

// DeviceToken is a device token valid for at least another minute, fetched by `POST /v1/device/challenge` and `POST /v1/device/token` when needed.
func (c *Client) DeviceToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.token != "" && time.Now().UnixMilli() < c.expiresAt-60_000 {
		t := c.token
		c.mu.Unlock()
		return t, nil
	}
	c.mu.Unlock()
	return c.RefreshToken(ctx)
}

// RefreshToken asks for a new device token at once (after pairing, the token says listed).
func (c *Client) RefreshToken(ctx context.Context) (string, error) {
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/device/challenge", "", map[string]any{"deviceId": c.DeviceID}, &ch); err != nil {
		return "", err
	}
	raw, err := linkcodec.FromB64(ch.Challenge)
	if err != nil {
		return "", err
	}
	msg := append([]byte(ContextDeviceToken+"\x00"), raw...)
	var tok struct {
		DeviceToken string `json:"deviceToken"`
		ExpiresAt   int64  `json:"expiresAt"`
		Plan        string `json:"plan"`
		Listed      bool   `json:"listed"`
	}
	body := map[string]any{"deviceId": c.DeviceID, "challenge": ch.Challenge, "sig": linkcodec.B64(c.Identity.Sign(msg))}
	if err := c.call(ctx, http.MethodPost, "/v1/device/token", "", body, &tok); err != nil {
		return "", err
	}
	c.mu.Lock()
	c.token, c.expiresAt, c.Listed, c.Plan = tok.DeviceToken, tok.ExpiresAt, tok.Listed, tok.Plan
	c.mu.Unlock()
	return tok.DeviceToken, nil
}

// Chain is `GET /v1/devices`'s answer.
type Chain struct {
	AccountID string           `json:"accountId"`
	Head      int64            `json:"head"`
	Entries   []map[string]any `json:"entries"`
}

// Devices is `GET /v1/devices`: the chain entries after version from (all when from is 0).
func (c *Client) Devices(ctx context.Context, from int64) (Chain, error) {
	var out Chain
	tok, err := c.DeviceToken(ctx)
	if err != nil {
		return out, err
	}
	path := "/v1/devices"
	if from > 0 {
		path += fmt.Sprintf("?from=%d", from)
	}
	// Entries are read through the strict JSON reader, so numbers stay int64 as signed.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		code, retry := transport.ReadAPIError(resp)
		return out, &Error{Status: resp.StatusCode, Code: code, RetryAfterMs: retry}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return out, err
	}
	doc, err := linkcodec.ParseObject(b)
	if err != nil {
		return out, err
	}
	out.AccountID, _ = doc["accountId"].(string)
	if out.Head, err = linkcodec.Int(doc, "head"); err != nil {
		return out, err
	}
	arr, err := linkcodec.Arr(doc, "entries")
	if err != nil {
		return out, err
	}
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			out.Entries = append(out.Entries, m)
		}
	}
	return out, nil
}

// Append is `POST /v1/devices` (or `POST /v1/devices/revoke` for a remove entry): one signed entry after expectedVersion.
func (c *Client) Append(ctx context.Context, expectedVersion int64, entry map[string]any) error {
	tok, err := c.DeviceToken(ctx)
	if err != nil {
		return err
	}
	path := "/v1/devices"
	if entry["op"] == "remove" {
		path = "/v1/devices/revoke"
	}
	body := json.RawMessage(linkcodec.JCS(map[string]any{"expectedVersion": expectedVersion, "entry": entry}))
	return c.call(ctx, http.MethodPost, path, tok, body, nil)
}

// SignalURL implements transport.ControlPlane.
func (c *Client) SignalURL(room string, create bool) string {
	q := url.Values{"room": {room}}
	if create {
		q.Set("create", "1")
	}
	return wsBase(c.Base) + "/v1/signal?" + q.Encode()
}

// RelayURL implements transport.ControlPlane.
func (c *Client) RelayURL(ticket string) string {
	return wsBase(c.Base) + "/v1/relay/" + url.PathEscape(ticket)
}

func wsBase(base string) string {
	switch {
	case strings.HasPrefix(base, "https://"):
		return "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		return "ws://" + strings.TrimPrefix(base, "http://")
	}
	return base
}

// TURNServers implements transport.ControlPlane: `POST /v1/turn`, nil on 404 (TURN not enabled).
func (c *Client) TURNServers(ctx context.Context) ([]transport.ICEServer, error) {
	tok, err := c.DeviceToken(ctx)
	if err != nil {
		return nil, err
	}
	var out struct {
		ICEServers []struct {
			URLs       []string `json:"urls"`
			Username   string   `json:"username"`
			Credential string   `json:"credential"`
		} `json:"iceServers"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/turn", tok, map[string]any{}, &out); err != nil {
		if CodeOf(err) == "not_found" {
			return nil, nil
		}
		return nil, err
	}
	var servers []transport.ICEServer
	for _, s := range out.ICEServers {
		servers = append(servers, transport.ICEServer{URLs: s.URLs, Username: s.Username, Credential: s.Credential})
	}
	return servers, nil
}

// RelayTicket implements transport.ControlPlane: `POST /v1/relay`.
func (c *Client) RelayTicket(ctx context.Context, peer, room string) (transport.RelayTicket, error) {
	var t transport.RelayTicket
	tok, err := c.DeviceToken(ctx)
	if err != nil {
		return t, err
	}
	var out struct {
		Ticket    string `json:"ticket"`
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expiresAt"`
		TodayLeft struct {
			Seconds int64 `json:"seconds"`
			Bytes   int64 `json:"bytes"`
		} `json:"todayLeft"`
	}
	if err := c.call(ctx, http.MethodPost, "/v1/relay", tok, map[string]any{"peer": peer, "room": room}, &out); err != nil {
		var e *Error
		if errors.As(err, &e) {
			return t, &transport.RelayRefused{Code: e.Code, RetryAfterMs: e.RetryAfterMs}
		}
		return t, err
	}
	return transport.RelayTicket{Ticket: out.Ticket, URL: out.URL, ExpiresAt: out.ExpiresAt, SecondsLeft: out.TodayLeft.Seconds, BytesLeft: out.TodayLeft.Bytes}, nil
}

// Wake is `POST /v1/wake`: an FCM wake to a device of the account; 404 when it has no push token.
func (c *Client) Wake(ctx context.Context, to, room, wakeID string) error {
	tok, err := c.DeviceToken(ctx)
	if err != nil {
		return err
	}
	return c.call(ctx, http.MethodPost, "/v1/wake", tok, map[string]any{"to": to, "room": room, "wakeId": wakeID}, nil)
}
