package transport

import (
	"context"
	"fmt"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linksession"
)

// ICEServer is a STUN or TURN server.
type ICEServer struct {
	URLs       []string
	Username   string
	Credential string
}

// STUN is Cloudflare's STUN server; it needs no route and no credentials.
var STUN = ICEServer{URLs: []string{"stun:stun.cloudflare.com:3478"}}

// RelayTicket is a relay ticket and the allowance left today.
type RelayTicket struct {
	Ticket      string
	URL         string
	ExpiresAt   int64
	SecondsLeft int64
	BytesLeft   int64
}

// RelayRefused is a refused `POST /v1/relay`: relay_cap, relay_busy, plan_required or another code.
type RelayRefused struct {
	Code         string
	RetryAfterMs int64
}

func (e *RelayRefused) Error() string { return fmt.Sprintf("relay refused: %s", e.Code) }

// ControlPlane is what Link needs from the control plane; only public values cross it.
type ControlPlane interface {
	// SignalURL is the WebSocket URL of `GET /v1/signal?room=<room>` for the query value (`account`, `pair:<hash>`).
	SignalURL(room string, create bool) string
	// RelayURL is the WebSocket URL of `GET /v1/relay/<ticket>`.
	RelayURL(ticket string) string
	// DeviceToken is a device token valid now.
	DeviceToken(ctx context.Context) (string, error)
	// TURNServers is `POST /v1/turn`; nil without an error means TURN is not enabled (404).
	TURNServers(ctx context.Context) ([]ICEServer, error)
	// RelayTicket is `POST /v1/relay`; a refusal is a *RelayRefused.
	RelayTicket(ctx context.Context, peer, room string) (RelayTicket, error)
}

// Local is this device's Link keys and what its handshake payload says.
type Local struct {
	DeviceID      []byte
	Identity      *linkid.Identity
	Noise         *linkid.NoiseKey
	Binding       linkid.Binding
	ListVersion   func() int64
	ClientKind    string
	ClientVersion string
	Caps          []string
}

// ID is the device ID as text.
func (l *Local) ID() string { return linkcodec.EncodeID(l.DeviceID) }

// Payload is the payload of handshake messages 2 and 3.
func (l *Local) Payload() linksession.Payload {
	var v int64
	if l.ListVersion != nil {
		v = l.ListVersion()
	}
	return linksession.Payload{
		Proto:         linksession.Current,
		DeviceID:      l.DeviceID,
		IdentityKey:   l.Identity.Public(),
		Binding:       l.Binding,
		ListVersion:   v,
		ClientKind:    l.ClientKind,
		ClientVersion: l.ClientVersion,
		Caps:          l.Caps,
	}
}

// PeerKeys are a peer's public keys from the verified device list or a live share grant.
type PeerKeys struct {
	IdentityKey []byte
	NoiseKey    []byte
}

// Peers says who may talk to this device in a room (the full room name, `account:<id>`); false refuses the device
// (not_listed).
type Peers interface {
	Lookup(room, deviceID string) (PeerKeys, bool)
}

// PeersFunc adapts a function to Peers.
type PeersFunc func(room, deviceID string) (PeerKeys, bool)

// Lookup calls f.
func (f PeersFunc) Lookup(room, deviceID string) (PeerKeys, bool) { return f(room, deviceID) }
