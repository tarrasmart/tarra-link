package plane

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/linkcodec"
	"github.com/tarrasmart/tarra-link/internal/linkid"
	"github.com/tarrasmart/tarra-link/internal/linkvectors"
	"github.com/tarrasmart/tarra-link/internal/transport"
)

func TestDeviceTokenByChallengeAndRefusals(t *testing.T) {
	d := linkvectors.NewDevice("computer")
	challenge := []byte("challenge-bytes-0123456789abcdef")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/device/challenge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": linkcodec.B64(challenge), "expiresAt": 1})
	})
	mux.HandleFunc("POST /v1/device/token", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ DeviceID, Challenge, Sig string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		sig, _ := linkcodec.FromB64(body.Sig)
		if !linkid.Verify(d.Identity.Public(), append([]byte(ContextDeviceToken+"\x00"), challenge...), sig) {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthenticated"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"deviceToken": "tok", "expiresAt": 1 << 62, "plan": "pro", "listed": true})
	})
	mux.HandleFunc("POST /v1/turn", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
	})
	mux.HandleFunc("POST /v1/relay", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || !strings.HasPrefix(r.Header.Get("User-Agent"), "tarra-link/") {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"error":{"code":"relay_cap","retryAfterMs":5000}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, "tarra-link/1.0.0 (linux/amd64)")
	c.DeviceID, c.Identity = d.IDText(), d.Identity
	tok, err := c.DeviceToken(t.Context())
	if err != nil || tok != "tok" || !c.Listed || c.Plan != "pro" {
		t.Fatalf("token %q %v", tok, err)
	}
	servers, err := c.TURNServers(t.Context())
	if err != nil || servers != nil {
		t.Fatalf("TURN off should be nil, got %v %v", servers, err)
	}
	_, err = c.RelayTicket(t.Context(), "peer", "account")
	var rr *transport.RelayRefused
	if !errors.As(err, &rr) || rr.Code != "relay_cap" || rr.RetryAfterMs != 5000 {
		t.Fatalf("relay refusal %v", err)
	}
	if got := c.SignalURL("pair:abc", true); !strings.HasPrefix(got, "ws://") || !strings.Contains(got, "create=1") {
		t.Fatalf("signal URL %s", got)
	}
}
