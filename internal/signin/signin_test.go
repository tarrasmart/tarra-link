package signin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// deviceClients records the client_id of each device-code request the fake Google answered.
var deviceClients []string

func fakeGoogle(t *testing.T) *httptest.Server {
	t.Helper()
	deviceClients = nil
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			t.Error("no PKCE")
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=auth-code&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "auth-code" || r.Form.Get("code_verifier") == "" {
				t.Error("code exchange")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": "google-id"})
		default:
			polls++
			if polls < 2 {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": "google-id"})
		}
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") == "desktop-only" {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
			return
		}
		deviceClients = append(deviceClients, r.Form.Get("client_id"))
		_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "dc", "user_code": "ABCD-EFGH", "verification_url": "https://www.google.com/device", "interval": 0, "expires_in": 60})
	})
	mux.HandleFunc("/idp", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "web-key" {
			t.Error("no Firebase key")
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !strings.Contains(body["postBody"].(string), "id_token=google-id") {
			t.Error("no Google ID token")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"idToken": "firebase-id"})
	})
	srv := httptest.NewServer(mux)
	authURL, tokenURL, deviceCodeURL, idpURL = srv.URL+"/auth", srv.URL+"/token", srv.URL+"/device", srv.URL+"/idp"
	t.Cleanup(srv.Close)
	return srv
}

func TestSignInWithBrowserAndWithout(t *testing.T) {
	srv := fakeGoogle(t)
	var printed strings.Builder
	cfg := &Config{
		ClientID: "client", ClientSecret: "secret", FirebaseKey: "web-key", HTTP: srv.Client(),
		Print: func(f string, a ...any) { printed.WriteString(f) },
		Browser: func(u string) bool {
			go func() {
				resp, err := srv.Client().Get(u)
				if err == nil {
					resp.Body.Close()
				}
			}()
			return true
		},
	}
	tok, err := cfg.FirebaseToken(context.Background(), true)
	if err != nil || tok != "firebase-id" {
		t.Fatalf("browser sign-in %q %v", tok, err)
	}
	tok, err = cfg.FirebaseToken(context.Background(), false)
	if err != nil || tok != "firebase-id" {
		t.Fatalf("device sign-in %q %v", tok, err)
	}
	if _, err := (&Config{}).FirebaseToken(context.Background(), true); err != ErrNotConfigured {
		t.Fatal("a build without a client signed in")
	}
}

// Google's device flow takes only a "TVs and Limited Input devices" client, so a computer without a browser
// signs in with the build's device client, and a refusal of the client says what to do instead of an OAuth word.
func TestSignInWithoutABrowserUsesTheDeviceClient(t *testing.T) {
	srv := fakeGoogle(t)
	cfg := &Config{
		ClientID: "desktop", ClientSecret: "secret", DeviceClientID: "tv", DeviceClientSecret: "tv-secret",
		FirebaseKey: "web-key", HTTP: srv.Client(), Print: func(string, ...any) {},
	}
	tok, err := cfg.FirebaseToken(context.Background(), false)
	if err != nil || tok != "firebase-id" {
		t.Fatalf("device sign-in %q %v", tok, err)
	}
	if len(deviceClients) != 1 || deviceClients[0] != "tv" {
		t.Fatalf("device flow used %v, want the device client", deviceClients)
	}
	refused := &Config{ClientID: "desktop-only", FirebaseKey: "web-key", HTTP: srv.Client(), Print: func(string, ...any) {}}
	if _, err := refused.FirebaseToken(context.Background(), false); err != ErrNoDeviceSignIn {
		t.Fatalf("a refused client gave %v", err)
	}
}

// A computer whose browser does not start (WSL, a Linux desktop without xdg-open) falls back to the
// sign-in on another device instead of failing with "no browser".
func TestABrowserThatDoesNotStartFallsBackToTheDeviceFlow(t *testing.T) {
	srv := fakeGoogle(t)
	var printed strings.Builder
	cfg := &Config{
		ClientID: "desktop", ClientSecret: "secret", FirebaseKey: "web-key", HTTP: srv.Client(),
		Print:   func(f string, a ...any) { printed.WriteString(fmt.Sprintf(f, a...)) },
		Browser: func(string) bool { return false },
	}
	tok, err := cfg.FirebaseToken(context.Background(), true)
	if err != nil || tok != "firebase-id" {
		t.Fatalf("sign-in %q %v", tok, err)
	}
	if len(deviceClients) != 1 || !strings.Contains(printed.String(), "ABCD-EFGH") {
		t.Fatalf("no device flow: %v %q", deviceClients, printed.String())
	}
}
