// Package signin signs the connector in to the user's Google account and exchanges the Google ID token for a Firebase
// ID token: OAuth 2.0 for installed apps with PKCE and a loopback redirect when the computer has a
// browser, Google's device flow when it has none, then Identity Toolkit `accounts:signInWithIdp`. Tokens live in
// memory only and are dropped after registration.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Google and Firebase endpoints (the only hosts sign-in reaches); variables so tests can serve them.
var (
	authURL       = "https://accounts.google.com/o/oauth2/v2/auth"
	tokenURL      = "https://oauth2.googleapis.com/token"
	deviceCodeURL = "https://oauth2.googleapis.com/device/code"
	idpURL        = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp"
)

const scopes = "openid email profile"

// Config holds AI Code's public sign-in values: the "Desktop app" OAuth client and the Firebase Web API key, public
// by design.
type Config struct {
	ClientID     string
	ClientSecret string
	// DeviceClientID and DeviceClientSecret are the "TVs and Limited Input devices" client: Google's device flow
	// refuses a "Desktop app" client. Empty: the device flow tries the Desktop client.
	DeviceClientID     string
	DeviceClientSecret string
	FirebaseKey        string
	HTTP               *http.Client
	// Print shows a line to the user (standard error).
	Print func(format string, args ...any)
	// Browser opens a URL; false when no browser could be started.
	Browser func(u string) bool
}

// errNoBrowser: the system's browser could not be started.
var errNoBrowser = errors.New("no browser")

// ErrNotConfigured: the build carries no OAuth client.
var ErrNotConfigured = errors.New("this build has no sign-in client")

func (c *Config) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// HasBrowser tells whether a browser can likely open on this computer.
func HasBrowser() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	if runtime.GOOS == "linux" {
		return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
	return true
}

// OpenBrowser starts the system's browser on u.
func OpenBrowser(u string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start() == nil
}

// FirebaseToken signs in and returns a Firebase ID token.
func (c *Config) FirebaseToken(ctx context.Context, browser bool) (string, error) {
	if c.ClientID == "" || c.FirebaseKey == "" {
		return "", ErrNotConfigured
	}
	var google string
	var err error
	if browser {
		google, err = c.loopback(ctx)
		if errors.Is(err, errNoBrowser) {
			// No browser started (WSL or a Linux desktop without xdg-open): sign in on another device.
			c.Print("No browser opened on this computer.\n")
			google, err = c.deviceFlow(ctx)
		}
	} else {
		google, err = c.deviceFlow(ctx)
	}
	if err != nil {
		return "", err
	}
	return c.exchange(ctx, google)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b64(b)
}

func (c *Config) postForm(ctx context.Context, u string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("sign-in answer: HTTP %d", resp.StatusCode)
	}
	return nil
}

type tokenAnswer struct {
	IDToken string `json:"id_token"`
	Error   string `json:"error"`
}

// loopback is the authorization code flow with PKCE (S256) and a loopback redirect.
func (c *Config) loopback(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	verifier, state := random(), random()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {c.ClientID}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {scopes},
		"code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"}, "state": {state},
	}
	u := authURL + "?" + q.Encode()
	codes := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("state") != state {
			http.Error(w, "Sign-in did not match this request.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><title>tarra-link</title><p>"+html.EscapeString("Signed in. You can close this tab and go back to the terminal.")+"</p>")
		select {
		case codes <- r.URL.Query().Get("code"):
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	open := c.Browser
	if open == nil {
		open = OpenBrowser
	}
	if !open(u) {
		return "", errNoBrowser
	}
	c.Print("Sign in with Google in your browser. If it did not open, go to:\n%s\n", u)
	var code string
	select {
	case code = <-codes:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if code == "" {
		return "", errors.New("sign-in was cancelled")
	}
	var tok tokenAnswer
	err = c.postForm(ctx, tokenURL, url.Values{
		"code": {code}, "code_verifier": {verifier}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"redirect_uri": {redirect}, "grant_type": {"authorization_code"},
	}, &tok)
	if err != nil {
		return "", err
	}
	if tok.IDToken == "" {
		return "", fmt.Errorf("sign-in refused: %s", tok.Error)
	}
	return tok.IDToken, nil
}

// deviceFlow is Google's OAuth flow for limited-input devices: the user finishes on another device.
// ErrNoDeviceSignIn: Google refused this build's client for the sign-in without a browser.
var ErrNoDeviceSignIn = errors.New("google refused the sign-in without a browser")

// deviceClient is the client of the device flow: its own when the build has one, else the Desktop client.
func (c *Config) deviceClient() (id, secret string) {
	if c.DeviceClientID != "" {
		return c.DeviceClientID, c.DeviceClientSecret
	}
	return c.ClientID, c.ClientSecret
}

func (c *Config) deviceFlow(ctx context.Context) (string, error) {
	clientID, clientSecret := c.deviceClient()
	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURL string `json:"verification_url"`
		Interval        int    `json:"interval"`
		ExpiresIn       int    `json:"expires_in"`
		Error           string `json:"error"`
	}
	if err := c.postForm(ctx, deviceCodeURL, url.Values{"client_id": {clientID}, "scope": {scopes}}, &dc); err != nil {
		return "", err
	}
	if dc.DeviceCode == "" {
		if dc.Error == "invalid_client" || dc.Error == "unauthorized_client" {
			return "", ErrNoDeviceSignIn
		}
		return "", fmt.Errorf("sign-in refused: %s", dc.Error)
	}
	c.Print("On another device, open %s and enter the code %s\n", dc.VerificationURL, dc.UserCode)
	interval := time.Duration(max(dc.Interval, 5)) * time.Second
	deadline := time.Now().Add(time.Duration(max(dc.ExpiresIn, 60)) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-time.After(interval):
		case <-ctx.Done():
			return "", ctx.Err()
		}
		var tok tokenAnswer
		err := c.postForm(ctx, tokenURL, url.Values{
			"client_id": {clientID}, "client_secret": {clientSecret}, "device_code": {dc.DeviceCode},
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		}, &tok)
		if err != nil {
			return "", err
		}
		switch tok.Error {
		case "":
			if tok.IDToken != "" {
				return tok.IDToken, nil
			}
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		default:
			return "", fmt.Errorf("sign-in refused: %s", tok.Error)
		}
	}
	return "", errors.New("sign-in code expired")
}

// exchange turns a Google ID token into a Firebase ID token (Identity Toolkit).
func (c *Config) exchange(ctx context.Context, googleIDToken string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"postBody":            "id_token=" + url.QueryEscape(googleIDToken) + "&providerId=google.com",
		"requestUri":          "http://localhost",
		"returnSecureToken":   true,
		"returnIdpCredential": false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, idpURL+"?key="+url.QueryEscape(c.FirebaseKey), strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		IDToken string `json:"idToken"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK || json.Unmarshal(b, &out) != nil || out.IDToken == "" {
		return "", fmt.Errorf("Firebase refused the sign-in: HTTP %d", resp.StatusCode)
	}
	return out.IDToken, nil
}
