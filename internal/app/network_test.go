package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"

	"github.com/tarrasmart/tarra-link/internal/plane"
)

// Only a real network failure reads as offline; a decode error, a keychain error or a plain error keeps its own words
// (2026-12-05).
func TestIsNetworkOnlyForRealNetworkFailures(t *testing.T) {
	timeout := &url.Error{Op: "Post", URL: "https://x", Err: context.DeadlineExceeded}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"refused connection", &url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}, true},
		{"dns", &url.Error{Op: "Post", URL: "https://x", Err: &net.DNSError{Err: "no such host", Name: "x"}}, true},
		{"timeout", timeout, timeout.Timeout()},
		{"plane refusal", &plane.Error{Status: 403, Code: "app_check_failed"}, false},
		{"decode error", fmt.Errorf("decode: %w", errors.New("unexpected end of JSON input")), false},
		{"keychain error", errors.New("the keychain refused the write"), false},
		{"url error without a network cause", &url.Error{Op: "Post", URL: "https://x", Err: errors.New("unsupported protocol scheme")}, false},
	}
	for _, c := range cases {
		if got := isNetwork(c.err); got != c.want {
			t.Errorf("%s: isNetwork = %v, want %v", c.name, got, c.want)
		}
	}
}
