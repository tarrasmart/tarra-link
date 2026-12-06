package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewerVersionIsReportedNeverInstalled(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("If-None-Match") == `"e1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"e1"`)
		_, _ = w.Write([]byte(`{"tag_name":"connector-v1.2.0","assets":[]}`))
	}))
	defer srv.Close()
	c := &Checker{HTTP: srv.Client(), URL: srv.URL, UserAgent: "tarra-link/test"}
	for range 2 {
		v, err := c.Newer(context.Background(), "1.1.9")
		if err != nil || v != "1.2.0" {
			t.Fatalf("newer %q %v", v, err)
		}
	}
	if v, _ := c.Newer(context.Background(), "1.2.0"); v != "" {
		t.Fatal("same version reported as newer")
	}
	if calls != 3 || !Less("1.9.0", "1.10.0") || Less("2.0.0", "1.99.99") {
		t.Fatal("version order or ETag")
	}
}
