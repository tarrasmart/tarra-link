// Package update checks GitHub Releases for a newer connector at start and at most once a day; it never downloads or
// replaces anything.
package update

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// LatestURL is the release the check reads.
const LatestURL = "https://api.github.com/repos/tarrasmart/tarra-link/releases/latest"

// Checker remembers the ETag so a repeated check costs nothing (`If-None-Match`).
type Checker struct {
	HTTP      *http.Client
	UserAgent string
	URL       string
	etag      string
	latest    string
}

// Newer returns the newest released version when it is newer than current, else "".
func (c *Checker) Newer(ctx context.Context, current string) (string, error) {
	u := c.URL
	if u == "" {
		u = LatestURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.etag != "" {
		req.Header.Set("If-None-Match", c.etag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
	case http.StatusOK:
		var body struct {
			TagName string `json:"tag_name"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if json.Unmarshal(b, &body) == nil {
			c.latest = strings.TrimPrefix(strings.TrimPrefix(body.TagName, "connector-"), "v")
			c.etag = resp.Header.Get("ETag")
		}
	default:
		return "", nil
	}
	if c.latest != "" && Less(current, c.latest) {
		return c.latest, nil
	}
	return "", nil
}

// Less compares two `major.minor.patch` versions; a pre-release or unparsable part counts as 0.
func Less(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := range 3 {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func parts(v string) [3]int {
	var out [3]int
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	for i, p := range strings.SplitN(v, ".", 3) {
		out[i], _ = strconv.Atoi(p)
	}
	return out
}
