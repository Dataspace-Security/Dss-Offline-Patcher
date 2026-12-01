package acquire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// GitHub answers 429 when anonymous clients ask too often (bank, 1 Dec 2026:
// "Import failed: winget manifest … HTTP 429"). A manifest fetch now retries,
// waiting as long as Retry-After says (capped), and a 404 is still "not found".
func TestManifestRetriesRateLimit(t *testing.T) {
	savedB, savedMax := RetryBackoff, RetryAfterMax
	RetryBackoff = func(int) time.Duration { return time.Millisecond }
	RetryAfterMax = 50 * time.Millisecond
	defer func() { RetryBackoff, RetryAfterMax = savedB, savedMax }()
	var calls atomic.Int32
	var waited time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing.yaml":
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) <= 3 {
			w.Header().Set("Retry-After", "1") // 1 s, capped to 50 ms here
			w.WriteHeader(http.StatusTooManyRequests)
			waited = time.Now()
			return
		}
		w.Write([]byte("PackageIdentifier: Google.Chrome.EXE\n"))
	}))
	defer srv.Close()
	start := time.Now()
	b, err := getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml")
	if err != nil || len(b) == 0 {
		t.Fatalf("after three 429s: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls: %d", calls.Load())
	}
	if el := time.Since(start); el < 3*40*time.Millisecond {
		t.Fatalf("Retry-After not honoured: %v", el)
	}
	_ = waited
	if _, err := getManifest(context.Background(), srv.Client(), srv.URL+"/missing.yaml"); err != ErrWingetNotFound {
		t.Fatalf("404: %v", err)
	}
	// Always 429: a rate-limit error after the attempts, recognisable as such.
	calls.Store(-100)
	if _, err := getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml"); !IsRateLimited(err) {
		t.Fatalf("persistent 429: %v", err)
	}
}

// The token goes to GitHub's hosts only.
func TestGitHubTokenOnlyToGitHub(t *testing.T) {
	saved := GitHubToken
	GitHubToken = "ghp_example"
	defer func() { GitHubToken = saved }()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	doReadOnce(srv.Client(), req, 1<<10)
	if got != "" {
		t.Fatalf("token sent to a non-GitHub host: %q", got)
	}
	for _, h := range []string{"raw.githubusercontent.com", "api.github.com", "GitHub.com"} {
		if !githubHost(h) {
			t.Errorf("%s not treated as GitHub", h)
		}
	}
	if githubHost("raw.githubusercontent.com.evil.example") {
		t.Error("look-alike host treated as GitHub")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if d := parseRetryAfter("30", now); d != 30*time.Second {
		t.Errorf("seconds: %v", d)
	}
	if d := parseRetryAfter(now.Add(time.Minute).Format(http.TimeFormat), now); d != time.Minute {
		t.Errorf("date: %v", d)
	}
	if d := parseRetryAfter("soon", now); d != 0 {
		t.Errorf("junk: %v", d)
	}
}
