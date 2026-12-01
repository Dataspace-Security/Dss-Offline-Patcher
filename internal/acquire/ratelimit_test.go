package acquire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// GitHub answers 429 when anonymous clients ask too often (bank, 1 Dec 2026:
// "Import failed: winget manifest … HTTP 429"). A manifest fetch now retries,
// waiting as long as Retry-After says (up to RetryAfterMax; a longer wait is
// left to the next run), and a 404 is still "not found".
func TestManifestRetriesRateLimit(t *testing.T) {
	savedB, savedMax := RetryBackoff, RetryAfterMax
	RetryBackoff = func(int) time.Duration { return time.Millisecond }
	RetryAfterMax = 2 * time.Second
	defer func() { RetryBackoff, RetryAfterMax = savedB, savedMax }()
	var calls atomic.Int32
	var retryAfter atomic.Value
	retryAfter.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing.yaml":
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) <= 3 {
			if v := retryAfter.Load().(string); v != "" {
				w.Header().Set("Retry-After", v)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("PackageIdentifier: Google.Chrome.EXE\n"))
	}))
	defer srv.Close()
	// Three 429s, then the answer: more attempts than for other failures.
	b, err := getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml")
	if err != nil || len(b) == 0 {
		t.Fatalf("after three 429s: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("calls: %d", calls.Load())
	}
	// Retry-After within the limit is honoured.
	calls.Store(2)
	retryAfter.Store("1")
	start := time.Now()
	if _, err := getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml"); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("Retry-After not honoured: %v", el)
	}
	// Retry-After beyond the limit: no wait, no further attempts; still a
	// rate-limit error.
	calls.Store(0)
	retryAfter.Store("3600")
	start = time.Now()
	_, err = getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml")
	if !IsRateLimited(err) || !strings.Contains(err.Error(), "asked to wait 1h0m0s") || calls.Load() != 1 || time.Since(start) > time.Second {
		t.Fatalf("long Retry-After: %v after %d calls", err, calls.Load())
	}
	retryAfter.Store("")
	if _, err := getManifest(context.Background(), srv.Client(), srv.URL+"/missing.yaml"); err != ErrWingetNotFound {
		t.Fatalf("404: %v", err)
	}
	// Always 429: a rate-limit error after the attempts, recognisable as such.
	calls.Store(-100)
	if _, err := getManifest(context.Background(), srv.Client(), srv.URL+"/m.yaml"); !IsRateLimited(err) || !strings.Contains(err.Error(), "after 5 attempts") {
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
	if d := parseRetryAfter("10000000000", now); d < time.Hour {
		t.Fatalf("huge Retry-After read as %v (overflow)", d)
	}
	if d := parseRetryAfter("soon", now); d != 0 {
		t.Errorf("junk: %v", d)
	}
}
