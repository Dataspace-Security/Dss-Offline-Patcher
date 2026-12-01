package acquire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastRetries(t *testing.T) {
	t.Helper()
	oldB, oldJ := RetryBackoff, retryJitter
	RetryBackoff = func(int) time.Duration { return time.Millisecond }
	retryJitter = func(d time.Duration) time.Duration { return d }
	t.Cleanup(func() { RetryBackoff, retryJitter = oldB, oldJ })
}

// At most MaxPerHost requests to one site at a time, a slot being held
// until the body is closed; another site is not held up.
func TestHostHealthConcurrency(t *testing.T) {
	var cur, peak atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		cur.Add(-1)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("other")) }))
	defer other.Close()

	h := &HostHealth{MaxPerHost: 2}
	hc := h.Client(srv.Client())
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("GET", srv.URL, nil)
			if _, err := doRead(context.Background(), hc, req, 1<<10); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	// Six waiting on srv; another site still goes straight through.
	req, _ := http.NewRequest("GET", other.URL, nil)
	if b, err := doRead(context.Background(), h.Client(other.Client()), req, 1<<10); err != nil || string(b) != "other" {
		t.Fatalf("other site blocked: %q %v", b, err)
	}
	close(release)
	wg.Wait()
	if p := peak.Load(); p != 2 {
		t.Fatalf("peak concurrency %d, want 2", p)
	}
	st := h.Snapshot()
	if len(st) != 2 || st[0].Requests+st[1].Requests != 7 || st[0].Failures+st[1].Failures != 0 {
		t.Fatalf("%+v", st)
	}
}

// A site failing FailLimit attempts in a row is paused for the run: later
// requests fail at once with ErrHostPaused, without reaching it.
func TestHostHealthCircuitBreaker(t *testing.T) {
	fastRetries(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	h := &HostHealth{}
	hc := h.Client(srv.Client())
	get := func() error {
		req, _ := http.NewRequest("GET", srv.URL+"/x", nil)
		_, err := doRead(context.Background(), hc, req, 1<<10)
		return err
	}
	if err := get(); err == nil || errors.Is(err, ErrHostPaused) {
		t.Fatalf("first request (3 attempts): %v", err)
	}
	// Two more attempts reach the limit of 5; the third is not sent.
	err := get()
	if !errors.Is(err, ErrHostPaused) || calls.Load() != DefaultFailLimit {
		t.Fatalf("second request: %v after %d calls", err, calls.Load())
	}
	if err := get(); !errors.Is(err, ErrHostPaused) || calls.Load() != DefaultFailLimit {
		t.Fatalf("paused site reached: %v, %d calls", err, calls.Load())
	}
	if !strings.Contains(err.Error(), "5 failed attempts in a row (last: HTTP 502)") {
		t.Fatalf("reason: %v", err)
	}
	st := h.Snapshot()
	if len(st) != 1 || !st[0].Paused || st[0].Requests != 5 || st[0].Failures != 5 {
		t.Fatalf("%+v", st)
	}
}

// Success resets the count: intermittent failures never pause a site.
func TestHostHealthResetOnSuccess(t *testing.T) {
	fastRetries(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%3 != 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	h := &HostHealth{}
	hc := h.Client(srv.Client())
	for i := range 5 {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		if _, err := doRead(context.Background(), hc, req, 1<<10); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if st := h.Snapshot(); st[0].Paused || st[0].Failures != 10 || st[0].Requests != 15 {
		t.Fatalf("%+v", st)
	}
}

// A site asking to wait longer than RetryAfterMax is paused at once; 404s
// are answers, not failures.
func TestHostHealthLongRetryAfter(t *testing.T) {
	fastRetries(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	h := &HostHealth{}
	hc := h.Client(srv.Client())
	for range 3 {
		req, _ := http.NewRequest("GET", srv.URL+"/missing", nil)
		if _, err := doRead(context.Background(), hc, req, 1<<10); !IsNotFound(err) {
			t.Fatal(err)
		}
	}
	req, _ := http.NewRequest("GET", srv.URL+"/m", nil)
	if _, err := doRead(context.Background(), hc, req, 1<<10); !IsRateLimited(err) || calls.Load() != 4 {
		t.Fatalf("%v after %d calls", err, calls.Load())
	}
	req, _ = http.NewRequest("GET", srv.URL+"/missing", nil)
	if _, err := doRead(context.Background(), hc, req, 1<<10); !errors.Is(err, ErrHostPaused) || !strings.Contains(err.Error(), "asked to wait 1h0m0s") {
		t.Fatalf("not paused: %v", err)
	}
	if st := h.Snapshot(); st[0].RateLimited != 1 || st[0].Failures != 1 || st[0].Requests != 4 {
		t.Fatalf("%+v", st)
	}
}

// A download whose connection breaks is retried in the same run and resumes
// where it stopped; a paused site is not retried.
func TestDownloadRetriesAndResumes(t *testing.T) {
	fastRetries(t)
	body := strings.Repeat("0123456789", 10_000)
	var calls atomic.Int32
	var ranges []string
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range"))
		mu.Unlock()
		switch n {
		case 1: // half the file, then the connection drops
			w.Header().Set("Content-Length", "100000")
			w.Write([]byte(body[:50_000]))
			w.(http.Flusher).Flush()
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.ServeContent(w, r, "f.bin", time.Time{}, strings.NewReader(body))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	sum := sha256.Sum256([]byte(body))
	want := hex.EncodeToString(sum[:])
	res, err := Download(context.Background(), srv.Client(), DownloadRequest{URL: srv.URL + "/f.bin", DestDir: dir, FileName: "f.bin", SHA256: want, Size: int64(len(body))})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "f.bin"))
	if string(b) != body || !res.Resumed || calls.Load() != 3 {
		t.Fatalf("got %d bytes, resumed %v, %d calls", len(b), res.Resumed, calls.Load())
	}
	if ranges[0] != "" || ranges[2] != "bytes=50000-" {
		t.Fatalf("ranges %q", ranges)
	}

	// Through a paused site: one failure, no retries.
	h := &HostHealth{FailLimit: 1}
	calls.Store(1) // next answer: 503
	_, err = Download(context.Background(), h.Client(srv.Client()), DownloadRequest{URL: srv.URL + "/g.bin", DestDir: dir, FileName: "g.bin", SHA256: want, Size: int64(len(body))})
	if !errors.Is(err, ErrHostPaused) || calls.Load() != 2 {
		t.Fatalf("%v after %d calls", err, calls.Load())
	}
}

// Closing (or draining) a body gives the slot back exactly once.
func TestSlotBodyRelease(t *testing.T) {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	b := &slotBody{ReadCloser: io.NopCloser(strings.NewReader("x")), sem: sem}
	io.ReadAll(b)
	b.Close()
	if len(sem) != 0 {
		t.Fatal("slot not released")
	}
	sem <- struct{}{} // someone else's slot: a second Close must not take it
	b.Close()
	if len(sem) != 1 {
		t.Fatal("slot released twice")
	}
}

// Failures another attempt cannot fix are not retried: a caller's NoRetry
// error (pmctl's download limit), an untrusted certificate, a full disk.
func TestPermanentFailuresNotRetried(t *testing.T) {
	fastRetries(t)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte("x"))
	}))
	defer srv.Close()
	limit := NoRetry(errors.New("download limit reached"))
	if !errors.Is(limit, ErrNoRetry) || limit.Error() != "download limit reached" {
		t.Fatalf("%v", limit)
	}
	stop := srv.Client()
	stop.Transport = rtFunc(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, limit })
	req, _ := http.NewRequest("GET", srv.URL, nil)
	if _, err := doRead(context.Background(), stop, req, 1<<10); !errors.Is(err, ErrNoRetry) || calls.Load() != 1 {
		t.Fatalf("%v after %d calls", err, calls.Load())
	}
	calls.Store(0)
	dir := t.TempDir()
	if _, err := Download(context.Background(), stop, DownloadRequest{URL: srv.URL + "/f", DestDir: dir, FileName: "f", SHA256: strings.Repeat("0", 64)}); !errors.Is(err, ErrNoRetry) || calls.Load() != 1 {
		t.Fatalf("download: %v after %d calls", err, calls.Load())
	}
	// Untrusted certificate (plain client, test CA): one attempt each.
	calls.Store(0)
	req, _ = http.NewRequest("GET", srv.URL, nil)
	if _, err := doRead(context.Background(), &http.Client{}, req, 1<<10); err == nil || !permanent(err) {
		t.Fatalf("certificate error: %v", err)
	}
	if !permanent(fmt.Errorf("x: %w", errLocalWrite)) || permanent(io.ErrUnexpectedEOF) {
		t.Fatal("classification")
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// RetryInfo names a failure's network cause and when the site said to come
// back; the paused-site error carries the site's Retry-After.
func TestRetryInfo(t *testing.T) {
	fastRetries(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		err   error
		cause string
		at    time.Time
	}{
		{&HTTPStatusError{Code: 429, RetryAfter: 2 * time.Minute}, CauseRateLimited, now.Add(2 * time.Minute)},
		{fmt.Errorf("x: %w", &HTTPStatusError{Code: 429}), CauseRateLimited, time.Time{}},
		{&HTTPStatusError{Code: 503, RetryAfter: time.Minute}, CauseSiteError, now.Add(time.Minute)},
		{&HTTPStatusError{Code: 404}, "", time.Time{}},
		{&HostPausedError{Host: "h", Reason: "r", RetryAt: now.Add(time.Hour)}, CauseSitePaused, now.Add(time.Hour)},
		{transientError{io.ErrUnexpectedEOF}, CauseConnection, time.Time{}},
		{NoRetry(errors.New("limit")), "", time.Time{}},
		{errors.New("hash mismatch"), "", time.Time{}},
		{nil, "", time.Time{}},
	}
	for i, c := range cases {
		cause, at := RetryInfo(c.err, now)
		if cause != c.cause || !at.Equal(c.at) {
			t.Errorf("%d %v: %q %v, want %q %v", i, c.err, cause, at, c.cause, c.at)
		}
	}
	// Through HostHealth: a 429 asking for an hour pauses the site, and the
	// paused error says until when.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	h := &HostHealth{}
	hc := h.Client(srv.Client())
	for range 2 {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		doRead(context.Background(), hc, req, 1<<10)
	}
	req, _ := http.NewRequest("GET", srv.URL, nil)
	_, err := doRead(context.Background(), hc, req, 1<<10)
	cause, at := RetryInfo(err, time.Now())
	if cause != CauseSitePaused || at.Before(time.Now().Add(59*time.Minute)) || h.Snapshot()[0].RetryAt.IsZero() {
		t.Fatalf("%v: %q %v", err, cause, at)
	}
}
