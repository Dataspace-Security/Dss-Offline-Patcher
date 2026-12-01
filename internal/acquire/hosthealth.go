package acquire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Per-site limits and health for one acquisition run.
//
// Every request of a run goes through one HostHealth (pmctl wraps each
// client it builds), which:
//   - allows at most MaxPerHost requests to the same site at once (a slot
//     is held until the response body is closed, so a long download counts);
//   - counts requests, failures and rate limits per site, for the status
//     report and the console;
//   - pauses a site for the rest of the run (a circuit breaker) once
//     FailLimit attempts in a row failed (connection errors, HTTP 429 or
//     5xx), or as soon as it asks the client to wait longer than
//     RetryAfterMax. Requests to a paused site fail at once with
//     ErrHostPaused instead of piling up more failures and waits; the next
//     run starts with every site closed again.

// Defaults for HostHealth.
const (
	DefaultMaxPerHost = 4
	// DefaultFailLimit equals rateLimitAttempts: one rate-limited request
	// may use its whole retry budget before its site is paused.
	DefaultFailLimit = rateLimitAttempts
)

// ErrHostPaused: the site was paused for the rest of the run by the circuit
// breaker. Never retried.
var ErrHostPaused = errors.New("site paused for the rest of this run")

// HostPausedError names the paused site and why; RetryAt is when the site
// said it would answer again (zero if it did not say).
type HostPausedError struct {
	Host, Reason string
	RetryAt      time.Time
}

func (e *HostPausedError) Error() string {
	return fmt.Sprintf("%s paused for the rest of this run: %s", e.Host, e.Reason)
}

func (e *HostPausedError) Is(target error) bool { return target == ErrHostPaused }

// HostStat is one site's health in a run (JSON in the status report).
type HostStat struct {
	Host        string `json:"host"`
	Requests    int    `json:"requests"`
	Failures    int    `json:"failures"`
	RateLimited int    `json:"rate_limited,omitempty"`
	Paused      bool   `json:"paused,omitempty"`
	PauseReason string `json:"pause_reason,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	// RetryAt: the latest time the site asked us to come back (Retry-After
	// on a 429 or 503); zero if it never said.
	RetryAt time.Time `json:"retry_at,omitzero"`
}

// HostHealth tracks the sites of one run. The zero value is ready to use.
type HostHealth struct {
	MaxPerHost int // concurrent requests per site; 0 = DefaultMaxPerHost
	FailLimit  int // failed attempts in a row that pause a site; 0 = DefaultFailLimit

	mu    sync.Mutex
	hosts map[string]*hostState
}

type hostState struct {
	sem         chan struct{}
	stat        HostStat
	consecutive int
}

func (h *HostHealth) state(host string) *hostState {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts == nil {
		h.hosts = map[string]*hostState{}
	}
	s := h.hosts[host]
	if s == nil {
		n := h.MaxPerHost
		if n <= 0 {
			n = DefaultMaxPerHost
		}
		s = &hostState{sem: make(chan struct{}, n), stat: HostStat{Host: host}}
		h.hosts[host] = s
	}
	return s
}

func (h *HostHealth) pausedErr(s *hostState) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.stat.Paused {
		return &HostPausedError{Host: s.stat.Host, Reason: s.stat.PauseReason, RetryAt: s.stat.RetryAt}
	}
	return nil
}

func (h *HostHealth) failLimit() int {
	if h.FailLimit <= 0 {
		return DefaultFailLimit
	}
	return h.FailLimit
}

// record updates s with the outcome of one attempt.
func (h *HostHealth) record(s *hostState, req *http.Request, resp *http.Response, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := &s.stat
	if err != nil && (req.Context().Err() != nil || errors.Is(err, ErrNetworkRefused)) {
		return // cancelled by us, or refused by our own policy: not the site's fault
	}
	st.Requests++
	var why string
	switch {
	case err != nil:
		why = err.Error()
	case resp.StatusCode == http.StatusTooManyRequests:
		st.RateLimited++
		why = "HTTP 429 (too many requests)"
		ra := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		noteRetryAt(st, ra)
		if ra > RetryAfterMax {
			st.Failures++
			st.LastError = why
			h.pauseLocked(s, fmt.Sprintf("rate limited; it asked to wait %s (the limit is %s)", ra.Round(time.Second), RetryAfterMax))
			return
		}
	case resp.StatusCode >= 500:
		why = fmt.Sprintf("HTTP %d", resp.StatusCode)
		if resp.StatusCode == http.StatusServiceUnavailable {
			noteRetryAt(st, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()))
		}
	default:
		s.consecutive = 0
		return
	}
	st.Failures++
	st.LastError = why
	s.consecutive++
	if s.consecutive >= h.failLimit() {
		h.pauseLocked(s, fmt.Sprintf("%d failed attempts in a row (last: %s)", s.consecutive, why))
	}
}

func noteRetryAt(st *HostStat, ra time.Duration) {
	if ra <= 0 {
		return
	}
	if t := time.Now().Add(ra).UTC().Truncate(time.Second); t.After(st.RetryAt) {
		st.RetryAt = t
	}
}

// Retry causes (RetryInfo, the status report's per-item "cause").
const (
	CauseRateLimited = "rate_limited" // HTTP 429
	CauseSitePaused  = "site_paused"  // paused by the circuit breaker
	CauseSiteError   = "site_error"   // HTTP 5xx
	CauseConnection  = "connection"   // connection failed, broke, stalled or timed out
)

// RetryInfo says why a fetch failed in network terms (one of the Cause
// constants, "" if not a network failure) and the earliest time another try
// can work, when the site said (zero otherwise).
func RetryInfo(err error, now time.Time) (cause string, retryAt time.Time) {
	if err == nil {
		return "", time.Time{}
	}
	var pe *HostPausedError
	if errors.As(err, &pe) {
		return CauseSitePaused, pe.RetryAt
	}
	at := func(d time.Duration) time.Time {
		if d <= 0 {
			return time.Time{}
		}
		return now.Add(d).UTC().Truncate(time.Second)
	}
	var he *HTTPStatusError
	if errors.As(err, &he) {
		switch {
		case he.Code == http.StatusTooManyRequests:
			return CauseRateLimited, at(he.RetryAfter)
		case he.Code >= 500:
			return CauseSiteError, at(he.RetryAfter)
		}
		return "", time.Time{}
	}
	var te transientError
	if errors.As(err, &te) {
		return CauseConnection, time.Time{}
	}
	if permanent(err) || errors.Is(err, context.Canceled) {
		return "", time.Time{}
	}
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return CauseConnection, time.Time{}
	}
	return "", time.Time{}
}

func (h *HostHealth) pauseLocked(s *hostState, reason string) {
	if !s.stat.Paused {
		s.stat.Paused, s.stat.PauseReason = true, reason
	}
}

// Snapshot returns every site seen in the run, sorted by host.
func (h *HostHealth) Snapshot() []HostStat {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]HostStat, 0, len(h.hosts))
	for _, s := range h.hosts {
		if s.stat.Requests > 0 || s.stat.Paused {
			out = append(out, s.stat)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Client returns a copy of hc (DefaultHTTPClient if nil) whose requests go
// through h.
func (h *HostHealth) Client(hc *http.Client) *http.Client {
	c := *clientOrDefault(hc)
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	c.Transport = &healthTransport{h: h, rt: rt}
	return &c
}

type healthTransport struct {
	h  *HostHealth
	rt http.RoundTripper
}

func (t *healthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s := t.h.state(strings.ToLower(req.URL.Host))
	if err := t.h.pausedErr(s); err != nil {
		return nil, err
	}
	if err := acquireSlot(req.Context(), s.sem); err != nil {
		return nil, err
	}
	// It may have been paused while this request waited for a slot.
	if err := t.h.pausedErr(s); err != nil {
		<-s.sem
		return nil, err
	}
	resp, err := t.rt.RoundTrip(req)
	t.h.record(s, req, resp, err)
	if err != nil {
		<-s.sem
		return nil, err
	}
	resp.Body = &slotBody{ReadCloser: resp.Body, sem: s.sem}
	return resp, nil
}

func acquireSlot(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// slotBody gives the site's slot back when the body is closed or fully read.
type slotBody struct {
	io.ReadCloser
	sem  chan struct{}
	once sync.Once
}

func (b *slotBody) release() { b.once.Do(func() { <-b.sem }) }

func (b *slotBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.release()
	}
	return n, err
}

func (b *slotBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}
