// Package acquire automates patch acquisition in the CONNECTED acquisition
// zone: it searches the Microsoft Update Catalog, reads the MSRC security
// update feed, downloads vendor files with resume and hash verification, and
// writes spec.json entries for `pmctl build`.
//
// Nothing in this package may run in the isolated zone. Everything fetched
// from the internet is treated as untrusted data: pages are only parsed with
// size limits, and downloaded files are only hashed, never executed.
package acquire

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultUserAgent identifies the tool to Microsoft endpoints.
	DefaultUserAgent = "offpatch-pmctl/1 (+acquisition zone)"
	// maxPageBytes bounds catalog HTML responses.
	maxPageBytes = 16 << 20
	// maxJSONBytes bounds MSRC CVRF documents (a month is ~25 MiB).
	maxJSONBytes = 256 << 20
)

// DefaultHTTPClient returns a client for page/API requests with conservative
// timeouts. Downloads derive a client from it without the overall timeout
// (large files) but with an idle-read watchdog instead.
func DefaultHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          10,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{Transport: tr, Timeout: 2 * time.Minute, CheckRedirect: httpsOnlyRedirect}
}

// httpsOnlyRedirect refuses redirects that would downgrade to plain HTTP.
func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL.Redacted())
	}
	return nil
}

func clientOrDefault(c *http.Client) *http.Client {
	if c == nil {
		return DefaultHTTPClient()
	}
	return c
}

// HTTPStatusError is a non-200 answer to a page/API request.
type HTTPStatusError struct {
	Method, URL string
	Code        int
	// RetryAfter: the server's Retry-After on a 429 or 503 (0 if none).
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.URL, e.Code)
}

// IsRateLimited reports whether err is an HTTP 429 (too many requests), e.g.
// GitHub limiting raw.githubusercontent.com for unauthenticated clients.
func IsRateLimited(err error) bool {
	var he *HTTPStatusError
	return errors.As(err, &he) && he.Code == http.StatusTooManyRequests
}

// GitHubToken, when set (acquire.json github_token_file), authenticates
// requests to GitHub's own hosts: GitHub then allows far more requests per
// hour than for anonymous clients (the winget manifests live there). It is
// only sent to those hosts; Go drops it on a redirect to another host.
var GitHubToken string

func githubHost(h string) bool {
	switch strings.ToLower(h) {
	case "raw.githubusercontent.com", "api.github.com", "github.com":
		return true
	}
	return false
}

// RetryAfterMax caps how long one wait for a server's Retry-After may be.
var RetryAfterMax = 2 * time.Minute

// rateLimitAttempts: a 429 is retried more often than other failures (a
// rate limit clears with time; a broken server usually does not).
const rateLimitAttempts = 5

func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		if n > 365*24*3600 {
			n = 365 * 24 * 3600 // (a larger value would overflow time.Duration and read as "no wait")
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// IsNotFound reports whether err is an HTTP 404 from doRead.
func IsNotFound(err error) bool {
	var he *HTTPStatusError
	return errors.As(err, &he) && he.Code == http.StatusNotFound
}

// Retry policy for page/API GETs and POSTs (catalog, MSRC): transient
// failures (transport errors, timeouts, 429 and 5xx) are retried.
const readAttempts = 3

// RetryBackoff is the wait before retry n (1-based); tests shorten it.
// retryJitter spreads it (so parallel workers do not retry in step).
var RetryBackoff = func(n int) time.Duration { return time.Duration(n*n) * 2 * time.Second }

var retryJitter = func(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d/2 + rand.N(d) // 0.5x to 1.5x
}

// ErrNoRetry marks an error that another attempt cannot fix (see NoRetry).
var ErrNoRetry = errors.New("not retried")

type noRetryError struct{ error }

func (e *noRetryError) Unwrap() error        { return e.error }
func (e *noRetryError) Is(target error) bool { return target == ErrNoRetry }

// NoRetry wraps err (same text) so that requests and downloads failing with
// it are not retried, e.g. a caller's own per-run download limit.
func NoRetry(err error) error { return &noRetryError{err} }

// permanent: failures retrying cannot change: our own decisions (network
// policy, paused site, NoRetry, a local disk error) and certificate errors
// (an untrusted, expired or wrong-name certificate stays so for the run).
func permanent(err error) bool {
	if errors.Is(err, ErrHostPaused) || errors.Is(err, ErrNetworkRefused) || errors.Is(err, ErrNoRetry) || errors.Is(err, errLocalWrite) {
		return true
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &hn) || errors.As(err, &cv)
}

func retryable(err error) bool {
	if permanent(err) {
		return false
	}
	var he *HTTPStatusError
	if errors.As(err, &he) {
		return he.Code == http.StatusTooManyRequests || he.Code >= 500
	}
	return err != nil
}

// waitRetry waits before retry n (1-based) after lastErr: the jittered
// backoff, or the server's Retry-After when longer. A Retry-After beyond
// RetryAfterMax is not waited for: the error says so and the item is tried
// again next run. Cancelling ctx returns lastErr.
func waitRetry(ctx context.Context, n int, lastErr error) error {
	wait := retryJitter(RetryBackoff(n))
	var he *HTTPStatusError
	if errors.As(lastErr, &he) && he.RetryAfter > wait {
		if he.RetryAfter > RetryAfterMax {
			return fmt.Errorf("%w; the site asked to wait %s (more than the %s limit), next run will retry",
				lastErr, he.RetryAfter.Round(time.Second), RetryAfterMax)
		}
		wait = he.RetryAfter // the server said when to come back
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return lastErr
	case <-t.C:
		return nil
	}
}

// doRead performs req and returns the body (bounded by limit) for a 200
// response, retrying transient failures up to readAttempts times
// (rateLimitAttempts once the site answered 429).
func doRead(ctx context.Context, hc *http.Client, req *http.Request, limit int64) ([]byte, error) {
	attempts := readAttempts
	for attempt := 1; ; attempt++ {
		r := req.Clone(ctx)
		if req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			r.Body = body
		}
		b, err := doReadOnce(hc, r, limit)
		if err == nil {
			return b, nil
		}
		if ctx.Err() != nil || !retryable(err) {
			return nil, err
		}
		if IsRateLimited(err) {
			attempts = rateLimitAttempts
		}
		if attempt >= attempts {
			return nil, fmt.Errorf("%w (after %d attempts)", err, attempt)
		}
		if werr := waitRetry(ctx, attempt, err); werr != nil {
			return nil, werr
		}
	}
}

func doReadOnce(hc *http.Client, req *http.Request, limit int64) ([]byte, error) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", DefaultUserAgent)
	}
	if GitHubToken != "" && githubHost(req.URL.Hostname()) && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+GitHubToken)
	}
	resp, err := clientOrDefault(hc).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		e := &HTTPStatusError{Method: req.Method, URL: req.URL.Redacted(), Code: resp.StatusCode}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		}
		return nil, e
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: response larger than %d bytes", req.URL.Redacted(), limit)
	}
	return b, nil
}
