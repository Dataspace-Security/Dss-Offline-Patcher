package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"offpatch/internal/acquire"
)

func TestDoctorProbe(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/busy":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/missing":
			http.NotFound(w, r)
		default:
			if r.Header.Get("Range") != "bytes=0-0" {
				t.Errorf("probe asked for %q, not one byte", r.Header.Get("Range"))
			}
			w.WriteHeader(http.StatusPartialContent)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	ok := doctorProbe(ctx, srv.Client(), srv.URL+"/index")
	if !ok.OK || ok.HTTP != "206" || ok.Issuer == "-" || ok.DNS != "1 addr" {
		t.Fatalf("%+v", ok)
	}
	if r := doctorProbe(ctx, srv.Client(), srv.URL+"/missing"); !r.OK {
		t.Fatalf("a 404 means reachable: %+v", r)
	}
	if r := doctorProbe(ctx, srv.Client(), srv.URL+"/busy"); r.OK || !strings.Contains(r.Problem, "HTTP 429") || !strings.Contains(r.Problem, "retry after 60") {
		t.Fatalf("%+v", r)
	}
	// A client that does not trust the server's CA: what inspection without
	// the firewall's CA installed looks like.
	r := doctorProbe(ctx, &http.Client{}, srv.URL+"/index")
	if r.OK || !strings.Contains(r.Problem, "certificate not trusted") {
		t.Fatalf("%+v", r)
	}
	var out bytes.Buffer
	if failed := printDoctor(&out, []doctorResult{ok, r}); failed != 1 || !strings.Contains(out.String(), "1 of 2 sites reachable") {
		t.Fatalf("%d\n%s", failed, out.String())
	}
}

func TestDoctorTLSInspection(t *testing.T) {
	public := []doctorResult{
		{Host: "cdn.winget.microsoft.com", Issuer: "Microsoft Azure RSA TLS Issuing CA 04", Root: "DigiCert Global Root G2"},
		{Host: "raw.githubusercontent.com", Issuer: "Sectigo RSA Domain Validation Secure Server CA", Root: "USERTrust RSA Certification Authority"},
		{Host: "api.msrc.microsoft.com", Issuer: "Microsoft Azure RSA TLS Issuing CA 03", Root: "DigiCert Global Root G2"},
	}
	if why := tlsInspection(public); why != "" {
		t.Fatalf("public CAs flagged: %s", why)
	}
	same := []doctorResult{{Host: "a", Issuer: "Bank Proxy CA"}, {Host: "b", Issuer: "Bank Proxy CA"}, {Host: "c", Issuer: "Bank Proxy CA"}}
	if why := tlsInspection(same); !strings.Contains(why, "all 3 sites") {
		t.Fatalf("one issuer for all: %q", why)
	}
	vendor := append(public[:1:1], doctorResult{Host: "x", Issuer: "FortiGate CA", Root: "Fortinet"})
	if why := tlsInspection(vendor); !strings.Contains(why, "FortiGate") {
		t.Fatalf("firewall CA: %q", why)
	}
}

func TestDoctorTargets(t *testing.T) {
	c := &autoConfig{AllowedSourceHosts: []string{"default", "mirror.bank.example", "*.cdn.example"}}
	c.Apps = append(c.Apps, autoApp{DownloadURL: "https://dl.vendor.example/{version}/setup.exe"})
	c.Apps[0].Version.URL = "https://api.vendor.example/latest"
	got := strings.Join(doctorTargets(c), " ")
	for _, want := range []string{"https://cdn.winget.microsoft.com/cache/source2.msix", "https://raw.githubusercontent.com/", "https://www.catalog.update.microsoft.com/",
		"https://api.msrc.microsoft.com/", "https://api.vendor.example/latest", "https://dl.vendor.example/", "https://mirror.bank.example/"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "cdn.example") || strings.Contains(got, "{version}") {
		t.Errorf("wildcard or template probed: %s", got)
	}
}

// Every site pmctl auto talks to is counted; failed and paused sites become
// warnings (shown in the console with the run).
func TestSourceHealthWarnings(t *testing.T) {
	saved := acquire.RetryBackoff
	acquire.RetryBackoff = func(int) time.Duration { return time.Millisecond }
	defer func() { acquire.RetryBackoff = saved }()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer good.Close()
	c := &autoConfig{}
	hc := c.healthFor().Client(nil)
	for _, u := range []string{bad.URL, bad.URL, good.URL} {
		req, _ := http.NewRequest("GET", u, nil)
		if resp, err := hc.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	var rep autoReport
	sourceHealth(c, &rep)
	if len(rep.SourceHealth) != 2 || len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "2 of 2 requests failed (2 rate-limited); last: HTTP 429") {
		t.Fatalf("%+v %q", rep.SourceHealth, rep.Warnings)
	}
	for range 3 {
		req, _ := http.NewRequest("GET", bad.URL, nil)
		if resp, err := hc.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	rep = autoReport{}
	sourceHealth(c, &rep)
	if !strings.Contains(rep.Warnings[0], "paused for the rest of the run: 5 failed attempts in a row") {
		t.Fatalf("%q", rep.Warnings)
	}
}

// A failed item reports its network cause and the latest time a site asked
// us to wait, so the console can say when it is tried again.
func TestItemRetryFields(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 2, 0, 0, time.UTC)
	o := classify(fmt.Errorf("winget manifest: %w", &acquire.HTTPStatusError{Code: 429, RetryAfter: time.Minute}))
	if o.result != "failed" || o.cause != acquire.CauseRateLimited || o.retryAt.IsZero() {
		t.Fatalf("%+v", o)
	}
	it := requestItem{kind: "app", key: "Google.Chrome", version: "158.0", parts: []itemPart{
		{arch: "x64", out: itemOutcome{result: "failed", reason: "HTTP 429", cause: acquire.CauseRateLimited, retryAt: at.Add(-time.Minute)}},
		{arch: "x86", out: itemOutcome{result: "failed", reason: "paused", cause: acquire.CauseSitePaused, retryAt: at}},
	}}
	r := mergeParts("req-1", it)
	if r.Result != "failed" || r.Cause != acquire.CauseRateLimited || r.RetryAfter != "2026-12-01T10:02:00Z" {
		t.Fatalf("%+v", r)
	}
	it.parts[0].out = itemOutcome{result: "fetched"}
	it.parts[1].out = itemOutcome{result: "fetched"}
	if r := mergeParts("req-1", it); r.Cause != "" || r.RetryAfter != "" {
		t.Fatalf("fetched item with retry fields: %+v", r)
	}
}
