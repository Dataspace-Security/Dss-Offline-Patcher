package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"offpatch/internal/pki"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"offpatch/internal/manifest"
	"offpatch/internal/repo"
	"offpatch/internal/store"
)

// writeConfig writes a minimal lab config; extra is spliced into the JSON.
func writeConfig(t *testing.T, dir, extra string) string {
	t.Helper()
	pub, _, _ := manifest.GenerateKey()
	cfg := fmt.Sprintf(`{"insecure_http": true, %s "data_dir": "data", "trusted_keys":[{"public_key": %q, "sources":["s"]}]}`, extra, manifest.EncodePublic(pub))
	p := filepath.Join(dir, "pmserver.json")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg, err := LoadConfig(writeConfig(t, dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(cfg.DataDir, 0o750)
	st, err := store.Open(filepath.Join(cfg.DataDir, "pm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rp, _ := repo.New(filepath.Join(cfg.DataDir, "repository"))
	s, err := New(cfg, st, rp, fstest.MapFS{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func enrollReq(h http.Handler, remote string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/agent/enroll", bytes.NewReader(body))
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// H3: unauthenticated enrollment has a body limit, hostname validation and
// a per-IP rate limit (loopback exempt).
func TestEnrollLimits(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	bad, _ := json.Marshal(store.EnrollRequest{Token: "enr_nope", Hostname: "pc-1"})
	if w := enrollReq(h, "192.0.2.9:1000", append(append([]byte(`{"hostname":"`), bytes.Repeat([]byte("a"), 70<<10)...), []byte(`"}`)...)); w.Code != 400 {
		t.Fatalf("oversized body: %d", w.Code)
	}
	if w := enrollReq(h, "192.0.2.9:1000", []byte(`{"token":"enr_x","hostname":"<img src=x>"}`)); w.Code != 400 || !strings.Contains(w.Body.String(), "hostname") {
		t.Fatalf("invalid hostname: %d %s", w.Code, w.Body)
	}
	for i := 0; i < enrollBurst-2; i++ {
		if w := enrollReq(h, "192.0.2.9:1000", bad); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	w := enrollReq(h, "192.0.2.9:1001", bad)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("burst exceeded: %d %v", w.Code, w.Header())
	}
	if w := enrollReq(h, "192.0.2.10:1000", bad); w.Code != 401 {
		t.Fatalf("other address must not be limited: %d", w.Code)
	}
	for i := 0; i < enrollBurst+5; i++ {
		if w := enrollReq(h, "127.0.0.1:2000", bad); w.Code != 401 {
			t.Fatalf("loopback limited at %d: %d", i, w.Code)
		}
	}
	evs, _ := s.store.ListAudit(context.Background(), store.AuditQuery{Action: "endpoint.enroll_denied"})
	if len(evs) != 3 { // 192.0.2.9, 192.0.2.10, 127.0.0.1: one each per minute
		t.Fatalf("denied enroll audit events: %d", len(evs))
	}
}

func TestIPLimiterRefill(t *testing.T) {
	now := time.Unix(0, 0)
	l := newIPLimiter(2, time.Second)
	l.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if ok, _ := l.allow("a"); !ok {
			t.Fatal("burst refused")
		}
	}
	if ok, wait := l.allow("a"); ok || wait <= 0 || wait > time.Second {
		t.Fatalf("empty bucket: ok=%v wait=%v", ok, wait)
	}
	now = now.Add(time.Second)
	if ok, _ := l.allow("a"); !ok {
		t.Fatal("token not refilled")
	}
	now = now.Add(time.Hour)
	l.prune(now)
	if len(l.buckets) != 0 {
		t.Fatal("idle bucket not pruned")
	}
}

// M5: lifecycle export pages through all events instead of capping.
func TestAllAuditPages(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	for i := 0; i < 7; i++ {
		s.store.Audit(ctx, store.Ev{Actor: "t", Action: "x.y", ObjectType: "package", ObjectID: "p1", PackageID: "p1"})
	}
	old := auditPage
	auditPage = 3
	defer func() { auditPage = old }()
	evs, err := s.allAudit(ctx, store.AuditQuery{PackageID: "p1"})
	if err != nil || len(evs) != 7 {
		t.Fatalf("got %d events (%v), want 7", len(evs), err)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i].Seq <= evs[i-1].Seq {
			t.Fatal("events out of order")
		}
	}
}

// M13: a relay that accepts and then stalls must not hang delivery.
func TestSendMailTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // never greets
		}
	}()
	old := smtpTimeout
	smtpTimeout = 300 * time.Millisecond
	defer func() { smtpTimeout = old }()
	start := time.Now()
	subject, body := alertMail(store.Alert{Severity: "critical", Kind: "k", Message: "m"}, "")
	err = (&mailer{addr: ln.Addr().String(), from: "pm@corp"}).send([]string{"ops@corp"}, subject, body)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("mail to a stalled relay: err=%v after %v", err, time.Since(start))
	}
}

func writeCert(t *testing.T, path string, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "pm"}, NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// M4: the sweep warns 30 days before the server certificate expires.
func TestServerCertExpiryAlert(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	now := time.Now()
	s.cfg.TLSCert = filepath.Join(t.TempDir(), "server.pem")
	open := func() []store.Alert {
		as, _ := s.store.ListAlerts(ctx, true)
		return as
	}
	writeCert(t, s.cfg.TLSCert, now.Add(90*24*time.Hour))
	if err := s.checkServerCert(ctx, now); err != nil || len(open()) != 0 {
		t.Fatalf("90 days left: %v %v", err, open())
	}
	writeCert(t, s.cfg.TLSCert, now.Add(10*24*time.Hour))
	if err := s.checkServerCert(ctx, now); err != nil {
		t.Fatal(err)
	}
	if as := open(); len(as) != 1 || as[0].Kind != "server_cert_expiring" || as[0].Severity != "warning" {
		t.Fatalf("10 days left: %+v", as)
	}
	writeCert(t, s.cfg.TLSCert, now.Add(-time.Hour))
	s.checkServerCert(ctx, now)
	if as := open(); len(as) != 2 || as[0].Severity != "critical" {
		t.Fatalf("expired: %+v", as)
	}
}

// Static admin tokens were removed: a config that still has them is
// refused with what to do, and so are the removed role names in SSO
// group mappings; a bearer token is not accepted as a sign-in.
func TestStaticTokensRemoved(t *testing.T) {
	for _, extra := range []string{`"admin_tokens": [],`, `"allow_static_tokens": true,`} {
		_, err := LoadConfig(writeConfig(t, t.TempDir(), extra))
		if err == nil || !strings.Contains(err.Error(), "static admin tokens were removed") || !strings.Contains(err.Error(), "email + password") {
			t.Errorf("%s: %v", extra, err)
		}
	}
	for _, role := range []string{"operator", "approver", "root"} {
		extra := `"oidc": {"issuer": "https://idp.corp", "client_id": "pm", "redirect_url": "https://pm/auth/callback", "role_groups": {"` + role + `": ["g"]}},`
		if _, err := LoadConfig(writeConfig(t, t.TempDir(), extra)); err == nil || !strings.Contains(err.Error(), `"`+role+`"`) {
			t.Errorf("role_groups %s: %v", role, err)
		}
	}
	s := newTestServer(t)
	w := do(s.Handler(), req{method: "GET", path: "/api/summary", token: "adm_0123456789abcdef"})
	if w.Code != 401 || !strings.Contains(errBody(w), "static admin tokens were removed") {
		t.Fatalf("bearer token: %d %s", w.Code, w.Body)
	}

}

// A server certificate issued while the server's clock was ahead (a bank
// server set to local time with the zone left at UTC) is refused by every
// endpoint with a correct clock: a critical alert says so and what to do.
func TestServerCertNotYetValidAlert(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	now := time.Now()
	s.cfg.TLSCert = filepath.Join(t.TempDir(), "server.pem")
	// Valid from 5 h 30 min from now (writeCert sets NotBefore = notAfter - 365 d).
	writeCert(t, s.cfg.TLSCert, now.Add(5*time.Hour+30*time.Minute+365*24*time.Hour))
	if err := s.checkServerCert(ctx, now); err != nil {
		t.Fatal(err)
	}
	as, _ := s.store.ListAlerts(ctx, true)
	if len(as) != 1 || as[0].Kind != "server_cert_not_yet_valid" || as[0].Severity != "critical" ||
		!strings.Contains(as[0].Message, "5 h 30 min from now") || !strings.Contains(as[0].Message, "reissue-server-cert") {
		t.Fatalf("alert: %+v", as)
	}
}

// The server fixes a future-dated certificate itself, while running: the
// alert sweep reissues it (same names, same CA) and new connections get the
// new one at once, without a restart. An endpoint pinning the CA connects.
func TestServerReissuesFutureCertWhileRunning(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	dir := t.TempDir()
	if err := pki.Init(dir, []string{"127.0.0.1", "pm.test"}); err != nil {
		t.Fatal(err)
	}
	ca, err := pki.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.ca, s.cfg.PKIDir = ca, dir
	s.cfg.TLSCert, s.cfg.TLSKey = filepath.Join(dir, pki.ServerCert), filepath.Join(dir, pki.ServerKey)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = s.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	// The server certificate is replaced by one issued while the clock was
	// 5 h 30 min ahead (signed by the same CA, as the server would have).
	b, _ := os.ReadFile(filepath.Join(dir, pki.CAKeyFile))
	blk, _ := pem.Decode(b)
	caKey, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nb := time.Now().Add(4*time.Hour + 30*time.Minute)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "pm"}, NotBefore: nb, NotAfter: nb.Add(365 * 24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"pm.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(s.cfg.TLSCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	kb, _ := x509.MarshalECPrivateKey(k)
	os.WriteFile(s.cfg.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)

	if err := s.checkServerCert(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	c, err := pki.LoadServerCert(dir)
	if err != nil || !c.NotBefore.Before(time.Now()) || c.SerialNumber.Cmp(big.NewInt(77)) == 0 {
		t.Fatalf("certificate not reissued: %v %+v", err, c)
	}
	if as, _ := s.store.ListAlerts(ctx, true); len(as) != 0 {
		t.Fatalf("fixed by itself, no alert expected: %+v", as)
	}
	// The replacement config keeps HTTP/2 (net/http adds it only to its own copy).
	if next := s.reissued.Load(); next == nil || !slices.Contains(next.NextProtos, "h2") || !slices.Contains(next.NextProtos, "http/1.1") {
		t.Fatalf("reissued config ALPN: %+v", next)
	}
	// A client pinning the CA connects to the running server: it gets the
	// reissued certificate (the old one would be "not yet valid").
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "pm.test"}}}
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatalf("client after reissue: %v", err)
	}
	resp.Body.Close()
}

// Only the internal certificate (pki_dir/server.pem) is reissued by the
// server: another certificate kept in the PKI directory raises the alert
// instead of being "fixed" over and over.
func TestRenewTLSOnlyInternalCert(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	if err := pki.Init(dir, []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.Load(dir)
	s.ca, s.cfg.PKIDir = ca, dir
	s.cfg.TLSCert, s.cfg.TLSKey = filepath.Join(dir, "bank.pem"), filepath.Join(dir, "bank.key")
	writeCert(t, s.cfg.TLSCert, time.Now().Add(5*time.Hour+365*24*time.Hour)) // starts in 5 h
	if err := s.checkServerCert(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if as, _ := s.store.ListAlerts(context.Background(), true); len(as) != 1 || as[0].Kind != "server_cert_not_yet_valid" {
		t.Fatalf("external certificate: want the alert, got %+v", as)
	}
	if s.reissued.Load() != nil {
		t.Fatal("external certificate replaced in memory")
	}
}

// The startup auto-heal and the sweep's reissue never interleave their
// writes: whatever runs at once, server.pem and server.key stay a pair.
func TestConcurrentReissueKeepsPair(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	if err := pki.Init(dir, []string{"127.0.0.1", "pm.test"}); err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.Load(dir)
	s.ca, s.cfg.PKIDir = ca, dir
	s.cfg.TLSCert, s.cfg.TLSKey = filepath.Join(dir, pki.ServerCert), filepath.Join(dir, pki.ServerKey)
	c, _ := pki.LoadServerCert(dir)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			s.certMu.Lock()
			s.reissueServerCert([]string{"127.0.0.1", "pm.test"})
			s.certMu.Unlock()
		}()
		go func() { defer wg.Done(); s.renewTLS(c) }()
	}
	wg.Wait()
	if _, err := tls.LoadX509KeyPair(s.cfg.TLSCert, s.cfg.TLSKey); err != nil {
		t.Fatalf("server.pem and server.key no longer match: %v", err)
	}
}
