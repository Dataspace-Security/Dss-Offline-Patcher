package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"offpatch/internal/agent"
)

const testToken = "enr_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// setupServer: an HTTPS server whose chain is leaf (127.0.0.1) + CA, serving
// setup.json and pmagent.exe like internal/server/bootstrap.go.
type setupServer struct {
	srv    *httptest.Server
	caPEM  string
	caFP   string
	exe    []byte
	exeSHA string // what setup.json claims
	refuse bool
}

func newSetupServer(t *testing.T) *setupServer {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "offpatch test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	s := &setupServer{caPEM: strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))), caFP: agent.CertFingerprint(caDER),
		exe: []byte("MZ pmagent test binary")}
	sum := sha256.Sum256(s.exe)
	s.exeSHA = hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if s.refuse || r.Header.Get("X-Enrollment-Token") != testToken {
			http.Error(w, `{"error":"enrollment token invalid, used or expired"}`, http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/agent-setup/bootstrap/setup.json", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			json.NewEncoder(w).Encode(agent.SetupConfig{ServerURL: s.srv.URL, ExeSHA256: s.exeSHA, Keys: []string{"BUNDLE-KEY"}, Root: "ROOT-KEY", CA: s.caPEM})
		}
	})
	mux.HandleFunc("GET /api/agent-setup/bootstrap/files/pmagent.exe", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			w.Write(s.exe)
		}
	})
	s.srv = httptest.NewUnstartedServer(mux)
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *setupServer) code() agent.SetupCode {
	return agent.SetupCode{ServerURL: s.srv.URL, CASHA256: s.caFP, Token: testToken}
}

type fakeSetupOS struct {
	t               *testing.T
	exists, running bool
	stopsAfterStart bool
	sameCA          int
	enrollFails     bool
	runs            []string
	started         int
}

func (f *fakeSetupOS) SecureDir(dir string) error { return os.MkdirAll(dir, 0o700) }
func (f *fakeSetupOS) Service() (bool, bool, bool, error) {
	return f.exists, f.running, f.exists, nil
}
func (f *fakeSetupOS) StopService() error { f.running = false; return nil }
func (f *fakeSetupOS) StartService() error {
	if !f.exists {
		return errors.New("no service")
	}
	f.started++
	f.running = !f.stopsAfterStart
	return nil
}
func (f *fakeSetupOS) ServiceProblem() string { return "what Windows reports" }
func (f *fakeSetupOS) Run(exe string, args ...string) (string, int, error) {
	f.runs = append(f.runs, strings.Join(args, " "))
	arg := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	switch args[0] {
	case "enroll":
		if f.enrollFails {
			return "enrollment refused", 1, nil
		}
		b, _ := json.Marshal(map[string]string{"server_url": arg("-server")})
		return "enrolled as ep_1", 0, os.WriteFile(filepath.Join(arg("-state-dir"), "agent.json"), b, 0o600)
	case "service":
		f.exists = true
	case "same-ca":
		return "", f.sameCA, nil
	}
	return "", 0, nil
}

func newTestRun(t *testing.T, code agent.SetupCode, os *fakeSetupOS) (*setupRun, *[]string) {
	root := t.TempDir()
	var log []string
	return &setupRun{Code: code, Dir: filepath.Join(root, "Program Files", "offpatch"), State: filepath.Join(root, "ProgramData", "offpatch"),
		OS: os, Say: func(s string) { log = append(log, s) }, Settle: time.Millisecond}, &log
}

func TestSetupFreshInstall(t *testing.T) {
	s := newSetupServer(t)
	f := &fakeSetupOS{t: t}
	r, log := newTestRun(t, s.code(), f)
	if err := r.Do(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(*log, "\n"))
	}
	if b, _ := os.ReadFile(filepath.Join(r.Dir, "pmagent.exe")); string(b) != string(s.exe) {
		t.Fatal("pmagent.exe not installed")
	}
	if len(f.runs) != 2 || !strings.HasPrefix(f.runs[0], "enroll -server "+s.srv.URL+" -token "+testToken) ||
		!strings.Contains(f.runs[0], "-root-pubkey") || !strings.Contains(f.runs[0], "-ca ") || f.runs[1] != "service install -state-dir "+r.State {
		t.Fatalf("runs: %q", f.runs)
	}
	if b, _ := os.ReadFile(filepath.Join(r.Dir, "ca.pem")); strings.TrimSpace(string(b)) != s.caPEM {
		t.Fatal("ca.pem not written")
	}
	if !f.running || !strings.Contains(strings.Join(*log, "\n"), "Done") {
		t.Fatalf("not running: %q", *log)
	}

	// Run again: keeps the identity, repairs the service, no new enrollment.
	f.runs = nil
	r.Say = func(s string) { *log = append(*log, s) }
	if err := r.Do(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.runs) != 2 || !strings.HasPrefix(f.runs[0], "same-ca") || !strings.HasPrefix(f.runs[1], "service install") {
		t.Fatalf("re-run: %q", f.runs)
	}
	// The server's CA was replaced: enroll again, old identity kept aside.
	f.runs, f.sameCA = nil, 10
	if err := r.Do(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.runs) != 3 || !strings.HasPrefix(f.runs[1], "enroll") {
		t.Fatalf("new CA: %q", f.runs)
	}
	if m, _ := filepath.Glob(r.State + ".previous-*"); len(m) != 1 {
		t.Fatalf("previous identity: %v", m)
	}
}

func TestSetupRefusals(t *testing.T) {
	s := newSetupServer(t)
	t.Run("wrong server certificate", func(t *testing.T) {
		c := s.code()
		c.CASHA256 = strings.Repeat("A", 64)
		f := &fakeSetupOS{t: t}
		r, _ := newTestRun(t, c, f)
		err := r.Do(context.Background())
		if err == nil || !strings.Contains(err.Error(), "not the one in the setup code") {
			t.Fatalf("got %v", err)
		}
		if _, serr := os.Stat(r.Dir); serr == nil || len(f.runs) != 0 {
			t.Fatal("something was installed")
		}
	})
	t.Run("token used up", func(t *testing.T) {
		s.refuse = true
		defer func() { s.refuse = false }()
		r, _ := newTestRun(t, s.code(), &fakeSetupOS{t: t})
		if err := r.Do(context.Background()); err == nil || !strings.Contains(err.Error(), "used up or expired") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("tampered pmagent.exe", func(t *testing.T) {
		good := s.exeSHA
		s.exeSHA = strings.Repeat("0", 64)
		defer func() { s.exeSHA = good }()
		f := &fakeSetupOS{t: t}
		r, _ := newTestRun(t, s.code(), f)
		if err := r.Do(context.Background()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("got %v", err)
		}
		if _, serr := os.Stat(filepath.Join(r.Dir, "pmagent.exe")); serr == nil || len(f.runs) != 0 {
			t.Fatal("unverified pmagent.exe installed or run")
		}
	})
	t.Run("antivirus stops the service", func(t *testing.T) {
		f := &fakeSetupOS{t: t, stopsAfterStart: true}
		r, log := newTestRun(t, s.code(), f)
		if err := r.Do(context.Background()); err == nil || !strings.Contains(err.Error(), "antivirus") {
			t.Fatalf("got %v", err)
		}
		if !strings.Contains(strings.Join(*log, "\n"), "what Windows reports") {
			t.Fatal("service problem not shown")
		}
	})
	t.Run("re-enrollment with another server fails: previous identity restored", func(t *testing.T) {
		f := &fakeSetupOS{t: t, exists: true, running: true, enrollFails: true}
		r, _ := newTestRun(t, s.code(), f)
		os.MkdirAll(r.State, 0o700)
		os.WriteFile(filepath.Join(r.State, "agent.json"), []byte(`{"server_url":"https://old-lab:8443"}`), 0o600)
		if err := r.Do(context.Background()); err == nil || !strings.Contains(err.Error(), "enrollment failed") {
			t.Fatalf("got %v", err)
		}
		if old, _ := enrolledServer(r.State); old != "https://old-lab:8443" {
			t.Fatalf("previous identity not restored: %q", old)
		}
		if !f.running {
			t.Fatal("the previously running agent was not started again")
		}
	})
}

func TestSetupCodeFile(t *testing.T) {
	d := t.TempDir()
	code := agent.EncodeSetupCode(agent.SetupCode{ServerURL: "https://10.0.0.5:8443", CASHA256: strings.Repeat("AB", 32), Token: testToken})
	os.WriteFile(filepath.Join(d, "notes.txt"), []byte(code), 0o600)
	if c, _ := setupCodeFile(d); c != "" {
		t.Fatal("picked up an unrelated file")
	}
	os.WriteFile(filepath.Join(d, "DSS-Patcher-setup-code (1).txt"), []byte("Setup code:\r\n"+code+"\r\n"), 0o600)
	if c, f := setupCodeFile(d); c != code || filepath.Base(f) != "DSS-Patcher-setup-code (1).txt" {
		t.Fatal("setup code file not found")
	}
	// Another file with another code (dropped by someone else): neither is used.
	other := agent.EncodeSetupCode(agent.SetupCode{ServerURL: "https://203.0.113.9:8443", CASHA256: strings.Repeat("CD", 32), Token: testToken})
	os.WriteFile(filepath.Join(d, "DSS-Patcher-setup-code (2).txt"), []byte(other), 0o600)
	if c, _ := setupCodeFile(d); c != "" {
		t.Fatal("used one of two different setup codes")
	}
}
