package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCA returns a CA PEM file and a TLS server whose certificate (issued by
// that CA) covers only the name "pm.bank.example", not 127.0.0.1.
func testCA(t *testing.T) (string, *httptest.Server) {
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pm"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"pm.bank.example"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	return caFile, srv
}

// Verification is on by default: the pinned CA alone is not enough, the
// certificate must also cover the server URL's host.
func TestAgentTLSVerifiesHostname(t *testing.T) {
	caFile, srv := testCA(t)
	hc, err := httpClient(caFile, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hc.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "reissue") {
		t.Fatalf("name mismatch accepted or not explained: %v", err)
	}
	// Opt-in: any name, but still only the pinned CA.
	hc, err = httpClient(caFile, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatalf("insecure_skip_hostname_check: %v", err)
	}
	resp.Body.Close()
	otherCA, _ := testCA(t)
	hc, _ = httpClient(otherCA, "", "", true)
	if _, err := hc.Get(srv.URL); err == nil {
		t.Fatal("certificate from another CA accepted with insecure_skip_hostname_check")
	}
	hc, _ = httpClient(otherCA, "", "", false)
	if _, err := hc.Get(srv.URL); err == nil {
		t.Fatal("certificate from another CA accepted")
	}
}
