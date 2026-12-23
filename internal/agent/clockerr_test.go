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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Enrollment against a server whose certificate starts in the future (its
// clock was 5 h 30 min ahead) explains the clock problem instead of only
// "certificate has expired or is not yet valid" (bank, 1 Dec 2026).
func TestCertNotYetValidExplained(t *testing.T) {
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Issued by a server whose clock read now + 5:30 (certificates start 1 h before).
	nb := now.Add(5*time.Hour + 30*time.Minute - time.Hour)
	srvTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pm"}, NotBefore: nb, NotAfter: nb.Add(365 * 24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}}}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)

	hc, err := httpClient(caFile, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hc.Get(srv.URL)
	err = explainCertTime(err, time.Now())
	if err == nil || !strings.Contains(err.Error(), "not yet valid") || !strings.Contains(err.Error(), "clock is about 5 h 30 min ahead") {
		t.Fatalf("explained error: %v", err)
	}
	// Anything else is unchanged.
	if e := explainCertTime(os.ErrNotExist, now); e != os.ErrNotExist {
		t.Fatalf("other error changed: %v", e)
	}
}

// The pinned CA itself starts in the future (created while the server's
// clock was ahead) while the server certificate is current: Go reports only
// "unknown authority", and the agent still explains it is the CA.
func TestCANotYetValidExplained(t *testing.T) {
	now := time.Now()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caNB := now.Add(2*time.Hour + 17*time.Minute)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: caNB, NotAfter: caNB.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pm"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}}}
	srv.StartTLS()
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	hc, err := httpClient(caFile, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hc.Get(srv.URL)
	err = explainCertTime(err, time.Now())
	if err == nil || !strings.Contains(err.Error(), "certificate authority (CA) starts at") || !strings.Contains(err.Error(), "replaces this CA by itself") {
		t.Fatalf("CA not explained: %v", err)
	}
	// A server certificate from another CA is still just an unknown authority.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &other.PublicKey, other)
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv2.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{oDER}, PrivateKey: other}}}
	srv2.StartTLS()
	defer srv2.Close()
	_, err = hc.Get(srv2.URL)
	if err == nil || strings.Contains(explainCertTime(err, time.Now()).Error(), "certificate authority (CA) starts") {
		t.Fatalf("foreign certificate explained as a future CA: %v", err)
	}
}
