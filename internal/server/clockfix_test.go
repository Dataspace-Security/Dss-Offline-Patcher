package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"offpatch/internal/pki"
)

func caKeyOf(t *testing.T, dir string) *ecdsa.PrivateKey {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, pki.CAKeyFile))
	blk, _ := pem.Decode(b)
	k, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func clientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, notBefore time.Time, life time.Duration) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "e-1"}, NotBefore: notBefore, NotAfter: notBefore.Add(life),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Endpoints enrolled while the server's clock was ahead hold certificates
// that start in the future; once the clock is fixed they are accepted (only
// this CA can issue them), within limits.
func TestVerifyClientCertFutureTolerance(t *testing.T) {
	s := newTestServer(t)
	dir := t.TempDir()
	if err := pki.Init(dir, []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.Load(dir)
	s.ca = ca
	key := caKeyOf(t, dir)
	now := time.Now()
	year := 365 * 24 * time.Hour
	if err := s.verifyClientCert([][]byte{clientCert(t, ca.Cert, key, now.Add(-time.Hour), year)}); err != nil {
		t.Fatalf("normal certificate: %v", err)
	}
	if err := s.verifyClientCert([][]byte{clientCert(t, ca.Cert, key, now.Add(4*time.Hour+30*time.Minute), year)}); err != nil {
		t.Fatalf("issued with the clock 5:30 ahead: %v", err)
	}
	if err := s.verifyClientCert([][]byte{clientCert(t, ca.Cert, key, now.Add(72*time.Hour), year)}); err == nil {
		t.Fatal("3 days in the future accepted")
	}
	if err := s.verifyClientCert([][]byte{clientCert(t, ca.Cert, key, now.Add(-2*year), year)}); err == nil {
		t.Fatal("expired certificate accepted")
	}
	other := t.TempDir()
	pki.Init(other, []string{"127.0.0.1"})
	oca, _ := pki.Load(other)
	if err := s.verifyClientCert([][]byte{clientCert(t, oca.Cert, caKeyOf(t, other), now.Add(-time.Hour), year)}); err == nil {
		t.Fatal("certificate from another CA accepted")
	}
}

// A CA created while the clock was ahead is replaced at start, but only
// once the clock is synchronized; the old files are kept.
func TestReplaceFutureCA(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	if err := pki.Init(dir, []string{"127.0.0.1", "pm.test"}); err != nil {
		t.Fatal(err)
	}
	// "now" is 2 h 17 min before the CA starts (the bank: CA from 11:49 UTC at 09:32 UTC).
	ca, _ := pki.LoadCACert(dir)
	now := ca.NotBefore.Add(-(2*time.Hour + 17*time.Minute))
	saved := clockSynchronized
	defer func() { clockSynchronized = saved }()

	unused := func(*x509.Certificate) (bool, string) { return false, "" }
	clockSynchronized = func() bool { return false }
	if done, err := replaceFutureCA(dir, now, log, unused); done || err != nil {
		t.Fatalf("unsynchronized clock: replaced=%v %v", done, err)
	}
	clockSynchronized = func() bool { return true }
	// In use (endpoints connected with it, or hold certificates from it): a
	// time source that is behind must never get a good CA replaced.
	if done, err := replaceFutureCA(dir, now, log, func(*x509.Certificate) (bool, string) { return true, "endpoints have connected with it" }); done || err != nil {
		t.Fatalf("CA in use: replaced=%v %v", done, err)
	}
	if done, err := replaceFutureCA(dir, now, log, unused); !done || err != nil {
		t.Fatalf("synchronized clock: replaced=%v %v", done, err)
	}
	nca, err := pki.LoadCACert(dir)
	if err != nil || nca.SerialNumber.Cmp(ca.SerialNumber) == 0 {
		t.Fatalf("CA not replaced: %v", err)
	}
	srv, err := pki.LoadServerCert(dir)
	if err != nil || !containsFold(srv.DNSNames, "pm.test") {
		t.Fatalf("new server certificate keeps the names: %v %+v", err, srv)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "future-dated-*", pki.CAFile)); len(m) != 1 {
		t.Fatalf("old CA kept aside: %v", m)
	}
	// A current CA is left alone.
	if done, _ := replaceFutureCA(dir, time.Now(), log, unused); done {
		t.Fatal("current CA replaced")
	}
}
