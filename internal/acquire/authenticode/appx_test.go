package authenticode

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// Microsoft's real signature and block map of the winget index
// (cdn.winget.microsoft.com/cache/source2.msix, 1 Dec 2026). Signed through
// Microsoft's Marketplace CA (Windows Store purpose, critical application-
// policies extension), timestamped, chained to Microsoft Root CA 2011.
func TestVerifyAppxRealWingetIndex(t *testing.T) {
	sig, err := os.ReadFile("testdata/winget-source2.p7x")
	if err != nil {
		t.Fatal(err)
	}
	bm, err := os.ReadFile("testdata/winget-source2.blockmap.xml")
	if err != nil {
		t.Fatal(err)
	}
	// As the winget index is checked: Store purpose, Microsoft's own root only.
	if _, err := VerifyAppx(sig, bm, Options{Now: time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC), Roots: EmbeddedRoots(), StoreSigned: true}); err != nil {
		t.Fatalf("real index, Store-signed check: %v", err)
	}
	res, err := VerifyAppx(sig, bm, Options{Now: time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Organization != "Microsoft Corporation" || !strings.Contains(res.Issuer, "Marketplace") || res.SignedAt.IsZero() || res.Digest != "sha256" {
		t.Fatalf("result: %+v", res)
	}
	// One byte of the block map changed: not what was signed.
	bad := bytes.Replace(bm, []byte("Hash=\""), []byte("Hash=\"A"), 1)
	if _, err := VerifyAppx(sig, bad, Options{}); !errors.Is(err, ErrAppxDigestMismatch) {
		t.Fatalf("modified block map: %v", err)
	}
	// Without Microsoft's roots the signer is not trusted.
	if _, err := VerifyAppx(sig, bm, Options{Roots: emptyPool()}); err == nil {
		t.Fatal("verified without any trusted root")
	}
	if _, err := VerifyAppx(sig[4:], bm, Options{}); err == nil {
		t.Fatal("no PKCX header accepted")
	}
}

func emptyPool() *x509.CertPool { return x509.NewCertPool() }

// A root that only claims to be Microsoft's (same name, e.g. a TLS-inspecting
// proxy's CA in the system store) never vouches for a Store-signed package.
func TestStoreSignedNeedsMicrosoftsOwnRoot(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name := pkix.Name{Organization: []string{"Microsoft Corporation"}, CommonName: "Microsoft Root Certificate Authority 2011"}
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &key.PublicKey, key)
	root, _ := x509.ParseCertificate(rootDER)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{"Microsoft Corporation"}, CommonName: "Microsoft Corporation"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidEKUWindowsStore}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, root, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(leafDER)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := verifyPackageChain(leaf, nil, pool, time.Now(), true); err == nil {
		t.Fatal("a look-alike Microsoft root was accepted for a Store-signed package")
	}
	// Without the Store requirement, a code-signing leaf chaining to a trusted root passes (other MSIX use).
	if _, err := verifyPackageChain(leaf, nil, pool, time.Now(), false); err != nil && !strings.Contains(err.Error(), "Microsoft root") {
		t.Fatalf("unexpected: %v", err)
	}
}
