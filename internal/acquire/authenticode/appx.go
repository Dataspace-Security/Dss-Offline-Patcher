package authenticode

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MSIX / APPX package signatures (AppxSignature.p7x), e.g. the winget
// source index cdn.winget.microsoft.com/cache/source2.msix that Microsoft
// signs. The signature is the same PKCS#7 SignedData as Authenticode, but
// its SpcIndirectDataContent is of type SpcSipInfo and its digest is the
// "APPX" structure: 4-byte tags each followed by a hash, among them
// AXBM = H(AppxBlockMap.xml). The block map lists the SHA-256 of every
// 64 KiB block of every file in the package, so checking AXBM here and the
// blocks of a file against the block map (VerifyBlocks) proves that file is
// exactly what the signer packaged.

var oidSpcSipInfo = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 30}

// ErrAppxDigestMismatch: the block map is not the one that was signed.
var ErrAppxDigestMismatch = errors.New("APPX signature does not cover this block map (modified after signing)")

// VerifyAppx verifies an AppxSignature.p7x over blockMap (the bytes of
// AppxBlockMap.xml): signature, signer, chain to a trusted root for code
// signing (at the verified timestamp, else now), and AXBM = H(blockMap).
func VerifyAppx(p7x, blockMap []byte, o Options) (*Result, error) {
	if o.Roots == nil {
		roots, err := DefaultRoots()
		if err != nil {
			return nil, err
		}
		o.Roots = roots
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if len(p7x) < 4 || string(p7x[:4]) != "PKCX" {
		return nil, errors.New("AppxSignature.p7x: no PKCX header")
	}
	p, err := parseSignedData(p7x[4:])
	if err != nil {
		return nil, err
	}
	res, err := verifyAppxOne(p, blockMap, o)
	if err == nil || errors.Is(err, ErrAppxDigestMismatch) {
		return res, err
	}
	nested, nerr := nestedSignatures(p)
	if nerr != nil {
		return nil, fmt.Errorf("%w (nested signatures unreadable: %v)", err, nerr)
	}
	errs := []error{err}
	for _, n := range nested {
		if res, nerr := verifyAppxOne(n, blockMap, o); nerr == nil {
			return res, nil
		} else {
			errs = append(errs, fmt.Errorf("nested signature: %w", nerr))
		}
	}
	return nil, errors.Join(errs...)
}

func verifyAppxOne(p *parsed, blockMap []byte, o Options) (*Result, error) {
	if !p.sd.ContentInfo.ContentType.Equal(oidSpcIndirectData) {
		return nil, errors.New("PKCS#7 content is not SpcIndirectDataContent")
	}
	var spc spcIndirectDataContent
	if rest, err := asn1.Unmarshal(p.sd.ContentInfo.Content.Bytes, &spc); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("SpcIndirectDataContent: %v", err)
	}
	if !spc.Data.Type.Equal(oidSpcSipInfo) {
		return nil, fmt.Errorf("signed data type %v is not an APPX package", spc.Data.Type)
	}
	h, err := hashFor(spc.MessageDigest.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	axbm, err := appxDigest(spc.MessageDigest.Digest, "AXBM", h.Size())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(axbm, digestOf(h, blockMap)) {
		return nil, ErrAppxDigestMismatch
	}
	cert, _, _, err := checkSigner(p.signer, p.certs, oidSpcIndirectData, p.content)
	if err != nil {
		return nil, err
	}
	at := o.Now
	signedAt, tsErr := timestamp(p, o.Roots)
	if tsErr == nil {
		at = signedAt
	}
	issuer, err := verifyPackageChain(cert, p.certs, o.Roots, at, o.StoreSigned)
	if err != nil {
		return nil, fmt.Errorf("package signer %q not trusted at %s: %w", cert.Subject.CommonName, at.UTC().Format(time.RFC3339), err)
	}
	tp := sha256.Sum256(cert.Raw)
	org := ""
	if len(cert.Subject.Organization) > 0 {
		org = strings.TrimSpace(cert.Subject.Organization[0])
	}
	return &Result{Signer: strings.TrimSpace(cert.Subject.CommonName), Organization: org, Subject: cert.Subject.String(), Issuer: cert.Issuer.CommonName,
		Thumbprint: hex.EncodeToString(tp[:]), Digest: strings.ToLower(strings.ReplaceAll(h.String(), "-", "")), SignedAt: signedAt,
		Leaf: cert, IssuerCert: issuer}, nil
}

// appxDigest returns the hash after tag in the APPX digest structure
// ("APPX" then 4-byte tags each followed by a size-byte hash).
func appxDigest(d []byte, tag string, size int) ([]byte, error) {
	if len(d) < 4 || string(d[:4]) != "APPX" {
		return nil, errors.New("APPX digest: no APPX header")
	}
	for p := 4; p+4+size <= len(d); p += 4 + size {
		if string(d[p:p+4]) == tag {
			return d[p+4 : p+4+size], nil
		}
	}
	return nil, fmt.Errorf("APPX digest: no %s entry", tag)
}

var (
	// oidAppPolicies: Microsoft's critical "application policies" extension,
	// which repeats the certificate's purposes for Windows. Go does not
	// process it; the purposes are checked from the EKU instead.
	oidAppPolicies = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 10}
	// oidEKUWindowsStore: packages signed through Microsoft's Store /
	// Marketplace (e.g. the winget index) carry this purpose instead of code
	// signing.
	oidEKUWindowsStore = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 76, 3, 1}
)

// verifyPackageChain checks an MSIX signer as Windows does for packages:
// the signer is for code signing or for Windows Store packages, the chain
// verifies at t to a trusted root, and that root is Microsoft's or the
// package's signer is for code signing (third-party MSIX). Only the
// application-policies extension is tolerated as critical-but-unhandled.
func verifyPackageChain(cert *x509.Certificate, certs []*x509.Certificate, roots *x509.CertPool, t time.Time, requireStore bool) (*x509.Certificate, error) {
	codeSigning, store := false, false
	for _, u := range cert.ExtKeyUsage {
		codeSigning = codeSigning || u == x509.ExtKeyUsageCodeSigning
	}
	for _, u := range cert.UnknownExtKeyUsage {
		store = store || u.Equal(oidEKUWindowsStore)
	}
	if !codeSigning && !store {
		return nil, errors.New("signer certificate is neither for code signing nor for Windows Store packages")
	}
	if requireStore && !store {
		return nil, errors.New("signer certificate is not for Windows Store packages (Microsoft signs the winget index with that purpose)")
	}
	leaf := *cert
	leaf.UnhandledCriticalExtensions = nil
	for _, id := range cert.UnhandledCriticalExtensions {
		if !id.Equal(oidAppPolicies) {
			leaf.UnhandledCriticalExtensions = append(leaf.UnhandledCriticalExtensions, id)
		}
	}
	inter := x509.NewCertPool()
	for _, c := range certs {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: t, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, err
	}
	for _, ch := range chains {
		root := ch[len(ch)-1]
		// Microsoft's own root, by fingerprint (a name can be copied).
		microsoft := microsoftRoots[sha256.Sum256(root.Raw)]
		if (store || requireStore) && !microsoft {
			continue // the Store purpose only counts under Microsoft's root
		}
		if len(ch) > 1 {
			return ch[1], nil
		}
		return root, nil
	}
	return nil, errors.New("Windows Store signer does not chain to a Microsoft root")
}
