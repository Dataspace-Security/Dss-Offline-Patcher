package peimage

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
)

// fakePE is a minimal PE32+ image: enough headers for the fields a signer
// touches, then body.
func fakePE(body string) []byte {
	b := make([]byte, 0x40+4+20+240)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x40+24:], 0x20b)
	binary.LittleEndian.PutUint32(b[0x40+24+64:], 0x1234) // checksum before signing
	return append(b, body...)
}

// sign does what signtool does to the file: pad to 8 bytes, append a
// WIN_CERTIFICATE with a PKCS#7 SignedData holding the signer's certificate,
// point the security directory at it, and update the checksum.
func sign(t *testing.T, pe []byte, cn string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: []string{"Example Bank"}},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	sd, err := asn1.Marshal(struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue
	}{1, asn1.RawValue{Class: 0, Tag: 17, IsCompound: true}, asn1.RawValue{FullBytes: mustMarshal(t, struct{ T asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}})},
		asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: der}})
	if err != nil {
		t.Fatal(err)
	}
	// ContentInfo { signedData OID, [0] EXPLICIT SignedData }, as in a real Authenticode signature.
	p7 := mustMarshal(t, struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sd}})
	if u, signed, _ := Unsigned(pe); signed {
		pe = u // a signer replaces an existing signature
	}
	out := append([]byte(nil), pe...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	off := len(out)
	wc := make([]byte, 8)
	binary.LittleEndian.PutUint32(wc, uint32(8+len(p7)))
	binary.LittleEndian.PutUint16(wc[4:], 0x0200)
	binary.LittleEndian.PutUint16(wc[6:], 0x0002)
	out = append(append(out, wc...), p7...)
	l, err := parse(pe)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(out[l.secDir:], uint32(off))
	binary.LittleEndian.PutUint32(out[l.secDir+4:], uint32(8+len(p7)))
	binary.LittleEndian.PutUint32(out[l.checksum:], 0xBEEF) // new checksum
	return out
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSameProgramSigned(t *testing.T) {
	built := fakePE("the agent program, 33 bytes long!") // not a multiple of 8: the signer pads
	signed := sign(t, built, "Example Bank Code Signing")
	if err := SameProgram(built, signed); err != nil {
		t.Fatalf("bank-signed copy of the same build: %v", err)
	}
	if s := Signer(signed); !strings.Contains(s, "Example Bank Code Signing") {
		t.Fatalf("signer: %q", s)
	}
	if err := SameProgram(built, built); err == nil || !strings.Contains(err.Error(), "no Authenticode signature") {
		t.Fatalf("unsigned file accepted: %v", err)
	}
	other := sign(t, fakePE("another program, 33 bytes long!!!"), "Example Bank Code Signing")
	if err := SameProgram(built, other); err == nil || !strings.Contains(err.Error(), "not the same program") {
		t.Fatalf("different program accepted: %v", err)
	}
	// Re-signing (or signing an already signed build) still compares the program.
	if err := SameProgram(signed, sign(t, built, "Other signer")); err != nil {
		t.Fatalf("signed build vs re-signed copy: %v", err)
	}
	if _, _, err := Unsigned([]byte("not an exe")); err == nil {
		t.Fatal("non-PE accepted")
	}
}
