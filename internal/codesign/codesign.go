// Package codesign signs pmagent.exe on the bank's own server (Authenticode,
// pure Go, offline): no purchased certificate and no signing tool. The server
// creates a self-signed certificate that can only sign code; the bank's IT
// makes PCs trust it once (Group Policy: Trusted Root and Trusted Publishers),
// and endpoint security can then trust the agent by its publisher instead of
// by the hash of every build (RCA 2026-12-02: Trend Micro Apex One cleaned an
// unsigned pmagent.exe).
//
// The private key stays with root on the server (install-ubuntu.sh signs; the
// running pmserver never reads it). The signature has no timestamp (there is
// no time-stamping authority offline): it is valid while the certificate is
// (10 years).
package codesign

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	KeyFile  = "agent-signing.key" // PKCS#8 PEM, root only
	CertFile = "agent-signing.crt" // PEM
	CERFile  = "agent-signing.cer" // DER, for Windows (Group Policy, certutil)

	validity = 10 * 365 * 24 * time.Hour
)

// ErrAlreadySigned: the executable already carries a signature (e.g. the
// vendor's or the bank's); it is kept as it is.
var ErrAlreadySigned = errors.New("the executable is already signed")

// Identity is the signing certificate and key of this server.
type Identity struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Thumbprint is the certificate's SHA-1 thumbprint, as Windows shows it.
func (id *Identity) Thumbprint() string {
	s := sha1.Sum(id.Cert.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

// Create makes a new signing identity in dir (refusing to overwrite one):
// RSA 3072, self-signed, key usage digital signature, extended key usage code
// signing only (it cannot vouch for a TLS server, even when trusted as a
// root). Backdated a week so a PC whose clock is a little behind accepts it.
func Create(dir, commonName, organization string, now time.Time) (*Identity, error) {
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); err == nil {
		return nil, fmt.Errorf("%s already exists", filepath.Join(dir, KeyFile))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{organization}},
		NotBefore:             now.Add(-7 * 24 * time.Hour),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(dir, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, CERFile), der, 0o644); err != nil {
		return nil, err
	}
	return &Identity{Cert: cert, Key: key}, nil
}

func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load reads the signing identity in dir.
func Load(dir string) (*Identity, error) {
	kb, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, err
	}
	cb, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, err
	}
	kp, _ := pem.Decode(kb)
	cp, _ := pem.Decode(cb)
	if kp == nil || cp == nil {
		return nil, errors.New("signing key or certificate is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(kp.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key cannot sign")
	}
	cert, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	if pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(signer.Public()) {
		return nil, errors.New("signing key and certificate do not belong together")
	}
	return &Identity{Cert: cert, Key: signer}, nil
}

// ---- Authenticode ----

var (
	oidSignedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSpcIndirect    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}
	oidSpcPEImageData = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15}
	oidSpcStatement   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 11}
	oidSpcIndividual  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 21}
	oidSpcOpusInfo    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 12}
	oidContentType    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSA            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type peLayout struct{ checksum, secDir int }

func parsePE(b []byte) (peLayout, error) {
	var l peLayout
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return l, errors.New("not a Windows executable (no MZ header)")
	}
	pe := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if pe < 0x40 || pe+24 > len(b) || !bytes.Equal(b[pe:pe+4], []byte("PE\x00\x00")) {
		return l, errors.New("not a Windows executable (no PE header)")
	}
	opt := pe + 24
	optSize := int(binary.LittleEndian.Uint16(b[pe+20:]))
	if opt+optSize > len(b) || optSize < 2 {
		return l, errors.New("truncated optional header")
	}
	var numRVA, dirs int
	switch binary.LittleEndian.Uint16(b[opt:]) {
	case 0x10b:
		numRVA, dirs = 92, 96
	case 0x20b:
		numRVA, dirs = 108, 112
	default:
		return l, errors.New("unknown optional header")
	}
	if optSize < dirs+5*8 || binary.LittleEndian.Uint32(b[opt+numRVA:]) <= 4 {
		return l, errors.New("no certificate table directory")
	}
	l.checksum = opt + 64
	l.secDir = opt + dirs + 4*8
	if binary.LittleEndian.Uint32(b[l.secDir:]) != 0 || binary.LittleEndian.Uint32(b[l.secDir+4:]) != 0 {
		return l, ErrAlreadySigned
	}
	return l, nil
}

// SignPE returns exe with an Authenticode signature (SHA-256) by id, its
// program name shown by Windows (UAC prompt, file properties).
func SignPE(exe []byte, id *Identity, programName string) ([]byte, error) {
	l, err := parsePE(exe)
	if err != nil {
		return nil, err
	}
	b := append([]byte(nil), exe...)
	for len(b)%8 != 0 { // the certificate table starts 8-byte aligned; the padding is hashed
		b = append(b, 0)
	}
	h := sha256.New()
	h.Write(b[:l.checksum])
	h.Write(b[l.checksum+4 : l.secDir])
	h.Write(b[l.secDir+8:])
	imageDigest := h.Sum(nil)

	indirect := seq(
		seq(der(oidSpcPEImageData), spcPEImageData()),
		seq(seq(der(oidSHA256), []byte{0x05, 0x00}), tlv(0x04, imageDigest)),
	)
	// The message digest covers the SpcIndirectDataContent's contents
	// (without its SEQUENCE header), as Authenticode defines.
	_, inner := splitTLV(indirect)
	md := sha256.Sum256(inner)
	attrs := [][]byte{
		seq(der(oidContentType), tlv(0x31, der(oidSpcIndirect))),
		seq(der(oidMessageDigest), tlv(0x31, tlv(0x04, md[:]))),
		seq(der(oidSpcStatement), tlv(0x31, seq(der(oidSpcIndividual)))),
		seq(der(oidSpcOpusInfo), tlv(0x31, seq(tlv(0xa0, tlv(0x80, bmp(programName)))))),
	}
	sortDER(attrs) // DER: a SET OF is sorted
	signedAttrs := bytes.Join(attrs, nil)
	sum := sha256.Sum256(tlv(0x31, signedAttrs))
	sig, err := id.Key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if _, ok := id.Key.Public().(*rsa.PublicKey); !ok {
		return nil, errors.New("only RSA signing keys are supported")
	}
	serial, _ := asn1.Marshal(id.Cert.SerialNumber)
	signerInfo := seq(
		der(1),
		seq(id.Cert.RawIssuer, serial),
		seq(der(oidSHA256), []byte{0x05, 0x00}),
		tlv(0xa0, signedAttrs),
		seq(der(oidRSA), []byte{0x05, 0x00}),
		tlv(0x04, sig),
	)
	signedData := seq(
		der(1),
		tlv(0x31, seq(der(oidSHA256), []byte{0x05, 0x00})),
		seq(der(oidSpcIndirect), tlv(0xa0, indirect)),
		tlv(0xa0, id.Cert.Raw),
		tlv(0x31, signerInfo),
	)
	pkcs7 := seq(der(oidSignedData), tlv(0xa0, signedData))

	// WIN_CERTIFICATE (revision 2.0, PKCS#7 signed data), padded to 8 bytes.
	entry := make([]byte, 8, 8+len(pkcs7)+8)
	binary.LittleEndian.PutUint32(entry, uint32(8+len(pkcs7)))
	binary.LittleEndian.PutUint16(entry[4:], 0x0200)
	binary.LittleEndian.PutUint16(entry[6:], 0x0002)
	entry = append(entry, pkcs7...)
	for len(entry)%8 != 0 {
		entry = append(entry, 0)
	}
	if uint64(len(b))+uint64(len(entry)) > 0xffffffff {
		return nil, errors.New("executable too large to sign")
	}
	binary.LittleEndian.PutUint32(b[l.secDir:], uint32(len(b)))
	binary.LittleEndian.PutUint32(b[l.secDir+4:], uint32(len(entry)))
	b = append(b, entry...)
	binary.LittleEndian.PutUint32(b[l.checksum:], peChecksum(b, l.checksum))
	return b, nil
}

// spcPEImageData is SpcPeImageData with no flags and the customary
// "<<<Obsolete>>>" file link (as signtool writes it).
func spcPEImageData() []byte {
	return seq([]byte{0x03, 0x01, 0x00}, tlv(0xa0, tlv(0xa2, tlv(0x80, bmp("<<<Obsolete>>>")))))
}

// peChecksum is the PE image checksum (the CheckSum field taken as zero).
func peChecksum(b []byte, at int) uint32 {
	var sum uint64
	for i := 0; i+1 < len(b); i += 2 {
		if i == at || i == at+2 {
			continue
		}
		sum += uint64(binary.LittleEndian.Uint16(b[i:]))
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if len(b)%2 == 1 {
		sum += uint64(b[len(b)-1])
		sum = (sum & 0xffff) + (sum >> 16)
	}
	sum = (sum & 0xffff) + (sum >> 16)
	return uint32(sum) + uint32(len(b))
}

// ---- minimal DER ----

func tlv(tag byte, parts ...[]byte) []byte {
	content := bytes.Join(parts, nil)
	n := len(content)
	var hdr []byte
	switch {
	case n < 0x80:
		hdr = []byte{tag, byte(n)}
	case n < 0x100:
		hdr = []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	case n < 0x1000000:
		hdr = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		hdr = []byte{tag, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, content...)
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

func der(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func bmp(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.BigEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func splitTLV(b []byte) (hdr, content []byte) {
	n := 2
	if b[1]&0x80 != 0 {
		n += int(b[1] & 0x7f)
	}
	return b[:n], b[n:]
}

func sortDER(items [][]byte) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && bytes.Compare(items[j], items[j-1]) < 0; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
