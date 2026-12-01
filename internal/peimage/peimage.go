// Package peimage compares Windows executables independently of their
// Authenticode signature, so a bank can sign pmagent.exe with its own
// code-signing certificate (on-premises, no public CA) and the installer can
// prove the signed copy is exactly the program that was built.
package peimage

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
)

// layout of the fields a signature changes.
type layout struct {
	checksum   int // offset of OptionalHeader.CheckSum
	secDir     int // offset of the security data directory (cert table offset + size)
	certOffset int // file offset of the certificate table (0 = unsigned)
	certSize   int
}

func parse(b []byte) (layout, error) {
	var l layout
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return l, errors.New("not a Windows executable (no MZ header)")
	}
	pe := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if pe < 0 || pe+24 > len(b) || !bytes.Equal(b[pe:pe+4], []byte("PE\x00\x00")) {
		return l, errors.New("not a Windows executable (no PE header)")
	}
	opt := pe + 24
	if opt+2 > len(b) {
		return l, errors.New("truncated optional header")
	}
	dataDirs := 0
	switch binary.LittleEndian.Uint16(b[opt:]) {
	case 0x10b: // PE32
		dataDirs = opt + 96
	case 0x20b: // PE32+
		dataDirs = opt + 112
	default:
		return l, errors.New("unknown optional header")
	}
	l.checksum = opt + 64
	l.secDir = dataDirs + 4*8
	if l.secDir+8 > len(b) {
		return l, errors.New("truncated data directories")
	}
	l.certOffset = int(binary.LittleEndian.Uint32(b[l.secDir:]))
	l.certSize = int(binary.LittleEndian.Uint32(b[l.secDir+4:]))
	if l.certSize != 0 && (l.certOffset <= 0 || l.certOffset+l.certSize > len(b)) {
		return l, errors.New("certificate table outside the file")
	}
	return l, nil
}

// Unsigned returns the executable as it was before signing: certificate
// table removed (with the up to 7 bytes of alignment a signer adds before
// it), its data directory entry and the header checksum zeroed. signed tells
// whether it had a signature.
func Unsigned(b []byte) (out []byte, signed bool, err error) {
	l, err := parse(b)
	if err != nil {
		return nil, false, err
	}
	out = append([]byte(nil), b...)
	copy(out[l.checksum:l.checksum+4], make([]byte, 4))
	copy(out[l.secDir:l.secDir+8], make([]byte, 8))
	if l.certSize == 0 {
		return out, false, nil
	}
	out = out[:l.certOffset]
	return out, true, nil
}

// SameProgram reports whether signed is built the same as built, apart from
// an Authenticode signature (and the alignment padding before it), and that
// signed carries one.
func SameProgram(built, signed []byte) error {
	a, _, err := Unsigned(built)
	if err != nil {
		return fmt.Errorf("built agent: %w", err)
	}
	b, isSigned, err := Unsigned(signed)
	if err != nil {
		return fmt.Errorf("signed agent: %w", err)
	}
	if !isSigned {
		return errors.New("the file has no Authenticode signature")
	}
	if len(b) > len(a) && len(b)-len(a) < 8 && bytes.Count(b[len(a):], []byte{0}) == len(b)-len(a) {
		b = b[:len(a)] // alignment the signer added before the certificate table
	}
	if !bytes.Equal(a, b) {
		return errors.New("it is not the same program (a different build or version of pmagent.exe)")
	}
	return nil
}

// Signer returns the subject of the signing certificate (best effort; "" if
// it cannot be read). It does not verify the signature: Windows does that on
// each PC against the certificates it trusts.
func Signer(b []byte) string {
	l, err := parse(b)
	if err != nil || l.certSize < 8 {
		return ""
	}
	// WIN_CERTIFICATE: dwLength, wRevision, wCertificateType, then PKCS#7 SignedData.
	der := b[l.certOffset+8 : l.certOffset+l.certSize]
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return ""
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		Rest             asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil { // Bytes: the SignedData SEQUENCE inside the explicit [0]
		return ""
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 {
		return ""
	}
	// The signer is the certificate that is not a CA (code-signing leaf).
	for _, c := range certs {
		if !c.IsCA {
			return c.Subject.String()
		}
	}
	return certs[0].Subject.String()
}
