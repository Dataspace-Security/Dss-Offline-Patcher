package server

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"

	"offpatch/internal/peimage"
)

// agentSigningCER is the certificate install-ubuntu.sh --sign-agent puts in
// agent-dist: this server's code-signing certificate for pmagent.exe, which
// the bank's IT makes the PCs trust (Group Policy).
const agentSigningCER = "dss-patcher-agent-signing.cer"

// agentSigningInfo is agent_signing in GET /api/agent-setup (null when this
// server does not sign the agent).
type agentSigningInfo struct {
	File       string `json:"file"`
	Publisher  string `json:"publisher"`
	Thumbprint string `json:"thumbprint"` // SHA-1, as Windows shows it
	NotAfter   string `json:"not_after"`
	// ExeSigned: the offered pmagent.exe names this certificate's subject as
	// its signer (a display hint; the installer verified the signature).
	ExeSigned bool `json:"exe_signed"`
}

func (s *Server) agentSigning() *agentSigningInfo {
	der, err := os.ReadFile(filepath.Join(s.distDir(), agentSigningCER))
	if err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	tp := sha1.Sum(cert.Raw)
	info := &agentSigningInfo{File: agentSigningCER, Publisher: cert.Subject.CommonName,
		Thumbprint: strings.ToUpper(hex.EncodeToString(tp[:])), NotAfter: cert.NotAfter.UTC().Format(time.RFC3339)}
	if exe, err := os.ReadFile(filepath.Join(s.distDir(), bootstrapExe)); err == nil {
		info.ExeSigned = peimage.Signer(exe) == cert.Subject.String()
	}
	return info
}

// signingScript is what the generated Windows installers need to make the
// endpoint trust this server's agent-signing certificate before they fetch
// pmagent.exe: the certificate as PEM to write out, and its SHA-1 thumbprint
// to check the staged agent was signed with that very key.
//
// Trusting it is what turns the agent from an unknown file into a signed
// program from a named publisher, which is what Windows (and the endpoint
// security that reads a file's publisher) looks at. The certificate signs
// code and nothing else -- its only extended key usage is Code Signing
// (internal/codesign) -- so a computer that trusts it still cannot be made to
// accept a TLS certificate or any other kind from this key. It is the public
// half: it verifies signatures, it cannot make them.
type signingScript struct {
	PEM        string
	Thumbprint string
}

// signingForScript returns that certificate, or nil when this server does not
// sign the agent -- including when --sign-agent staged a certificate but the
// pmagent.exe on offer is not actually signed with it. Importing a
// certificate no file is signed with would change the endpoint for nothing,
// and the installers verify the signature strictly once this is non-nil.
func (s *Server) signingForScript() *signingScript {
	info := s.agentSigning()
	if info == nil || !info.ExeSigned {
		return nil
	}
	der, err := os.ReadFile(filepath.Join(s.distDir(), agentSigningCER))
	if err != nil {
		return nil
	}
	return &signingScript{
		PEM:        strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))),
		Thumbprint: info.Thumbprint,
	}
}
