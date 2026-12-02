package server

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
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
