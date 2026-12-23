package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"offpatch/internal/pki"
)

// Setup code: what the double-click Windows setup needs to reach the server
// safely, as one string an administrator copies from the console. It holds
// the agent URL, the SHA-256 fingerprint of the server's CA and an
// enrollment token: "DSS1-" + base64url("<url>\n<CA sha256 hex>\n<token>").
// The setup trusts the server only through that fingerprint, as the
// PowerShell one-line command does.

const SetupCodePrefix = "DSS1-"

type SetupCode struct {
	ServerURL string
	CASHA256  string // upper-case hex
	Token     string
}

var (
	setupTokenRE = regexp.MustCompile(`^enr_[0-9a-f]{16,128}$`)
	setupFPRE    = regexp.MustCompile(`^[0-9A-F]{64}$`)
	setupURLRE   = regexp.MustCompile(`^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)
	setupCodeRE  = regexp.MustCompile(`DSS1-[A-Za-z0-9_-]+`)
)

// EncodeSetupCode is the console's encoding (web: setupCode), for tests.
func EncodeSetupCode(c SetupCode) string {
	return SetupCodePrefix + base64.RawURLEncoding.EncodeToString([]byte(c.ServerURL+"\n"+strings.ToUpper(c.CASHA256)+"\n"+c.Token))
}

// FindSetupCode returns the first setup code in text (a pasted line may carry
// spaces, quotes or line breaks around or inside it).
func FindSetupCode(text string) string {
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, text)
	return setupCodeRE.FindString(compact)
}

// ParseSetupCode decodes and checks a setup code.
func ParseSetupCode(s string) (SetupCode, error) {
	code := FindSetupCode(s)
	if code == "" {
		return SetupCode{}, errors.New("that is not a setup code: copy the whole code that starts with DSS1- from the console (Endpoints)")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, SetupCodePrefix))
	if err != nil {
		return SetupCode{}, errors.New("the setup code is incomplete or damaged: copy it again from the console")
	}
	parts := strings.Split(string(b), "\n")
	if len(parts) != 3 {
		return SetupCode{}, errors.New("the setup code is incomplete or damaged: copy it again from the console")
	}
	c := SetupCode{ServerURL: strings.TrimRight(parts[0], "/"), CASHA256: strings.ToUpper(parts[1]), Token: parts[2]}
	switch {
	case strings.HasPrefix(c.ServerURL, "http://"):
		return SetupCode{}, errors.New("the setup code is for a plain-HTTP server: the double-click setup needs HTTPS (use the console's manual steps on a lab server)")
	case !setupURLRE.MatchString(c.ServerURL):
		return SetupCode{}, fmt.Errorf("the setup code has an unusable server address %q", c.ServerURL)
	case !setupTokenRE.MatchString(c.Token):
		return SetupCode{}, errors.New("the setup code has no valid enrollment token: create a new one in the console")
	case !setupFPRE.MatchString(c.CASHA256):
		return SetupCode{}, errors.New("the setup code has no server certificate fingerprint: copy it again from the console")
	}
	return c, nil
}

// SetupClient returns an HTTP client that trusts only a server whose
// certificate chain ends in the CA with the code's fingerprint (sent by the
// server in its chain) and that is valid for the URL's host.
//
// Certificate verification is not disabled here: the private CA is not known
// before the handshake (the setup code carries only its SHA-256), so
// crypto/tls's built-in check against fixed roots is replaced by
// VerifyConnection, which runs on every handshake (resumed ones included)
// and fails it unless verifyPinned accepts the chain: the pinned CA by
// fingerprint, then the standard x509 chain, validity and host name checks
// against that CA alone. There is no unpinned or "insecure" mode.
func SetupClient(c SetupCode) (*http.Client, error) {
	u, err := url.Parse(c.ServerURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if u.Scheme != "https" || c.CASHA256 == "" {
		return nil, errors.New("the setup needs an HTTPS server address and its certificate fingerprint")
	}
	want := c.CASHA256
	tr := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The agent protocol: on a server with a public console name the
			// internal (pinned) certificate is served only to agents.
			NextProtos:         []string{pki.AgentALPN, "http/1.1"},
			InsecureSkipVerify: true, // pinned-CA verification below replaces the fixed-roots check; it is never skipped
			VerifyConnection: func(cs tls.ConnectionState) error {
				return verifyPinned(cs.PeerCertificates, want, host)
			},
		}}
	// No redirects: the enrollment token must reach only the pinned server.
	return &http.Client{Transport: tr, Timeout: 15 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func verifyPinned(certs []*x509.Certificate, wantFP, host string) error {
	if len(certs) == 0 {
		return errors.New("the server sent no certificate")
	}
	var ca *x509.Certificate
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		if CertFingerprint(c.Raw) == wantFP {
			ca = c
		}
		inter.AddCert(c)
	}
	if ca == nil && CertFingerprint(certs[0].Raw) != wantFP {
		return errors.New("this server's certificate is not the one in the setup code: wrong server address, or the connection is intercepted")
	}
	if ca == nil {
		ca = certs[0]
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host}); err != nil {
		return fmt.Errorf("the server's certificate does not check out against the pinned certificate authority: %w", err)
	}
	return nil
}

// CertFingerprint: upper-case hex SHA-256 of a DER certificate.
func CertFingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// SetupConfig is GET /api/agent-setup/bootstrap/setup.json.
type SetupConfig struct {
	ServerURL string   `json:"server_url"`
	ExeSHA256 string   `json:"exe_sha256"`
	Keys      []string `json:"keys"`
	Root      string   `json:"root,omitempty"`
	CA        string   `json:"ca,omitempty"`
}

// FetchSetupConfig reads the setup data over the pinned connection and checks
// that the CA it hands out is the pinned one.
func FetchSetupConfig(ctx context.Context, hc *http.Client, c SetupCode) (*SetupConfig, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerURL+"/api/agent-setup/bootstrap/setup.json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Enrollment-Token", c.Token)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the server at %s: %w", c.ServerURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, errors.New("the server refused the setup code: its enrollment token is used up or expired. Create a new one in the console")
	case http.StatusNotFound:
		return nil, errors.New("this server does not offer the Windows setup yet (needs a newer server with pmagent.exe staged)")
	default:
		return nil, fmt.Errorf("the server answered HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var cfg SetupConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, errors.New("the server's setup data is not valid")
	}
	if len(cfg.Keys) == 0 || len(cfg.ExeSHA256) != 64 || cfg.ServerURL == "" {
		return nil, errors.New("the server's setup data is incomplete (no signing key or agent file)")
	}
	blk, _ := pem.Decode([]byte(cfg.CA))
	if blk == nil || CertFingerprint(blk.Bytes) != c.CASHA256 {
		return nil, errors.New("the certificate authority the server hands out is not the one in the setup code")
	}
	return &cfg, nil
}

// DownloadVerified saves the server's pmagent.exe to dst and checks its
// SHA-256 against want (from the setup data, over the pinned connection).
func DownloadVerified(ctx context.Context, hc *http.Client, c SetupCode, dst, want string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerURL+"/api/agent-setup/bootstrap/files/pmagent.exe", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Enrollment-Token", c.Token)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading pmagent.exe: HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
		os.Remove(dst)
		return fmt.Errorf("pmagent.exe failed its SHA-256 check (got %s, expected %s)", got, want)
	}
	return nil
}
