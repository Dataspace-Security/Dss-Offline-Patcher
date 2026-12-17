package server

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"offpatch/internal/manifest"
)

// One-command endpoint install. An endpoint admin pastes a single PowerShell
// line from the console. It pins the server's CA by fingerprint, fetches a
// generated installer from here and runs it. Both bootstrap routes require a
// usable enrollment token (header X-Enrollment-Token) instead of an admin login.

//go:embed bootstrap_windows.ps1.tmpl
var windowsBootstrapSrc string

var windowsBootstrap = template.Must(template.New("windows.ps1").Parse(windowsBootstrapSrc))

// A second, cmd.exe-only installer for endpoints where PowerShell itself is
// blocked by policy (AppLocker/SRP, not just a cautious admin). Same contract
// as windows.ps1 — same enrollment token header, same staged pmagent.exe, same
// pinned keys/CA — rendered as batch instead. It requires curl.exe (bundled
// since Windows 10 1803 / Server 2019); see the template for why there is no
// scripted fallback for older images.
//
//go:embed bootstrap_windows.cmd.tmpl
var windowsBootstrapCmdSrc string

var windowsBootstrapCmd = template.Must(template.New("windows.cmd").Parse(windowsBootstrapCmdSrc))

// pemLines splits a PEM block (or any multi-line text) into the lines a batch
// script writes one at a time with `echo` — cmd has no heredoc. nil for an
// empty/blank input so `{{if .Field}}` in the cmd template works the same way
// as the plain-string `{{if .Field}}` in the PowerShell one. A blank line is
// dropped rather than written out: valid PEM never has one, and `echo` with
// nothing after it prints "ECHO is on."/"ECHO is off." instead of a blank
// line, which would otherwise corrupt the file it's appended to.
func pemLines(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, "\r")
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// The same one-command install for a Linux endpoint. Windows endpoints are the common case in a
// bank, but a Linux endpoint had no equivalent at all: its admin had to type the role, server,
// token, CA and signing keys into install-ubuntu.sh by hand and fetch two files first, while a
// Windows PC on the same network needed one pasted line. This is that line.
//
// Code signing has no part here: it is an Authenticode mechanism, and nothing on Linux judges an
// ELF binary by a publisher. The agent is proven by its SHA-256, which this script has before it
// downloads anything.
//
//go:embed bootstrap_linux.sh.tmpl
var linuxBootstrapSrc string

var linuxBootstrap = template.Must(template.New("linux.sh").Parse(linuxBootstrapSrc))

// Host header values we are willing to template into a script.
var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-]+(:[0-9]{1,5})?$|^\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$`)

const bootstrapExe = "pmagent.exe"

// The Linux agents the server stages, by what `uname -m` prints on the
// machines they are for. One linux.sh serves every architecture: it carries
// the SHA-256 of each, so a machine can only ever install the binary built
// for it.
var linuxAgents = []struct{ Uname, Name string }{
	{"x86_64|amd64", "pmagent-linux-amd64"},
	{"aarch64|arm64", "pmagent-linux-arm64"},
}

// bootstrapServes reports whether the token-only bootstrap route may hand out
// this agent-dist file. Everything else in agent-dist (the signing
// certificate, a vendor's extra files) stays behind an admin login: an
// enrollment token is held by whoever is setting up a PC, not by an
// administrator.
func bootstrapServes(name string) bool {
	if name == bootstrapExe {
		return true
	}
	for _, a := range linuxAgents {
		if name == a.Name {
			return true
		}
	}
	return false
}

func (s *Server) bootstrapAllowed(w http.ResponseWriter, r *http.Request) bool {
	token := r.Header.Get("X-Enrollment-Token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if !s.store.EnrollmentTokenUsable(r.Context(), token) {
		writeErr(w, http.StatusUnauthorized, "enrollment token invalid, used or expired")
		return false
	}
	return true
}

// serverURL is the base URL the generated installer downloads from and the
// agent enrolls against: agent_url (by default https://<server IP>:<port>).
// Agents connect by IP, never by the console's server name, so endpoints
// need no DNS or hosts-file entry. Without an explicit agent_url, an IP the
// endpoint already used (Host header) is kept: it is known to work from that
// network.
func (s *Server) serverURL(r *http.Request) (string, bool) {
	if !hostRe.MatchString(r.Host) {
		return "", false
	}
	if s.cfg.AgentURL != "" {
		return s.cfg.AgentURL, true
	}
	if proxiedInfo(r) != nil {
		return s.agentURL(), true // the reverse proxy's address never reaches agents
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if net.ParseIP(strings.Trim(host, "[]")) == nil {
		return s.agentURL(), true // a name (server_name, public_tls name): agents use the IP
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host, true
}

// windowsBootstrapData gathers what both Windows installer templates need
// (server URL, pmagent.exe's staged hash, pinned keys/root key) and writes
// the appropriate error response itself on failure. ok is false when it has
// already written that response and the caller should return without
// rendering a template.
func (s *Server) windowsBootstrapData(w http.ResponseWriter, r *http.Request) (url, exeSHA string, keys []setupKey, rootPEM string, ok bool) {
	url, hostOK := s.serverURL(r)
	if !hostOK {
		writeErr(w, http.StatusBadRequest, "invalid Host header")
		return "", "", nil, "", false
	}
	_, exeSHA, err := manifest.HashFile(filepath.Join(s.distDir(), bootstrapExe))
	if err != nil {
		s.log.Warn("windows bootstrap requested but pmagent.exe is not staged", "dir", s.distDir())
		writeErr(w, http.StatusNotFound, "pmagent.exe is not staged on the server")
		return "", "", nil, "", false
	}
	keys, rootPEM, err = s.setupKeys(r)
	if err != nil {
		s.fail(w, err)
		return "", "", nil, "", false
	}
	return url, exeSHA, keys, rootPEM, true
}

func (s *Server) bootstrapWindows(w http.ResponseWriter, r *http.Request) {
	if !s.bootstrapAllowed(w, r) {
		return
	}
	url, exeSHA, keys, rootPEM, ok := s.windowsBootstrapData(w, r)
	if !ok {
		return
	}
	pems := make([]string, 0, len(keys))
	for _, k := range keys {
		pems = append(pems, strings.TrimSpace(k.PublicKey))
	}
	token := r.Header.Get("X-Enrollment-Token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	var buf bytes.Buffer
	if err := windowsBootstrap.Execute(&buf, map[string]any{
		"Server":    url,
		"Token":     token,
		"ExeSHA256": exeSHA,
		"Keys":      pems,
		"Root":      strings.TrimSpace(rootPEM),
		"CA":        strings.TrimSpace(caPEM(s)),
		"Sign":      s.signingForScript(),
	}); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

func (s *Server) bootstrapWindowsCmd(w http.ResponseWriter, r *http.Request) {
	if !s.bootstrapAllowed(w, r) {
		return
	}
	url, exeSHA, keys, rootPEM, ok := s.windowsBootstrapData(w, r)
	if !ok {
		return
	}
	keyLines := make([][]string, 0, len(keys))
	for _, k := range keys {
		keyLines = append(keyLines, pemLines(k.PublicKey))
	}
	token := r.Header.Get("X-Enrollment-Token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	// cmd.exe has no heredoc, so the certificate goes in as `echo` lines like
	// every other PEM in this template.
	var sign map[string]any
	if sc := s.signingForScript(); sc != nil {
		sign = map[string]any{"PEM": pemLines(sc.PEM), "Thumbprint": sc.Thumbprint}
	}
	var buf bytes.Buffer
	if err := windowsBootstrapCmd.Execute(&buf, map[string]any{
		"Server":    url,
		"Token":     token,
		"ExeSHA256": exeSHA,
		"Keys":      keyLines,
		"Root":      pemLines(rootPEM),
		"CA":        pemLines(caPEM(s)),
		"Sign":      sign,
	}); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(crlf(buf.Bytes()))
}

// bootstrapLinux is GET /api/agent-setup/bootstrap/linux.sh: the Linux
// endpoint's one-command install, the same contract as windows.ps1 (same
// enrollment token header, same staged agent, same pinned keys and CA).
//
// Unlike the Windows installers this one is rendered for every architecture
// the server has an agent for, because the script -- not the server -- is
// what knows the machine it is running on.
func (s *Server) bootstrapLinux(w http.ResponseWriter, r *http.Request) {
	if !s.bootstrapAllowed(w, r) {
		return
	}
	url, hostOK := s.serverURL(r)
	if !hostOK {
		writeErr(w, http.StatusBadRequest, "invalid Host header")
		return
	}
	type linuxAgent struct{ Uname, Name, SHA256 string }
	agents := make([]linuxAgent, 0, len(linuxAgents))
	for _, a := range linuxAgents {
		_, sum, err := manifest.HashFile(filepath.Join(s.distDir(), a.Name))
		if err != nil {
			continue // an older release staged only pmagent.exe; the others still work
		}
		agents = append(agents, linuxAgent{a.Uname, a.Name, sum})
	}
	if len(agents) == 0 {
		s.log.Warn("linux bootstrap requested but no Linux agent is staged", "dir", s.distDir())
		writeErr(w, http.StatusNotFound, "no Linux agent is staged on the server")
		return
	}
	keys, rootPEM, err := s.setupKeys(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	pems := make([]string, 0, len(keys))
	for _, k := range keys {
		pems = append(pems, strings.TrimSpace(k.PublicKey))
	}
	token := r.Header.Get("X-Enrollment-Token")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	var buf bytes.Buffer
	if err := linuxBootstrap.Execute(&buf, map[string]any{
		"Server": url,
		"HTTPS":  strings.HasPrefix(url, "https://"),
		"Token":  token,
		"Agents": agents,
		"Keys":   pems,
		"Root":   strings.TrimSpace(rootPEM),
		"CA":     strings.TrimSpace(caPEM(s)),
	}); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(buf.Bytes())
}

// crlf gives a batch file Windows line endings. cmd.exe finds `call :label`
// and `goto` targets reliably only in CRLF files: with LF endings a label is
// missed depending on where it falls in the file ("The system cannot find
// the batch label specified - CurlRetry", bank, 1 Dec 2026).
func crlf(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}

// setupConfig is GET /api/agent-setup/bootstrap/setup.json: what the
// double-click Windows setup (pmagent.exe with no arguments, "pmagent setup")
// needs, as data instead of a script. The setup reaches it over TLS pinned to
// the CA fingerprint in its setup code and checks that ca has that
// fingerprint too.
type setupConfig struct {
	ServerURL string   `json:"server_url"`
	ExeSHA256 string   `json:"exe_sha256"`
	Keys      []string `json:"keys"`
	Root      string   `json:"root,omitempty"`
	CA        string   `json:"ca,omitempty"`
}

func (s *Server) bootstrapSetup(w http.ResponseWriter, r *http.Request) {
	if !s.bootstrapAllowed(w, r) {
		return
	}
	url, exeSHA, keys, rootPEM, ok := s.windowsBootstrapData(w, r)
	if !ok {
		return
	}
	c := setupConfig{ServerURL: url, ExeSHA256: exeSHA, Keys: make([]string, 0, len(keys)), Root: strings.TrimSpace(rootPEM), CA: strings.TrimSpace(caPEM(s))}
	for _, k := range keys {
		c.Keys = append(c.Keys, strings.TrimSpace(k.PublicKey))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, c)
}

// bootstrapCA is GET /api/agent-setup/bootstrap/ca.pem, and the one route
// here that needs no enrollment token.
//
// A Linux endpoint has to trust this server's CA before it can make a
// verified request, and the token must not travel over an unverified one. So
// the one-line install fetches this unverified, checks it against the CA
// fingerprint the console put in that line, and only then sends the token.
// Windows does the same thing inside PowerShell, from the certificate chain
// of the handshake itself.
//
// Nothing is given away by serving it: a CA certificate is the public half of
// the CA, and this server already hands it to every client that opens a TLS
// connection to it.
func (s *Server) bootstrapCA(w http.ResponseWriter, r *http.Request) {
	// Only on the internal network. Endpoints reach this server by IP on the
	// bank's own network; the public console certificate is for admins in a
	// browser, and the internal CA is nothing to volunteer to the internet,
	// token or no token.
	if s.isPublicPath(r) {
		writeErr(w, http.StatusMisdirectedRequest, "the internal CA is served on the internal network only: use "+s.agentURL())
		return
	}
	pem := caPEM(s)
	if pem == "" {
		writeErr(w, http.StatusNotFound, "this server has no internal CA (lab mode)")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(pem))
}

func (s *Server) bootstrapFile(w http.ResponseWriter, r *http.Request) {
	if !bootstrapServes(r.PathValue("name")) {
		writeErr(w, http.StatusNotFound, "only the agent binaries are offered here")
		return
	}
	s.agentSetupFile(w, r)
}

// caFingerprint is the SHA-256 of the CA certificate (DER), upper-case hex as
// printed by PowerShell's X509Certificate.GetCertHashString('SHA256').
func caFingerprint(s *Server) string {
	if s.ca == nil {
		return ""
	}
	sum := sha256.Sum256(s.ca.Cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func agentDistHas(s *Server, name string) bool {
	st, err := os.Stat(filepath.Join(s.distDir(), name))
	return err == nil && st.Mode().IsRegular()
}
