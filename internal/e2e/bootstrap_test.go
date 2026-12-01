package e2e

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"offpatch/internal/agent"
)

// One-command Windows install: the server sends its CA in the TLS chain (so a
// client can pin it), and the bootstrap routes work only with a usable
// enrollment token.
func TestWindowsBootstrap(t *testing.T) {
	e := newEnvOpts(t, true, "")
	get := func(path, tok string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("X-Enrollment-Token", tok)
		}
		resp, err := e.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	const script = "/api/agent-setup/bootstrap/windows.ps1"
	const exe = "/api/agent-setup/bootstrap/files/pmagent.exe"

	// The TLS chain carries the CA so it can be pinned by fingerprint.
	conn, err := tls.Dial("tcp", strings.TrimPrefix(e.srv.URL, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	chain := conn.ConnectionState().PeerCertificates
	conn.Close()
	caPEM, _ := os.ReadFile(e.caFile)
	caBlock, _ := pem.Decode(caPEM)
	if len(chain) != 2 || caBlock == nil || !bytes.Equal(chain[1].Raw, caBlock.Bytes) {
		t.Fatalf("server must send [leaf, CA], got %d certificates", len(chain))
	}

	var tok struct{ Token string }
	if c := e.api("POST", "/api/enrollment-tokens", tokOperator, map[string]any{"groups": []string{"windows"}, "site": "hq", "expires_in_hours": 1}, &tok); c != 201 {
		t.Fatalf("create token: %d", c)
	}

	// The script (which carries the pinned keys and the exe's hash) needs a
	// valid enrollment token. pmagent.exe itself is public (81acd34): it is
	// not secret, and the script checks its SHA-256 before running it.
	for name, tk := range map[string]string{"no token": "", "bogus token": "enr_bogus", "admin token": tokOperator} {
		if c, _ := get(script, tk); c != 401 {
			t.Fatalf("%s: script %d, want 401", name, c)
		}
		if c, _ := get(exe, tk); c != 404 {
			t.Fatalf("%s: exe %d, want 404 (nothing staged yet)", name, c)
		}
	}
	if c, _ := get(script, tok.Token); c != 404 {
		t.Fatalf("no pmagent.exe staged: script %d, want 404", c)
	}

	dist := filepath.Join(e.cfg.DataDir, "agent-dist")
	os.MkdirAll(dist, 0o750)
	bin := []byte("MZ fake agent")
	os.WriteFile(filepath.Join(dist, "pmagent.exe"), bin, 0o644)
	os.WriteFile(filepath.Join(dist, "other.bin"), []byte("x"), 0o644)

	c, body := get(script, tok.Token)
	if c != 200 {
		t.Fatalf("script: %d %s", c, body)
	}
	sum := sha256.Sum256(bin)
	ps := string(body)
	for _, want := range []string{"$Server  = '" + e.srv.URL + "'", "$ExeSha  = '" + hex.EncodeToString(sum[:]) + "'",
		strings.TrimSpace(e.pubPEM), "BEGIN CERTIFICATE"} {
		if !strings.Contains(ps, want) {
			t.Fatalf("script lacks %q", want)
		}
	}
	// The service is installed or repaired in place, never deleted and recreated: a
	// delete while the Services window is open left it "marked for deletion" (shown as
	// Disabled) and the PC offline (BCCB105004, 1 Dec 2026).
	if strings.Contains(ps, "service uninstall") || !strings.Contains(ps, "& $Exe service install -state-dir $State") || !strings.Contains(ps, "$LASTEXITCODE -eq 3") {
		t.Fatal("windows.ps1 must repair the service in place and explain exit code 3 (marked for deletion)")
	}
	// A computer pinned to a replaced CA (one created while the server's clock was ahead) is
	// enrolled afresh by the same command.
	if !strings.Contains(ps, "& $Exe same-ca -state-dir $State -ca $caNow") || !strings.Contains(ps, "$LASTEXITCODE -eq 10") {
		t.Fatal("windows.ps1 must re-enroll when the server's CA changed")
	}
	if c, b := get(exe, tok.Token); c != 200 || string(b) != string(bin) {
		t.Fatalf("exe: %d", c)
	}
	if c, b := get(exe, ""); c != 200 || string(b) != string(bin) {
		t.Fatalf("exe without a token: %d", c)
	}
	if c, _ := get("/api/agent-setup/bootstrap/files/other.bin", tok.Token); c != 404 {
		t.Fatalf("only pmagent.exe may be served, got %d", c)
	}

	// The bootstrap does not consume the token: it still enrolls a device.
	sim := agent.SimConfig{Hostname: "pc-boot-01"}
	dir := filepath.Join(e.dir, "agents", "pc-boot-01")
	p, _ := agent.PlatformFor(&agent.State{Platform: "sim", Sim: &sim}, dir)
	os.MkdirAll(dir, 0o700)
	if _, err := agent.Enroll(e.srv.URL, tok.Token, e.caFile, dir, []string{e.pubPEM}, e.rootPEM, p, "sim", &sim); err != nil {
		t.Fatalf("token unusable after bootstrap downloads: %v", err)
	}
	// A used single-use token no longer opens the bootstrap.
	if c, _ := get(script, tok.Token); c != 401 {
		t.Fatalf("used token: %d, want 401", c)
	}

	// The console gets the CA fingerprint and the availability flag.
	var setup struct {
		CASHA256         string `json:"ca_sha256"`
		WindowsBootstrap bool   `json:"windows_bootstrap"`
	}
	e.api("GET", "/api/agent-setup", tokViewer, nil, &setup)
	caSum := sha256.Sum256(chain[1].Raw)
	if !setup.WindowsBootstrap || setup.CASHA256 != strings.ToUpper(hex.EncodeToString(caSum[:])) {
		t.Fatalf("agent-setup: %+v", setup)
	}
}

// The cmd.exe installer (for endpoints where PowerShell itself is blocked) is the same contract
// as windows.ps1: same token gate, same staged pmagent.exe, same pinned keys/CA, just rendered as
// batch instead of PowerShell.
func TestWindowsBootstrapCmd(t *testing.T) {
	e := newEnvOpts(t, true, "")
	get := func(path, tok string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("X-Enrollment-Token", tok)
		}
		resp, err := e.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	const script = "/api/agent-setup/bootstrap/windows.cmd"

	var tok struct{ Token string }
	if c := e.api("POST", "/api/enrollment-tokens", tokOperator, map[string]any{"groups": []string{"windows"}, "site": "hq", "expires_in_hours": 1}, &tok); c != 201 {
		t.Fatalf("create token: %d", c)
	}

	for name, tk := range map[string]string{"no token": "", "bogus token": "enr_bogus", "admin token": tokOperator} {
		if c, _ := get(script, tk); c != 401 {
			t.Fatalf("%s: %d, want 401", name, c)
		}
	}
	if c, _ := get(script, tok.Token); c != 404 {
		t.Fatalf("no pmagent.exe staged: %d, want 404", c)
	}

	dist := filepath.Join(e.cfg.DataDir, "agent-dist")
	os.MkdirAll(dist, 0o750)
	bin := []byte("MZ fake agent")
	os.WriteFile(filepath.Join(dist, "pmagent.exe"), bin, 0o644)

	c, body := get(script, tok.Token)
	if c != 200 {
		t.Fatalf("script: %d %s", c, body)
	}
	sum := sha256.Sum256(bin)
	cmd := string(body)
	for _, want := range []string{
		"set \"SERVER=" + e.srv.URL + "\"",
		"set \"EXESHA256=" + hex.EncodeToString(sum[:]) + "\"",
		"BEGIN CERTIFICATE",
		"curl -fsS",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("script lacks %q", want)
		}
	}
	// cmd.exe finds `call :label` / `goto :label` reliably only with CRLF line endings: with LF a
	// label is missed depending on its position ("cannot find the batch label specified -
	// CurlRetry", bank, 1 Dec 2026). Every line ends in CRLF, and every target label exists.
	if strings.Count(cmd, "\n") != strings.Count(cmd, "\r\n") {
		t.Fatal("windows.cmd must be served with CRLF line endings")
	}
	labels := map[string]bool{}
	for _, l := range strings.Split(cmd, "\r\n") {
		if strings.HasPrefix(l, ":") && !strings.HasPrefix(l, "::") {
			labels[strings.ToLower(strings.Fields(l)[0])] = true
		}
	}
	for _, m := range regexp.MustCompile(`(?i)(?:call|goto) (:[A-Za-z][A-Za-z0-9_]*)`).FindAllStringSubmatch(cmd, -1) {
		if l := strings.ToLower(m[1]); l != ":eof" && !labels[l] {
			t.Errorf("windows.cmd jumps to %s, which is not defined", m[1])
		}
	}
	if strings.Contains(cmd, "service uninstall") || !strings.Contains(cmd, `"%EXE%" service install -state-dir "%STATE%"`) || !strings.Contains(cmd, "if errorlevel 3 if not errorlevel 4 (") {
		t.Fatal("windows.cmd must repair the service in place and explain exit code 3 (marked for deletion)")
	}
	// Delayed expansion eats "!" in echo lines; exit code 3 (marked for deletion) is matched exactly.
	if strings.Contains(cmd, "echo   !") || strings.Contains(cmd, "echo   ! ") || !strings.Contains(cmd, "if errorlevel 3 if not errorlevel 4 (") {
		t.Fatal("windows.cmd: no '!' markers in echo, and exit code 3 matched exactly")
	}
	if !strings.Contains(cmd, `"%EXE%" same-ca -state-dir "%STATE%" -ca "%CAFILE%"`) || !strings.Contains(cmd, "if not errorlevel 10 goto :afterca") {
		t.Fatal("windows.cmd must re-enroll when the server's CA changed")
	}
	// cmd has no heredoc: the PEM is written one line at a time with `echo`, not reproduced
	// verbatim like in windows.ps1's single-quoted block.
	for _, line := range strings.Split(strings.TrimSpace(e.pubPEM), "\n") {
		if !strings.Contains(cmd, "echo "+line) {
			t.Fatalf("script does not write pubkey line %q", line)
		}
	}
	// It may mention windows.ps1/PowerShell in its own comments (pointing at the other
	// installer or explaining a design choice); it must never actually invoke it.
	if strings.Contains(cmd, "powershell.exe") || strings.Contains(cmd, "powershell ") || strings.Contains(cmd, "powershell.") {
		t.Fatalf("the cmd.exe installer must not shell out to powershell.exe:\n%s", cmd)
	}

	// The bootstrap does not consume the token: it still enrolls a device.
	sim := agent.SimConfig{Hostname: "pc-boot-02"}
	dir := filepath.Join(e.dir, "agents", "pc-boot-02")
	p, _ := agent.PlatformFor(&agent.State{Platform: "sim", Sim: &sim}, dir)
	os.MkdirAll(dir, 0o700)
	if _, err := agent.Enroll(e.srv.URL, tok.Token, e.caFile, dir, []string{e.pubPEM}, e.rootPEM, p, "sim", &sim); err != nil {
		t.Fatalf("token unusable after bootstrap downloads: %v", err)
	}
	if c, _ := get(script, tok.Token); c != 401 {
		t.Fatalf("used token: %d, want 401", c)
	}
}
