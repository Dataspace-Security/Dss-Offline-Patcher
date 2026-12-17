package server

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"testing/fstest"

	"crypto/sha256"
	"encoding/hex"
	"offpatch/internal/manifest"
	"offpatch/internal/pki"
	"offpatch/internal/repo"
	"offpatch/internal/store"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mustEnrollmentToken(t *testing.T, s *Server) string {
	t.Helper()
	tok, err := s.store.CreateEnrollmentToken(context.Background(), "test", nil, "", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	return tok.Token
}

// stageLinuxAgents puts the agent binaries a release stages for Linux endpoints
// into agent-dist and returns their SHA-256 by file name.
func stageLinuxAgents(t *testing.T, s *Server, names ...string) map[string]string {
	t.Helper()
	if err := os.MkdirAll(s.distDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{}
	for i, n := range names {
		body := []byte("\x7fELF fake agent " + n + strings.Repeat("x", i+1))
		if err := os.WriteFile(filepath.Join(s.distDir(), n), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		sums[n] = hex.EncodeToString(sum[:])
	}
	return sums
}

// A Linux endpoint installs with one pasted line, like a Windows one.
//
// The script is the whole feature, so this renders the real thing and reads
// it: that it is valid shell at all, that it cannot install the wrong
// architecture, and that nothing executes before the SHA-256 that proves it.
func TestLinuxBootstrap(t *testing.T) {
	s := newRolesServer(t, "", false)
	sums := stageLinuxAgents(t, s, "pmagent-linux-amd64", "pmagent-linux-arm64")
	script := renderBootstrap(t, s, "/api/agent-setup/bootstrap/linux.sh")

	// Valid shell. A script generated per server and piped straight into a
	// root shell cannot be syntax-checked anywhere else.
	if bash, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bash, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the generated installer is not valid shell: %v\n%s\n%s", err, out, script)
		}
	} else {
		t.Log("bash not found: skipping the syntax check")
	}

	// Both architectures, each with its own hash, chosen by uname -m.
	for name, sum := range sums {
		if !strings.Contains(script, name) || !strings.Contains(script, sum) {
			t.Errorf("installer does not offer %s (%s):\n%s", name, sum, script)
		}
	}
	for _, want := range []string{
		"x86_64|amd64", "aarch64|arm64",
		`case "$(uname -m)" in`,
		"X-Enrollment-Token: $Token",
		"/api/agent-setup/bootstrap/files/$File",
		"pmagent service install", // same unit as install-ubuntu.sh --role agent
		"/opt/offpatch/bin",
		"/var/lib/offpatch",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("installer does not contain %q", want)
		}
	}

	// The agent must be proven before it is made executable or started. A
	// hash check that happens after the binary is in place proves nothing.
	hash := strings.Index(script, `sha256sum -- "$new"`)
	chmod := strings.Index(script, `chmod 0755 -- "$new"`)
	move := strings.Index(script, `mv -f -- "$new" "$Exe"`)
	if hash < 0 || chmod < 0 || move < 0 || hash > chmod || chmod > move {
		t.Errorf("the agent is checked at %d but made executable at %d and installed at %d: the check must come first", hash, chmod, move)
	}
	// It downloads into the root-owned directory it installs from, so the
	// checked file cannot be swapped for another between check and move.
	if !strings.Contains(script, `new="$Exe.new"`) {
		t.Error("the agent is not downloaded inside the directory it is installed from")
	}
	// Code signing is Authenticode: it has no meaning for an ELF binary, and
	// claiming it would tell a bank its Linux endpoints are protected by
	// something that is not there.
	for _, no := range []string{"agent-signing", "TrustedPublisher", "Authenticode"} {
		if strings.Contains(script, no) {
			t.Errorf("the Linux installer mentions %q, which does not apply to an ELF binary", no)
		}
	}
}

// The token-only route hands out the agent binaries and nothing else: an
// enrollment token belongs to whoever is setting up an endpoint, not to an
// administrator.
func TestBootstrapFileServesAgentsOnly(t *testing.T) {
	s := newRolesServer(t, "", false)
	stageSigning(t, s, true) // stages pmagent.exe and the signing certificate
	stageLinuxAgents(t, s, "pmagent-linux-amd64")
	tok := mustEnrollmentToken(t, s)

	for _, tc := range []struct {
		name string
		code int
	}{
		{"pmagent.exe", 200},
		{"pmagent-linux-amd64", 200},
		{agentSigningCER, 404},         // admin login only
		{"pmagent-linux-riscv64", 404}, // not staged, and not an agent we offer
	} {
		w := do(s.Handler(), req{method: "GET", path: "/api/agent-setup/bootstrap/files/" + tc.name + "?token=" + tok})
		if w.Code != tc.code {
			t.Errorf("GET files/%s: got %d, want %d (%s)", tc.name, w.Code, tc.code, w.Body.String())
		}
	}
}

// Without a Linux agent staged the route says so rather than rendering a
// script that could not install anything.
func TestLinuxBootstrapWithoutAnAgent(t *testing.T) {
	s := newRolesServer(t, "", false)
	stageSigning(t, s, true) // only pmagent.exe
	tok := mustEnrollmentToken(t, s)
	w := do(s.Handler(), req{method: "GET", path: "/api/agent-setup/bootstrap/linux.sh?token=" + tok})
	if w.Code != 404 || !strings.Contains(w.Body.String(), "no Linux agent") {
		t.Fatalf("got %d %s, want 404 and a clear reason", w.Code, w.Body.String())
	}
}

// newCAServer is a server with an internal CA, which newRolesServer (plain
// HTTP, lab mode) has none of. The Linux install's whole trust story rests on
// the CA, so it cannot be tested without one.
func newCAServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	if err := pki.Init(filepath.Join(dir, "pki"), []string{"pm.bank.test", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := manifest.GenerateKey()
	p := filepath.Join(dir, "pmserver.json")
	cfg := fmt.Sprintf(`{"pki_dir": "pki", "data_dir": "data", "trusted_keys":[{"public_key": %q, "sources":["s"]}]}`,
		manifest.EncodePublic(pub))
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.DataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(c.DataDir, "pm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	rp, _ := repo.New(filepath.Join(c.DataDir, "repository"))
	s, err := New(c, st, rp, fstest.MapFS{"index.html": {Data: []byte("<html>console</html>")}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The CA route is the one here that needs no token, because an endpoint has
// to trust this server before it can send one. What it serves must be the
// certificate whose fingerprint the console put in the install command --
// otherwise the command's check can only ever fail, or, far worse, pass for
// something else.
func TestBootstrapCAMatchesTheConsoleFingerprint(t *testing.T) {
	s := newCAServer(t)

	w := do(s.Handler(), req{method: "GET", path: "/api/agent-setup/bootstrap/ca.pem"})
	if w.Code != 200 {
		t.Fatalf("GET ca.pem without a token: %d %s", w.Code, w.Body.String())
	}
	blk, _ := pem.Decode(w.Body.Bytes())
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("ca.pem is not a PEM certificate: %q", w.Body.String())
	}
	// This is exactly what the install command computes from the PEM it
	// downloads (the base64 between the markers, decoded, hashed).
	sum := sha256.Sum256(blk.Bytes)
	if got, want := hex.EncodeToString(sum[:]), strings.ToLower(caFingerprint(s)); got != want {
		t.Errorf("the served CA hashes to %s, but the console shows %s: the one-line install would refuse this server", got, want)
	}
}

// With a CA, the installer pins it: the agent is told to use it, and an
// identity pinned to a CA this server has since replaced is enrolled again
// rather than left unable to connect.
func TestLinuxBootstrapPinsTheCA(t *testing.T) {
	s := newCAServer(t)
	stageLinuxAgents(t, s, "pmagent-linux-amd64")
	script := renderBootstrap(t, s, "/api/agent-setup/bootstrap/linux.sh")

	for _, want := range []string{
		"-ca \"$Etc/ca.pem\"",
		"same-ca -state-dir",
		"BEGIN CERTIFICATE",
		"--proto '=https' --tlsv1.2", // https server: no redirect down to http
	} {
		if !strings.Contains(script, want) {
			t.Errorf("installer with a CA does not contain %q:\n%s", want, script)
		}
	}
}
