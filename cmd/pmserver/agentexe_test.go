package main

import (
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/codesign"
)

// buildWindowsExe builds a small Windows program (amd64), like pmagent.exe.
func buildWindowsExe(t *testing.T, text string) []byte {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module hello\n\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() { println(\""+text+"\") }\n"), 0o644)
	out := filepath.Join(dir, "hello.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The vendor-signed agent is packed only when it is the built program,
// signed by the expected publisher with a signature that verifies.
func TestCheckAgentExeSignature(t *testing.T) {
	id, err := codesign.Create(t.TempDir(), "DSS Patcher Agent (test)", "DATASPACE SECURITY PRIVATE LIMITED", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	built := buildWindowsExe(t, "agent")
	signed, err := codesign.SignPE(built, id, "DSS Patcher Agent")
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(id.Cert)

	// Same program check only (the bank's copy, as before).
	if msg, err := (agentCheck{}).check(built, signed); err != nil || !strings.Contains(msg, "signed by") {
		t.Fatalf("same program: %q %v", msg, err)
	}
	if _, err := (agentCheck{}).check(built, built); err == nil {
		t.Fatal("an unsigned file was accepted as signed")
	}
	other, err := codesign.SignPE(buildWindowsExe(t, "another program"), id, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (agentCheck{}).check(built, other); err == nil {
		t.Fatal("a different program was accepted")
	}

	// The signature itself.
	ok := agentCheck{roots: trusted, publisher: "DATASPACE SECURITY PRIVATE LIMITED"}
	msg, err := ok.check(built, signed)
	if err != nil || !strings.Contains(msg, "signature valid") || !strings.Contains(msg, "not timestamped") {
		t.Fatalf("verified: %q %v", msg, err)
	}
	if _, err := (agentCheck{roots: x509.NewCertPool(), publisher: "DATASPACE SECURITY PRIVATE LIMITED"}).check(built, signed); err == nil ||
		!strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("an untrusted signer verified: %v", err)
	}
	if _, err := (agentCheck{roots: trusted, publisher: "Someone Else Ltd"}).check(built, signed); err == nil || !strings.Contains(err.Error(), "not by") {
		t.Fatalf("wrong publisher accepted: %v", err)
	}
	if _, err := (agentCheck{roots: trusted, timestamped: true}).check(built, signed); err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("a signature without timestamp was accepted: %v", err)
	}
	bad := append([]byte(nil), signed...)
	bad[0x400] ^= 1
	if _, err := ok.check(built, bad); err == nil {
		t.Fatal("a modified program was accepted")
	}
}

// -vendor verifies against the embedded company EV root (no PEM file). A file
// signed by anything other than the company's EV certificate must be rejected,
// which proves the flag routes to that root pool.
func TestCheckAgentExeVendor(t *testing.T) {
	id, err := codesign.Create(t.TempDir(), "DSS Patcher Agent (test)", "DATASPACE SECURITY PRIVATE LIMITED", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	built := buildWindowsExe(t, "agent")
	signed, err := codesign.SignPE(built, id, "DSS Patcher Agent")
	if err != nil {
		t.Fatal(err)
	}
	if !(agentCheck{vendor: true}).verifies() {
		t.Fatal("-vendor should trigger signature verification")
	}
	if _, err := (agentCheck{vendor: true}).check(built, signed); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a non-vendor signer verified under -vendor: %v", err)
	}
}
