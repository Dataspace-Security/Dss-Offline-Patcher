package codesign

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/acquire/authenticode"
	"offpatch/internal/peimage"
)

// windowsExe builds a small Windows program (amd64 PE32+ or 386 PE32).
func windowsExe(t *testing.T, arch string) []byte {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module hello\n\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o644)
	out := filepath.Join(dir, "hello.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	id, err := Create(dir, "DSS Patcher Agent (pm.bank.test)", "DSS Patcher on-premises", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(dir, "x", "y", now); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	if st, _ := os.Stat(filepath.Join(dir, KeyFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	loaded, err := Load(dir)
	if err != nil || loaded.Thumbprint() != id.Thumbprint() || len(id.Thumbprint()) != 40 {
		t.Fatalf("load: %v %s", err, loaded.Thumbprint())
	}
	if id.Cert.IsCA || len(id.Cert.ExtKeyUsage) != 1 || id.Cert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning {
		t.Fatal("certificate must be for code signing only")
	}
	roots := x509.NewCertPool()
	roots.AddCert(id.Cert)

	for _, arch := range []string{"amd64", "386"} {
		t.Run(arch, func(t *testing.T) {
			exe := windowsExe(t, arch)
			signed, err := SignPE(exe, loaded, "DSS Patcher Agent")
			if err != nil {
				t.Fatal(err)
			}
			// Our Authenticode verifier (the one that checks Microsoft's files).
			res, err := authenticode.Verify(bytes.NewReader(signed), int64(len(signed)), authenticode.Options{Roots: roots, Now: now})
			if err != nil {
				t.Fatalf("signature does not verify: %v", err)
			}
			if !strings.Contains(res.Signer, "DSS Patcher Agent (pm.bank.test)") {
				t.Fatalf("signer %+v", res)
			}
			// Exactly the built program, only a signature added.
			if err := peimage.SameProgram(exe, signed); err != nil {
				t.Fatal(err)
			}
			// Not trusted without the certificate (as on a PC before Group Policy).
			if _, err := authenticode.Verify(bytes.NewReader(signed), int64(len(signed)), authenticode.Options{Roots: x509.NewCertPool(), Now: now}); err == nil {
				t.Fatal("verified without trusting the certificate")
			}
			// A changed byte breaks it.
			bad := append([]byte(nil), signed...)
			bad[0x400] ^= 1
			if _, err := authenticode.Verify(bytes.NewReader(bad), int64(len(bad)), authenticode.Options{Roots: roots, Now: now}); err == nil {
				t.Fatal("a modified program still verifies")
			}
			// Signed files are never signed again.
			if _, err := SignPE(signed, loaded, "x"); !errors.Is(err, ErrAlreadySigned) {
				t.Fatalf("re-sign: %v", err)
			}
		})
	}
	if _, err := SignPE([]byte("not a program"), loaded, "x"); err == nil {
		t.Fatal("signed a non-PE file")
	}
}

func TestPEChecksumKnown(t *testing.T) {
	// Checksum of a buffer with the field at 0 zeroed: words 0x0201 + 0x0403, plus length.
	b := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04}
	if got := peChecksum(b, 0); got != 0x0201+0x0403+8 {
		t.Fatalf("%#x", got)
	}
}
