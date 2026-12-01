package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"offpatch/internal/agent"
	"offpatch/internal/pki"
)

// The enrollment command enrolls a computer afresh when the server's CA was
// replaced (one created while the server's clock was ahead): same-ca tells
// it, comparing certificates, not text (line endings differ between the
// PowerShell and cmd scripts).
func TestSameCA(t *testing.T) {
	newCA := func() []byte {
		d := t.TempDir()
		if err := pki.Init(d, []string{"127.0.0.1"}); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(filepath.Join(d, pki.CAFile))
		return b
	}
	old, other := newCA(), newCA()
	state := t.TempDir()
	if err := (&agent.State{ServerURL: "https://pm:8443", EndpointID: "e-1", CAFile: "ca.pem", Platform: "windows"}).Save(state); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(state, "ca.pem"), old, 0o600)
	write := func(b []byte) string {
		p := filepath.Join(t.TempDir(), "server-ca.pem")
		os.WriteFile(p, b, 0o644)
		return p
	}
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"same CA":                {[]string{"-state-dir", state, "-ca", write(old)}, exitSameCA},
		"same CA, CRLF":          {[]string{"-state-dir", state, "-ca", write(bytes.ReplaceAll(old, []byte("\n"), []byte("\r\n")))}, exitSameCA},
		"new CA":                 {[]string{"-state-dir", state, "-ca", write(other)}, exitDifferentCA},
		"not enrolled":           {[]string{"-state-dir", t.TempDir(), "-ca", write(other)}, exitUnknownCA},
		"server CA not a cert":   {[]string{"-state-dir", state, "-ca", write([]byte("x"))}, exitUnknownCA},
		"server CA file missing": {[]string{"-state-dir", state, "-ca", filepath.Join(t.TempDir(), "none.pem")}, exitUnknownCA},
	} {
		if got := sameCA(c.args); got != c.want {
			t.Errorf("%s: exit %d, want %d", name, got, c.want)
		}
	}
}
