package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// setup.json: the double-click Windows setup's data, only with a usable
// enrollment token.
func TestBootstrapSetupJSON(t *testing.T) {
	s := newRolesServer(t, "", true)
	h := s.Handler()
	if w := do(h, req{method: "GET", path: "/api/agent-setup/bootstrap/setup.json"}); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	tok, err := s.store.CreateEnrollmentToken(context.Background(), "test", nil, "", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	r := func() (int, setupConfig) {
		w := do(h, req{method: "GET", path: "/api/agent-setup/bootstrap/setup.json?token=" + tok.Token})
		var c setupConfig
		json.Unmarshal(w.Body.Bytes(), &c)
		return w.Code, c
	}
	if code, _ := r(); code != 404 {
		t.Fatalf("pmagent.exe not staged: %d", code)
	}
	exe := []byte("MZ test agent")
	os.MkdirAll(s.distDir(), 0o750)
	os.WriteFile(filepath.Join(s.distDir(), "pmagent.exe"), exe, 0o644)
	code, c := r()
	sum := sha256.Sum256(exe)
	if code != 200 || c.ExeSHA256 != hex.EncodeToString(sum[:]) || len(c.Keys) != 1 || c.ServerURL == "" {
		t.Fatalf("setup.json: %d %+v", code, c)
	}
}
