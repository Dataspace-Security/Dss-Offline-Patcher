package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"offpatch/internal/codesign"
)

// GET /api/agent-setup shows this server's agent-signing certificate when
// install-ubuntu.sh --sign-agent staged it (null otherwise).
func TestAgentSetupSigningInfo(t *testing.T) {
	s := newRolesServer(t, "", false)
	get := func() map[string]json.RawMessage {
		w := do(s.Handler(), req{method: "GET", path: "/api/agent-setup", token: roleTokens["admin"]})
		var m map[string]json.RawMessage
		json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	if v := string(get()["agent_signing"]); v != "null" {
		t.Fatalf("without a certificate: %s", v)
	}
	id, err := codesign.Create(filepath.Join(t.TempDir(), "cs"), "DSS Patcher Agent (pm.bank.test)", "DSS Patcher on-premises signing", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(s.distDir(), 0o750)
	os.WriteFile(filepath.Join(s.distDir(), agentSigningCER), id.Cert.Raw, 0o644)
	os.WriteFile(filepath.Join(s.distDir(), "pmagent.exe"), []byte("MZ unsigned"), 0o644)
	var info agentSigningInfo
	json.Unmarshal(get()["agent_signing"], &info)
	if info.Publisher != "DSS Patcher Agent (pm.bank.test)" || info.Thumbprint != id.Thumbprint() || info.ExeSigned {
		t.Fatalf("%+v", info)
	}
	// The certificate is downloadable like the agent files.
	if w := do(s.Handler(), req{method: "GET", path: "/api/agent-setup/files/" + agentSigningCER, token: roleTokens["admin"]}); w.Code != 200 || w.Body.Len() != len(id.Cert.Raw) {
		t.Fatalf("download: %d", w.Code)
	}
}
