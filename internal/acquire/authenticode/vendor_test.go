package authenticode

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

// The embedded company EV code-signing root (used by the server and preflight
// to check the agent it serves) must stay identical to the one scripts/dist.sh
// verifies the released pmagent.exe against. Two copies that drift would mean
// the build trusts a different root than the installed server checks against.
func TestAgentVendorRootMatchesPackaging(t *testing.T) {
	want, err := os.ReadFile("../../../packaging/certs/sslcom-code-signing-root.pem")
	if err != nil {
		t.Fatal(err)
	}
	if string(agentVendorRootPEM) != string(want) {
		t.Fatal("internal/acquire/authenticode/agent_vendor_root.pem differs from packaging/certs/sslcom-code-signing-root.pem; keep them identical")
	}
	blk, _ := pem.Decode(agentVendorRootPEM)
	if blk == nil {
		t.Fatal("agent_vendor_root.pem is not a PEM certificate")
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		t.Fatalf("agent_vendor_root.pem does not parse: %v", err)
	}
}

func TestAgentVendorRootsLoads(t *testing.T) {
	roots, err := AgentVendorRoots()
	if err != nil {
		t.Fatalf("AgentVendorRoots: %v", err)
	}
	if roots == nil {
		t.Fatal("AgentVendorRoots returned a nil pool")
	}
}
