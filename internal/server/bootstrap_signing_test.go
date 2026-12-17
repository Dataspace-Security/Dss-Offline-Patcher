package server

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/codesign"
)

// minimalPE returns a PE32+ image with no sections: enough for codesign to
// sign it and for peimage to read the signer back out.
func minimalPE() []byte {
	b := make([]byte, 0x40+24+240)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x44:], 0x8664)
	binary.LittleEndian.PutUint16(b[0x40+20:], 240)
	opt := 0x40 + 24
	binary.LittleEndian.PutUint16(b[opt:], 0x20b)
	binary.LittleEndian.PutUint32(b[opt+108:], 16)
	return b
}

// stageSigning puts an agent-signing certificate in agent-dist, with a
// pmagent.exe that is signed with it when signed is true.
func stageSigning(t *testing.T, s *Server, signed bool) *codesign.Identity {
	t.Helper()
	id, err := codesign.Create(filepath.Join(t.TempDir(), "cs"), "DSS Patcher Agent (pm.bank.test)", "DSS Patcher on-premises signing", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.distDir(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.distDir(), agentSigningCER), id.Cert.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	exe := minimalPE()
	if signed {
		if exe, err = codesign.SignPE(exe, id, "pmagent"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.distDir(), bootstrapExe), exe, 0o644); err != nil {
		t.Fatal(err)
	}
	return id
}

// renderBootstrap fetches a generated Windows installer with a usable
// enrollment token, which both bootstrap routes require.
func renderBootstrap(t *testing.T, s *Server, path string) string {
	t.Helper()
	tok, err := s.store.CreateEnrollmentToken(context.Background(), "test", nil, "", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	w := do(s.Handler(), req{method: "GET", path: path + "?token=" + tok.Token})
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	return w.Body.String()
}

// A server that signs its agent publishes the signing certificate inside the
// generated Windows installers, so the endpoint trusts the publisher before
// the agent ever reaches it -- no exclusion list, nothing for the endpoint's
// administrator to configure by hand.
func TestWindowsInstallersTrustTheSigningCertificate(t *testing.T) {
	s := newRolesServer(t, "", false)
	id := stageSigning(t, s, true)
	// A line of the certificate's own base64: the server's CA is PEM in these
	// scripts too, so only this tells us the signing certificate is there.
	certLine := strings.Split(s.signingForScript().PEM, "\n")[1]

	for _, tc := range []struct{ name, path, want string }{
		{"powershell", "/api/agent-setup/bootstrap/windows.ps1", "Trusting the agent-signing certificate"},
		{"cmd", "/api/agent-setup/bootstrap/windows.cmd", "certutil -f -addstore Root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := renderBootstrap(t, s, tc.path)
			for _, want := range []string{tc.want, id.Thumbprint(), certLine, "TrustedPublisher"} {
				if !strings.Contains(script, want) {
					t.Fatalf("installer does not carry %q:\n%s", want, script)
				}
			}
			// The certificate must be trusted before the agent is fetched:
			// afterwards the file has already landed on a computer that, as
			// far as it is concerned, does not know the publisher.
			if i, j := strings.Index(script, certLine), strings.Index(script, "Downloading pmagent.exe"); i < 0 || j < 0 || i > j {
				t.Fatalf("certificate is written at %d, agent downloaded at %d: trust must come first", i, j)
			}
		})
	}

	// PowerShell can read an Authenticode signature, so it also re-checks
	// that the agent really is signed by that certificate.
	ps := renderBootstrap(t, s, "/api/agent-setup/bootstrap/windows.ps1")
	if !strings.Contains(ps, "Get-AuthenticodeSignature") {
		t.Fatalf("windows.ps1 does not verify the signature:\n%s", ps)
	}
}

// Nothing changes for a server that does not sign its agent, and -- just as
// importantly -- for one that has a certificate staged but offers an agent
// that is not actually signed with it: trusting a certificate no file is
// signed by would change the endpoint for nothing, and the signature check
// above would then fail every install.
func TestWindowsInstallersWithoutSigning(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage func(*testing.T, *Server)
	}{
		{"no certificate", func(t *testing.T, s *Server) {
			os.MkdirAll(s.distDir(), 0o750)
			os.WriteFile(filepath.Join(s.distDir(), bootstrapExe), minimalPE(), 0o644)
		}},
		{"certificate but unsigned agent", func(t *testing.T, s *Server) { stageSigning(t, s, false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRolesServer(t, "", false)
			tc.stage(t, s)
			if sc := s.signingForScript(); sc != nil {
				t.Fatalf("installers would trust a certificate: %+v", sc)
			}
			for _, path := range []string{"/api/agent-setup/bootstrap/windows.ps1", "/api/agent-setup/bootstrap/windows.cmd"} {
				script := renderBootstrap(t, s, path)
				for _, bad := range []string{"agent-signing.cer", "TrustedPublisher", "Get-AuthenticodeSignature"} {
					if strings.Contains(script, bad) {
						t.Fatalf("%s mentions %q with no signed agent:\n%s", path, bad, script)
					}
				}
			}
		})
	}
}

// A server signs the Windows agent itself unless the bank says otherwise.
//
// The trust step above only reaches a PC when this server is actually
// signing: signingForScript returns nothing otherwise, and the installer is
// then exactly the one that shipped before the step existed. So the whole
// feature is only as good as the installer's default, and that default lives
// in a shell script no Go test would otherwise look at. A server installed
// before signing became the default must pick it up on its next upgrade too,
// so only an explicit --sign-agent / --no-sign-agent counts as a choice to
// remember.
func TestInstallerSignsTheAgentByDefault(t *testing.T) {
	b, err := os.ReadFile("../../install-ubuntu.sh")
	if err != nil {
		t.Fatal(err)
	}
	sh := string(b)

	if strings.Contains(sh, `SIGN_AGENT=${SIGN_AGENT_IN:-$(state_get SIGN_AGENT)}; SIGN_AGENT=${SIGN_AGENT:-0}`) {
		t.Error("install-ubuntu.sh defaults SIGN_AGENT to 0 again: a server would offer the PCs an unsigned pmagent.exe, and the Windows installers would skip the trust step")
	}
	for _, want := range []string{
		// The default itself: on for a server, off where there is no agent to offer.
		`case "$ROLE" in all|server) SIGN_AGENT=1 ;; *) SIGN_AGENT=0 ;; esac`,
		// Only an explicit flag is remembered as a choice...
		`[ -z "$SIGN_AGENT_IN" ] || SIGN_AGENT_SET=1`,
		// ...and the remembered choice wins over the default.
		`elif [ "$SIGN_AGENT_SET" = 1 ]; then`,
		// Written to the install state, or every upgrade would forget it.
		"SIGN_AGENT_SET=$SIGN_AGENT_SET",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("install-ubuntu.sh no longer contains %q", want)
		}
	}
	if !strings.Contains(sh, "--no-sign-agent) SIGN_AGENT_IN=0 ;;") {
		t.Error("install-ubuntu.sh no longer offers --no-sign-agent: with signing on by default a bank has no way to turn it off")
	}
}
