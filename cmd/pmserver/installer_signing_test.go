package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"offpatch/internal/codesign"
)

// installerBlock returns the lines of install-ubuntu.sh from the first line
// equal to start up to and including the first later line isEnd accepts.
func installerBlock(t *testing.T, script, start string, isEnd func(string) bool) string {
	t.Helper()
	lines := strings.Split(script, "\n")
	for i, l := range lines {
		if l != start {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			if isEnd(lines[j]) {
				return strings.Join(lines[i:j+1], "\n") + "\n"
			}
		}
	}
	t.Fatalf("install-ubuntu.sh: no block from %q", start)
	return ""
}

// The harness runs the installer's own agent-staging and summary code
// (cut from install-ubuntu.sh) with the helpers that need root stubbed.
const installerHarness = `set -euo pipefail
MODE=prebuilt SRC=$T/src STAGE=$T/stage SRV_DATA=$T/srv CODESIGN_DIR=$T/codesign
SIGN_CER_NAME=dss-patcher-agent-signing.cer SVC_USER=$(id -un) AGENT_VER=0.10.10 GO=go
STATE_FILE=$T/state
SIGNED_AGENT=0 WANT_SIGNED=0 SERVER_SIGNED=0 SIGN_THUMB="" STAGED_SIGNER=""
ok() { echo "ok: $*"; }; warn() { echo "warn: $*"; }; die() { echo "DIE: $*"; exit 1; }
banner() { echo "BANNER: $*"; }
state_get() { sed -n "s/^$1=//p" "$STATE_FILE" | tail -n 1; }
as_user() { "${@:2}"; }
cfg_get() { echo pm.test; }
chown() { :; }
. "$T/stage.sh"
cp -f "$STAGE/agent-dist/"* "$SRV_DATA/agent-dist/"
echo "--- summary"
. "$T/summary.sh"
echo "SERVER_SIGNED=$SERVER_SIGNED"
`

// A release whose pmagent.exe is already signed (the vendor's EV signature)
// is offered as it is: the server neither signs it again nor offers or
// installs its own certificate, warns about nothing, and names the publisher.
// An unsigned release is still signed by a --sign-agent server, as before.
func TestInstallerVendorSignedAgent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install-ubuntu.sh runs on Linux")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	src, err := os.ReadFile("../../install-ubuntu.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(src)
	stage := installerBlock(t, script, "  # Offer agent binaries for download in the console (Agent setup page and the",
		func(l string) bool { return strings.Contains(l, `chmod 0644 "$STAGE/agent-dist/"*`) })
	summary := installerBlock(t, script, `if [ -n "$STAGED_SIGNER" ] && [ $SIGNED_AGENT = 0 ]; then`,
		func(l string) bool { return l == "fi" })
	if !strings.Contains(summary, "signed by this server") {
		t.Fatalf("summary block incomplete:\n%s", summary)
	}

	bin := filepath.Join(t.TempDir(), "pmserver")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build pmserver: %v\n%s", err, out)
	}
	unsigned := buildWindowsExe(t, "agent")
	vendor, err := codesign.Create(t.TempDir(), "DATASPACE SECURITY PRIVATE LIMITED", "DATASPACE SECURITY PRIVATE LIMITED", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	vendorSigned, err := codesign.SignPE(unsigned, vendor, "DSS Patcher Agent")
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		out     string
		offered []byte
		cert    bool
	}
	run := func(t *testing.T, exe []byte, signAgent, wanted string, oldCert bool) result {
		t.Helper()
		T := t.TempDir()
		for _, d := range []string{"src/bin/agent-dist", "stage/agent-dist", "srv/agent-dist", "codesign"} {
			os.MkdirAll(filepath.Join(T, d), 0o755)
		}
		os.WriteFile(filepath.Join(T, "src/bin/agent-dist/pmagent.exe"), exe, 0o644)
		b, _ := os.ReadFile(bin)
		os.WriteFile(filepath.Join(T, "stage/pmserver"), b, 0o755)
		if oldCert {
			os.WriteFile(filepath.Join(T, "srv/agent-dist/dss-patcher-agent-signing.cer"), []byte("old"), 0o644)
		}
		os.WriteFile(filepath.Join(T, "state"), []byte("SIGNED_AGENT_WANTED="+wanted+"\n"), 0o644)
		os.WriteFile(filepath.Join(T, "stage.sh"), []byte(stage), 0o644)
		os.WriteFile(filepath.Join(T, "summary.sh"), []byte(summary), 0o644)
		cmd := exec.Command("bash", "-c", "SIGN_AGENT="+signAgent+" AGENT_EXE_IN=\n"+installerHarness)
		cmd.Env = append(os.Environ(), "T="+T)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("installer block failed: %v\n%s", err, out)
		}
		offered, _ := os.ReadFile(filepath.Join(T, "srv/agent-dist/pmagent.exe"))
		_, cerErr := os.Stat(filepath.Join(T, "srv/agent-dist/dss-patcher-agent-signing.cer"))
		return result{string(out), offered, cerErr == nil}
	}

	t.Run("vendor-signed, server signed before", func(t *testing.T) {
		r := run(t, vendorSigned, "1", "0", true)
		if !bytes.Equal(r.offered, vendorSigned) || r.cert || strings.Contains(r.out, "BANNER") ||
			!strings.Contains(r.out, "signed in the release by DATASPACE SECURITY PRIVATE LIMITED\n") ||
			!strings.Contains(r.out, "pmagent.exe is signed by DATASPACE SECURITY PRIVATE LIMITED\n") ||
			strings.Contains(r.out, "signed by this server") || !strings.Contains(r.out, "SERVER_SIGNED=0") {
			t.Fatalf("cert offered %v, same file %v:\n%s", r.cert, bytes.Equal(r.offered, vendorSigned), r.out)
		}
	})
	t.Run("unsigned, --sign-agent signs as before", func(t *testing.T) {
		r := run(t, unsigned, "1", "0", false)
		if bytes.Equal(r.offered, unsigned) || !r.cert || !strings.Contains(r.out, "signed by this server") || !strings.Contains(r.out, "SERVER_SIGNED=1") {
			t.Fatalf("cert offered %v:\n%s", r.cert, r.out)
		}
	})
	t.Run("vendor-signed, bank-signed before: no false warning", func(t *testing.T) {
		if r := run(t, vendorSigned, "0", "1", false); strings.Contains(r.out, "BANNER") || !bytes.Equal(r.offered, vendorSigned) {
			t.Fatalf("\n%s", r.out)
		}
	})
	t.Run("unsigned, bank-signed before: still warned", func(t *testing.T) {
		if r := run(t, unsigned, "0", "1", false); !strings.Contains(r.out, "BANNER: The PCs used to get a bank-signed pmagent.exe") {
			t.Fatalf("\n%s", r.out)
		}
	})
}
