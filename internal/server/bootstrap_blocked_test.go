package server

import (
	"strings"
	"testing"
)

// Endpoint security that judges an unrecognised program by its reputation
// alone removes the agent as it lands -- after the download has already
// reported success. Left unchecked that surfaces as "cannot find path" from
// the hash step, which reads like a disk or network fault and sends whoever
// ran the installer looking in the wrong place. Both generated Windows
// installers must notice the file is gone (or empty), say what took it, and
// carry the SHA-256 an antivirus exception is actually written against.
func TestWindowsInstallersExplainAnAgentTheAntivirusRemoved(t *testing.T) {
	s := newRolesServer(t, "", false)
	stageSigning(t, s, false) // an unsigned agent: the file this happens to

	t.Run("powershell", func(t *testing.T) {
		ps := renderBootstrap(t, s, "/api/agent-setup/bootstrap/windows.ps1")
		for _, want := range []string{
			"function Blocked($why)",
			"disappeared from",
			"arrived as an empty file",
			"$ExeSha", // the hash goes in the message, not just the comparison
			"by hash, not by folder",
			"Trend Micro Apex One",
			"offpatch 0.10.34 or later signs",
		} {
			if !strings.Contains(ps, want) {
				t.Fatalf("windows.ps1 does not carry %q:\n%s", want, ps)
			}
		}
		// The file must be shown to still exist before anything tries to read
		// it: otherwise the hash step fails first and explains nothing.
		gone := strings.Index(ps, "disappeared from")
		hash := strings.Index(ps, "Get-FileHash")
		if gone < 0 || hash < 0 || gone > hash {
			t.Fatalf("vanish check at %d, hash at %d: the check must come first", gone, hash)
		}
		// A download that fails outright must not be reported as a bare
		// exception either.
		if !strings.Contains(ps, "could not download pmagent.exe from") {
			t.Fatalf("windows.ps1 does not handle a failed download:\n%s", ps)
		}
	})

	t.Run("cmd", func(t *testing.T) {
		cmd := renderBootstrap(t, s, "/api/agent-setup/bootstrap/windows.cmd")
		// The handler serves .cmd with CRLF line endings.
		cmd = strings.ReplaceAll(cmd, "\r\n", "\n")
		for _, want := range []string{
			"\n:blocked\n",
			`if not exist "%NEWEXE%" goto :blocked`,
			"%EXESHA256%",
			"by hash, not by folder",
			"Trend Micro Apex One",
			"0.10.34 or later signs by",
		} {
			if !strings.Contains(cmd, want) {
				t.Fatalf("windows.cmd does not carry %q:\n%s", want, cmd)
			}
		}
		// :blocked sits after an exit, so the success path can never fall into it.
		if i, j := strings.Index(cmd, "exit /b 0"), strings.Index(cmd, "\n:blocked\n"); i < 0 || j < 0 || i > j {
			t.Fatalf("exit /b 0 at %d, :blocked at %d: the label must not be fallen into", i, j)
		}
	})
}
