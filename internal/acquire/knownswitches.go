package acquire

import "strings"

// knownSilent: well-known apps whose winget manifest lists a plain "exe"
// without InstallerSwitches.Silent, although the vendor's installer has a
// documented silent mode. Kept short and vetted by hand: a wrong switch
// would show a setup window on users' PCs. Squirrel installers (Discord,
// GitHub Desktop, Postman) install silently with --silent, per user. The
// Google Chrome standalone setup documents /silent (per user) and
// /system-level /silent (machine-wide); per-machine entries take the latter.
var knownSilent = map[string]struct{ silentMachine, silentUser, scope string }{
	"discord.discord":      {"--silent", "--silent", "user"},
	"github.githubdesktop": {"--silent", "--silent", "user"},
	"postman.postman":      {"--silent", "--silent", "user"},
	"google.chrome.exe":    {"/system-level /silent", "/silent", "user"},
	// Notion's per-user setup is NSIS (/S); endpoints have that install
	// rather than the MSIX package (B2).
	"notion.notion": {"/S", "/S", "user"},
	// TeamViewer's full and Host setups are NSIS; TeamViewer documents /S
	// for a silent, machine-wide install (it stops and restarts its own
	// service). Without a switch the plain "exe" entry is not importable,
	// so endpoints with the EXE install got no update (B2).
	"teamviewer.teamviewer":      {"/S", "/S", "machine"},
	"teamviewer.teamviewer.host": {"/S", "/S", "machine"},
}

// knownExtraArgs: vetted public properties appended to a known app's silent
// switch. Oracle's JRE 8 installer otherwise leaves the previous update
// installed next to the new one, so the endpoint keeps an outdated Java and
// the update never verifies (every copy must be current); the documented
// REMOVEOUTOFDATEJRES=1 removes the out-of-date JREs as part of the install.
var knownExtraArgs = map[string]string{
	"oracle.javaruntimeenvironment": "REMOVEOUTOFDATEJRES=1",
}

// applyKnownSwitches fills in the silent switch (and scope, when the
// manifest does not say) of a known app's plain EXE installers.
func applyKnownSwitches(m *WingetManifest) {
	if extra, ok := knownExtraArgs[strings.ToLower(m.ID)]; ok {
		for i := range m.Installers {
			in := &m.Installers[i]
			if in.InstallerType == "exe" && in.Switches.Silent != "" && !strings.Contains(strings.ToUpper(in.Switches.Silent), strings.ToUpper(extra)) {
				in.Switches.Silent += " " + extra
			}
		}
	}
	k, ok := knownSilent[strings.ToLower(m.ID)]
	if !ok {
		return
	}
	for i := range m.Installers {
		in := &m.Installers[i]
		if in.InstallerType != "exe" || in.Switches.Silent != "" {
			continue
		}
		if strings.ToLower(in.Scope) == "machine" {
			in.Switches.Silent = k.silentMachine
		} else {
			in.Switches.Silent = k.silentUser
		}
		if in.Scope == "" {
			in.Scope = k.scope
		}
	}
}
