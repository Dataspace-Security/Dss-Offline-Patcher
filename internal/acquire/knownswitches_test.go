package acquire

import (
	"strings"
	"testing"
)

// Discord's winget manifest has a plain exe without a silent switch: the
// vetted list makes it a per-user EXE with --silent; other apps are untouched.
func TestKnownSwitches(t *testing.T) {
	m := &WingetManifest{ID: "Discord.Discord", Version: "1.0.9264", Installers: []WingetInstaller{
		{Architecture: "x64", InstallerType: "exe", URL: "https://dl.discordapp.net/x/DiscordSetup.exe"},
		{Architecture: "x64", InstallerType: "nullsoft"},
	}}
	applyKnownSwitches(m)
	if in := m.Installers[0]; in.Switches.Silent != "--silent" || in.Scope != "user" {
		t.Fatalf("discord exe: %+v", in)
	}
	if m.Installers[1].Switches.Silent != "" {
		t.Fatal("non-exe installer changed")
	}
	o := &WingetManifest{ID: "Other.App", Installers: []WingetInstaller{{InstallerType: "exe"}}}
	applyKnownSwitches(o)
	if o.Installers[0].Switches.Silent != "" {
		t.Fatal("unknown app got a switch")
	}
	keep := &WingetManifest{ID: "discord.discord", Installers: []WingetInstaller{{InstallerType: "exe", Scope: "machine", Switches: WingetSwitches{Silent: "/S"}}}}
	applyKnownSwitches(keep)
	if keep.Installers[0].Switches.Silent != "/S" || keep.Installers[0].Scope != "machine" {
		t.Fatal("manifest's own switch/scope overridden")
	}

	// Chrome's standalone setup documents two silent modes: /silent per
	// user, /system-level /silent machine-wide; the scope picks the mode.
	ch := &WingetManifest{ID: "Google.Chrome.EXE", Installers: []WingetInstaller{
		{Architecture: "x86", InstallerType: "exe"},
		{Architecture: "x86", InstallerType: "exe", Scope: "machine"},
	}}
	applyKnownSwitches(ch)
	if in := ch.Installers[0]; in.Switches.Silent != "/silent" || in.Scope != "user" {
		t.Fatalf("chrome user exe: %+v", in)
	}
	if in := ch.Installers[1]; in.Switches.Silent != "/system-level /silent" || in.Scope != "machine" {
		t.Fatalf("chrome machine exe: %+v", in)
	}

	// B2: TeamViewer's NSIS setups (full and Host) are silent with /S and
	// install machine-wide; the importable rule then accepts them.
	for _, id := range []string{"TeamViewer.TeamViewer", "TeamViewer.TeamViewer.Host"} {
		tv := &WingetManifest{ID: id, Installers: []WingetInstaller{
			{Architecture: "x64", InstallerType: "exe", URL: "https://dl.teamviewer.com/x/TeamViewer_Setup_x64.exe", SHA256: strings.Repeat("a", 64)},
		}}
		applyKnownSwitches(tv)
		in := tv.Installers[0]
		if in.Switches.Silent != "/S" || in.Scope != "machine" {
			t.Fatalf("%s: %+v", id, in)
		}
		if r := in.ExeUnsupportedReason(); r != "" {
			t.Errorf("%s: not importable: %s", id, r)
		}
	}
}

// B2: Oracle's JRE replaces the out-of-date JREs (once); Notion's per-user
// NSIS setup is silent with /S.
func TestKnownExtraArgs(t *testing.T) {
	jre := &WingetManifest{ID: "Oracle.JavaRuntimeEnvironment", Installers: []WingetInstaller{
		{Architecture: "x64", InstallerType: "exe", Switches: WingetSwitches{Silent: "/s"}},
		{Architecture: "x86", InstallerType: "exe", Switches: WingetSwitches{Silent: "/s REMOVEOUTOFDATEJRES=1"}},
		{Architecture: "x64", InstallerType: "exe"}, // no silent mode: left alone (not importable)
	}}
	applyKnownSwitches(jre)
	if got := jre.Installers[0].Switches.Silent; got != "/s REMOVEOUTOFDATEJRES=1" {
		t.Errorf("jre x64: %q", got)
	}
	if got := jre.Installers[1].Switches.Silent; got != "/s REMOVEOUTOFDATEJRES=1" {
		t.Errorf("already there: %q", got)
	}
	if got := jre.Installers[2].Switches.Silent; got != "" {
		t.Errorf("no silent switch: %q", got)
	}
	n := &WingetManifest{ID: "Notion.Notion", Installers: []WingetInstaller{{Architecture: "x64", InstallerType: "exe"}}}
	applyKnownSwitches(n)
	if in := n.Installers[0]; in.Switches.Silent != "/S" || in.Scope != "user" {
		t.Errorf("notion: %+v", in)
	}
}
