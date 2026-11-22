package acquire

import (
	"slices"
	"strings"
	"testing"
	"time"

	"offpatch/internal/intel"
	"offpatch/internal/manifest"
)

// B2 fixtures (testdata/winget, written from the public winget-pkgs
// manifests of the six apps the bank reported): the installer pmctl picks
// for how each app is installed on the endpoints, and the metadata B2
// relies on (silent switches, MinimumOSVersion, Dependencies).
const (
	b2OracleJRE = "o/Oracle/JavaRuntimeEnvironment/8.0.5110.8/Oracle.JavaRuntimeEnvironment.installer.yaml"
	b2Temurin   = "e/EclipseAdoptium/Temurin/21/JDK/21.0.9.10/EclipseAdoptium.Temurin.21.JDK.installer.yaml"
	b2Notion    = "n/Notion/Notion/4.25.0/Notion.Notion.installer.yaml"
	b2Postman   = "p/Postman/Postman/11.70.4/Postman.Postman.installer.yaml"
	b2TeamV     = "t/TeamViewer/TeamViewer/15.71.4/TeamViewer.TeamViewer.installer.yaml"
	b2OpenSSL   = "s/ShiningLight/OpenSSL/Light/3.6.2/ShiningLight.OpenSSL.Light.installer.yaml"
	b2NodeLTS   = "o/OpenJS/NodeJS/LTS/24.11.1/OpenJS.NodeJS.LTS.installer.yaml"
)

func TestB2WingetFixtures(t *testing.T) {
	cases := []struct {
		name, rel, arch string
		installed       []string
		wantType        string
		wantUser        bool
		wantArgs        []string // EXE only
		wantURLSuffix   string
		wantMinBuild    int
		wantDeps        []string
		wantARPKey      string // EXE only
	}{
		// Oracle JRE 8: machine-wide EXE (an MSI wrapper whose product
		// code is what endpoints report); the vetted extra property makes
		// the update remove the out-of-date JREs.
		{name: "Oracle JRE, MSI-registered install", rel: b2OracleJRE, arch: "x64", installed: []string{intel.TechMSI}, wantType: "exe",
			wantArgs: []string{"/s", "REMOVEOUTOFDATEJRES=1"}, wantURLSuffix: "jre-8u511-windows-x64.exe", wantARPKey: "{26A24AE4-039D-4CA4-87B4-2F64180511F0}"},
		{name: "Oracle JRE x86", rel: b2OracleJRE, arch: "x86", wantType: "exe",
			wantArgs: []string{"/s", "REMOVEOUTOFDATEJRES=1"}, wantURLSuffix: "jre-8u511-windows-i586.exe", wantARPKey: "{26A24AE4-039D-4CA4-87B4-2F32180511F0}"},
		// Temurin: MSI only.
		{name: "Temurin 21 JDK", rel: b2Temurin, arch: "x64", installed: []string{intel.TechMSI}, wantType: "wix", wantURLSuffix: "OpenJDK21U-jdk_x64_windows_hotspot_21.0.9_10.msi"},
		{name: "Temurin 21 JDK arm64", rel: b2Temurin, arch: "arm64", wantType: "wix", wantURLSuffix: "OpenJDK21U-jdk_aarch64_windows_hotspot_21.0.9_10.msi"},
		// Notion: endpoints have the per-user NSIS install, so its update is
		// the per-user EXE (/S), not the MSIX (which needs build 19041).
		{name: "Notion per user", rel: b2Notion, arch: "x64", installed: []string{intel.TechUser}, wantType: "exe", wantUser: true,
			wantArgs: []string{"/S"}, wantURLSuffix: "Notion%20Setup%204.25.0.exe", wantARPKey: "5c1e4c1a-6d8b-5a3f-9b2e-1f0d7a4c8e36"},
		{name: "Notion MSIX install", rel: b2Notion, arch: "x64", installed: []string{intel.TechMSIX}, wantType: "msix", wantURLSuffix: "Notion-4.25.0-x64.msix", wantMinBuild: 19041},
		{name: "Notion, no hint: MSIX before per-user EXE", rel: b2Notion, arch: "x64", wantType: "msix", wantMinBuild: 19041},
		{name: "Notion arm64: MSIX only", rel: b2Notion, arch: "arm64", installed: []string{intel.TechUser}, wantType: "msix", wantMinBuild: 19041},
		// Postman: Squirrel, per user.
		{name: "Postman per user", rel: b2Postman, arch: "x64", installed: []string{intel.TechUser}, wantType: "exe", wantUser: true,
			wantArgs: []string{"--silent"}, wantURLSuffix: "windows_64", wantARPKey: "Postman"},
		{name: "Postman, no hint", rel: b2Postman, arch: "x64", wantType: "exe", wantUser: true, wantArgs: []string{"--silent"}},
		// TeamViewer: NSIS listed as a plain exe; the vetted /S makes it
		// importable machine-wide.
		{name: "TeamViewer EXE install", rel: b2TeamV, arch: "x64", installed: []string{intel.TechEXE}, wantType: "exe",
			wantArgs: []string{"/S"}, wantURLSuffix: "TeamViewer_Setup_x64.exe", wantARPKey: "TeamViewer"},
		{name: "TeamViewer x86", rel: b2TeamV, arch: "x86", wantType: "exe", wantArgs: []string{"/S"}, wantURLSuffix: "TeamViewer_Setup.exe"},
		// OpenSSL Light: Inno and MSI per architecture, each needing the VC++
		// runtime of its architecture.
		{name: "OpenSSL Inno install", rel: b2OpenSSL, arch: "x64", installed: []string{intel.TechInno}, wantType: "inno",
			wantArgs: []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"}, wantURLSuffix: "Win64OpenSSL_Light-3_6_2.exe",
			wantDeps: []string{"Microsoft.VCRedist.2015+.x64"}, wantARPKey: "OpenSSL (64-bit)_is1"},
		{name: "OpenSSL MSI install", rel: b2OpenSSL, arch: "x64", installed: []string{intel.TechMSI}, wantType: "wix",
			wantURLSuffix: "Win64OpenSSL_Light-3_6_2.msi", wantDeps: []string{"Microsoft.VCRedist.2015+.x64"}},
		{name: "OpenSSL x86 Inno", rel: b2OpenSSL, arch: "x86", installed: []string{intel.TechInno}, wantType: "inno",
			wantURLSuffix: "Win32OpenSSL_Light-3_6_2.exe", wantDeps: []string{"Microsoft.VCRedist.2015+.x86"}},
		// Node.js LTS: MSI per architecture.
		{name: "Node.js LTS", rel: b2NodeLTS, arch: "x64", installed: []string{intel.TechMSI}, wantType: "wix", wantURLSuffix: "node-v24.11.1-x64.msi"},
		{name: "Node.js LTS arm64", rel: b2NodeLTS, arch: "arm64", wantType: "wix", wantURLSuffix: "node-v24.11.1-arm64.msi"},
	}
	for _, c := range cases {
		m, err := ParseWingetManifest(wingetFixture(t, c.rel))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		in, err := m.PickInstallerLike(c.arch, c.installed)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if in.InstallerType != c.wantType || (in.Scope == "user") != c.wantUser || !strings.HasSuffix(in.URL, c.wantURLSuffix) || !hex64Re.MatchString(in.SHA256) {
			t.Errorf("%s: picked %s scope %q %s", c.name, in.InstallerType, in.Scope, in.URL)
			continue
		}
		if got := in.MinBuild(); got != c.wantMinBuild {
			t.Errorf("%s: MinBuild %d, want %d", c.name, got, c.wantMinBuild)
		}
		if !slices.Equal(in.PackageDependencies, c.wantDeps) {
			t.Errorf("%s: dependencies %v, want %v", c.name, in.PackageDependencies, c.wantDeps)
		}
		switch {
		case in.IsEXE():
			ex, err := in.ExeInstall(ExeInstallOptions{Signer: "Vendor", DisplayName: in.ARPName(), Publisher: "Vendor"})
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				continue
			}
			if c.wantArgs != nil && !slices.Equal(ex.SilentArgs, c.wantArgs) {
				t.Errorf("%s: silent args %q, want %q", c.name, ex.SilentArgs, c.wantArgs)
			}
			wantScope := manifest.ExeScopeMachine
			if c.wantUser {
				wantScope = manifest.ExeScopeUser
			}
			if ex.Scope != wantScope {
				t.Errorf("%s: scope %q, want %q", c.name, ex.Scope, wantScope)
			}
			if c.wantARPKey != "" && ex.Detect.ProductCode != c.wantARPKey {
				t.Errorf("%s: detect key %q, want %q", c.name, ex.Detect.ProductCode, c.wantARPKey)
			}
		case msiTypes[in.InstallerType]:
			if in.MSIProductCode() == "" {
				t.Errorf("%s: MSI without a product code", c.name)
			}
		}
	}
}

// The Library's import gate (ResolveWinget + intel.Importable) agrees with
// what pmctl fetches: TeamViewer's plain exe counts as silent once the
// vetted switch applies; Notion and Postman are per user.
func TestB2LibraryImportable(t *testing.T) {
	cases := []struct {
		rel, id, version, want string
	}{
		{b2TeamV, "TeamViewer.TeamViewer", "15.71.4", "EXE installer (exe)"},
		{b2OracleJRE, "Oracle.JavaRuntimeEnvironment", "8.0.5110.8", "EXE installer (exe)"},
		{b2Postman, "Postman.Postman", "11.70.4", intel.YesPerUser + " (exe)"},
		{b2Notion, "Notion.Notion", "4.25.0", intel.YesMsix},
		{b2OpenSSL, "ShiningLight.OpenSSL.Light", "3.6.2", "MSI installer"}, // first MSI listed (x86 fits x64 too)
	}
	for _, c := range cases {
		srv := manifestServer(t, map[string][]byte{c.rel: wingetFixture(t, c.rel)})
		r, err := ResolveWinget(t.Context(), srv.Client(), srv.URL+"/manifests", c.id, c.version, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if ok, why := LibraryImportable(r, []string{"x64"}); ok != "yes" || !strings.HasPrefix(why, c.want) {
			t.Errorf("%s: importable %s %q, want %q", c.id, ok, why, c.want)
		}
	}
}
