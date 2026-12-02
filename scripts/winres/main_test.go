package main

import (
	"os"
	"strings"
	"testing"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

// checkResources reads back what Windows (Explorer > Properties > Details,
// antivirus consoles) shows: version information and the manifest.
func checkResources(t *testing.T, rs *winres.ResourceSet, ver string) {
	t.Helper()
	vb := rs.Get(winres.RT_VERSION, winres.ID(1), winres.LCIDDefault)
	if vb == nil {
		vb = rs.Get(winres.RT_VERSION, winres.ID(1), winres.LCIDNeutral)
	}
	if vb == nil {
		t.Fatal("no version information")
	}
	vi, err := version.FromBytes(vb)
	if err != nil {
		t.Fatal(err)
	}
	st := vi.Table().GetMainTranslation()
	for k, want := range map[string]string{version.CompanyName: "Dataspace Security", version.ProductName: "DSS Patcher",
		version.FileDescription: "DSS Patcher Agent", version.OriginalFilename: "pmagent.exe", version.FileVersion: ver} {
		if st[k] != want {
			t.Errorf("%s = %q, want %q", k, st[k], want)
		}
	}
	var want [4]uint16
	for i, p := range strings.SplitN(ver, ".", 4) {
		want[i] = atou(p)
	}
	if vi.FileVersion != want {
		t.Errorf("binary file version %v, want %v", vi.FileVersion, want)
	}
	m := string(rs.Get(winres.RT_MANIFEST, winres.ID(1), winres.LCIDDefault))
	if m == "" {
		m = string(rs.Get(winres.RT_MANIFEST, winres.ID(1), winres.LCIDNeutral))
	}
	for _, want := range []string{`level="asInvoker"`, "Microsoft.Windows.Common-Controls", "DataspaceSecurity.DSSPatcher.pmagent"} {
		if !strings.Contains(m, want) {
			t.Errorf("manifest lacks %s:\n%s", want, m)
		}
	}
}

func TestResources(t *testing.T) {
	rs, err := resources("0.10.6", "0.10.6", "pmagent", "DSS Patcher Agent")
	if err != nil {
		t.Fatal(err)
	}
	checkResources(t, rs, "0.10.6")
	if b := brandMark(32).Bounds(); b.Dx() != 32 {
		t.Fatal(b)
	}
}

// PMAGENT_EXE=path PMAGENT_VERSION=0.10.7 go test ./scripts/winres: check a built pmagent.exe.
func TestBuiltExe(t *testing.T) {
	p := os.Getenv("PMAGENT_EXE")
	if p == "" {
		t.Skip("PMAGENT_EXE not set")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rs, err := winres.LoadFromEXE(f)
	if err != nil {
		t.Fatal(err)
	}
	ver := os.Getenv("PMAGENT_VERSION")
	if ver == "" {
		t.Fatal("set PMAGENT_VERSION to the agent version the file should carry")
	}
	checkResources(t, rs, ver)
}
