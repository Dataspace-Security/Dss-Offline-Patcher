package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"offpatch/internal/manifest"
)

// DSSONE-18: old patches (replaced by a newer approved package) and revoked
// ones can be deleted; current ones, ones an open deployment uses, and
// prerequisites of approved packages cannot.
func TestDeleteOldPatches(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB1-x64", Kind: "msu", KB: "KB1", Version: "1"})
	addPackage(t, s, Package{PackageID: "KB2-x64", Kind: "msu", KB: "KB2", Version: "1"})
	s.db.Exec(`UPDATE packages SET supersedes='["KB1"]' WHERE package_id='KB2-x64'`)
	addPackage(t, s, Package{PackageID: "Acme-2.0", Kind: "msi", Version: "2.0.0", PackageName: "Acme App", ProductCode: "{A2}"})
	addPackage(t, s, Package{PackageID: "Acme-3.0", Kind: "msi", Version: "3.0.0", PackageName: "Acme App", ProductCode: "{A3}"})
	addPackage(t, s, Package{PackageID: "KB9-x64", Kind: "msu", KB: "KB9", Version: "1"})
	s.db.Exec(`UPDATE packages SET prerequisites='["KB9"]' WHERE package_id='KB2-x64'`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, acmeOld)

	// Replacements are shown (Superseded by).
	list, err := s.ListPackages(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]string{}
	for _, p := range list {
		by[p.PackageID] = p.SupersededBy
	}
	if by["KB1-x64"] != "KB2-x64" || by["Acme-2.0"] != "Acme-3.0" || by["KB2-x64"] != "" || by["Acme-3.0"] != "" {
		t.Fatalf("superseded_by: %v", by)
	}
	if p, _ := s.GetPackage(ctx, "Acme-2.0"); p.SupersededBy != "Acme-3.0" {
		t.Fatalf("GetPackage superseded_by: %q", p.SupersededBy)
	}

	refused := func(id, want string) {
		t.Helper()
		if _, _, err := s.PurgePackage(ctx, "user:alice", id, "free space"); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v (want %q)", id, err, want)
		}
	}
	refused("Acme-3.0", "current version")
	refused("KB2-x64", "current version")
	refused("KB9-x64", "prerequisite of approved package KB2-x64")

	// An open deployment of the old version blocks it until it ends.
	d, err := s.CreateDeployment(ctx, "user:otto", NewDeployment{PackageID: "Acme-2.0", Name: "old", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	refused("Acme-2.0", "still waiting for approval, active or paused")
	if _, err := s.DeploymentAction(ctx, "user:otto", d.DeploymentID, "cancel", "use 3.0"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Acme-2.0", "KB1-x64"} {
		p, from, err := s.PurgePackage(ctx, "user:alice", id, "old version, replaced")
		if err != nil || p.State != "purged" || from != "approved" {
			t.Fatalf("%s: %v %s %s", id, err, p.State, from)
		}
	}
	if ev := hasAudit(auditActions(t, s, "KB1-x64"), "package.purged|user:alice|"); !strings.Contains(ev, `"replaced_by":"KB2-x64"`) || !strings.Contains(ev, `"from":"approved"`) {
		t.Fatalf("audit: %q", ev)
	}

	// Shared payload files: the repository copy stays while another package uses it.
	s.db.Exec(`UPDATE packages SET sha256=(SELECT sha256 FROM packages WHERE package_id='Acme-3.0') WHERE package_id='KB9-x64'`)
	var sha string
	s.db.QueryRow(`SELECT sha256 FROM packages WHERE package_id='Acme-3.0'`).Scan(&sha)
	if in, err := s.ContentInUse(ctx, sha, "Acme-3.0"); err != nil || !in {
		t.Fatalf("shared file: %v %v", in, err)
	}
	if in, err := s.ContentInUse(ctx, "0000", "x"); err != nil || in {
		t.Fatalf("unused file: %v %v", in, err)
	}
}

// Review fixes: a replacement must serve the same machines (architecture,
// build range), and a quarantine file shared with another live package stays.
func TestOldPatchReplacementAndSharedFiles(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	x64 := manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 19045, MaxBuild: 19045}
	arm := manifest.Applicability{OS: "windows", Arch: "arm64", MinBuild: 19045, MaxBuild: 19045}
	w11 := manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 26100, MaxBuild: 26100}
	addPackage(t, s, Package{PackageID: "KB1-x64", Kind: "msu", KB: "KB1", Version: "1", Applicability: x64})
	addPackage(t, s, Package{PackageID: "KB2-arm64", Kind: "msu", KB: "KB2", Version: "1", Applicability: arm})
	addPackage(t, s, Package{PackageID: "KB3-x64-w11", Kind: "msu", KB: "KB3", Version: "1", Applicability: w11})
	s.db.Exec(`UPDATE packages SET supersedes='["KB1"]' WHERE package_id IN ('KB2-arm64','KB3-x64-w11')`)
	addPackage(t, s, Package{PackageID: "Acme-2-x86", Kind: "msi", Version: "2.0.0", PackageName: "Acme App", ProductCode: "{B2}", Applicability: manifest.Applicability{OS: "windows", Arch: "x86"}})
	addPackage(t, s, Package{PackageID: "Acme-3-x64", Kind: "msi", Version: "3.0.0", PackageName: "Acme App", ProductCode: "{B3}"})
	p, _ := s.GetPackage(ctx, "KB1-x64")
	if p.SupersededBy != "" {
		t.Fatalf("x64 build-19045 update replaced by %q (other architecture / build only)", p.SupersededBy)
	}
	if p, _ := s.GetPackage(ctx, "Acme-2-x86"); p.SupersededBy != "" {
		t.Fatalf("x86 app replaced by the x64 one: %q", p.SupersededBy)
	}
	// The matching replacement arrives: now it is old.
	addPackage(t, s, Package{PackageID: "KB4-x64", Kind: "msu", KB: "KB4", Version: "1", Applicability: x64})
	s.db.Exec(`UPDATE packages SET supersedes='["KB1"]' WHERE package_id='KB4-x64'`)
	if p, _ := s.GetPackage(ctx, "KB1-x64"); p.SupersededBy != "KB4-x64" {
		t.Fatalf("matching replacement: %q", p.SupersededBy)
	}

	// Shared quarantine file: the other package still needs it.
	q := filepath.Join(t.TempDir(), "payload", "shared.msu")
	os.MkdirAll(filepath.Dir(q), 0o755)
	os.WriteFile(q, []byte("payload"), 0o600)
	s.db.Exec(`UPDATE packages SET quarantine_path=? WHERE package_id IN ('KB1-x64','KB3-x64-w11')`, q)
	s.db.Exec(`UPDATE packages SET state='quarantined' WHERE package_id='KB3-x64-w11'`)
	if _, _, err := s.PurgePackage(ctx, "user:alice", "KB1-x64", "old"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(q); err != nil {
		t.Fatalf("shared quarantine file removed: %v", err)
	}
	if _, _, err := s.PurgePackage(ctx, "user:alice", "KB3-x64-w11", "not wanted"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(q); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("last user gone, file kept: %v", err)
	}
}
