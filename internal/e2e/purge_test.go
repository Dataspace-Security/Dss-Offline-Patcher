package e2e

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"offpatch/internal/manifest"
	"offpatch/internal/store"
)

// DSSONE-18: an old (replaced) approved patch can be deleted from the
// console API; its repository file goes, the newer one stays and is still
// served, and a current patch is refused.
func TestDeleteOldPatchFreesRepository(t *testing.T) {
	e := newEnv(t)
	pkgs := map[string]manifest.Package{
		"KB5001001-x64": msuPkg("KB5001001-x64", "KB5001001"),
		"KB5001002-x64": msuPkg("KB5001002-x64", "KB5001002", "KB5001001"),
	}
	files := map[string]string{"KB5001001-x64": e.payload("old.msu", "old update"), "KB5001002-x64": e.payload("new.msu", "new update")}
	if b := e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, pkgs, files)); b.State != "validated" {
		t.Fatalf("bundle: %+v", b)
	}
	e.approve("KB5001001-x64")
	e.approve("KB5001002-x64")
	repoFile := func(id string) string {
		var p store.Package
		e.api("GET", "/api/packages/"+id, tokViewer, nil, &p)
		return filepath.Join(e.repoDir, p.SHA256[:2], p.SHA256)
	}
	oldFile, newFile := repoFile("KB5001001-x64"), repoFile("KB5001002-x64")
	for _, f := range []string{oldFile, newFile} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("published file missing: %v", err)
		}
	}
	var p store.Package
	if c := e.api("GET", "/api/packages/KB5001001-x64", tokViewer, nil, &p); c != 200 || p.SupersededBy != "KB5001002-x64" {
		t.Fatalf("old package: %d superseded_by=%q", c, p.SupersededBy)
	}

	if c := e.api("POST", "/api/packages/KB5001002-x64/purge", tokOperator, map[string]string{"reason": "free space"}, nil); c != 409 {
		t.Fatalf("current patch: %d, want 409", c)
	}
	// Review fix: even when the quarantine copy can't be removed (here a
	// non-empty directory sits at its path), the repository copy goes.
	sp, err := e.st.GetPackage(context.Background(), "KB5001001-x64")
	if err != nil || sp.QuarantinePath == "" {
		t.Fatalf("quarantine path: %v %q", err, sp.QuarantinePath)
	}
	os.Remove(sp.QuarantinePath)
	os.MkdirAll(filepath.Join(sp.QuarantinePath, "locked"), 0o750)
	if c := e.api("POST", "/api/packages/KB5001001-x64/purge", tokOperator, map[string]string{"reason": "replaced by KB5001002"}, &p); c != 200 || p.State != "purged" {
		t.Fatalf("old patch: %d %s", c, p.State)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("old repository file kept: %v", err)
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatalf("newer package's file removed: %v", err)
	}
}
