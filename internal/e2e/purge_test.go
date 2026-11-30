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

// DSSONE-18 follow-up ("after deletion storage is still the same"): a patch
// was stored three times (received bundle, quarantine, repository) and
// Delete removed only two. Now the quarantine copy goes once the package is
// published, and the received bundle once every package it brought is
// deleted or rejected (audited); a bundle with a package still in use stays.
func TestDeleteFreesEveryCopy(t *testing.T) {
	e := newEnv(t)
	oldB := e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, map[string]manifest.Package{"KB5001001-x64": msuPkg("KB5001001-x64", "KB5001001")},
		map[string]string{"KB5001001-x64": e.payload("old.msu", "old update")}))
	newB := e.transferAndIntake(e.bundle(bundleOpts{seq: 2}, map[string]manifest.Package{"KB5001002-x64": msuPkg("KB5001002-x64", "KB5001002", "KB5001001")},
		map[string]string{"KB5001002-x64": e.payload("new.msu", "new update")}))
	received := func(b store.Bundle) string { return filepath.Join(e.cfg.DataDir, "received", b.FileSHA256+".pmb") }
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	quarantine := func(id string) string {
		p, err := e.st.GetPackage(context.Background(), id)
		if err != nil || p.QuarantinePath == "" {
			t.Fatalf("package %s: %v", id, err)
		}
		return p.QuarantinePath
	}
	oldQ, newQ := quarantine("KB5001001-x64"), quarantine("KB5001002-x64")
	if !exists(oldQ) || !exists(received(oldB)) {
		t.Fatal("copies missing before approval")
	}

	e.approve("KB5001001-x64")
	if exists(oldQ) {
		t.Fatal("quarantine copy kept after publishing")
	}
	if !exists(newQ) {
		t.Fatal("quarantine copy of a package still waiting for approval removed")
	}
	e.approve("KB5001002-x64")

	if c := e.api("POST", "/api/packages/KB5001001-x64/purge", tokOperator, map[string]string{"reason": "replaced by KB5001002"}, nil); c != 200 {
		t.Fatalf("delete old patch: %d", c)
	}
	if exists(received(oldB)) {
		t.Fatal("received bundle kept after its only package was deleted")
	}
	if !exists(received(newB)) {
		t.Fatal("received bundle of a package still in use removed")
	}
	var evs []store.AuditEvent
	e.api("GET", "/api/audit?action=bundle.evidence_removed", tokViewer, nil, &evs)
	if len(evs) != 1 || evs[0].ObjectID != oldB.BundleID || evs[0].Actor == "" {
		t.Fatalf("evidence removal audit: %+v", evs)
	}
	// Deployments of the newer package still get their content.
	var p store.Package
	e.api("GET", "/api/packages/KB5001002-x64", tokViewer, nil, &p)
	if !exists(filepath.Join(e.repoDir, p.SHA256[:2], p.SHA256)) {
		t.Fatal("newer package's repository copy removed")
	}
}

// Space held before the fix is freed at startup: quarantine copies of
// published packages, and bundles already fully deleted. (An older release
// left those files in place; they are put back here to simulate that.)
func TestFreeStorageAtStartup(t *testing.T) {
	e := newEnv(t)
	b := e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, map[string]manifest.Package{
		"KB5001001-x64": msuPkg("KB5001001-x64", "KB5001001"),
		"KB5001002-x64": msuPkg("KB5001002-x64", "KB5001002"),
	}, map[string]string{"KB5001001-x64": e.payload("a.msu", "a"), "KB5001002-x64": e.payload("b.msu", "b")}))
	ctx := context.Background()
	rec := filepath.Join(e.cfg.DataDir, "received", b.FileSHA256+".pmb")
	recData, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	pkg := func(id string) store.Package {
		p, err := e.st.GetPackage(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1, p2 := pkg("KB5001001-x64"), pkg("KB5001002-x64")

	e.approve("KB5001001-x64")
	os.WriteFile(p1.QuarantinePath, []byte("a"), 0o440) // left by an older release
	e.srvHandler.FreeStorage(ctx, "system:startup")
	if _, err := os.Stat(p1.QuarantinePath); !os.IsNotExist(err) {
		t.Fatalf("published package's quarantine copy kept: %v", err)
	}
	if _, err := os.Stat(rec); err != nil {
		t.Fatal("bundle with a package in use removed")
	}

	if c := e.api("POST", "/api/packages/KB5001002-x64/reject", tokOperator, map[string]string{"reason": "not wanted"}, nil); c != 200 {
		t.Fatalf("reject: %d", c)
	}
	if c := e.api("POST", "/api/packages/KB5001001-x64/revoke", tokAdmin, map[string]string{"reason": "bad"}, nil); c != 200 {
		t.Fatalf("revoke: %d", c)
	}
	if c := e.api("POST", "/api/packages/KB5001001-x64/purge", tokOperator, map[string]string{"reason": "free space"}, nil); c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Fatalf("bundle whose packages are all deleted or rejected kept: %v", err)
	}
	os.WriteFile(rec, recData, 0o440) // left by an older release
	e.srvHandler.FreeStorage(ctx, "system:startup")
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Fatalf("startup kept a fully deleted bundle: %v", err)
	}
	// A rejected package keeps its quarantine copy until someone deletes it.
	if _, err := os.Stat(p2.QuarantinePath); err != nil {
		t.Fatalf("rejected package's quarantine copy removed: %v", err)
	}
}
