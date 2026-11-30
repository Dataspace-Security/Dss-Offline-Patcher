package store

import (
	"context"
	"testing"
)

// A quarantine file shared with a package still waiting for approval is not
// redundant: that package publishes from it when approved. Once it is
// approved too, both copies are listed.
func TestRedundantQuarantineCopiesShared(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "W11-x64", Kind: "msu", KB: "KB1", Version: "1"})
	addPackage(t, s, Package{PackageID: "S2025-x64", Kind: "msu", KB: "KB1", Version: "1", State: "quarantined"})
	addPackage(t, s, Package{PackageID: "Other-x64", Kind: "msu", KB: "KB2", Version: "1", State: "rejected"})
	s.db.Exec(`UPDATE packages SET quarantine_path='/q/b1/payload/shared.msu' WHERE package_id IN ('W11-x64','S2025-x64')`)
	s.db.Exec(`UPDATE packages SET quarantine_path='/q/b1/payload/other.msu' WHERE package_id='Other-x64'`)
	ids := func() []string {
		cs, err := s.RedundantQuarantineCopies(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range cs {
			out = append(out, c.PackageID)
		}
		return out
	}
	if got := ids(); len(got) != 0 {
		t.Fatalf("shared with a quarantined package: %v", got)
	}
	s.db.Exec(`UPDATE packages SET state='approved' WHERE package_id='S2025-x64'`)
	if got := ids(); len(got) != 2 {
		t.Fatalf("both published: %v", got)
	}
}

// A bundle counts as spent only when every package is deleted or rejected
// and at least one was deleted.
func TestSpentBundles(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.db.Exec(`INSERT INTO bundles(bundle_id,state,filename,file_sha256,file_size,received_at) VALUES('b1','validated','b1.pmb',?,10,'2026-11-30T00:00:00Z')`, sha64("1"))
	s.db.Exec(`INSERT INTO bundles(bundle_id,state,filename,file_sha256,file_size,received_at) VALUES('b2','validated','b2.pmb',?,10,'2026-11-30T00:00:00Z')`, sha64("2"))
	addPackage(t, s, Package{PackageID: "A", Kind: "msu", KB: "KB1", Version: "1", State: "rejected"})
	addPackage(t, s, Package{PackageID: "B", Kind: "msu", KB: "KB2", Version: "1", State: "revoked"})
	addPackage(t, s, Package{PackageID: "C", Kind: "msu", KB: "KB3", Version: "1", State: "rejected"})
	s.db.Exec(`UPDATE packages SET bundle_id='b1' WHERE package_id IN ('A','B')`)
	s.db.Exec(`UPDATE packages SET bundle_id='b2' WHERE package_id='C'`)
	spent := func() []string {
		bs, err := s.SpentBundles(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, b := range bs {
			out = append(out, b.BundleID)
		}
		return out
	}
	if got := spent(); len(got) != 0 {
		t.Fatalf("revoked package still in b1, b2 only rejected: %v", got)
	}
	s.db.Exec(`UPDATE packages SET state='purged' WHERE package_id='B'`)
	if got := spent(); len(got) != 1 || got[0] != "b1" {
		t.Fatalf("b1 deleted + rejected: %v", got)
	}
}

func sha64(c string) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c[0]
	}
	return string(b)
}
