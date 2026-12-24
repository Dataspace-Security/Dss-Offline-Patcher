package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func fakeBackup(t *testing.T, root, name, created string) string {
	t.Helper()
	d := filepath.Join(root, name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	// A parseable but unsigned (so unverifiable) manifest with an explicit date.
	if err := os.WriteFile(filepath.Join(d, "backup.json"), []byte(`{"format":2,"created_at":"`+created+`","files":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

// DSSONE-12: Prune keeps the newest N backups and removes older ones, but only
// once a newer backup verifies, and never re-hashes the whole set needlessly.
func TestPrune(t *testing.T) {
	f := newFixture(t)
	root := t.TempDir()
	newDir := filepath.Join(root, "new")
	if _, err := Create(context.Background(), f.st, f.l, newDir, f.opts); err != nil {
		t.Fatal(err)
	}
	oldA := fakeBackup(t, root, "a", "2025-01-01T00:00:00Z")
	oldB := fakeBackup(t, root, "b", "2024-01-01T00:00:00Z")
	oldC := fakeBackup(t, root, "c", "2023-01-01T00:00:00Z")

	// keep >= count: nothing removed.
	if rm, err := Prune(root, 10, f.vo); err != nil || len(rm) != 0 {
		t.Fatalf("keep >= count removed %v (err %v)", rm, err)
	}
	// keep 2: the newest verifies, so the two oldest go; new + oldA stay.
	rm, err := Prune(root, 2, f.vo)
	if err != nil {
		t.Fatal(err)
	}
	if len(rm) != 2 {
		t.Fatalf("removed %v, want the two oldest", rm)
	}
	for _, d := range []string{newDir, oldA} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("must keep %s: %v", d, err)
		}
	}
	for _, d := range []string{oldB, oldC} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Errorf("must remove %s (err %v)", d, err)
		}
	}
}

// Safety: when no backup verifies, Prune deletes nothing, so a run of failed or
// corrupt backups can never remove the last good restore point.
func TestPruneKeepsWhenNoneVerify(t *testing.T) {
	root := t.TempDir()
	fakeBackup(t, root, "a", "2025-01-01T00:00:00Z")
	fakeBackup(t, root, "b", "2024-01-01T00:00:00Z")
	fakeBackup(t, root, "c", "2023-01-01T00:00:00Z")
	rm, err := Prune(root, 1, VerifyOptions{Pub: make([]byte, 32)})
	if err != nil || len(rm) != 0 {
		t.Fatalf("no verified backup must delete nothing: removed %v (err %v)", rm, err)
	}
	for _, n := range []string{"a", "b", "c"} {
		if _, err := os.Stat(filepath.Join(root, n)); err != nil {
			t.Errorf("must keep %s: %v", n, err)
		}
	}
}
