package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"offpatch/internal/store"
)

func markAgent(t *testing.T) *Agent {
	t.Helper()
	return &Agent{dir: t.TempDir(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// DSSONE-23: a finished install is recorded and read back only for the same
// payload, and clears cleanly.
func TestInstallMarkRoundTrip(t *testing.T) {
	a := markAgent(t)
	as := store.Assignment{DeploymentID: "d-1", PackageID: "KB5066835-x64"}
	if a.readInstallMark(as, "sha-abc") != nil {
		t.Fatal("no mark should exist yet")
	}
	a.writeInstallMark(as, "sha-abc", Result{State: "installed", ExitCode: 0, Detail: "ok"})
	m := a.readInstallMark(as, "sha-abc")
	if m == nil || m.State != "installed" || m.DeploymentID != "d-1" || m.PackageID != "KB5066835-x64" {
		t.Fatalf("mark: %+v", m)
	}
	// A changed payload must not match (the new version is installed instead).
	if a.readInstallMark(as, "sha-other") != nil {
		t.Fatal("a different payload sha must not match")
	}
	a.clearInstallMark(as)
	if a.readInstallMark(as, "sha-abc") != nil {
		t.Fatal("a cleared mark was still read")
	}
}

// Distinct (deployment, package) pairs that collapse to the same readable
// prefix under the lossy markSafe must still get distinct mark files, so one
// install's mark never overwrites another's.
func TestInstallMarkNoCollision(t *testing.T) {
	a := markAgent(t)
	// "a_"/"b" and "a"/"_b" both have the readable prefix "a___b".
	one := store.Assignment{DeploymentID: "a_", PackageID: "b"}
	two := store.Assignment{DeploymentID: "a", PackageID: "_b"}
	if a.markPath(one.DeploymentID, one.PackageID) == a.markPath(two.DeploymentID, two.PackageID) {
		t.Fatal("distinct (dep,pkg) pairs share a mark file")
	}
	a.writeInstallMark(one, "sha-1", Result{State: "installed"})
	a.writeInstallMark(two, "sha-2", Result{State: "pending_reboot"})
	m1 := a.readInstallMark(one, "sha-1")
	m2 := a.readInstallMark(two, "sha-2")
	if m1 == nil || m1.State != "installed" || m2 == nil || m2.State != "pending_reboot" {
		t.Fatalf("marks collided: %+v %+v", m1, m2)
	}
}

// A stale mark (install that was confirmed by other means long ago) is swept.
func TestInstallMarkSweptOnAge(t *testing.T) {
	a := markAgent(t)
	as := store.Assignment{DeploymentID: "d-1", PackageID: "p-1"}
	a.writeInstallMark(as, "sha", Result{State: "pending_reboot", ExitCode: 3010})
	path := a.markPath("d-1", "p-1")
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if n := cleanCache(filepath.Join(a.dir, "installed"), cacheMaxAge, time.Now()); n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	if a.readInstallMark(as, "sha") != nil {
		t.Fatal("a stale mark was not swept")
	}
}
