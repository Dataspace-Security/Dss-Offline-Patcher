package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"offpatch/internal/manifest"
)

// B3 cause 4: while an .msu installed on the endpoint waits for its restart,
// further .msu installs are held back (not offered, no attempt used), and an
// .msu the agent defers after wusa said "restart first" gets its attempt back.
func TestMsuWaitsForServicingRestart(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB1-x64", Kind: "msu", KB: "KB1", Version: "1"})
	addPackage(t, s, Package{PackageID: "KB2-x64", Kind: "msu", KB: "KB2", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	deploy := func(pkg string) string {
		t.Helper()
		d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: pkg, Name: pkg, Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
			MaxFailurePct: 50, RebootPolicy: "never"})
		if err != nil {
			t.Fatal(err)
		}
		return d.DeploymentID
	}
	target := func(dep string) (state, detail string, attempts int) {
		t.Helper()
		s.db.QueryRow(`SELECT state, detail, attempts FROM targets WHERE deployment_id=? AND endpoint_id='e-1'`, dep).Scan(&state, &detail, &attempts)
		return
	}
	offered := func(res CheckinResult, pkg string) bool {
		for _, a := range res.Assignments {
			if a.PackageID == pkg {
				return true
			}
		}
		return false
	}

	d1 := deploy("KB1-x64")
	report(t, s, d1, "e-1", "KB1-x64", "installing", "started", 0)
	report(t, s, d1, "e-1", "KB1-x64", "pending_reboot", "installed; reboot required", 3010)

	d2 := deploy("KB2-x64")
	res := checkin(t, s, "e-1", []InventoryItem{}, true)
	if offered(res, "KB2-x64") {
		t.Fatal("KB2 offered while KB1 waits for its restart")
	}
	if st, det, n := target(d2); st != "pending" || det != msuRestartDetail || n != 0 {
		t.Fatalf("held KB2: %s %q attempts %d", st, det, n)
	}

	// After the restart KB1 verifies and KB2 is offered.
	res = checkin(t, s, "e-1", []InventoryItem{{Kind: "kb", ID: "KB1"}}, false)
	if !offered(res, "KB2-x64") {
		t.Fatalf("KB2 not offered after the restart: %+v", res.Assignments)
	}

	// wusa: 0x80070BC9 (restart required first) → deferred, attempt refunded.
	report(t, s, d2, "e-1", "KB2-x64", "installing", "started", 0)
	if _, _, n := target(d2); n != 1 {
		t.Fatalf("attempts while installing: %d", n)
	}
	report(t, s, d2, "e-1", "KB2-x64", "deferred", "waiting for restart: Windows must restart to finish an earlier update before this one can install (0x80070BC9)", int(int32(-2147021879)))
	if st, _, n := target(d2); st != "deferred" || n != 0 {
		t.Fatalf("after restart-first deferral: %s attempts %d", st, n)
	}

	if attemptDelta("installing", "deferred") != -1 || attemptDelta("pending", "deferred") != 0 {
		t.Error("attemptDelta")
	}
}

// B3 cause 3: a checkpoint packaged with its parent's title must not take
// the parent's revision; with its own catalog title it verifies by its own.
func TestCheckpointUBRFromOwnTitle(t *testing.T) {
	os := OSFacts{Build: 26100, UBR: 2000}
	parent := "2025-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5066835) (26100.6899)"
	old := Package{Kind: "msu", KB: "KB5099001", Title: "Checkpoint cumulative update KB5099001 (prerequisite of KB5066835: " + parent + ")"}
	if u := kbUBR(old, os); u != 0 {
		t.Fatalf("old-style checkpoint title took the parent's revision: %d", u)
	}
	own := Package{Kind: "msu", KB: "KB5099001", Title: "2025-06 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5099001) (26100.1900) (checkpoint, prerequisite of KB5066835)"}
	if u := kbUBR(own, os); u != 1900 {
		t.Fatalf("own title: %d", u)
	}
	// The known checkpoint keeps its fixed revision whatever the title.
	if u := kbUBR(Package{Kind: "msu", KB: "KB5043080", Title: old.Title}, os); u != 1742 {
		t.Fatalf("KB5043080: %d", u)
	}
}

// B3 cause 2: deploying a cumulative update also deploys its approved
// checkpoint, decided together with it.
func TestCumulativeUpdateBringsCheckpoint(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.Policy.DeploymentApprovals = 2
	app := manifest.Applicability{OS: "windows", Arch: "x64"}
	addPackage(t, s, Package{PackageID: "KB5043080-x64", Kind: "msu", KB: "KB5043080", Version: "1", Applicability: app})
	addPackage(t, s, Package{PackageID: "KB5043080-arm64", Kind: "msu", KB: "KB5043080", Version: "1", Applicability: manifest.Applicability{OS: "windows", Arch: "arm64", MinBuild: 26100}})
	addPackage(t, s, Package{PackageID: "KB5066835-x64", Kind: "msu", KB: "KB5066835", Version: "1", Applicability: app})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB5066835-x64'`, `["KB5043080","KB5099999"]`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	n := NewDeployment{PackageID: "KB5066835-x64", Name: "October CU", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50, RebootPolicy: "never"}

	d, err := s.CreateDeployment(ctx, "user:otto", n)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.PrereqDeployments) != 1 {
		t.Fatalf("prerequisite deployments: %v", d.PrereqDeployments)
	}
	if list, err := s.ListDeployments(ctx); err != nil || len(list) != 2 {
		t.Fatalf("list: %v %d", err, len(list))
	} else {
		for _, l := range list {
			if (l.DeploymentID == d.DeploymentID) != (len(l.PrereqDeployments) == 1) {
				t.Fatalf("list prerequisite links: %s %v", l.DeploymentID, l.PrereqDeployments)
			}
		}
	}
	c, err := s.GetDeployment(ctx, d.PrereqDeployments[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.PackageID != "KB5043080-x64" || c.PrereqOf != d.DeploymentID || c.State != "pending_approval" || c.Name != "October CU: prerequisite KB5043080" {
		t.Fatalf("checkpoint deployment: %+v", c.Deployment)
	}
	if ev := hasAudit(auditActions(t, s, d.DeploymentID), "deployment.prerequisites"); !strings.Contains(ev, "KB5099999") || !strings.Contains(ev, "no approved package") {
		t.Fatalf("parent audit: %q", ev)
	}
	// Decided only with the parent.
	if _, err := s.ApproveDeployment(ctx, "user:anna", RoleUser, c.DeploymentID, "ok"); err == nil || !strings.Contains(err.Error(), "together") {
		t.Fatalf("direct approval: %v", err)
	}
	// The first approval of the parent changes nothing yet; the second starts both.
	if _, err := s.ApproveDeployment(ctx, "user:anna", RoleUser, d.DeploymentID, "ok"); err != nil {
		t.Fatal(err)
	}
	if c, _ = s.GetDeployment(ctx, c.DeploymentID); c.State != "pending_approval" {
		t.Fatalf("checkpoint started after one of two approvals: %s", c.State)
	}
	if _, err := s.ApproveDeployment(ctx, "user:bert", RoleUser, d.DeploymentID, "fine"); err != nil {
		t.Fatal(err)
	}
	c, _ = s.GetDeployment(ctx, c.DeploymentID)
	if c.State != "active" || len(c.Approvals) != 2 || !strings.Contains(c.Approvals[0].Reason, "approved with "+d.DeploymentID) {
		t.Fatalf("checkpoint after the parent's approval: %s %+v", c.State, c.Approvals)
	}
	if len(c.Targets) != 1 {
		t.Fatalf("checkpoint targets: %+v", c.Targets)
	}

	// Already running for these machines: a second CU does not add another.
	addPackage(t, s, Package{PackageID: "KB5070000-x64", Kind: "msu", KB: "KB5070000", Version: "1", Applicability: app})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB5070000-x64'`, `["KB5043080"]`)
	n2 := n
	n2.PackageID, n2.Name = "KB5070000-x64", "November CU"
	d2, err := s.CreateDeployment(ctx, "user:otto", n2)
	if err != nil {
		t.Fatal(err)
	}
	if len(d2.PrereqDeployments) != 0 {
		t.Fatalf("duplicate checkpoint deployment: %v", d2.PrereqDeployments)
	}
	if ev := hasAudit(auditActions(t, s, d2.DeploymentID), "deployment.prerequisites"); !strings.Contains(ev, "already deployed") {
		t.Fatalf("skip reason: %q", ev)
	}

	// Rejecting (or cancelling) a waiting parent ends its prerequisites.
	s.DeploymentAction(ctx, "user:otto", c.DeploymentID, "cancel", "test")
	d3, err := s.CreateDeployment(ctx, "user:otto", n2)
	if err == nil {
		t.Fatalf("overlapping second deployment of the same CU: %+v", d3)
	}
	if _, err := s.DeploymentAction(ctx, "user:otto", d2.DeploymentID, "cancel", "redo"); err != nil {
		t.Fatal(err)
	}
	d3, err = s.CreateDeployment(ctx, "user:otto", n2)
	if err != nil || len(d3.PrereqDeployments) != 1 {
		t.Fatalf("after the checkpoint deployment was cancelled: %v %+v", err, d3.PrereqDeployments)
	}
	if _, err := s.RejectDeployment(ctx, "user:anna", RoleUser, d3.DeploymentID, "not this month"); err != nil {
		t.Fatal(err)
	}
	if c3, _ := s.GetDeployment(ctx, d3.PrereqDeployments[0]); c3.State != "rejected" || c3.RejectedBy != "user:anna" {
		t.Fatalf("checkpoint after the parent was rejected: %s by %q", c3.State, c3.RejectedBy)
	}
}

// Review fix: an .msu deferred after wusa "restart first" is not re-run at
// every check-in while the restart is pending, and asks for the restart
// where its deployment's policy allows one.
func TestRestartFirstWaitsAndAsksForRestart(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB3-x64", Kind: "msu", KB: "KB3", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB3-x64", Name: "kb3", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 50, RebootPolicy: "at_deadline", Deadline: s.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	report(t, s, d.DeploymentID, "e-1", "KB3-x64", "installing", "started", 0)
	report(t, s, d.DeploymentID, "e-1", "KB3-x64", "deferred", RestartFirstPrefix+" Windows must restart … (0x80070BC9)", int(int32(-2147021879)))
	offered := func(res CheckinResult) bool {
		for _, a := range res.Assignments {
			if a.PackageID == "KB3-x64" {
				return true
			}
		}
		return false
	}
	res := checkin(t, s, "e-1", []InventoryItem{}, true)
	if offered(res) || res.RebootNow {
		t.Fatalf("before the deadline: offered %v, reboot %v", offered(res), res.RebootNow)
	}
	s.db.Exec(`UPDATE deployments SET deadline=? WHERE deployment_id=?`, s.Now().Add(-time.Hour).UTC().Format(time.RFC3339), d.DeploymentID)
	if res = checkin(t, s, "e-1", []InventoryItem{}, true); offered(res) || !res.RebootNow {
		t.Fatalf("past the deadline: offered %v, reboot %v", offered(res), res.RebootNow)
	}
	// Restarted: offered again.
	if res = checkin(t, s, "e-1", []InventoryItem{}, false); !offered(res) {
		t.Fatal("not offered after the restart")
	}
}

// B3 cause 6: an SSU prerequisite that Windows calls not applicable (a newer
// SSU is installed) no longer keeps its cumulative update waiting.
func TestConcludedPrerequisiteReleasesUpdate(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	app := manifest.Applicability{OS: "windows", Arch: "x64"}
	addPackage(t, s, Package{PackageID: "KB5131083-x64-server", Kind: "msu", KB: "KB5131083", Version: "1", Applicability: app})
	addPackage(t, s, Package{PackageID: "KB5131090-x64-server", Kind: "msu", KB: "KB5131090", Version: "1", Applicability: app})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB5131090-x64-server'`, `["KB5131083"]`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB5131090-x64-server", Name: "nov", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil || len(d.PrereqDeployments) != 1 {
		t.Fatalf("%v %+v", err, d.PrereqDeployments)
	}
	ssuDep := d.PrereqDeployments[0]
	offered := func(res CheckinResult, pkg string) bool {
		for _, a := range res.Assignments {
			if a.PackageID == pkg {
				return true
			}
		}
		return false
	}
	res := checkin(t, s, "e-1", []InventoryItem{}, false)
	if offered(res, "KB5131090-x64-server") || !offered(res, "KB5131083-x64-server") {
		t.Fatalf("first the SSU: %+v", res.Assignments)
	}
	report(t, s, ssuDep, "e-1", "KB5131083-x64-server", "installing", "started", 0)
	report(t, s, ssuDep, "e-1", "KB5131083-x64-server", "not_applicable", "wusa: update not applicable to this computer (0x80240017)", int(int32(-2145124329)))
	if res = checkin(t, s, "e-1", []InventoryItem{}, false); !offered(res, "KB5131090-x64-server") {
		t.Fatalf("cumulative update still waiting after its SSU concluded: %+v", res.Assignments)
	}
}

// Review fix: an installed app skipped because the machine's Windows build
// is older than the new version's minimum says so, and the needs view
// counts it, instead of a bare "build X < Y".
func TestAppSkippedForOldWindowsIsVisible(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "Acme-9", Kind: "msi", Version: "9.0.0", PackageName: "Acme App", ProductCode: "{A9}",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 99999}})
	addEndpoint(t, s, "e-old", []string{"pilot"}, acmeOld)
	addEndpoint(t, s, "e-none", []string{"pilot"}, []InventoryItem{})
	p, err := s.GetPackage(ctx, "Acme-9")
	if err != nil {
		t.Fatal(err)
	}
	eps, err := s.ListEndpoints(ctx, DefaultThresholds)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		v := s.Classify(p, e, nil)
		want := map[string]bool{"e-old": true, "e-none": false}[e.EndpointID]
		if strings.Contains(v.Why, "needs Windows build 99999") != want || v.Presence != PresenceNotApplicable {
			t.Errorf("%s: %s %q", e.EndpointID, v.Presence, v.Why)
		}
	}
	needs, err := s.Needs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := needs["Acme-9"]; n.NeedsNewerWindows != 1 || n.Needed != 0 {
		t.Fatalf("needs: %+v", n)
	}
}
