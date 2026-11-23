package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"offpatch/internal/manifest"
)

// Fixes from the deep review of the bank-feedback work (2026-11-22).

func assigned(res CheckinResult, pkg string) bool {
	for _, a := range res.Assignments {
		if a.PackageID == pkg {
			return true
		}
	}
	return false
}

// A restart-first deferral is recognised by its exit code even when the
// agent's detail starts with a note (Windows Update service enabled for the
// install), so it is held while the restart is pending instead of re-run.
func TestRestartFirstRecognisedByExitCode(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB7-x64", Kind: "msu", KB: "KB7", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB7-x64", Name: "kb7", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 50, RebootPolicy: "never"})
	if err != nil {
		t.Fatal(err)
	}
	report(t, s, d.DeploymentID, "e-1", "KB7-x64", "installing", "started", 0)
	report(t, s, d.DeploymentID, "e-1", "KB7-x64", "deferred",
		"Windows Update service was disabled: set to Manual for this install; Windows must restart first (0x80070BC9)", 0x80070BC9)
	if res := checkin(t, s, "e-1", []InventoryItem{}, true); assigned(res, "KB7-x64") {
		t.Fatal("re-offered while the restart wusa asked for is pending")
	}
	if !restartFirstTarget("msu", "deferred", "anything", int(int32(-2147021879))) || restartFirstTarget("msi", "deferred", "x", 0x80070BC9) {
		t.Error("restartFirstTarget by exit code")
	}
}

// A prerequisite package made for other builds is not deployed with the
// cumulative update: on its endpoints every target would be not applicable.
func TestPrereqPackageMustCoverTheBuilds(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB8-x64-26200", Kind: "msu", KB: "KB8", Version: "1",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 26200, MaxBuild: 26200}})
	addPackage(t, s, Package{PackageID: "KB9-x64-19045", Kind: "msu", KB: "KB9", Version: "1",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 19045, MaxBuild: 19045}})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB9-x64-19045'`, `["KB8"]`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := s.CreateDeployment(ctx, "user:otto", NewDeployment{PackageID: "KB9-x64-19045", Name: "cu", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.PrereqDeployments) != 0 {
		t.Fatalf("prerequisite for another build deployed: %v", d.PrereqDeployments)
	}
	if !buildsOverlap(0, 0, 19045, 19045) || !buildsOverlap(19041, 0, 19045, 19045) || buildsOverlap(26200, 26200, 19045, 19045) || buildsOverlap(0, 19000, 19045, 0) {
		t.Error("buildsOverlap")
	}
}

// A prerequisite target the server set aside (not applicable by build,
// nothing ran) does not count as concluded: the update keeps waiting.
func TestServerSkippedPrereqIsNotConcluded(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB10-x64", Kind: "msu", KB: "KB10", Version: "1",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 26100}})
	addPackage(t, s, Package{PackageID: "KB11-x64", Kind: "msu", KB: "KB11", Version: "1", Applicability: manifest.Applicability{OS: "windows", Arch: "x64"}})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB11-x64'`, `["KB10"]`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	rings := []Ring{{Name: "all", Groups: []string{"all"}}}
	cp, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB10-x64", Name: "cp", Rings: rings, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	var st string
	s.db.QueryRow(`SELECT state FROM targets WHERE deployment_id=? AND endpoint_id='e-1'`, cp.DeploymentID).Scan(&st)
	if st != "not_applicable" {
		t.Fatalf("checkpoint target on build 19045: %s", st)
	}
	cu, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB11-x64", Name: "cu", Rings: rings, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	if res := checkin(t, s, "e-1", []InventoryItem{}, false); assigned(res, "KB11-x64") {
		t.Fatal("cumulative update offered: a server-side not_applicable counted as its prerequisite concluding")
	}
	var detail string
	s.db.QueryRow(`SELECT detail FROM targets WHERE deployment_id=? AND endpoint_id='e-1'`, cu.DeploymentID).Scan(&detail)
	if !strings.Contains(detail, "waiting for prerequisite(s) KB10") {
		t.Fatalf("detail: %q", detail)
	}
}

// While another update waits for its restart, a failed .msu keeps its
// failure text (it is only held, not re-described).
func TestRestartHoldKeepsFailureDetail(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB12-x64", Kind: "msu", KB: "KB12", Version: "1"})
	addPackage(t, s, Package{PackageID: "KB13-x64", Kind: "msu", KB: "KB13", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	rings := []Ring{{Name: "all", Groups: []string{"all"}}}
	d13, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB13-x64", Name: "13", Rings: rings, MaxFailurePct: 100, MaxRetries: 3, RebootPolicy: "never"})
	if err != nil {
		t.Fatal(err)
	}
	const why = "wusa 0x800F0922: servicing could not finish"
	report(t, s, d13.DeploymentID, "e-1", "KB13-x64", "installing", "started", 0)
	report(t, s, d13.DeploymentID, "e-1", "KB13-x64", "failed", why, 0x800F0922)
	d12, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB12-x64", Name: "12", Rings: rings, MaxFailurePct: 100, RebootPolicy: "never"})
	if err != nil {
		t.Fatal(err)
	}
	report(t, s, d12.DeploymentID, "e-1", "KB12-x64", "installing", "started", 0)
	report(t, s, d12.DeploymentID, "e-1", "KB12-x64", "pending_reboot", "installed; reboot required", 3010)
	if res := checkin(t, s, "e-1", []InventoryItem{}, true); assigned(res, "KB13-x64") {
		t.Fatal("KB13 retried while KB12 waits for its restart")
	}
	var detail string
	s.db.QueryRow(`SELECT detail FROM targets WHERE deployment_id=? AND endpoint_id='e-1'`, d13.DeploymentID).Scan(&detail)
	if detail != why {
		t.Fatalf("failure detail replaced: %q", detail)
	}
}

// A prerequisite that cannot start (its package was revoked) is cancelled
// without the parent's approvals copied onto it.
func TestCancelledPrereqHasNoApprovals(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	app := manifest.Applicability{OS: "windows", Arch: "x64"}
	addPackage(t, s, Package{PackageID: "KB14-x64", Kind: "msu", KB: "KB14", Version: "1", Applicability: app})
	addPackage(t, s, Package{PackageID: "KB15-x64", Kind: "msu", KB: "KB15", Version: "1", Applicability: app})
	s.db.Exec(`UPDATE packages SET prerequisites=? WHERE package_id='KB15-x64'`, `["KB14"]`)
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := s.CreateDeployment(ctx, "user:otto", NewDeployment{PackageID: "KB15-x64", Name: "cu", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil || len(d.PrereqDeployments) != 1 {
		t.Fatalf("%v %v", err, d.PrereqDeployments)
	}
	s.db.Exec(`UPDATE packages SET state='revoked' WHERE package_id='KB14-x64'`)
	for i := 0; i < s.Policy.RequiredDeploymentApprovals(); i++ {
		if _, err := s.ApproveDeployment(ctx, "user:approver-"+string(rune('a'+i)), RoleUser, d.DeploymentID, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	c, err := s.GetDeployment(ctx, d.PrereqDeployments[0])
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "cancelled" || len(c.Approvals) != 0 {
		t.Fatalf("revoked prerequisite: %s, approvals %+v", c.State, c.Approvals)
	}
}

// B7 (b): an install the inventory never confirmed, left by a deployment
// that has finished, is "unverified", not "being patched" (noncompliant).
func TestInstalledButUnconfirmedIsUnverified(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB16-x64", Kind: "msu", KB: "KB16", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB16-x64", Name: "16", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	report(t, s, d.DeploymentID, "e-1", "KB16-x64", "installing", "started", 0)
	report(t, s, d.DeploymentID, "e-1", "KB16-x64", "installed", "msu installed", 0)
	status := func() string {
		t.Helper()
		eps, err := s.ListEndpoints(ctx, DefaultThresholds)
		if err != nil || len(eps) != 1 {
			t.Fatal(err)
		}
		return eps[0].Status
	}
	if st := status(); st != "noncompliant" {
		t.Fatalf("while the deployment runs: %s", st)
	}
	s.db.Exec(`UPDATE deployments SET state='completed' WHERE deployment_id=?`, d.DeploymentID)
	if st := status(); st != "unverified" {
		t.Fatalf("after the deployment finished: %s", st)
	}
}

// B7 trend: the restart-pending count is kept per day.
func TestFleetDayKeepsRestartPending(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if err := s.PutFleetDay(ctx, FleetDay{Day: "2026-11-22", Endpoints: 10, Compliant: 6, RestartPending: 3}); err != nil {
		t.Fatal(err)
	}
	days, err := s.ListFleetDays(ctx, "2026-11-01")
	if err != nil || len(days) != 1 || days[0].RestartPending != 3 {
		t.Fatalf("%v %+v", err, days)
	}
}

// A1: a deployment waiting for approval can be mailed to the people who may
// approve it: enabled bank users and admins, never its creator or a viewer.
func TestDeploymentApproverEmails(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	for _, u := range []struct{ name, role string }{
		{"anna@bank.example", RoleUser}, {"bert@bank.example", RoleAdmin}, {"carl@bank.example", RoleViewer}, {"otto@bank.example", RoleUser},
	} {
		if _, err := s.Login(ctx, u.name, u.role, u.name, "oidc", true, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	addPackage(t, s, Package{PackageID: "KB17-x64", Kind: "msu", KB: "KB17", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := s.CreateDeployment(ctx, "user:otto@bank.example", NewDeployment{PackageID: "KB17-x64", Name: "17", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.DeploymentApproverEmails(ctx, d.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "anna@bank.example,bert@bank.example" {
		t.Fatalf("approvers: %v", got)
	}
	if none, err := s.DeploymentApproverEmails(ctx, "d-missing"); err != nil || len(none) != 0 {
		t.Fatalf("missing deployment: %v %v", none, err)
	}
	// Decided meanwhile: nobody is asked to approve it any more.
	if _, err := s.ApproveDeployment(ctx, "user:anna@bank.example", RoleUser, d.DeploymentID, "ok"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.DeploymentApproverEmails(ctx, d.DeploymentID); err != nil || len(got) != 0 {
		t.Fatalf("after approval: %v %v", got, err)
	}
}

// B2: pmctl's note on a fetched package (winget dependencies) stays on the
// request item after later runs report it as already sent.
func TestFetchedNoteSurvivesAlreadySent(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	created := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	if err := s.RecordAcqRequest(ctx, AcqRequestRecord{RequestID: "req-o", CreatedAt: created.Format(time.RFC3339), CreatedBy: "user:otto",
		Items: []AcqRequestItem{{Kind: "app", Key: "ShiningLight.OpenSSL.Light", Version: "3.6.2"}}},
		Ev{Actor: "user:otto", Action: "acquisition.request_exported", ObjectType: "acquisition_request", ObjectID: "req-o"}); err != nil {
		t.Fatal(err)
	}
	run := func(at time.Time, result, reason string) {
		t.Helper()
		rep := `{"feeds":[{"type":"request","name":"req-o","status":"new"}],"items":[{"request_id":"req-o","kind":"app","key":"ShiningLight.OpenSSL.Light","version":"3.6.2","result":"` +
			result + `","reason":"` + reason + `"}]}`
		if err := s.RecordAcquisition(ctx, "acq-zone-1", at.Format(time.RFC3339), "ok", "k", []byte(rep), "ok"); err != nil {
			t.Fatal(err)
		}
	}
	const note = "needs Microsoft.VCRedist.2015+.x64 installed first (winget dependencies; not installed automatically)"
	run(created.Add(time.Hour), "fetched", note)
	run(created.Add(2*time.Hour), "already_sent", "sent for this request in bundle b-1")
	list, err := s.ListAcqRequests(ctx, 0)
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	if it := list[0].Items[0]; it.Status != "seen" || it.Reason != note {
		t.Fatalf("item: %+v", it)
	}
}

// A later deferral for another reason replaces the restart-first exit code,
// so the target is no longer held as "restart first".
func TestRedeferralRefreshesExitCode(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "KB18-x64", Kind: "msu", KB: "KB18", Version: "1"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, []InventoryItem{})
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "KB18-x64", Name: "18", Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, MaxFailurePct: 50, RebootPolicy: "never"})
	if err != nil {
		t.Fatal(err)
	}
	report(t, s, d.DeploymentID, "e-1", "KB18-x64", "installing", "started", 0)
	report(t, s, d.DeploymentID, "e-1", "KB18-x64", "deferred", RestartFirstPrefix+" … (0x80070BC9)", 0x80070BC9)
	report(t, s, d.DeploymentID, "e-1", "KB18-x64", "deferred", "not enough free disk space", 0)
	if res := checkin(t, s, "e-1", []InventoryItem{}, true); !assigned(res, "KB18-x64") {
		t.Fatal("a disk-space deferral is held as restart-first")
	}
}

// A day snapshotted before restart_pending was counted reads -1 (unknown).
func TestFleetDayRestartUnknownBefore(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.db.Exec(`INSERT INTO fleet_daily(day, endpoints, compliant, updates_available, failed, offline, critical_missing, important_missing,
		deployments_done, deployments_failed, taken_at) VALUES('2026-11-01',1,1,0,0,0,0,0,0,0,'x')`); err != nil {
		t.Fatal(err)
	}
	days, err := s.ListFleetDays(ctx, "2026-11-01")
	if err != nil || len(days) != 1 || days[0].RestartPending != -1 {
		t.Fatalf("%v %+v", err, days)
	}
}
