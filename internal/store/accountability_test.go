package store

import (
	"strings"
	"testing"
)

// The accountability report and the evidence CSV name who pushed a patch,
// who approved the deployment and the comment each approver gave, also
// after the deployment is active (state_reason no longer says it).
func TestDeploymentAccountability(t *testing.T) {
	s, ctx := approvalFixture(t)
	rej, err := s.CreateDeployment(ctx, "user:otto@bank", NewDeployment{PackageID: "Acme-3.0", Name: "acme-2", Rings: allRing, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RejectDeployment(ctx, "user:ann@bank", RoleUser, rej.DeploymentID, "outside change window"); err != nil {
		t.Fatal(err)
	}
	d, err := s.CreateDeployment(ctx, "user:otto@bank", NewDeployment{PackageID: "Acme-3.0", Name: "acme", Rings: allRing, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveDeployment(ctx, "user:ann@bank", RoleUser, d.DeploymentID, "CAB-1234 approved"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveDeployment(ctx, "user:bob@bank", RoleUser, d.DeploymentID, "tested on pilot"); err != nil {
		t.Fatal(err)
	}

	recs, err := s.DeploymentAccountability(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]DeploymentRecord{}
	for _, r := range recs {
		byID[r.DeploymentID] = r
	}
	a := byID[d.DeploymentID]
	if a.State != "active" || a.CreatedBy != "user:otto@bank" || a.ActivatedAt == "" || len(a.Approvals) != 2 || a.Targets != 1 {
		t.Fatalf("active deployment record: %+v", a)
	}
	got := ApprovalSummary(a.Approvals, true)
	for _, want := range []string{"ann@bank", "CAB-1234 approved", "bob@bank", "tested on pilot"} {
		if !strings.Contains(got, want) {
			t.Errorf("approval summary %q lacks %q", got, want)
		}
	}
	r := byID[rej.DeploymentID]
	if r.State != "rejected" || r.RejectedBy != "user:ann@bank" || !strings.Contains(r.RejectReason, "outside change window") {
		t.Fatalf("rejected deployment record: %+v", r)
	}

	ev, err := s.TargetEvidenceReport(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 1 {
		t.Fatalf("evidence rows: %+v", ev)
	}
	e := ev[0]
	if e.DeploymentCreatedBy != "otto@bank" || e.DeploymentApprovedBy != "ann@bank; bob@bank" || !strings.Contains(e.DeploymentComments, "tested on pilot") {
		t.Fatalf("evidence accountability: %+v", e)
	}
}
