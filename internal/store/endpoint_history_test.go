package store

import (
	"context"
	"errors"
	"testing"
)

func TestEndpointHistory(t *testing.T) {
	s, ctx := approvalFixture(t)
	d, err := s.CreateDeployment(ctx, "user:otto@bank", NewDeployment{PackageID: "Acme-3.0", Name: "acme", Rings: allRing, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"user:ann@bank", "user:bob@bank"} {
		if _, err := s.ApproveDeployment(ctx, who, RoleUser, d.DeploymentID, "ok by "+who); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.EndpointHistory(ctx, "e-old")
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 1 {
		t.Fatalf("history: %+v", h)
	}
	e := h[0]
	if e.DeploymentID != d.DeploymentID || e.DeploymentName != "acme" || e.PackageID != "Acme-3.0" || e.CreatedBy != "user:otto@bank" ||
		len(e.Approvals) != 2 || e.ActivatedAt == "" || e.Operation != "install" {
		t.Fatalf("entry: %+v", e)
	}
	if len(e.Timeline) == 0 || e.Timeline[0].State != e.State {
		t.Fatalf("timeline %+v does not start with the target's first state %q", e.Timeline, e.State)
	}
	if e.Ring != 0 {
		t.Fatalf("ring %d", e.Ring)
	}
	// Notes that are not states (a health check) are labelled as such.
	if err := s.Audit(ctx, Ev{Actor: "endpoint:e-old", Action: "target.health_ok", ObjectType: "target", ObjectID: d.DeploymentID + "/e-old",
		Details: map[string]any{"detail": "service running"}}); err != nil {
		t.Fatal(err)
	}
	h, _ = s.EndpointHistory(ctx, "e-old")
	last := h[0].Timeline[len(h[0].Timeline)-1]
	if last.State != "health_ok" || last.Event != "Health check passed" || last.Detail != "service running" || h[0].Timeline[0].Event != "" {
		t.Fatalf("health note: %+v", h[0].Timeline)
	}

	if _, err := s.EndpointHistory(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown endpoint: %v", err)
	}
}
