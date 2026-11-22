package store

import (
	"context"
	"fmt"
	"strings"
)

// DeploymentRecord is one row of the accountability report (GET
// /api/reports/deployments): who pushed a patch, who approved the package
// and the deployment, with the comment each approver gave, and how the
// rollout ended. Identities are recorded actors ("user:<email>").
type DeploymentRecord struct {
	DeploymentID  string `json:"deployment_id"`
	Name          string `json:"name"`
	PackageID     string `json:"package_id"`
	Title         string `json:"title"`
	KB            string `json:"kb"`
	Version       string `json:"version"`
	Severity      string `json:"severity"`
	Operation     string `json:"operation"`
	State         string `json:"state"`
	Emergency     bool   `json:"emergency"`
	Justification string `json:"justification"`
	CreatedBy     string `json:"created_by"`
	CreatedAt     string `json:"created_at"`
	// Approvals: the people who approved this deployment, with their
	// (mandatory) comment. PackageApprovals: who approved the package into
	// the repository.
	Approvals        []Approval `json:"approvals"`
	PackageApprovals []Approval `json:"package_approvals"`
	ActivatedAt      string     `json:"activated_at"`
	RejectedBy       string     `json:"rejected_by"`
	RejectedAt       string     `json:"rejected_at"`
	// RejectReason: the rejecting person's comment (state_reason of a
	// rejected deployment).
	RejectReason  string `json:"reject_reason"`
	Targets       int    `json:"targets"`
	Verified      int    `json:"verified"`
	Failed        int    `json:"failed"`
	PendingReboot int    `json:"pending_reboot"`
	InProgress    int    `json:"in_progress"`
}

// DeploymentAccountability lists every deployment, newest first, with its
// creator, approvers and their comments, and the outcome counts.
func (s *Store) DeploymentAccountability(ctx context.Context) ([]DeploymentRecord, error) {
	ds, err := s.ListDeployments(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing deployments: %w", err)
	}
	pkgApprovals, err := loadApprovals(ctx, s.db, "")
	if err != nil {
		return nil, fmt.Errorf("loading package approvals: %w", err)
	}
	type pkgInfo struct{ title, kb, version, severity string }
	pkgs := map[string]pkgInfo{}
	rows, err := s.db.QueryContext(ctx, `SELECT package_id, title, kb, version, severity FROM packages`)
	if err != nil {
		return nil, fmt.Errorf("loading packages: %w", err)
	}
	for rows.Next() {
		var id string
		var p pkgInfo
		if err := rows.Scan(&id, &p.title, &p.kb, &p.version, &p.severity); err != nil {
			rows.Close()
			return nil, err
		}
		pkgs[id] = p
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]DeploymentRecord, 0, len(ds))
	for _, d := range ds {
		p := pkgs[d.PackageID]
		r := DeploymentRecord{
			DeploymentID: d.DeploymentID, Name: d.Name, PackageID: d.PackageID, Title: p.title, KB: p.kb, Version: p.version,
			Severity: p.severity, Operation: orInstall(d.Operation), State: d.State, Emergency: d.Emergency, Justification: d.Justification,
			CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt, Approvals: d.Approvals, PackageApprovals: pkgApprovals[d.PackageID],
			ActivatedAt: d.ActivatedAt, RejectedBy: d.RejectedBy, RejectedAt: d.RejectedAt,
		}
		if r.Approvals == nil {
			r.Approvals = []Approval{}
		}
		if r.PackageApprovals == nil {
			r.PackageApprovals = []Approval{}
		}
		if d.State == "rejected" {
			r.RejectReason = d.StateReason
		}
		for st, n := range d.Counts {
			r.Targets += n
			switch st {
			case "verified":
				r.Verified += n
			case "failed", "lost_after_install":
				r.Failed += n
			case "pending_reboot":
				r.PendingReboot += n
			case "pending", "downloading", "downloaded", "installing", "installed", "deferred":
				r.InProgress += n
			}
		}
		out = append(out, r)
	}
	return out, nil
}

func orInstall(op string) string {
	if op == "" {
		return "install"
	}
	return op
}

// PersonOf turns a recorded actor ("user:a@bank") into the person shown in
// reports ("a@bank"); other actors (system:scheduler) stay as recorded.
func PersonOf(actor string) string {
	return strings.TrimPrefix(actor, "user:")
}

// ApprovalSummary: "a@bank (2026-11-02 10:14): comment; b@bank (…): comment".
func ApprovalSummary(as []Approval, withComments bool) string {
	parts := make([]string, 0, len(as))
	for _, a := range as {
		s := PersonOf(a.By)
		if withComments {
			at := a.At
			if len(at) >= 16 {
				at = strings.Replace(at[:16], "T", " ", 1)
			}
			s += " (" + at + ")"
			if a.Reason != "" {
				s += ": " + a.Reason
			}
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}
