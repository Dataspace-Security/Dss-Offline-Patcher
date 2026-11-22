package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Prerequisite deployments (B3 cause 2). A Windows cumulative update on
// 24H2 and later lists a checkpoint update as a prerequisite: an endpoint
// without it waits ("waiting for prerequisite(s) …") until the checkpoint is
// deployed too, which is easy to forget. Creating a deployment of such an
// update therefore also creates one deployment per prerequisite that is an
// approved package, with the same rings and settings, linked by prereq_of.
// It is decided with its parent: the approval that starts the parent starts
// it (with the same approvers on record), and rejecting or cancelling the
// parent while it waits ends it. Once running it is an ordinary deployment.

// insertDeployment writes a new deployment waiting for approval.
func insertDeployment(tx *sql.Tx, id string, n NewDeployment, actor, now, reason string, need int, prereqOf string) error {
	_, err := tx.Exec(`INSERT INTO deployments(`+depCols+`) VALUES(?,?,?,'pending_approval',?,?,?,0,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'','','',?,?)`,
		id, n.PackageID, n.Name, boolInt(n.Emergency), n.Justification, mustJSON(n.Rings), n.MaxFailurePct, n.MaxRetries, n.WindowStart, n.WindowEnd, actor, now, now,
		reason, n.Deadline, n.MaxConcurrent, n.RebootPolicy, boolInt(n.IgnoreWindows), mustJSON(n.HealthChecks), n.Operation, boolInt(n.AutoAdvance), need, boolInt(n.KeepAppsOpen), prereqOf)
	return err
}

// prereqPackage is the approved .msu package for prerequisite KB kb that
// fits parent (same architecture), "" when there is none.
func prereqPackage(ctx context.Context, tx *sql.Tx, kb string, parent Package) (string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT package_id FROM packages WHERE kind='msu' AND upper(kb)=? AND state='approved' ORDER BY package_id`, strings.ToUpper(kb))
	if err != nil {
		return "", err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return "", err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	best := ""
	for _, id := range ids {
		p, err := getPackage(ctx, tx, id)
		if err != nil {
			return "", err
		}
		a, b := p.Applicability, parent.Applicability
		if a.Arch != "" && b.Arch != "" && !strings.EqualFold(a.Arch, b.Arch) {
			continue
		}
		if !buildsOverlap(a.MinBuild, a.MaxBuild, b.MinBuild, b.MaxBuild) {
			// Made for other builds: on the parent's endpoints every target
			// would be "not applicable", and the update would wait in vain.
			continue
		}
		if a.MinBuild == b.MinBuild {
			return id, nil // made for the same build: the one packaged with it
		}
		if best == "" {
			best = id
		}
	}
	return best, nil
}

// buildsOverlap: the build ranges [amin, amax] and [bmin, bmax] (0 = no
// bound) share at least one build.
func buildsOverlap(amin, amax, bmin, bmax int) bool {
	return (bmax == 0 || amin <= bmax) && (amax == 0 || bmin <= amax)
}

// addPrereqDeployments creates the prerequisite deployments of parent (see
// above). A prerequisite with no approved package, or already deployed to
// these endpoints, is skipped; the parent's audit trail says which and why.
func (s *Store) addPrereqDeployments(ctx context.Context, tx *sql.Tx, actor, parentID string, n NewDeployment, p Package, now string, need int) error {
	if len(p.Prerequisites) == 0 {
		return nil
	}
	added := map[string]string{}
	skipped := map[string]string{}
	for _, kb := range p.Prerequisites {
		pid, err := prereqPackage(ctx, tx, kb, p)
		if err != nil {
			return err
		}
		if pid == "" {
			skipped[kb] = "no approved package in the catalog"
			continue
		}
		c := n
		c.PackageID = pid
		c.Name = fmt.Sprintf("%s: prerequisite %s", n.Name, strings.ToUpper(kb))
		c.Justification = fmt.Sprintf("prerequisite of %s (deployment %s)", n.PackageID, parentID)
		var other string
		err = tx.QueryRowContext(ctx, `SELECT deployment_id FROM deployments WHERE package_id=? AND state IN ('pending_approval','active','paused') AND operation='rollback' LIMIT 1`, pid).Scan(&other)
		switch {
		case err == nil:
			skipped[kb] = "a rollback of " + pid + " is open (" + other + ")"
			continue
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if err := overlappingDeployment(ctx, tx, c); err != nil {
			if !errors.Is(err, ErrConflict) {
				return err
			}
			skipped[kb] = "already deployed: " + err.Error()
			continue
		}
		if s.Policy.SeparationOfDuties {
			cp, err := getPackage(ctx, tx, pid)
			if err != nil {
				return err
			}
			if approvedBy(cp, actor) {
				skipped[kb] = "separation of duties: " + trimUser(actor) + " approved " + pid
				continue
			}
		}
		id := NewID("d-")
		if err := insertDeployment(tx, id, c, actor, now, "waiting for approval of "+parentID+" (approved together)", need, parentID); err != nil {
			return err
		}
		if err := s.audit(tx, Ev{Actor: actor, Action: "deployment.created", ObjectType: "deployment", ObjectID: id, PackageID: pid,
			Details: map[string]any{"name": c.Name, "prerequisite_of": parentID, "prerequisite_kb": strings.ToUpper(kb), "rings": c.Rings,
				"reboot_policy": c.RebootPolicy, "approvals_required": need}}); err != nil {
			return err
		}
		added[strings.ToUpper(kb)] = id
	}
	return s.audit(tx, Ev{Actor: actor, Action: "deployment.prerequisites", ObjectType: "deployment", ObjectID: parentID, PackageID: n.PackageID,
		Details: map[string]any{"prerequisites": p.Prerequisites, "deployments": added, "skipped": skipped}})
}

// prereqDeployments lists the deployments linked to parent that are in
// state.
func prereqDeployments(ctx context.Context, q querier, parentID, state string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT deployment_id FROM deployments WHERE prereq_of=? AND (?='' OR state=?) ORDER BY created_at, deployment_id`, parentID, state, state)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func fillPrereqDeployments(ctx context.Context, q querier, d *Deployment) error {
	ids, err := prereqDeployments(ctx, q, d.DeploymentID, "")
	d.PrereqDeployments = ids
	return err
}

// activatePrereqs starts the waiting prerequisite deployments of a parent
// that has just been approved, with the parent's approvals on record. One
// whose package can no longer be deployed is cancelled, with the reason.
func (s *Store) activatePrereqs(ctx context.Context, tx *sql.Tx, parent Deployment, approvals []Approval) error {
	ids, err := prereqDeployments(ctx, tx, parent.DeploymentID, "pending_approval")
	if err != nil {
		return err
	}
	for _, id := range ids {
		d, err := getDeploymentCounted(ctx, tx, id)
		if err != nil {
			return err
		}
		// activateDeployment refuses (ErrConflict) before it writes anything;
		// only a prerequisite that starts gets the parent's approvals on
		// record, so a cancelled one is never shown as approved.
		if err := s.activateDeployment(ctx, tx, d, approvals); err != nil {
			if !errors.Is(err, ErrConflict) {
				return err
			}
			if err := s.endPrereq(tx, d, "cancelled", "system:scheduler", err.Error()); err != nil {
				return err
			}
			continue
		}
		for _, a := range approvals {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO deployment_approvals(deployment_id,approver,reason,at) VALUES(?,?,?,?)`,
				id, a.By, "approved with "+parent.DeploymentID+": "+a.Reason, a.At); err != nil {
				return err
			}
		}
	}
	return nil
}

// endPrereqs ends the waiting prerequisite deployments of a parent that was
// rejected or cancelled before it started.
func (s *Store) endPrereqs(ctx context.Context, tx *sql.Tx, parentID, state, actor, reason string) error {
	ids, err := prereqDeployments(ctx, tx, parentID, "pending_approval")
	if err != nil {
		return err
	}
	for _, id := range ids {
		d, err := getDeployment(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.endPrereq(tx, d, state, actor, fmt.Sprintf("%s with %s: %s", state, parentID, reason)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) endPrereq(tx *sql.Tx, d Deployment, state, actor, reason string) error {
	now := s.now()
	by, at := "", ""
	if state == "rejected" {
		by, at = actor, now
	}
	if _, err := tx.Exec(`UPDATE deployments SET state=?, state_reason=?, rejected_by=?, rejected_at=?, updated_at=? WHERE deployment_id=?`,
		state, reason, by, at, now, d.DeploymentID); err != nil {
		return err
	}
	return s.audit(tx, Ev{Actor: actor, Action: "deployment." + state, ObjectType: "deployment", ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"reason": reason, "prerequisite_of": d.PrereqOf}})
}

// allPrereqDeployments maps each parent deployment to its prerequisite
// deployments, in one query (deployment lists).
func allPrereqDeployments(ctx context.Context, q querier) (map[string][]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT prereq_of, deployment_id FROM deployments WHERE prereq_of != '' ORDER BY created_at, deployment_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var parent, id string
		if err := rows.Scan(&parent, &id); err != nil {
			return nil, err
		}
		out[parent] = append(out[parent], id)
	}
	return out, rows.Err()
}
