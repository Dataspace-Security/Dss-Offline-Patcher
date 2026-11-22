package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// PatchHistoryEntry is one deployment that targeted an endpoint (GET
// /api/endpoints/{id}/history): the package, the outcome on this machine,
// who pushed and approved it, and when each step happened.
type PatchHistoryEntry struct {
	DeploymentID    string     `json:"deployment_id"`
	DeploymentName  string     `json:"deployment_name"`
	DeploymentState string     `json:"deployment_state"`
	Operation       string     `json:"operation"`
	PackageID       string     `json:"package_id"`
	Title           string     `json:"title"`
	KB              string     `json:"kb"`
	Version         string     `json:"version"`
	Severity        string     `json:"severity"`
	Kind            string     `json:"kind"`
	State           string     `json:"state"`
	Ring            int        `json:"ring"` // rollout stage (0-based)
	Detail          string     `json:"detail"`
	ExitCode        int        `json:"exit_code"`
	Attempts        int        `json:"attempts"`
	UpdatedAt       string     `json:"updated_at"`
	CreatedBy       string     `json:"created_by"`
	CreatedAt       string     `json:"created_at"`
	ActivatedAt     string     `json:"activated_at"`
	Approvals       []Approval `json:"approvals"`
	// From the audit trail (kept for the audit retention period): when the
	// install first started, finished and was confirmed on this machine,
	// and every state change in order.
	InstalledAt string          `json:"installed_at"`
	VerifiedAt  string          `json:"verified_at"`
	Timeline    []HistoryChange `json:"timeline"`
}

// HistoryChange is one state change of a target, or (Event set) a note
// about it that is not a state: a health check, a busy installer, an
// install the inventory has not confirmed.
type HistoryChange struct {
	At       string `json:"at"`
	State    string `json:"state"`
	Event    string `json:"event,omitempty"` // readable label of a non-state note
	Actor    string `json:"actor"`
	Detail   string `json:"detail,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
}

// EndpointHistory lists every deployment that targeted endpoint id, newest
// first (by when the deployment was created).
func (s *Store) EndpointHistory(ctx context.Context, id string) ([]PatchHistoryEntry, error) {
	if _, err := getEndpoint(ctx, s.db, id); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT t.deployment_id, d.name, d.state, d.operation, t.package_id, COALESCE(p.title,''), COALESCE(p.kb,''),
		COALESCE(p.version,''), COALESCE(p.severity,''), COALESCE(p.kind,''), t.state, t.ring, t.detail, t.exit_code, t.attempts, t.updated_at,
		d.created_by, d.created_at, d.activated_at
		FROM targets t JOIN deployments d ON d.deployment_id=t.deployment_id LEFT JOIN packages p ON p.package_id=t.package_id
		WHERE t.endpoint_id=? ORDER BY d.created_at DESC, t.deployment_id`, id)
	if err != nil {
		return nil, fmt.Errorf("querying endpoint history: %w", err)
	}
	out := []PatchHistoryEntry{}
	for rows.Next() {
		var h PatchHistoryEntry
		if err := rows.Scan(&h.DeploymentID, &h.DeploymentName, &h.DeploymentState, &h.Operation, &h.PackageID, &h.Title, &h.KB,
			&h.Version, &h.Severity, &h.Kind, &h.State, &h.Ring, &h.Detail, &h.ExitCode, &h.Attempts, &h.UpdatedAt,
			&h.CreatedBy, &h.CreatedAt, &h.ActivatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		h.Operation = orInstall(h.Operation)
		h.Approvals = []Approval{}
		h.Timeline = []HistoryChange{}
		out = append(out, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		h := &out[i]
		d := Deployment{DeploymentID: h.DeploymentID}
		if err := fillApprovals(ctx, s.db, &d); err != nil {
			return nil, fmt.Errorf("loading approvals of %s: %w", h.DeploymentID, err)
		}
		h.Approvals = d.Approvals
		if err := s.fillTimeline(ctx, h, id); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// historyEvents: target.* audit actions that are notes, not target states.
var historyEvents = map[string]string{
	"health_ok":          "Health check passed",
	"health_failed":      "Health check failed",
	"installer_busy":     "Installer busy (another installation running); retried",
	"install_unverified": "Installed, but the inventory does not confirm it yet",
}

// fillTimeline reads the target's state changes from the audit trail
// (object_id "<deployment>/<endpoint>", indexed).
func (s *Store) fillTimeline(ctx context.Context, h *PatchHistoryEntry, endpointID string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT ts, actor, action, details FROM audit WHERE object_id=? AND action LIKE 'target.%' ORDER BY seq`,
		h.DeploymentID+"/"+endpointID)
	if err != nil {
		return fmt.Errorf("loading timeline of %s: %w", h.DeploymentID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var ts, actor, action, det string
		if err := rows.Scan(&ts, &actor, &action, &det); err != nil {
			return err
		}
		c := HistoryChange{At: ts, State: strings.TrimPrefix(action, "target."), Actor: actor}
		var d struct {
			Detail      string `json:"detail"`
			AgentDetail string `json:"agent_detail"`
			ExitCode    int    `json:"exit_code"`
		}
		if det != "" && json.Unmarshal([]byte(det), &d) == nil {
			c.Detail, c.ExitCode = d.Detail, d.ExitCode
			if c.Detail == "" {
				c.Detail = d.AgentDetail
			}
		}
		c.Event = historyEvents[c.State]
		// Re-reports of the same state (progress heartbeats) add nothing.
		if n := len(h.Timeline); n > 0 && h.Timeline[n-1].State == c.State && h.Timeline[n-1].Detail == c.Detail {
			continue
		}
		h.Timeline = append(h.Timeline, c)
		switch c.State {
		case "installed", "pending_reboot":
			if h.InstalledAt == "" {
				h.InstalledAt = c.At
			}
		case "verified":
			if h.InstalledAt == "" {
				h.InstalledAt = c.At
			}
			h.VerifiedAt = c.At
		}
	}
	return rows.Err()
}
