package server

import (
	"net/http"
	"strconv"
	"time"

	"offpatch/internal/store"
)

// endpointHistory: GET /api/endpoints/{id}/history — every deployment that
// targeted this machine, newest first, with who pushed and approved it.
func (s *Server) endpointHistory(w http.ResponseWriter, r *http.Request) {
	h, err := s.store.EndpointHistory(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, h)
}

// endpointHistoryCSV: the same as CSV, for auditors.
func (s *Server) endpointHistoryCSV(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h, err := s.store.EndpointHistory(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	rows := make([][]string, 0, len(h))
	for _, e := range h {
		rows = append(rows, []string{e.DeploymentID, e.DeploymentName, e.Operation, e.PackageID, e.Title, e.KB, e.Version, e.Severity, e.State,
			e.InstalledAt, e.VerifiedAt, e.UpdatedAt, strconv.Itoa(e.Attempts), strconv.Itoa(e.ExitCode), e.Detail,
			store.PersonOf(e.CreatedBy), e.CreatedAt, store.ApprovalSummary(e.Approvals, false), store.ApprovalSummary(e.Approvals, true), e.ActivatedAt, strconv.Itoa(e.Ring + 1)})
	}
	s.store.Audit(r.Context(), store.Ev{Actor: actor(r), Action: "report.exported", ObjectType: "endpoint", ObjectID: id,
		Details: map[string]any{"report": "patch-history.csv"}})
	writeCSV(w, "patch-history-"+id+"-"+time.Now().UTC().Format("20060102")+".csv",
		[]string{"deployment_id", "deployment", "operation", "package_id", "title", "kb", "version", "severity", "state",
			"installed_at", "verified_at", "updated_at", "attempts", "exit_code", "detail",
			"pushed_by", "pushed_at", "approved_by", "approval_comments", "started_at", "stage"}, rows)
}
