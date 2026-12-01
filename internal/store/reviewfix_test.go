package store

import (
	"context"
	"testing"
	"time"
)

// A completed deployment is not a stop: it completes on its last ring while
// a target of an earlier ring may still be retried, and nothing else would
// ever move that target on. Cancelled, paused and rejected are stops.
func TestTargetStopStates(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addEndpoint(t, s, "e1", []string{"pilot"}, nil)
	s.db.Exec(`INSERT INTO deployments(deployment_id,package_id,name,state,emergency,justification,rings,current_ring,max_failure_pct,max_retries,window_start,window_end,created_by,created_at,updated_at)
		VALUES('d1','KB1','d','active',0,'','[]',0,100,1,'','','user:x',?,?)`, s.now(), s.now())
	addTarget(t, s, "d1", "e1", "KB1", "downloading", 0, 1)
	for state, want := range map[string]string{"active": "", "completed": "", "cancelled": "deployment cancelled", "paused": "deployment paused", "rejected": "deployment rejected"} {
		s.db.Exec(`UPDATE deployments SET state=? WHERE deployment_id='d1'`, state)
		if got, err := s.TargetStop(ctx, "e1", "d1", "KB1"); err != nil || got != want {
			t.Errorf("deployment %s: %q %v, want %q", state, got, err, want)
		}
	}
	s.db.Exec(`UPDATE deployments SET state='active' WHERE deployment_id='d1'`)
	s.db.Exec(`UPDATE targets SET state='exception' WHERE deployment_id='d1'`)
	if got, _ := s.TargetStop(ctx, "e1", "d1", "KB1"); got != "target is exception" {
		t.Errorf("exception: %q", got)
	}
}

// The CA-replacement evidence: endpoint certificates issued after a CA was
// created mean endpoints enrolled under it. And a machine enrolled again
// after a CA replacement retires its old entry (certificate from the old CA)
// but no other machine's, and nothing when the CA was not replaced.
func TestCAEvidenceAndSupersededEndpoints(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	year := 365 * 24 * time.Hour
	caCreated := time.Date(2026, 12, 1, 12, 49, 0, 0, time.UTC)
	cert := func(id, host string, issued time.Time) {
		addEndpoint(t, s, id, []string{"all"}, nil)
		s.db.Exec(`UPDATE endpoints SET hostname=?, cert_not_after=? WHERE endpoint_id=?`, host, issued.Add(year).UTC().Format(time.RFC3339), id)
	}
	cert("old-pc1", "PC1", caCreated.Add(-6*time.Hour)) // enrolled under the previous CA
	cert("old-pc2", "PC2", caCreated.Add(-6*time.Hour))
	if n, err := s.EndpointCertsIssuedSince(ctx, caCreated, year); err != nil || n != 0 {
		t.Fatalf("no certificates since the CA: %d %v", n, err)
	}
	cert("new-pc1", "pc1", caCreated.Add(time.Hour)) // PC1 enrolled again under the new CA
	if n, _ := s.EndpointCertsIssuedSince(ctx, caCreated, year); n != 1 {
		t.Fatalf("one certificate since the CA: %d", n)
	}
	n, err := s.RetireSupersededEndpoints(ctx, "new-pc1", "pc1", caCreated, year)
	if err != nil || n != 1 {
		t.Fatalf("retire superseded: %d %v", n, err)
	}
	var retired string
	s.db.QueryRow(`SELECT retired_at FROM endpoints WHERE endpoint_id='old-pc1'`).Scan(&retired)
	if retired == "" {
		t.Fatal("old entry of the re-enrolled PC not retired")
	}
	s.db.QueryRow(`SELECT retired_at FROM endpoints WHERE endpoint_id='old-pc2'`).Scan(&retired)
	if retired != "" {
		t.Fatal("another PC retired")
	}
	// Same CA (no replacement): a duplicate hostname enrolled under the
	// current CA is not touched.
	cert("dup-pc2", "PC2", caCreated.Add(2*time.Hour))
	if n, _ := s.RetireSupersededEndpoints(ctx, "dup-pc2", "PC2", caCreated.Add(-24*time.Hour), year); n != 0 {
		t.Fatalf("retired under an unchanged CA: %d", n)
	}
}

// "Not picked up" (bank, 1 Dec 2026): a status report written while the
// clock was ahead (finished 13:38 UTC, seen at 10:30 UTC) made every new
// request look missed at once; and a run already under way when a request
// was queued cannot have seen it, however late it finishes.
func TestStaleRequestClockAndStart(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	now := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	rec := func(id string, created time.Time) {
		t.Helper()
		if err := s.RecordAcqRequest(ctx, AcqRequestRecord{RequestID: id, CreatedAt: created.Format(time.RFC3339), CreatedBy: "user:otto",
			Items: []AcqRequestItem{{Kind: "app", Key: "Google.Chrome.EXE", Version: "158.0.8127.89"}}},
			Ev{Actor: "user:otto", Action: "acquisition.request_exported", ObjectType: "acquisition_request", ObjectID: id}); err != nil {
			t.Fatal(err)
		}
	}
	status := func(id string) string {
		t.Helper()
		list, _ := s.ListAcqRequests(ctx, 0)
		for _, r := range list {
			if r.RequestID == id {
				return r.Items[0].Status
			}
		}
		t.Fatalf("no %s", id)
		return ""
	}
	run := func(started, finished time.Time) {
		t.Helper()
		rep := `{"started_at":"` + started.Format(time.RFC3339) + `","feeds":[]}`
		if err := s.RecordAcquisition(ctx, "acq-zone-1", finished.Format(time.RFC3339), "ok", "k", []byte(rep), "ok"); err != nil {
			t.Fatal(err)
		}
	}
	// A report from the wrong-clock period, dated 13:38 UTC (3 h in the future).
	run(time.Date(2026, 12, 1, 13, 30, 0, 0, time.UTC), time.Date(2026, 12, 1, 13, 38, 37, 0, time.UTC))
	rec("req-new", now.Add(-15*time.Second))
	if st := status("req-new"); st != "requested" {
		t.Fatalf("a future-dated report made a new request look missed: %s", st)
	}
	// A long run that started before the request and finished an hour later.
	rec("req-b", now.Add(-time.Hour))
	run(now.Add(-70*time.Minute), now.Add(-5*time.Minute))
	if st := status("req-b"); st != "requested" {
		t.Fatalf("a run already under way counted as missing it: %s", st)
	}
	// A run that started 20 minutes after the request and did not list it.
	run(now.Add(-40*time.Minute), now.Add(-2*time.Minute))
	if st := status("req-b"); st != "stale" {
		t.Fatalf("a later run that missed it: %s", st)
	}
}
