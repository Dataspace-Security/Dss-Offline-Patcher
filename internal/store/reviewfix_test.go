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
