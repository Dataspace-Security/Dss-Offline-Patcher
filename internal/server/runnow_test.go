package server

import (
	"context"
	"encoding/json"
	"testing"
)

// GET /api/acquisition's run_now: whether "Try now" can reach the
// downloader, and whether the newest run request was served.
func TestRunNowStatus(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	st, err := s.runNowStatus(ctx)
	if err != nil || st.Available || st.RunID != "" {
		t.Fatalf("separate downloader: %+v %v", st, err)
	}
	s.cfg.AcquisitionRequestsDir = t.TempDir()
	lr, _ := json.Marshal(runRequested{RunID: "run-20261201T100000Z-abc", RequestedBy: "user:otto", RequestedAt: "2026-12-01T10:00:00Z"})
	if err := s.store.SetMeta(ctx, metaLastRunRequest, string(lr)); err != nil {
		t.Fatal(err)
	}
	if st, err = s.runNowStatus(ctx); err != nil || !st.Available || st.RunID != "run-20261201T100000Z-abc" || st.Done {
		t.Fatalf("pending: %+v %v", st, err)
	}
	rep := `{"started_at":"2026-12-01T10:01:00Z","run_request":"run-20261201T100000Z-abc"}`
	if err := s.store.RecordAcquisition(ctx, "acq-zone-1", "2026-12-01T10:05:00Z", "ok", "k", []byte(rep), "ok"); err != nil {
		t.Fatal(err)
	}
	if st, err = s.runNowStatus(ctx); err != nil || !st.Done {
		t.Fatalf("served: %+v %v", st, err)
	}
}
