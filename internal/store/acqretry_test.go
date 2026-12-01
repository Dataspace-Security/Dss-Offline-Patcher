package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The next scheduled run is estimated from the usual gap between scheduled
// runs; request-only and "Run now" runs are not on the schedule.
func TestNextAcqRun(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	base := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	add := func(start time.Time, extra string) {
		t.Helper()
		rep := fmt.Sprintf(`{"started_at":%q,"finished_at":%q%s}`, start.Format(time.RFC3339), start.Add(4*time.Minute).Format(time.RFC3339), extra)
		if err := s.RecordAcquisition(ctx, "acq-zone-1", start.Add(4*time.Minute).Format(time.RFC3339), "ok", "k", []byte(rep), "ok"); err != nil {
			t.Fatal(err)
		}
	}
	add(base, "")
	srcs, _, err := s.Acquisition(ctx, 1)
	if err != nil || srcs[0].NextRunExpected != "" {
		t.Fatalf("one run is not a schedule: %+v %v", srcs, err)
	}
	add(base.Add(time.Hour), "")
	add(base.Add(time.Hour+20*time.Minute), `,"warnings":["requests-only run (-only-requests): Microsoft, application and intelligence feeds were not checked"]`)
	add(base.Add(time.Hour+30*time.Minute), `,"run_request":"run-1"`)
	add(base.Add(2*time.Hour), "")
	add(base.Add(2*time.Hour+time.Minute), "") // a re-run: not a gap
	srcs, _, err = s.Acquisition(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := srcs[0].NextRunExpected; got != base.Add(3*time.Hour+time.Minute).Format(time.RFC3339) || srcs[0].RunEveryMinutes != 60 {
		t.Fatalf("next run %q every %d", got, srcs[0].RunEveryMinutes)
	}
	if ok, err := s.AcqRunServed(ctx, "run-1"); !ok || err != nil {
		t.Fatalf("run-1 served: %v %v", ok, err)
	}
	if ok, _ := s.AcqRunServed(ctx, "run-2"); ok {
		t.Fatal("run-2 served")
	}
}

// A failed item carries the newest report's cause and retry time; unknown
// causes from the (untrusted) report are dropped.
func TestAcqRequestItemRetry(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	created := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	items := []AcqRequestItem{{Kind: "app", Key: "Google.Chrome", Version: "158.0"}, {Kind: "app", Key: "Mozilla.Firefox", Version: "160.0"}}
	if err := s.RecordAcqRequest(ctx, AcqRequestRecord{RequestID: "req-1", CreatedAt: created.Format(time.RFC3339), CreatedBy: "user:otto", Items: items},
		Ev{Actor: "user:otto", Action: "acquisition.request_exported", ObjectType: "acquisition_request", ObjectID: "req-1"}); err != nil {
		t.Fatal(err)
	}
	rep := `{"started_at":"2026-12-01T09:00:00Z","feeds":[{"type":"request","name":"req-1"}],"items":[
		{"request_id":"req-1","kind":"app","key":"Google.Chrome","version":"158.0","result":"failed","reason":"HTTP 429","cause":"rate_limited","retry_after":"2026-12-01T10:02:00Z"},
		{"request_id":"req-1","kind":"app","key":"Mozilla.Firefox","version":"160.0","result":"failed","reason":"x","cause":"<script>"}]}`
	if err := s.RecordAcquisition(ctx, "acq-zone-1", "2026-12-01T09:05:00Z", "partial", "k", []byte(rep), "partial"); err != nil {
		t.Fatal(err)
	}
	recs, err := s.ListAcqRequests(ctx, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %v", recs, err)
	}
	got := map[string]AcqRequestItem{}
	for _, it := range recs[0].Items {
		got[it.Key] = it
	}
	if c := got["Google.Chrome"]; c.Status != "failed" || c.Cause != "rate_limited" || c.RetryAfter != "2026-12-01T10:02:00Z" {
		t.Fatalf("chrome %+v", c)
	}
	if f := got["Mozilla.Firefox"]; f.Status != "failed" || f.Cause != "" || f.RetryAfter != "" {
		t.Fatalf("firefox %+v", f)
	}
}
