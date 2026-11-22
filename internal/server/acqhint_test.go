package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"offpatch/internal/acqrequest"
	"offpatch/internal/acqstatus"
	"offpatch/internal/store"
)

// B2: requests say how each app is installed only once every acquisition
// zone's pmctl understands it (pmctl decodes requests strictly).
func TestInstallerHintNeedsEveryZone(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &Server{cfg: &Config{}, store: st}
	support := func() bool {
		t.Helper()
		ok, err := s.acqZonesSupport(ctx, acqstatus.CapInstallerHint)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if support() {
		t.Fatal("no zone has reported yet")
	}
	st.RecordAcquisition(ctx, "zone-a", now, "ok", "k", []byte(`{"capabilities":["installer_hint"]}`), "")
	if !support() {
		t.Fatal("the only zone supports it")
	}
	st.RecordAcquisition(ctx, "zone-b", now, "ok", "k", []byte(`{"source":"zone-b"}`), "") // an older pmctl
	if support() {
		t.Fatal("zone-b's pmctl does not know the field")
	}
	// A retired zone (silent for longer than the stale limit) does not block it.
	old := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	st.RecordAcquisition(ctx, "zone-b", old, "ok", "k", []byte(`{"source":"zone-b"}`), "")
	if !support() {
		t.Fatal("stale zone-b still blocks the hint")
	}
	st.RecordAcquisition(ctx, "zone-b", now, "ok", "k", []byte(`{"capabilities":["installer_hint"]}`), "")
	if !support() {
		t.Fatal("both zones upgraded")
	}

	u := &fleetUpdate{Kind: "app", Key: "TeamViewer.TeamViewer", Name: "TeamViewer", Latest: "15.60", arches: map[string]bool{"x64": true},
		installed: map[acqrequest.Installed]bool{{Name: "TeamViewer", Version: "15.50", Installer: "exe"}: true}}
	body := acqRequestBody{Apps: []string{"TeamViewer.TeamViewer"}}
	for _, hints := range []bool{true, false} {
		req, missing, err := buildAcqRequest([]*fleetUpdate{u}, nil, body, hints)
		if err != nil || len(missing) != 0 || len(req.Apps) != 1 || len(req.Apps[0].Installed) != 1 {
			t.Fatalf("hints=%v: %v %v %+v", hints, err, missing, req)
		}
		want := map[bool]string{true: "exe", false: ""}[hints]
		if got := req.Apps[0].Installed[0].Installer; got != want {
			t.Errorf("hints=%v: installer %q, want %q", hints, got, want)
		}
		req.RequestID, req.CreatedAt = "req-0123456789abcdef", now // set by the export handler
		if err := req.Validate(); err != nil {
			t.Errorf("hints=%v: %v", hints, err)
		}
	}
}
