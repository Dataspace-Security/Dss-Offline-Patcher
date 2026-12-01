package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/store"
	"offpatch/internal/upgrade"
)

func writeUpgradeStatus(t *testing.T, dir string, st upgrade.Status) {
	t.Helper()
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, upgrade.StatusFile), b, 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeAPI(t *testing.T) {
	state := t.TempDir()
	s := newRolesServer(t, fmt.Sprintf(`"upgrade_state_dir": %q,`, state), false)
	h := s.Handler()
	super := roleTokens["super_admin"]

	// Super admin only.
	for _, role := range []string{"viewer", "user", "admin"} {
		if w := do(h, req{method: "GET", path: "/api/system/upgrade", token: roleTokens[role]}); w.Code != 403 {
			t.Fatalf("%s: GET %d", role, w.Code)
		}
		if w := do(h, req{method: "POST", path: "/api/system/upgrade/check", token: roleTokens[role]}); w.Code != 403 {
			t.Fatalf("%s: POST %d", role, w.Code)
		}
	}
	// Not set up by the installer: refused with the reason.
	if w := do(h, req{method: "POST", path: "/api/system/upgrade/check", token: super}); w.Code != 409 || !strings.Contains(w.Body.String(), "install-ubuntu.sh") {
		t.Fatalf("unavailable: %d %s", w.Code, w.Body)
	}
	os.WriteFile(filepath.Join(state, upgrade.HelperFile), []byte(`{}`), 0o640)

	// Apply before a check: refused.
	if w := do(h, req{method: "POST", path: "/api/system/upgrade/apply", token: super, body: map[string]string{"version": "0.2.0"}}); w.Code != 409 {
		t.Fatalf("apply without check: %d %s", w.Code, w.Body)
	}
	w := do(h, req{method: "POST", path: "/api/system/upgrade/check", token: super})
	if w.Code != 202 {
		t.Fatalf("check: %d %s", w.Code, w.Body)
	}
	reqPath := filepath.Join(state, upgrade.RequestDir, upgrade.RequestFile)
	r1, err := upgrade.ReadRequest(reqPath)
	if err != nil || r1.Action != upgrade.ActionCheck || r1.By != "super-admin@roles.test" {
		t.Fatalf("request: %+v %v", r1, err)
	}
	// One request at a time.
	if w := do(h, req{method: "POST", path: "/api/system/upgrade/check", token: super}); w.Code != 409 {
		t.Fatalf("second request while queued: %d", w.Code)
	}
	// The helper answers: 0.2.0 available and signed.
	latest := &upgrade.Release{Version: "0.2.0", Signed: true}
	writeUpgradeStatus(t, state, upgrade.Status{RequestID: r1.ID, Action: upgrade.ActionCheck, State: upgrade.StateChecked, Latest: latest})
	for _, c := range []struct {
		v    string
		code int
	}{{"0.3.0", 409}, {"0.2.0; reboot", 400}, {"0.2.0", 202}} {
		if w := do(h, req{method: "POST", path: "/api/system/upgrade/apply", token: super, body: map[string]string{"version": c.v}}); w.Code != c.code {
			t.Fatalf("apply %s: %d %s", c.v, w.Code, w.Body)
		}
	}
	r2, _ := upgrade.ReadRequest(reqPath)
	if r2.Action != upgrade.ActionApply || r2.Version != "0.2.0" {
		t.Fatalf("apply request: %+v", r2)
	}
	// Finished: the outcome is audited once, however often it is read.
	writeUpgradeStatus(t, state, upgrade.Status{RequestID: r2.ID, Action: upgrade.ActionApply, State: upgrade.StateDone, Current: "0.1.0", Target: "0.2.0", By: r2.By, Latest: latest})
	os.WriteFile(filepath.Join(state, upgrade.LogFile), []byte("\x1b[1;32m  ✔ done\x1b[0m\n"), 0o640)
	for i := 0; i < 2; i++ {
		w = do(h, req{method: "GET", path: "/api/system/upgrade", token: super})
	}
	var v upgradeView
	json.Unmarshal(w.Body.Bytes(), &v)
	if !v.Available || v.Queued != nil || v.Status == nil || v.Status.State != upgrade.StateDone || v.Log != "  ✔ done\n" {
		t.Fatalf("view: %s", w.Body)
	}
	evs, _ := s.store.ListAudit(context.Background(), store.AuditQuery{Limit: 50})
	count := map[string]int{}
	for _, e := range evs {
		count[e.Action]++
	}
	if count["server.upgrade_check"] != 1 || count["server.upgrade_requested"] != 1 || count["server.upgraded"] != 1 {
		t.Fatalf("audit: %v", count)
	}
	// A helper that stopped mid-way (machine restarted) does not block the
	// console for ever: shown as failed, and a new check may go.
	old := s.store.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)
	writeUpgradeStatus(t, state, upgrade.Status{RequestID: r2.ID, Action: upgrade.ActionApply, State: upgrade.StateInstalling, Target: "0.2.0", UpdatedAt: old})
	w = do(h, req{method: "GET", path: "/api/system/upgrade", token: super})
	v = upgradeView{}
	json.Unmarshal(w.Body.Bytes(), &v)
	if v.Status == nil || v.Status.State != upgrade.StateFailed || !strings.Contains(v.Status.Message, "restarted") {
		t.Fatalf("abandoned: %s", w.Body)
	}
	if w := do(h, req{method: "POST", path: "/api/system/upgrade/check", token: super}); w.Code != 202 {
		t.Fatalf("check after an abandoned upgrade: %d %s", w.Code, w.Body)
	}
	// An upgrade the helper ran from a request file not made in the console
	// (no server.upgrade_requested event) is audited as an anomaly.
	writeUpgradeStatus(t, state, upgrade.Status{RequestID: "rogue-request-01", Action: upgrade.ActionApply, State: upgrade.StateDone, Target: "0.2.0", By: "someone"})
	s.UpgradeAuditLoopOnce(context.Background())
	evs, _ = s.store.ListAudit(context.Background(), store.AuditQuery{Action: "server.upgrade_unrequested", Limit: 5})
	if len(evs) != 1 || evs[0].Outcome == "success" {
		t.Fatalf("unrequested upgrade not flagged: %+v", evs)
	}
}

// Installed, but a check afterwards failed: audited once as
// server.upgraded_with_problems with the failed checks.
func TestUpgradeAttentionAudited(t *testing.T) {
	state := t.TempDir()
	s := newRolesServer(t, fmt.Sprintf(`"upgrade_state_dir": %q,`, state), false)
	os.WriteFile(filepath.Join(state, upgrade.HelperFile), []byte(`{}`), 0o640)
	writeUpgradeStatus(t, state, upgrade.Status{RequestID: "attention-req-1", Action: upgrade.ActionApply, State: upgrade.StateAttention, Current: "0.1.0", Target: "0.2.0",
		Checks: []upgrade.Check{{Phase: "before", Name: "Migrations", Result: upgrade.CheckOK}, {Phase: "after", Name: "Services", Result: upgrade.CheckFail, Detail: "offpatch-backup.timer"}}})
	for i := 0; i < 2; i++ {
		if w := do(s.Handler(), req{method: "GET", path: "/api/system/upgrade", token: roleTokens["super_admin"]}); w.Code != 200 || !strings.Contains(w.Body.String(), `"checks"`) {
			t.Fatalf("view: %d %s", w.Code, w.Body)
		}
	}
	evs, _ := s.store.ListAudit(context.Background(), store.AuditQuery{Action: "server.upgraded_with_problems", Limit: 10})
	if len(evs) != 1 || evs[0].Outcome == "success" || !strings.Contains(string(evs[0].Details), "after: Services") {
		t.Fatalf("audit: %+v", evs)
	}
	// A new request may go (attention is final).
	if w := do(s.Handler(), req{method: "POST", path: "/api/system/upgrade/check", token: roleTokens["super_admin"]}); w.Code != 202 {
		t.Fatalf("check after attention: %d %s", w.Code, w.Body)
	}
}
