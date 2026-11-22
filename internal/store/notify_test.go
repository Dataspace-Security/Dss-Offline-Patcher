package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Operational events: activation and completion are recorded as alerts that
// are already closed (deliverable, never in the open list), naming the
// approvers and the outcome counts.
func TestDeploymentEventsAreClosedAlerts(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	addPackage(t, s, Package{PackageID: "Acme-3.0", Kind: "msi", Version: "3.0.0", PackageName: "Acme App", ProductCode: "{A}"})
	addEndpoint(t, s, "e-1", []string{"pilot"}, acmeCurrent)
	d, err := createApproved(s, ctx, "user:otto", NewDeployment{PackageID: "Acme-3.0", Name: "acme", Rings: allRing, MaxFailurePct: 50})
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "completed" {
		t.Fatalf("state %s", d.State)
	}
	all, err := s.ListAlerts(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Alert{}
	for _, a := range all {
		got[a.Kind] = a
	}
	act, ok := got[EventDeploymentActivated]
	if !ok || !strings.Contains(act.Message, "approver-a") || !strings.Contains(act.Message, "otto") || act.ResolvedAt == "" {
		t.Fatalf("activated event: %+v", act)
	}
	done, ok := got[EventDeploymentCompleted]
	if !ok || !strings.Contains(done.Message, "1 verified, 0 failed, 0 waiting for a restart") || done.ResolvedAt == "" || done.AcknowledgedBy != "system:notify" {
		t.Fatalf("completed event: %+v", done)
	}
	if openAlertsOf(t, s, EventDeploymentCompleted, d.DeploymentID)+openAlertsOf(t, s, EventDeploymentActivated, d.DeploymentID) != 0 {
		t.Fatal("event alerts must not be open")
	}
	// The awaiting-approval alert closed on activation; all three are
	// still waiting for notification delivery.
	pend, err := s.PendingAlerts(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, a := range pend {
		kinds[a.Kind] = true
	}
	for _, k := range []string{EventDeploymentAwaitingApproval, EventDeploymentActivated, EventDeploymentCompleted} {
		if !kinds[k] {
			t.Errorf("%s not pending delivery: %v", k, kinds)
		}
	}
}

func TestNotifySettingsSecretsEncrypted(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	set := NotifySettings{MinSeverity: "warning", Email: &EmailChannel{Enabled: true, Addr: "relay:587", From: "pm@bank.example", To: []string{"ops@bank.example"}, Username: "pm", Password: "s3cret-pw"}}
	if err := s.PutNotifySettings(ctx, "user:root", set, []string{"email.password"}); err == nil {
		t.Fatal("secret stored without an MFA key")
	}
	if err := s.SetMFAKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutNotifySettings(ctx, "user:root", set, []string{"email.password"}); err != nil {
		t.Fatal(err)
	}
	var raw, sec string
	s.db.QueryRow(`SELECT settings, secrets FROM notify_settings`).Scan(&raw, &sec)
	if strings.Contains(raw+sec, "s3cret-pw") {
		t.Fatal("secret stored in plain text")
	}
	rec, ok, err := s.GetNotifySettings(ctx)
	if err != nil || !ok || rec.Settings.Email.Password != "s3cret-pw" || rec.UpdatedBy != "user:root" {
		t.Fatalf("read back: %+v %v %v", rec, ok, err)
	}
	evs, _ := s.ListAudit(ctx, AuditQuery{Action: "notify.settings_changed"})
	if len(evs) != 1 || strings.Contains(string(evs[0].Details), "s3cret-pw") || !strings.Contains(string(evs[0].Details), "email.password") {
		t.Fatalf("audit: %+v", evs)
	}
	// Another key: the secret reads as unset, with a warning.
	k := make([]byte, 32)
	k[0] = 1
	s.SetMFAKey(k)
	rec, _, err = s.GetNotifySettings(ctx)
	if err != nil || rec.Settings.Email.Password != "" || len(rec.Warnings) != 1 {
		t.Fatalf("wrong key: %+v %v", rec, err)
	}
}

func TestChannelFailedOncePerChannel(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	for i := 0; i < 3; i++ {
		if err := s.ChannelFailed(ctx, ChannelSMS, "gateway down", 10); err != nil {
			t.Fatal(err)
		}
	}
	if n := openAlertsOf(t, s, "notify_failed", ChannelSMS); n != 1 {
		t.Fatalf("%d notify_failed alerts", n)
	}
	// Acknowledged while still failing: not raised again.
	as, _ := s.ListAlerts(ctx, true)
	if err := s.AckAlert(ctx, "user:ops", as[0].ID, "known"); err != nil {
		t.Fatal(err)
	}
	s.ChannelFailed(ctx, ChannelSMS, "gateway down", 10)
	if n := openAlertsOf(t, s, "notify_failed", ChannelSMS); n != 0 {
		t.Fatalf("raised again while failing: %d", n)
	}
	// Works again, then fails again: a new alert.
	if err := s.ChannelWorks(ctx, ChannelSMS); err != nil {
		t.Fatal(err)
	}
	s.ChannelFailed(ctx, ChannelSMS, "gateway down", 10)
	if n := openAlertsOf(t, s, "notify_failed", ChannelSMS); n != 1 {
		t.Fatalf("after recovery: %d", n)
	}
	if err := s.ChannelWorks(ctx, ChannelSMS); err != nil {
		t.Fatal(err)
	}
	if n := openAlertsOf(t, s, "notify_failed", ChannelSMS); n != 0 {
		t.Fatal("notify_failed not resolved when the channel works")
	}
}

func TestBackoffUntil(t *testing.T) {
	now := time.Unix(0, 0)
	for _, c := range []struct {
		n    int
		want time.Duration
	}{{1, 30 * time.Second}, {2, time.Minute}, {3, 2 * time.Minute}, {20, time.Hour}} {
		if got := BackoffUntil(now, c.n, 30*time.Second, time.Hour).Sub(now); got != c.want {
			t.Errorf("attempt %d: %v, want %v", c.n, got, c.want)
		}
	}
}
