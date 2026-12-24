package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"offpatch/internal/smtptest"
	"offpatch/internal/store"
)

func TestBuildMessageHeaders(t *testing.T) {
	now := time.Date(2026, 11, 21, 9, 30, 0, 0, time.UTC)
	subject := "[DSS Patcher CRITICAL] install_failed: Überweisung failed\r\nBcc: evil@x.example"
	raw := buildMessage(`"DSS Patcher" <pm@bank.example>`, []string{"ops@bank.example", "sec@bank.example"}, subject, "line one\nline two é\n", now)
	m, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("not a valid message: %v\n%s", err, raw)
	}
	h := m.Header
	if d, err := h.Date(); err != nil || !d.Equal(now) {
		t.Errorf("Date: %q (%v)", h.Get("Date"), err)
	}
	if id := h.Get("Message-ID"); !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@bank.example>") {
		t.Errorf("Message-ID: %q", id)
	}
	if h.Get("MIME-Version") != "1.0" || !strings.Contains(h.Get("Content-Type"), "utf-8") || h.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Errorf("MIME headers: %v", h)
	}
	if h.Get("Bcc") != "" || strings.Contains(string(raw), "\r\nBcc:") {
		t.Error("header injection through the subject")
	}
	if !strings.HasPrefix(h.Get("Subject"), "=?utf-8?q?") {
		t.Errorf("subject not RFC 2047 encoded: %q", h.Get("Subject"))
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(h.Get("Subject"))
	if err != nil || !strings.Contains(dec, "Überweisung failed Bcc: evil@x.example") {
		t.Errorf("decoded subject %q (%v)", dec, err)
	}
	if to, _ := h.AddressList("To"); len(to) != 2 {
		t.Errorf("To: %q", h.Get("To"))
	}
}

func TestAlertMailBody(t *testing.T) {
	a := store.Alert{ID: 42, Severity: "critical", Kind: "install_failed", Message: "pc-7: KB5001 failed", ObjectType: "target", ObjectID: "d-1/e-7", CreatedAt: "2026-11-21T09:00:00Z"}
	s := &Server{cfg: &Config{Listen: "0.0.0.0:8443", ServerName: "patcher.bank.example"}}
	link := s.alertLink(store.NotifySettings{}, a)
	if link != "https://patcher.bank.example:8443/deployments/d-1" {
		t.Fatalf("link %q", link)
	}
	if l := s.alertLink(store.NotifySettings{ConsoleURL: "https://console.bank/"}, store.Alert{ObjectType: "endpoint", ObjectID: "e 1"}); l != "https://console.bank/endpoints/e%201" {
		t.Fatalf("link %q", l)
	}
	subj, body := alertMail(a, link)
	if subj != "[DSS Patcher CRITICAL] install_failed: pc-7: KB5001 failed" {
		t.Errorf("subject %q", subj)
	}
	for _, want := range []string{"pc-7: KB5001 failed", "Severity: CRITICAL", "install_failed (#42)", "Object:   target d-1/e-7", "Raised:   2026-11-21T09:00:00Z", "Open in the console: " + link} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func testAlert() store.Alert {
	return store.Alert{ID: 1, Severity: "critical", Kind: "install_failed", Message: "pc-7: KB5001 failed", CreatedAt: "2026-11-21T09:00:00Z"}
}

func TestSMTPStartTLSPlainAuth(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{StartTLS: true, Mechs: "PLAIN LOGIN", User: "pm", Pass: "pw"})
	m := &mailer{addr: relay.Addr, from: "pm@bank.example", username: "pm", password: "pw", tlsMode: "starttls", roots: relay.Pool}
	if err := m.send([]string{"DSS Ops <ops@bank.example>"}, "subj", "body"); err != nil {
		t.Fatal(err)
	}
	msgs := relay.Messages()
	if len(msgs) != 1 || msgs[0].AuthUser != "pm" || !msgs[0].TLS || msgs[0].From != "pm@bank.example" || msgs[0].To[0] != "ops@bank.example" {
		t.Fatalf("messages: %+v", msgs)
	}
	if !strings.Contains(msgs[0].Data, "Message-ID: <") || !strings.Contains(msgs[0].Data, "Date: ") {
		t.Fatalf("headers: %s", msgs[0].Data)
	}
}

// Exchange offers LOGIN only.
func TestSMTPLoginAuth(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{StartTLS: true, Mechs: "LOGIN", User: "svc-patcher", Pass: "Pa55"})
	m := &mailer{addr: relay.Addr, from: "pm@bank.example", username: "svc-patcher", password: "Pa55", roots: relay.Pool}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err != nil {
		t.Fatal(err)
	}
	if msgs := relay.Messages(); len(msgs) != 1 || msgs[0].AuthUser != "svc-patcher" {
		t.Fatalf("messages: %+v", msgs)
	}
	m.password = "wrong"
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "535") {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestSMTPImplicitTLS(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{Implicit: true, Mechs: "PLAIN", User: "pm", Pass: "pw"})
	m := &mailer{addr: relay.Addr, from: "pm@bank.example", username: "pm", password: "pw", tlsMode: "implicit", roots: relay.Pool}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err != nil {
		t.Fatal(err)
	}
	if msgs := relay.Messages(); len(msgs) != 1 || !msgs[0].TLS || msgs[0].AuthUser != "pm" {
		t.Fatalf("messages: %+v", msgs)
	}
	// The relay's certificate must chain to the configured CA.
	m.roots = nil
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
}

func TestSMTPNeverSendsPasswordInClear(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{}) // no STARTTLS
	m := &mailer{addr: relay.Addr, from: "pm@bank.example", username: "pm", password: "pw"}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "without TLS") {
		t.Fatalf("password over plain text: %v", err)
	}
	for _, c := range relay.Commands() {
		if c == "AUTH" {
			t.Fatal("AUTH sent over an unencrypted connection")
		}
	}
	m = &mailer{addr: relay.Addr, from: "pm@bank.example", tlsMode: "starttls"}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Fatalf("starttls required: %v", err)
	}
	m = &mailer{addr: relay.Addr, from: "pm@bank.example", requireTLS: true}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err == nil {
		t.Fatal("require_tls ignored")
	}
	// Without credentials and TLS not required, plain delivery still works.
	m = &mailer{addr: relay.Addr, from: "pm@bank.example"}
	if err := m.send([]string{"ops@bank.example"}, "s", "b"); err != nil {
		t.Fatal(err)
	}
}

type gatewayHit struct {
	method, path, query, auth, ctype string
	body                             map[string]string
}

func fakeGateway(t *testing.T, status int) (*httptest.Server, func() []gatewayHit) {
	var mu sync.Mutex
	var hits []gatewayHit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := gatewayHit{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("X-Api-Key"), ctype: r.Header.Get("Content-Type")}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &h.body)
		mu.Lock()
		hits = append(hits, h)
		mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, "gateway says: quota exceeded")
	}))
	t.Cleanup(srv.Close)
	return srv, func() []gatewayHit { mu.Lock(); defer mu.Unlock(); return append([]gatewayHit(nil), hits...) }
}

func TestSMSHTTPGateway(t *testing.T) {
	gw, hits := fakeGateway(t, 200)
	g := &store.SMSHTTPGateway{URL: gw.URL + "/sms/send?to={{urlquery .To}}", AuthHeader: "X-Api-Key", AuthValue: "k-123", Headers: map[string]string{"X-Bank": "1"}}
	a := testAlert()
	a.Message = strings.Repeat("very long message ", 20)
	if err := sendSMSHTTP(context.Background(), g, []string{"+919800000001", "+919800000002"}, a, nil, false, ""); err != nil {
		t.Fatal(err)
	}
	hs := hits()
	if len(hs) != 2 || hs[0].method != "POST" || hs[0].auth != "k-123" || hs[0].ctype != "application/json" || hs[0].query != "to=%2B919800000001" {
		t.Fatalf("hits: %+v", hs)
	}
	msg := hs[1].body["message"]
	if hs[1].body["to"] != "+919800000002" || len([]rune(msg)) != 160 || !strings.HasPrefix(msg, "[DSS Patcher CRITICAL] install_failed: very long") || !strings.HasSuffix(msg, "...") {
		t.Fatalf("body: %+v", hs[1].body)
	}

	bad, _ := fakeGateway(t, 429)
	g.URL = bad.URL + "/sms?key=SECRETKEY"
	err := sendSMSHTTP(context.Background(), g, []string{"+919800000001"}, testAlert(), nil, false, "")
	if err == nil || !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), "quota exceeded") || strings.Contains(err.Error(), "SECRETKEY") {
		t.Fatalf("gateway refusal: %v", err)
	}
}

func TestSMSEmailGateway(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{StartTLS: true})
	s := &Server{cfg: &Config{}}
	set := store.NotifySettings{Email: &store.EmailChannel{Addr: relay.Addr, From: "pm@bank.example", CAFile: relay.CAFile},
		SMS: &store.SMSChannel{Enabled: true, Gateway: "email", Recipients: []string{"9800000001@sms.bank.example"}}}
	if err := s.sendSMS(context.Background(), set, testAlert(), "", nil); err != nil {
		t.Fatal(err)
	}
	msgs := relay.Messages()
	if len(msgs) != 1 || msgs[0].To[0] != "9800000001@sms.bank.example" || !strings.Contains(msgs[0].Data, "[DSS Patcher CRITICAL] install_failed: pc-7") {
		t.Fatalf("messages: %+v", msgs)
	}
}

// deadAddr is a TCP address nothing listens on.
func deadAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

func deliveryOf(t *testing.T, s *Server, alertID int64, ch string) store.AlertDelivery {
	t.Helper()
	ds, err := s.store.ListDeliveries(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.AlertID == alertID && d.Channel == ch {
			return d
		}
	}
	var none store.AlertDelivery
	states, _ := s.store.DeliveryStates(context.Background())
	if d, ok := states[alertID][ch]; ok {
		return d
	}
	return none
}

func alertID(t *testing.T, s *Server, kind, object string) int64 {
	t.Helper()
	as, _ := s.store.ListAlerts(context.Background(), false)
	for _, a := range as {
		if a.Kind == kind && a.ObjectID == object {
			return a.ID
		}
	}
	t.Fatalf("no %s alert for %s", kind, object)
	return 0
}

// A failing channel doesn't block the others; it backs off, gives up after
// notifyMaxAttempts, raises notify_failed once (not through itself), and
// the alert counts as delivered once every channel is done.
func TestDeliveryPerChannel(t *testing.T) {
	s := newRolesServer(t, "", true)
	ctx := context.Background()
	defer func(n int) { notifyMaxAttempts = n }(notifyMaxAttempts)
	notifyMaxAttempts = 3
	var mu sync.Mutex
	var hooks []store.Alert
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a store.Alert
		json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		hooks = append(hooks, a)
		mu.Unlock()
	}))
	defer hook.Close()
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		var k []string
		for _, a := range hooks {
			k = append(k, a.Kind)
		}
		return k
	}
	set := store.NotifySettings{MinSeverity: "warning",
		Email:   &store.EmailChannel{Enabled: true, Addr: deadAddr(t), From: "pm@bank.example", To: []string{"ops@bank.example"}},
		Webhook: &store.WebhookChannel{Enabled: true, URL: hook.URL}}
	if err := s.store.PutNotifySettings(ctx, "user:root", set, nil); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC()
	clock := base
	s.store.Now = func() time.Time { return clock }
	s.store.RaiseAlert(ctx, "critical", "install_failed", "target", "d-1/e-1", "pc-1: failed")
	s.store.RaiseAlert(ctx, "info", "exception_expiring", "exception", "x-1", "expires soon")
	s.store.RaiseAlert(ctx, "info", store.EventDeploymentCompleted, "deployment", "d-1", "done: 1 verified")
	crit, info, ev := alertID(t, s, "install_failed", "d-1/e-1"), alertID(t, s, "exception_expiring", "x-1"), alertID(t, s, store.EventDeploymentCompleted, "d-1")

	s.deliverAlerts(ctx)
	if k := got(); len(k) != 2 || k[0] != "install_failed" || k[1] != store.EventDeploymentCompleted {
		t.Fatalf("webhook got %v: a failing e-mail relay must not block it; below-threshold info alert not sent; enabled event sent", k)
	}
	if d := deliveryOf(t, s, crit, store.ChannelEmail); d.Status != store.DeliveryPending || d.Attempts != 1 || d.NextAttemptAt == "" || !strings.Contains(d.LastError, "connect to") {
		t.Fatalf("email after first failure: %+v", d)
	}
	if d := deliveryOf(t, s, ev, store.ChannelEmail); d.Attempts != 0 {
		t.Fatalf("after one failure the channel is not retried in the same round: %+v", d)
	}
	// Below every channel's threshold: skipped everywhere, so done at once.
	pend, _ := s.store.PendingAlerts(ctx, 0, 100)
	for _, a := range pend {
		if a.ID == info {
			t.Fatal("below-threshold alert still pending")
		}
	}
	// Inside the back-off nothing is tried again.
	s.deliverAlerts(ctx)
	if d := deliveryOf(t, s, crit, store.ChannelEmail); d.Attempts != 1 {
		t.Fatalf("retried inside the back-off: %+v", d)
	}
	for i := 0; i < 10 && deliveryOf(t, s, crit, store.ChannelEmail).Status == store.DeliveryPending; i++ {
		clock = clock.Add(2 * time.Hour)
		s.deliverAlerts(ctx)
	}
	if d := deliveryOf(t, s, crit, store.ChannelEmail); d.Status != store.DeliveryFailed || d.Attempts != 3 {
		t.Fatalf("gave up: %+v", d)
	}
	pend, _ = s.store.PendingAlerts(ctx, 0, 100)
	for _, a := range pend {
		if a.ID == crit {
			t.Fatalf("alert %d still pending after every channel finished", a.ID)
		}
	}
	as, _ := s.store.ListAlerts(ctx, true)
	failed := 0
	for _, a := range as {
		if a.Kind == "notify_failed" {
			failed++
			if a.ObjectID != store.ChannelEmail || a.Severity != "critical" {
				t.Fatalf("notify_failed: %+v", a)
			}
		}
	}
	if failed != 1 {
		t.Fatalf("%d notify_failed alerts, want one for the channel", failed)
	}
	nf := alertID(t, s, "notify_failed", store.ChannelEmail)
	s.deliverAlerts(ctx)
	// Tried through the (dead) e-mail relay it would still be pending.
	pend, _ = s.store.PendingAlerts(ctx, 0, 100)
	for _, a := range pend {
		if a.ID == nf {
			t.Fatalf("notify_failed about e-mail sent through e-mail: %+v", deliveryOf(t, s, nf, store.ChannelEmail))
		}
	}
	if k := got(); k[len(k)-1] != "notify_failed" {
		t.Fatalf("notify_failed not sent through the webhook: %v", k)
	}

	// The relay works again: new alerts are mailed and notify_failed closes.
	relay := smtptest.New(t, smtptest.Options{StartTLS: true})
	set.Email.Addr, set.Email.CAFile = relay.Addr, relay.CAFile
	if err := s.store.PutNotifySettings(ctx, "user:root", set, nil); err != nil {
		t.Fatal(err)
	}
	s.store.RaiseAlert(ctx, "warning", "inventory_stale", "fleet", "stale", "2 endpoints stale")
	s.deliverAlerts(ctx)
	if len(relay.Messages()) == 0 {
		t.Fatal("nothing mailed after the relay recovered")
	}
	if n := len(openOf(t, s, "notify_failed")); n != 0 {
		t.Fatal("notify_failed not resolved after a successful delivery")
	}
}

func openOf(t *testing.T, s *Server, kind string) []store.Alert {
	as, _ := s.store.ListAlerts(context.Background(), true)
	var out []store.Alert
	for _, a := range as {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

// Secrets are write-only: GET says set, never returns them; a PUT without
// the field keeps them, "" clears them; nothing secret reaches the audit
// trail. Super admin only.
func TestNotifyAPI(t *testing.T) {
	s := newRolesServer(t, "", false)
	h := s.Handler()
	ctx := context.Background()
	hook, hits := fakeGateway(t, 200)
	pw, key, tok := "smtp-Pa55-secret", "sms-key-secret", "hook-token-secret"
	body := map[string]any{
		"min_severity": "warning", "events": []string{"deployment_completed"},
		"email": map[string]any{"enabled": true, "addr": deadAddr(t), "from": "pm@bank.example", "to": []string{"ops@bank.example"},
			"username": "pm", "password": pw, "tls": "starttls"},
		"sms": map[string]any{"enabled": true, "gateway": "http", "recipients": []string{"+919800000001"},
			"http": map[string]any{"url": hook.URL + "/sms", "auth_header": "X-Api-Key", "auth_value": key}},
		"webhook": map[string]any{"enabled": true, "url": hook.URL + "/hook", "token": tok},
	}
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: body, token: "t-admin"}); w.Code != 403 {
		t.Fatalf("admin PUT: %d", w.Code)
	}
	w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: body, token: "t-super"})
	if w.Code != 200 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	w = do(h, req{method: "GET", path: "/api/notifications/settings", token: "t-super"})
	if w.Code != 200 {
		t.Fatalf("GET: %d", w.Code)
	}
	for _, sec := range []string{pw, key, tok} {
		if strings.Contains(w.Body.String(), sec) {
			t.Fatalf("GET returned a secret: %s", w.Body)
		}
	}
	var got notifySettingsResponse
	json.Unmarshal(w.Body.Bytes(), &got)
	if got.Source != notifyFromDB || !got.Settings.Email.PasswordSet || !got.Settings.SMS.HTTP.AuthValueSet || !got.Settings.Webhook.TokenSet || len(got.KnownEvents) != 4 {
		t.Fatalf("GET: %+v", got)
	}
	// Send back what GET returned (no secrets): they are kept.
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: got.Settings, token: "t-super"}); w.Code != 200 {
		t.Fatalf("PUT round trip: %d %s", w.Code, w.Body)
	}
	rec, _, _ := s.store.GetNotifySettings(ctx)
	if rec.Settings.Email.Password != pw || rec.Settings.SMS.HTTP.AuthValue != key || rec.Settings.Webhook.Token != tok {
		t.Fatalf("secrets not kept: %+v", rec.Settings)
	}
	// "" clears.
	empty := ""
	got.Settings.Webhook.Token = &empty
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: got.Settings, token: "t-super"}); w.Code != 200 {
		t.Fatalf("PUT clear: %d", w.Code)
	}
	if rec, _, _ = s.store.GetNotifySettings(ctx); rec.Settings.Webhook.Token != "" || rec.Settings.Email.Password != pw {
		t.Fatalf("clear: %+v", rec.Settings.Webhook)
	}
	// Invalid settings are refused with the reason.
	got.Settings.Email.TLS = "none"
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: got.Settings, token: "t-super"}); w.Code != 400 || !strings.Contains(errBody(w), "needs TLS") {
		t.Fatalf("username without TLS: %d %s", w.Code, w.Body)
	}

	// Test sends: synchronous, exact error.
	w = do(h, req{method: "POST", path: "/api/notifications/test", body: map[string]string{"channel": "sms", "to": "+919811111111"}, token: "t-super"})
	var res notifyTestResult
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || !res.OK {
		t.Fatalf("test sms: %d %s", w.Code, w.Body)
	}
	if hs := hits(); len(hs) != 1 || hs[0].path != "/sms" || hs[0].auth != key || hs[0].body["to"] != "+919811111111" || !strings.Contains(hs[0].body["message"], "notification_test") {
		t.Fatalf("gateway: %+v", hs)
	}
	w = do(h, req{method: "POST", path: "/api/notifications/test", body: map[string]string{"channel": "email"}, token: "t-super"})
	res = notifyTestResult{}
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res.OK || !strings.Contains(res.Error, "connect to") {
		t.Fatalf("test email to a dead relay: %d %s", w.Code, w.Body)
	}
	if w := do(h, req{method: "POST", path: "/api/notifications/test", body: map[string]string{"channel": "email"}, token: "t-admin"}); w.Code != 403 {
		t.Fatalf("admin test: %d", w.Code)
	}

	// Audit: every change and test, no secret anywhere.
	evs, _ := s.store.ListAudit(ctx, store.AuditQuery{Limit: 500})
	changes, tests := 0, 0
	for _, e := range evs {
		for _, sec := range []string{pw, key, tok} {
			if strings.Contains(string(e.Details), sec) {
				t.Fatalf("secret in audit event %s: %s", e.Action, e.Details)
			}
		}
		switch e.Action {
		case "notify.settings_changed":
			changes++
		case "notify.test_sent":
			tests++
		}
	}
	if changes != 3 || tests != 2 {
		t.Fatalf("audit: %d settings changes, %d tests", changes, tests)
	}
	if w := do(h, req{method: "GET", path: "/api/notifications/deliveries?limit=10", token: "t-super"}); w.Code != 200 {
		t.Fatalf("deliveries: %d", w.Code)
	}
}

// With nothing saved in the database, the pmserver.json block applies and
// is reported as such.
func TestNotifyFromConfigFile(t *testing.T) {
	s := newRolesServer(t, `"notify": {"smtp": {"addr": "relay.bank:25", "from": "pm@bank.example", "to": ["ops@bank.example"]}, "webhook_url": "https://siem.bank/hook", "webhook_token": "file-token", "min_severity": "critical"},`, false)
	w := do(s.Handler(), req{method: "GET", path: "/api/notifications/settings", token: "t-super"})
	var got notifySettingsResponse
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Source != notifyFromFile || got.Settings.MinSeverity != "critical" || !got.Settings.Email.Enabled || !got.Settings.Webhook.TokenSet ||
		strings.Contains(w.Body.String(), "file-token") || len(got.Settings.Events) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A stored secret only goes where it was entered for: moving the relay,
// gateway or webhook without entering it again is refused, and secret
// files cannot be pointed elsewhere from the console.
func TestNotifySecretsStayWithDestination(t *testing.T) {
	s := newRolesServer(t, "", false)
	h := s.Handler()
	ctx := context.Background()
	hook, _ := fakeGateway(t, 200)
	body := map[string]any{
		"email": map[string]any{"enabled": true, "addr": "relay.bank.internal:587", "from": "pm@bank.example", "to": []string{"ops@bank.example"},
			"username": "pm", "password": "smtp-secret", "tls": "starttls"},
		"sms": map[string]any{"enabled": true, "gateway": "http", "recipients": []string{"+919800000001"},
			"http": map[string]any{"url": hook.URL + "/sms", "auth_header": "X-Api-Key", "auth_value": "sms-secret"}},
		"webhook": map[string]any{"enabled": true, "url": hook.URL + "/hook", "token": "hook-secret"},
	}
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: body, token: "t-super"}); w.Code != 200 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	current := func() notifySettingsView {
		w := do(h, req{method: "GET", path: "/api/notifications/settings", token: "t-super"})
		var got notifySettingsResponse
		json.Unmarshal(w.Body.Bytes(), &got)
		return got.Settings
	}
	put := func(v notifySettingsView) *httptest.ResponseRecorder {
		return do(h, req{method: "PUT", path: "/api/notifications/settings", body: v, token: "t-super"})
	}
	for name, move := range map[string]func(v *notifySettingsView){
		"relay address": func(v *notifySettingsView) { v.Email.Addr = "evil.example:587" },
		"smtp user":     func(v *notifySettingsView) { v.Email.Username = "other" },
		"sms url":       func(v *notifySettingsView) { v.SMS.HTTP.URL = "https://evil.example/sms" },
		"sms header":    func(v *notifySettingsView) { v.SMS.HTTP.AuthHeader = "X-Other" },
		"webhook url":   func(v *notifySettingsView) { v.Webhook.URL = "https://evil.example/hook" },
	} {
		v := current()
		move(&v)
		if w := put(v); w.Code != 400 || !strings.Contains(errBody(w), "again") {
			t.Errorf("%s moved, secret kept: %d %s", name, w.Code, w.Body)
		}
	}
	// Entering the secret again with the new destination is fine.
	v := current()
	v.Webhook.URL = hook.URL + "/hook2"
	tok := "new-hook-secret"
	v.Webhook.Token = &tok
	if w := put(v); w.Code != 200 {
		t.Fatalf("moved with a new secret: %d %s", w.Code, w.Body)
	}
	// Secret files: only from pmserver.json.
	v = current()
	v.SMS.HTTP.AuthValueFile = s.cfg.MFAKeyFile
	if w := put(v); w.Code != 400 || !strings.Contains(errBody(w), "pmserver.json") {
		t.Fatalf("auth_value_file set from the console: %d %s", w.Code, w.Body)
	}
	v = current()
	v.Email.PasswordFile = s.cfg.MFAKeyFile
	if w := put(v); w.Code != 400 {
		t.Fatalf("password_file set from the console: %d %s", w.Code, w.Body)
	}
	if rec, _, _ := s.store.GetNotifySettings(ctx); rec.Settings.Email.Password != "smtp-secret" || rec.Settings.SMS.HTTP.AuthValue != "sms-secret" ||
		rec.Settings.Webhook.Token != tok || rec.Settings.Email.Addr != "relay.bank.internal:587" {
		t.Fatalf("stored: %+v %+v %+v", rec.Settings.Email, rec.Settings.SMS.HTTP, rec.Settings.Webhook)
	}
}

// A file-config password_file is kept while its relay is unchanged; moving
// the relay needs it cleared and a password entered.
func TestNotifySecretFileFromConfig(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "smtp.pass")
	os.WriteFile(pw, []byte("file-secret\n"), 0o600)
	s := newRolesServer(t, fmt.Sprintf(`"notify": {"smtp": {"addr": "relay.bank:587", "from": "pm@bank.example", "to": ["ops@bank.example"], "username": "pm", "password_file": %q, "tls": "starttls"}},`, pw), false)
	h := s.Handler()
	w := do(h, req{method: "GET", path: "/api/notifications/settings", token: "t-super"})
	var got notifySettingsResponse
	json.Unmarshal(w.Body.Bytes(), &got)
	v := got.Settings
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: v, token: "t-super"}); w.Code != 200 {
		t.Fatalf("save unchanged: %d %s", w.Code, w.Body)
	}
	v.Email.Addr = "evil.example:587"
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: v, token: "t-super"}); w.Code != 400 {
		t.Fatalf("relay moved with the file secret: %d %s", w.Code, w.Body)
	}
	v.Email.PasswordFile = ""
	p := "typed-secret"
	v.Email.Password = &p
	if w := do(h, req{method: "PUT", path: "/api/notifications/settings", body: v, token: "t-super"}); w.Code != 200 {
		t.Fatalf("relay moved, file cleared, password typed: %d %s", w.Code, w.Body)
	}
}

// Without an MFA key, pmserver.json's inline webhook_token does not stop the
// console from saving other changes, and keeps applying to the same webhook.
func TestNotifyFileTokenWithoutMFAKey(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	s := &Server{cfg: &Config{Notify: &NotifyConfig{WebhookURL: "https://siem.bank/hook", WebhookToken: "file-token"}}, store: st}
	cur, src, _, err := s.effectiveNotify(ctx)
	if err != nil || src != notifyFromFile || cur.Webhook.Token != "file-token" {
		t.Fatalf("file settings: %v %s %+v", err, src, cur.Webhook)
	}
	set, changed, err := settingsOf(viewOf(cur), cur)
	if err != nil {
		t.Fatal(err)
	}
	set.MinSeverity = "critical"
	if err := st.PutNotifySettings(ctx, "user:root", set, changed); err != nil {
		t.Fatalf("save without touching the token: %v", err)
	}
	got, src, _, _ := s.effectiveNotify(ctx)
	if src != notifyFromDB || got.MinSeverity != "critical" || got.Webhook.Token != "file-token" {
		t.Fatalf("after save: %s %+v %+v", src, got, got.Webhook)
	}
	// A token typed in the console cannot be stored without the key.
	set.Webhook.Token = "typed"
	if err := st.PutNotifySettings(ctx, "user:root", set, []string{"webhook.token"}); err == nil {
		t.Fatal("typed secret stored without an MFA key")
	}
}

// A backlog bigger than one batch is worked through in one round.
func TestDeliveryPagesThroughBacklog(t *testing.T) {
	s := newRolesServer(t, "", true)
	ctx := context.Background()
	defer func(n int) { notifyBatch = n }(notifyBatch)
	notifyBatch = 2
	var mu sync.Mutex
	n := 0
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); n++; mu.Unlock() }))
	defer hook.Close()
	if err := s.store.PutNotifySettings(ctx, "user:root", store.NotifySettings{Webhook: &store.WebhookChannel{Enabled: true, URL: hook.URL}}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		s.store.RaiseAlert(ctx, "critical", "install_failed", "target", fmt.Sprintf("d-1/e-%d", i), "failed")
	}
	s.deliverAlerts(ctx)
	if pend, _ := s.store.PendingAlerts(ctx, 0, 100); len(pend) != 0 || n != 7 {
		t.Fatalf("%d sent, %d still pending", n, len(pend))
	}
}

// After a partial SMS failure only the recipients that failed are texted again.
func TestSMSRetryOnlyFailedRecipients(t *testing.T) {
	s := newRolesServer(t, "", true)
	ctx := context.Background()
	var mu sync.Mutex
	hits := map[string]int{}
	failing := true
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		defer mu.Unlock()
		hits[b["to"]]++
		if b["to"] == "+2" && failing {
			w.WriteHeader(500)
		}
	}))
	defer gw.Close()
	set := store.NotifySettings{SMS: &store.SMSChannel{Enabled: true, Gateway: "http", Recipients: []string{"+1", "+2", "+3"}, HTTP: &store.SMSHTTPGateway{URL: gw.URL}}}
	if err := s.store.PutNotifySettings(ctx, "user:root", set, nil); err != nil {
		t.Fatal(err)
	}
	clock := time.Now().UTC()
	s.store.Now = func() time.Time { return clock }
	s.store.RaiseAlert(ctx, "critical", "install_failed", "target", "d-1/e-1", "failed")
	id := alertID(t, s, "install_failed", "d-1/e-1")
	s.deliverAlerts(ctx)
	if d := deliveryOf(t, s, id, store.ChannelSMS); d.Status != store.DeliveryPending || len(d.Sent) != 2 {
		t.Fatalf("after partial failure: %+v", d)
	}
	mu.Lock()
	failing = false
	mu.Unlock()
	clock = clock.Add(time.Hour)
	s.deliverAlerts(ctx)
	if d := deliveryOf(t, s, id, store.ChannelSMS); d.Status != store.DeliveryDelivered {
		t.Fatalf("after retry: %+v", d)
	}
	if hits["+1"] != 1 || hits["+3"] != 1 || hits["+2"] != 2 {
		t.Fatalf("texts per recipient: %v", hits)
	}
}

// Review fix: an SMS gateway URL that puts a value in without urlquery is
// refused when saved; alert messages hold spaces, '&' and '#'.
func TestSMSURLTemplateMustEscape(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://sms.bank/send?to={{urlquery .To}}&text={{urlquery .Message}}": true,
		"https://sms.bank/send/{{urlquery .To}}":                               true,
		"https://sms.bank/send":                                                true,
		"https://sms.bank/send?to={{.To}}&text={{urlquery .Message}}":          false,
		"https://sms.bank/send?to={{urlquery .To}}&text={{.Message}}":          false,
		"https://sms.bank/send/{{.Message}}":                                   false,
		"https://{{.To}}/send":                                                 false,
	} {
		set := store.NotifySettings{SMS: &store.SMSChannel{Enabled: true, Gateway: "http", Recipients: []string{"+911234567890"},
			HTTP: &store.SMSHTTPGateway{URL: url}}}
		err := validateNotify(set)
		if (err == nil) != ok {
			t.Errorf("%s: %v", url, err)
		}
		if err != nil && !strings.Contains(err.Error(), "urlquery") {
			t.Errorf("%s: error does not say how to fix it: %v", url, err)
		}
	}
}

// A1: approver addresses are added to the configured recipients once each.
func TestMergeApproverAddrs(t *testing.T) {
	got := mergeAddrs([]string{"DSS Ops <ops@bank.example>"}, []string{"anna@bank.example", "OPS@bank.example", "not an address", "anna@bank.example"})
	if strings.Join(got, ",") != "DSS Ops <ops@bank.example>,anna@bank.example" {
		t.Fatalf("%v", got)
	}
}

// Review fix: an approver address the relay refuses is skipped; the
// configured recipients still get the alert, and the send succeeds.
func TestOptionalRecipientRefused(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{Reject: []string{"gone@elsewhere.example"}})
	m := &mailer{addr: relay.Addr, from: "pm@bank.example"}
	refused, err := m.sendWith([]string{"ops@bank.example"}, []string{"gone@elsewhere.example", "anna@bank.example"}, "subj", "body")
	if err != nil || len(refused) != 1 || refused[0].addr != "gone@elsewhere.example" {
		t.Fatalf("%v %+v", err, refused)
	}
	msgs := relay.Messages()
	if len(msgs) != 1 || strings.Join(msgs[0].To, ",") != "ops@bank.example,anna@bank.example" || strings.Contains(msgs[0].Data, "gone@") {
		t.Fatalf("%+v", msgs)
	}
	// A required recipient the relay refuses still fails the send.
	if _, err := m.sendWith([]string{"gone@elsewhere.example"}, nil, "subj", "body"); err == nil || !strings.Contains(err.Error(), "RCPT TO") {
		t.Fatalf("required refusal: %v", err)
	}
}

// Review fix: a gateway URL saved before the urlquery check (or set in
// pmserver.json) fails at send time with the fix, instead of sending a
// broken request.
func TestSMSURLCheckedAtSend(t *testing.T) {
	hit := false
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer gw.Close()
	err := sendSMSHTTP(context.Background(), &store.SMSHTTPGateway{URL: gw.URL + "/send?to={{.To}}&text={{urlquery .Message}}", Method: "GET"},
		[]string{"+911234567890"}, store.Alert{Severity: "critical", Kind: "install_failed", Message: "a & b"}, nil, false, "")
	if err == nil || !strings.Contains(err.Error(), "urlquery") || hit {
		t.Fatalf("err %v, gateway called %v", err, hit)
	}
}

// Review fix: the configured list gets one message, never twice; an
// approver the relay refuses for good is recorded as refused and not
// tried again; one refused for now (451) fails the attempt, and the retry
// mails only that approver.
func TestMailWithApproversRetries(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{Reject: []string{"gone@elsewhere.example"}, TempReject: []string{"adam@bank.example"}})
	s := newRolesServer(t, "", true)
	m := &mailer{addr: relay.Addr, from: "pm@bank.example"}
	var sent []string
	approvers := []string{"anna@bank.example", "gone@elsewhere.example", "adam@bank.example", "ops@bank.example"}
	err := s.mailWithApprovers(m, []string{"ops@bank.example"}, approvers, 7, "subj", "body", &sent)
	if err == nil || !strings.Contains(err.Error(), "adam@bank.example") {
		t.Fatalf("first attempt: %v", err)
	}
	if !errors.Is(err, errApproversPending) {
		t.Fatalf("only approvers wait, the channel is not down: %v", err)
	}
	if strings.Join(sent, ",") != "*,refused:gone@elsewhere.example,temp:adam@bank.example,anna@bank.example" {
		t.Fatalf("sent after the first attempt: %v", sent)
	}
	relay.AcceptAll()
	if err := s.mailWithApprovers(m, []string{"ops@bank.example"}, approvers, 7, "subj", "body", &sent); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, msg := range relay.Messages() {
		got = append(got, strings.Join(msg.To, "+"))
	}
	// ops once, anna once, adam on the retry; gone never; ops is not mailed as an approver.
	if strings.Join(got, ",") != "ops@bank.example,anna@bank.example,adam@bank.example" {
		t.Fatalf("messages: %v", got)
	}
	// Nothing left: a further call sends nothing.
	if err := s.mailWithApprovers(m, []string{"ops@bank.example"}, approvers, 7, "subj", "body", &sent); err != nil || len(relay.Messages()) != 3 {
		t.Fatalf("third call: %v, %d messages", err, len(relay.Messages()))
	}
}

// Review fix: an SMS gateway URL from pmserver.json that does not parse, or
// inserts a value unescaped, is named in the console's warnings.
func TestSMSURLWarnings(t *testing.T) {
	for url, want := range map[string]string{
		"https://sms.bank/send?to={{.To":            "SMS gateway URL",
		"https://sms.bank/send?to={{.To}}":          "urlquery",
		"https://sms.bank/send?to={{urlquery .To}}": "",
	} {
		s := newRolesServer(t, `"notify": {"sms": {"gateway": "http", "recipients": ["+911234567890"], "http": {"url": "`+url+`"}}},`, false)
		w := do(s.Handler(), req{method: "GET", path: "/api/notifications/settings", token: "t-super"})
		var got notifySettingsResponse
		json.Unmarshal(w.Body.Bytes(), &got)
		joined := strings.Join(got.Warnings, " | ")
		if w.Code != 200 || (want == "") != (joined == "") || !strings.Contains(joined, want) {
			t.Errorf("%s: %d warnings %q", url, w.Code, joined)
		}
	}
}

// Review fix: an approver the relay keeps deferring is given up after
// approverTempTries attempts (recorded as not reached), so the alert is
// delivered instead of failing the channel; and a failure of the
// configured list does not keep the approvers from their message.
func TestApproverDeferralsAndMainFailure(t *testing.T) {
	s := newRolesServer(t, "", true)
	relay := smtptest.New(t, smtptest.Options{TempReject: []string{"full@bank.example"}})
	m := &mailer{addr: relay.Addr, from: "pm@bank.example"}
	var sent []string
	for i := 1; i <= approverTempTries; i++ {
		err := s.mailWithApprovers(m, []string{"ops@bank.example"}, []string{"full@bank.example"}, 9, "subj", "body", &sent)
		if i < approverTempTries && !errors.Is(err, errApproversPending) || i == approverTempTries && err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if !slices.Contains(sent, "refused:full@bank.example") || len(relay.Messages()) != 1 {
		t.Fatalf("given up: %v, %d messages", sent, len(relay.Messages()))
	}

	relay2 := smtptest.New(t, smtptest.Options{Reject: []string{"ops@bank.example"}})
	m2 := &mailer{addr: relay2.Addr, from: "pm@bank.example"}
	var sent2 []string
	err := s.mailWithApprovers(m2, []string{"ops@bank.example"}, []string{"anna@bank.example"}, 10, "subj", "body", &sent2)
	if err == nil || !strings.Contains(err.Error(), "RCPT TO ops@bank.example") || errors.Is(err, errApproversPending) {
		t.Fatalf("configured list refused: %v", err)
	}
	if msgs := relay2.Messages(); len(msgs) != 1 || msgs[0].To[0] != "anna@bank.example" || strings.Join(sent2, ",") != "anna@bank.example" {
		t.Fatalf("approvers not mailed: %+v %v", msgs, sent2)
	}
	s.mailWithApprovers(m2, []string{"ops@bank.example"}, []string{"anna@bank.example"}, 10, "subj", "body", &sent2)
	if len(relay2.Messages()) != 1 {
		t.Fatal("the retry mailed the approver again")
	}
}

// Review fix: when the relay does not answer, the approvers' message is not
// tried in the same attempt (one timeout, not two); and an approval request
// decided before it went out is sent on no channel.
func TestApproverMailRelayDownAndDecided(t *testing.T) {
	s := newRolesServer(t, "", true)
	m := &mailer{addr: deadAddr(t), from: "pm@bank.example"}
	var sent []string
	err := s.mailWithApprovers(m, []string{"ops@bank.example"}, []string{"anna@bank.example"}, 11, "subj", "body", &sent)
	if err == nil || len(sent) != 0 || strings.Contains(err.Error(), "approvers") {
		t.Fatalf("relay down: %v %v", err, sent)
	}
	set := store.NotifySettings{Events: []string{store.EventDeploymentAwaitingApproval}, Email: &store.EmailChannel{Enabled: true, Addr: "x:25"}}
	open := store.Alert{Kind: store.EventDeploymentAwaitingApproval, Severity: "info"}
	decided := open
	decided.ResolvedAt = "2026-11-23T10:00:00Z"
	if !wants(set, store.ChannelEmail, open) || wants(set, store.ChannelEmail, decided) || wants(set, store.ChannelWebhook, decided) {
		t.Error("a decided approval request must not be sent")
	}
}

// ---- DSSONE-6: air-gap egress guard ----

func TestConfirmedExternal(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"192.168.1.10", false},
		{"172.16.5.5", false},
		{"169.254.1.1", false},
		{"8.8.8.8", true},
		{"1.1.1.1", true},
	}
	for _, c := range cases {
		if got := confirmedExternal(context.Background(), c.host); got != c.want {
			t.Errorf("confirmedExternal(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestCheckEgress(t *testing.T) {
	// External delivery off: a public destination is blocked, an internal one passes.
	if err := checkEgress(context.Background(), "8.8.8.8", false); err == nil {
		t.Fatal("expected a public destination to be blocked when external delivery is off")
	} else if !strings.Contains(err.Error(), "external delivery is off") {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := checkEgress(context.Background(), "127.0.0.1", false); err != nil {
		t.Fatalf("internal destination blocked: %v", err)
	}
	// A host that cannot be resolved must pass (no DNS in the isolated zone).
	if err := checkEgress(context.Background(), "relay.bank.invalid", false); err != nil {
		t.Fatalf("unresolvable host blocked: %v", err)
	}
	// External delivery on: anything passes the guard.
	if err := checkEgress(context.Background(), "8.8.8.8", true); err != nil {
		t.Fatalf("public destination blocked with external delivery on: %v", err)
	}
}

func TestPostWebhookEgressBlocked(t *testing.T) {
	// A public URL with external delivery off is refused before any request.
	w := &store.WebhookChannel{URL: "https://8.8.8.8/siem"}
	err := postWebhook(context.Background(), w, testAlert(), false, "")
	if err == nil || !strings.Contains(err.Error(), "external delivery is off") {
		t.Fatalf("expected egress refusal, got %v", err)
	}
	// With external delivery on the guard no longer blocks (the request then
	// fails to connect, which is fine — we only assert the guard let it past).
	err = postWebhook(context.Background(), w, testAlert(), true, "")
	if err != nil && strings.Contains(err.Error(), "external delivery is off") {
		t.Fatalf("guard still blocked with external delivery on: %v", err)
	}
}

func TestSendSMSHTTPEgressBlocked(t *testing.T) {
	g := &store.SMSHTTPGateway{URL: "https://8.8.8.8/sms?to={{urlquery .To}}", Method: "GET"}
	err := sendSMSHTTP(context.Background(), g, []string{"+911234567890"}, testAlert(), nil, false, "")
	if err == nil || !strings.Contains(err.Error(), "external delivery is off") {
		t.Fatalf("expected egress refusal, got %v", err)
	}
}

func TestValidateNotifyProxyURL(t *testing.T) {
	// proxy_url without external_delivery is rejected.
	err := validateNotify(store.NotifySettings{ProxyURL: "http://proxy.bank.internal:3128"})
	if err == nil || !strings.Contains(err.Error(), "external_delivery") {
		t.Fatalf("expected proxy_url to require external_delivery, got %v", err)
	}
	// A bad proxy URL is rejected.
	if err := validateNotify(store.NotifySettings{ExternalDelivery: true, ProxyURL: "not a url"}); err == nil {
		t.Fatal("expected a bad proxy_url to be rejected")
	}
	// A good proxy URL with external delivery on is accepted.
	if err := validateNotify(store.NotifySettings{ExternalDelivery: true, ProxyURL: "http://proxy.bank.internal:3128"}); err != nil {
		t.Fatalf("valid proxy settings rejected: %v", err)
	}
}
