package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"offpatch/internal/agent"
	"offpatch/internal/manifest"
	"offpatch/internal/smtptest"
	"offpatch/internal/store"
)

// A1 sign-off scenario: settings saved in the console (e-mail through an
// internal relay with STARTTLS + AUTH, SMS through an internal HTTP
// gateway), a bundle arrives, a deployment is approved and one endpoint's
// install fails. The relay receives the operational events and the
// failure, the gateway texts only the critical failure, and the delivery
// log shows every delivery.
func TestAlertNotificationsEndToEnd(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{StartTLS: true, Mechs: "LOGIN", User: "svc-patcher", Pass: "relay-Pa55"})
	var mu sync.Mutex
	var texts []map[string]string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gw-key" {
			http.Error(w, "unauthorized", 401)
			return
		}
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		texts = append(texts, b)
		mu.Unlock()
	}))
	defer gw.Close()

	// The relay's CA file is in a temp dir: allow it for CA files set in the console.
	e := newEnvOpts(t, false, fmt.Sprintf(`"notify_file_dirs": [%q],`, filepath.Dir(relay.CAFile)))
	settings := map[string]any{
		"min_severity": "warning",
		"events":       []string{"deployment_awaiting_approval", "deployment_activated", "deployment_completed", "bundle_received"},
		"console_url":  "https://patcher.bank.example",
		"email": map[string]any{"enabled": true, "addr": relay.Addr, "from": "DSS Patcher <patcher@bank.example>", "to": []string{"it-ops@bank.example"},
			"username": "svc-patcher", "password": "relay-Pa55", "tls": "starttls", "require_tls": true, "ca_file": relay.CAFile},
		"sms": map[string]any{"enabled": true, "gateway": "http", "recipients": []string{"+919800000001"}, "min_severity": "warning",
			"http": map[string]any{"url": gw.URL + "/send", "auth_header": "Authorization", "auth_value": "Bearer gw-key"}},
	}
	if c := e.api("PUT", "/api/notifications/settings", tokSuper, settings, nil); c != 200 {
		t.Fatalf("save settings: %d", c)
	}
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	for _, ch := range []string{"email", "sms"} {
		if c := e.api("POST", "/api/notifications/test", tokSuper, map[string]string{"channel": ch}, &res); c != 200 || !res.OK {
			t.Fatalf("test %s: %d %+v", ch, c, res)
		}
	}

	pkg := msuPkg("KB5009001-x64", "KB5009001")
	e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, map[string]manifest.Package{pkg.PackageID: pkg}, map[string]string{pkg.PackageID: e.payload("n.msu", "n")}))
	e.approve(pkg.PackageID)
	bad := e.enroll("pc-n1", []string{"r"}, agent.SimConfig{FailKBs: []string{"KB5009001"}})
	// The deployment waits for approval while alerts go out (an approval
	// request decided before it was sent is not sent), then is approved.
	var d store.Deployment
	if c := e.api("POST", "/api/deployments", tokOperator, store.NewDeployment{PackageID: pkg.PackageID, Name: "november",
		Rings: []store.Ring{{Name: "r", Groups: []string{"r"}}}, MaxFailurePct: 100, MaxRetries: 0}, &d); c != 201 || d.State != "pending_approval" {
		t.Fatalf("deploy: %d %s", c, d.State)
	}
	run := func(until func() bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { e.srvHandler.RunAlerts(ctx, time.Hour); close(done) }()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && !until(); time.Sleep(50 * time.Millisecond) {
		}
		cancel()
		<-done
	}
	run(func() bool { return strings.Contains(relayText(t, relay), "deployment_awaiting_approval") })
	e.approveDep(d.DeploymentID, d.CreatedBy, d.ApprovalsRequired)
	for i := 0; i < 3; i++ {
		e.cycle(bad)
	}
	want := []string{"bundle_received", "deployment_awaiting_approval", "deployment_activated", "install_failed"}
	mailed := func() string { return relayText(t, relay) }
	textedFailure := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, tx := range texts {
			if strings.HasPrefix(tx["message"], "[DSS Patcher WARNING] install_failed: ") {
				return len(texts) >= 2
			}
		}
		return false
	}
	run(func() bool {
		all, ok := mailed(), true
		for _, k := range want {
			ok = ok && strings.Contains(all, k)
		}
		// Texts go out after the e-mails in the same delivery round: wait
		// for the install failure's text too, or this races the sender.
		return ok && textedFailure()
	})
	all := mailed()
	for _, k := range want {
		if !strings.Contains(all, k) {
			t.Errorf("no e-mail for %s (deployment %s)", k, e.deployment(d.DeploymentID).State)
		}
	}
	for _, m := range relay.Messages() {
		if m.AuthUser != "svc-patcher" || !m.TLS {
			t.Fatalf("mail not authenticated over TLS: %+v", m)
		}
	}
	if !strings.Contains(all, "https://patcher.bank.example/deployments/"+d.DeploymentID) {
		t.Error("no console link to the deployment")
	}
	mu.Lock()
	n := len(texts)
	var crit bool
	for _, tx := range texts {
		crit = crit || strings.HasPrefix(tx["message"], "[DSS Patcher WARNING] install_failed: ")
		if len([]rune(tx["message"])) > 160 || tx["to"] != "+919800000001" {
			t.Errorf("text: %+v", tx)
		}
		if strings.Contains(tx["message"], "bundle_received") {
			t.Errorf("informational event texted: %+v", tx)
		}
	}
	mu.Unlock()
	if n < 2 || !crit {
		t.Fatalf("texts (test + install failure expected): %d %v", n, crit)
	}

	var log []store.AlertDelivery
	if c := e.api("GET", "/api/notifications/deliveries?limit=100", tokSuper, nil, &log); c != 200 || len(log) == 0 {
		t.Fatalf("delivery log: %d %d", c, len(log))
	}
	for _, l := range log {
		if l.Status != store.DeliveryDelivered {
			t.Errorf("delivery %+v", l)
		}
	}
}

// relayText: the subjects and decoded bodies of every message the relay got.
func relayText(t *testing.T, relay *smtptest.Server) string {
	t.Helper()
	var all strings.Builder
	for _, m := range relay.Messages() {
		msg, err := mail.ReadMessage(strings.NewReader(m.Data))
		if err != nil {
			t.Fatalf("relay got an invalid message: %v", err)
		}
		body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
		all.WriteString(msg.Header.Get("Subject") + "\n" + string(body))
	}
	return all.String()
}

// Review fix: an approver the relay defers (greylisting) does not take the
// e-mail channel down for the round: the next alert is mailed in the same
// round, the other approvers get the request, and only the deferred one
// waits for the retry.
func TestDeferredApproverKeepsChannelUp(t *testing.T) {
	relay := smtptest.New(t, smtptest.Options{TempReject: []string{"alice@bank.test"}})
	e := newEnvOpts(t, false, "")
	settings := map[string]any{"email": map[string]any{"enabled": true, "addr": relay.Addr, "from": "patcher@bank.test",
		"to": []string{"it-ops@bank.test"}, "tls": "none", "notify_approvers": true}}
	if c := e.api("PUT", "/api/notifications/settings", tokSuper, settings, nil); c != 200 {
		t.Fatalf("save settings: %d", c)
	}
	pkg := msuPkg("KB5009101-x64", "KB5009101")
	e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, map[string]manifest.Package{pkg.PackageID: pkg}, map[string]string{pkg.PackageID: e.payload("g.msu", "g")}))
	e.approve(pkg.PackageID)
	var d store.Deployment
	if c := e.api("POST", "/api/deployments", tokOperator, store.NewDeployment{PackageID: pkg.PackageID, Name: "greylist",
		Rings: []store.Ring{{Name: "r", Groups: []string{"r"}}}, MaxFailurePct: 100}, &d); c != 201 {
		t.Fatalf("deploy: %d", c)
	}
	// Raised after the approval request: delivered in the same round only
	// if the deferred approver did not take the channel down.
	if err := e.st.RaiseAlert(context.Background(), "critical", "install_failed", "target", d.DeploymentID+"/e-x", "pc-x: failed"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.srvHandler.RunAlerts(ctx, time.Hour); close(done) }()
	// One round happens at once; the next would be deliverEvery (30 s) later.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && !strings.Contains(relayText(t, relay), "install_failed"); time.Sleep(50 * time.Millisecond) {
	}
	cancel()
	<-done
	if !strings.Contains(relayText(t, relay), "install_failed") {
		t.Fatal("the next alert waited for another round: a deferred approver took the channel down")
	}
	var to []string
	for _, m := range relay.Messages() {
		to = append(to, strings.Join(m.To, "+"))
	}
	if !slices.Contains(to, "it-ops@bank.test") || !slices.ContainsFunc(to, func(x string) bool { return strings.Contains(x, "bob@bank.test") }) ||
		slices.ContainsFunc(to, func(x string) bool {
			return strings.Contains(x, "alice@bank.test") || strings.Contains(x, "otto@bank.test")
		}) {
		t.Fatalf("recipients: %v", to)
	}
	var log []store.AlertDelivery
	e.api("GET", "/api/notifications/deliveries?limit=100", tokSuper, nil, &log)
	for _, l := range log {
		if l.Kind == "deployment_awaiting_approval" && (l.Status != store.DeliveryPending || !strings.Contains(l.LastError, "alice@bank.test")) {
			t.Errorf("approval request delivery: %+v", l)
		}
	}
}
