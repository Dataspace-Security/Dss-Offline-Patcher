package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Operational notifications (docs/runbooks/10-alert-notifications.md):
// alerts are delivered to systems INSIDE the isolated zone only (internal
// SMTP relay, internal SMS gateway, internal SIEM webhook). The settings
// live in one row (notify_settings) so the console can edit them; secrets
// (SMTP password, SMS gateway auth value, webhook token) are encrypted at
// rest with the MFA key (AES-256-GCM, SetMFAKey) and never returned by the
// API. Delivery is tracked per alert and channel (alert_deliveries): a
// failing channel never blocks another one.

const notifySettingsSchema = `CREATE TABLE IF NOT EXISTS notify_settings(
  id INTEGER PRIMARY KEY CHECK (id = 1), settings TEXT NOT NULL, secrets TEXT NOT NULL DEFAULT '{}',
  updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)`

const alertDeliveriesSchema = `CREATE TABLE IF NOT EXISTS alert_deliveries(
  alert_id INTEGER NOT NULL, channel TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '', last_attempt_at TEXT NOT NULL DEFAULT '', next_attempt_at TEXT NOT NULL DEFAULT '',
  delivered_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(alert_id, channel))`

const alertDeliveriesIndex = `CREATE INDEX IF NOT EXISTS alert_deliveries_recent ON alert_deliveries(last_attempt_at)`

// Notification channels.
const (
	ChannelEmail   = "email"
	ChannelSMS     = "sms"
	ChannelWebhook = "webhook"
)

// Delivery states of one alert on one channel.
const (
	DeliveryPending   = "pending"   // not sent yet, or failed and waiting for the next attempt
	DeliveryDelivered = "delivered" // accepted by the relay / gateway / webhook
	DeliverySkipped   = "skipped"   // below the channel's threshold, event switched off, or about the channel itself
	DeliveryFailed    = "failed"    // gave up after the maximum number of attempts
)

// Operational events: informational alerts that notify only when switched
// on in NotifySettings.Events (whatever a channel's minimum severity).
// Except for deployment_awaiting_approval (open until the deployment is
// approved, rejected or cancelled) they are recorded already closed
// (addEvent), so they never clutter the open Alerts list.
const (
	EventDeploymentAwaitingApproval = "deployment_awaiting_approval"
	EventDeploymentActivated        = "deployment_activated"
	EventDeploymentCompleted        = "deployment_completed"
	EventBundleReceived             = "bundle_received"
)

// OperationalEvents lists the switchable events in console order.
var OperationalEvents = []string{EventDeploymentAwaitingApproval, EventDeploymentActivated, EventDeploymentCompleted, EventBundleReceived}

// DefaultNotifyEvents: operational events that notify unless switched off.
var DefaultNotifyEvents = []string{EventDeploymentAwaitingApproval, EventDeploymentCompleted}

// IsOperationalEvent reports whether kind is a switchable operational event.
func IsOperationalEvent(kind string) bool {
	for _, k := range OperationalEvents {
		if k == kind {
			return true
		}
	}
	return false
}

// NotifySettings is the whole notification configuration. Fields tagged
// json:"-" are secrets: stored encrypted, never serialised.
type NotifySettings struct {
	// ConsoleURL: base URL of the console for links in e-mails ("" =
	// derived from server_name).
	ConsoleURL string `json:"console_url"`
	// MinSeverity: default threshold of the e-mail and webhook channels.
	MinSeverity string `json:"min_severity"`
	// Events: operational events that notify (nil = DefaultNotifyEvents).
	Events []string `json:"events"`
	// ExternalDelivery lifts the air-gap default: when false (the default)
	// an alert is refused if its destination resolves to a public address,
	// so alerts only ever reach systems inside the isolated zone. Set it
	// true to deliberately allow alerts to leave the zone (e.g. a cloud
	// SOC / paging service). This is a documented override of the air-gap
	// invariant and is recorded in the audit log when changed.
	ExternalDelivery bool `json:"external_delivery"`
	// ProxyURL (http:// or https://) routes the HTTP channels (webhook and
	// the HTTP SMS gateway) through an egress proxy; only used when
	// ExternalDelivery is true. Empty = a direct connection.
	ProxyURL string          `json:"proxy_url"`
	Email    *EmailChannel   `json:"email,omitempty"`
	SMS      *SMSChannel     `json:"sms,omitempty"`
	Webhook  *WebhookChannel `json:"webhook,omitempty"`
}

// EmailChannel is an internal SMTP relay. Also used by the e-mail-to-SMS
// gateway (its server settings, not its recipients).
type EmailChannel struct {
	Enabled bool     `json:"enabled"`
	Addr    string   `json:"addr"` // host:port of the internal relay
	From    string   `json:"from"`
	To      []string `json:"to"`
	// Username: SMTP AUTH (PLAIN or LOGIN), only ever over TLS.
	Username     string `json:"username"`
	Password     string `json:"-"`
	PasswordFile string `json:"password_file"` // alternative to a stored password
	// TLS: "starttls" (required), "implicit" (port 465), "none", or ""
	// (STARTTLS when the relay offers it).
	TLS        string `json:"tls"`
	RequireTLS bool   `json:"require_tls"`
	CAFile     string `json:"ca_file"` // PEM of the internal CA that issued the relay's certificate
	// MinSeverity: "" = NotifySettings.MinSeverity.
	MinSeverity string `json:"min_severity"`
	// NotifyApprovers: a deployment waiting for approval is also mailed to
	// the people who can approve it (enabled bank users and admins with an
	// e-mail address, not its creator), besides To.
	NotifyApprovers bool `json:"notify_approvers"`
}

// SMSChannel sends a 160-character text through an internal gateway.
type SMSChannel struct {
	Enabled bool `json:"enabled"`
	// Gateway: "http" (internal HTTP SMS gateway) or "email" (e-mail-to-SMS
	// through the SMTP relay of the e-mail channel).
	Gateway    string   `json:"gateway"`
	Recipients []string `json:"recipients"` // phone numbers (http) or gateway e-mail addresses (email)
	// MinSeverity: "" = critical.
	MinSeverity string `json:"min_severity"`
	// IncludeEvents: also text the operational events switched on.
	IncludeEvents bool            `json:"include_events"`
	HTTP          *SMSHTTPGateway `json:"http,omitempty"`
}

// SMSHTTPGateway is a generic HTTP SMS gateway. URL and BodyTemplate are
// Go text/templates with {{.To}} {{.Message}} {{.Severity}} {{.Kind}} and
// the functions json and urlquery.
type SMSHTTPGateway struct {
	URL        string            `json:"url"`
	Method     string            `json:"method"` // POST (default), PUT or GET
	Headers    map[string]string `json:"headers"`
	AuthHeader string            `json:"auth_header"` // e.g. Authorization
	AuthValue  string            `json:"-"`
	// AuthValueFile: alternative to a stored auth value.
	AuthValueFile string `json:"auth_value_file"`
	BodyTemplate  string `json:"body_template"`
	ContentType   string `json:"content_type"`
	CAFile        string `json:"ca_file"`
}

// WebhookChannel posts the alert as JSON to an internal SIEM / chat bridge.
type WebhookChannel struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	Token       string `json:"-"` // sent as Authorization: Bearer
	MinSeverity string `json:"min_severity"`
	CAFile      string `json:"ca_file"`
}

// NotifyRecord is the stored settings row.
type NotifyRecord struct {
	Settings  NotifySettings
	UpdatedBy string
	UpdatedAt string
	// Warnings: stored secrets that no longer decrypt (MFA key replaced);
	// they read as unset until entered again.
	Warnings []string
}

// Secret names (the AES-GCM associated data binds each to its field).
const (
	secretSMTPPassword = "email.password"
	secretSMSAuth      = "sms.http.auth_value"
	secretWebhookToken = "webhook.token"
)

func notifyAAD(name string) string { return "notify:" + name }

// GetNotifySettings returns the stored settings with secrets decrypted
// (ok false: none stored, the pmserver.json "notify" block applies).
func (s *Store) GetNotifySettings(ctx context.Context) (NotifyRecord, bool, error) {
	var rec NotifyRecord
	var set, sec string
	err := s.db.QueryRowContext(ctx, `SELECT settings, secrets, updated_by, updated_at FROM notify_settings WHERE id=1`).Scan(&set, &sec, &rec.UpdatedBy, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, fmt.Errorf("reading notification settings: %w", err)
	}
	if err := json.Unmarshal([]byte(set), &rec.Settings); err != nil {
		return rec, false, fmt.Errorf("decoding notification settings: %w", err)
	}
	secrets := map[string]string{}
	if err := json.Unmarshal([]byte(sec), &secrets); err != nil {
		return rec, false, fmt.Errorf("decoding notification secrets: %w", err)
	}
	open := func(name string) string {
		enc := secrets[name]
		if enc == "" {
			return ""
		}
		b, err := s.openSecret(notifyAAD(name), enc)
		if err != nil {
			rec.Warnings = append(rec.Warnings, fmt.Sprintf("stored secret %s cannot be decrypted (%v); enter it again", name, err))
			return ""
		}
		return string(b)
	}
	st := &rec.Settings
	if st.Email != nil {
		st.Email.Password = open(secretSMTPPassword)
	}
	if st.SMS != nil && st.SMS.HTTP != nil {
		st.SMS.HTTP.AuthValue = open(secretSMSAuth)
	}
	if st.Webhook != nil {
		st.Webhook.Token = open(secretWebhookToken)
	}
	return rec, true, nil
}

// PutNotifySettings stores the settings (secrets encrypted with the MFA
// key) and audits the change: the non-secret settings and which secrets
// changed, never their values.
func (s *Store) PutNotifySettings(ctx context.Context, actor string, set NotifySettings, secretsChanged []string) error {
	secrets := map[string]string{}
	seal := func(name, v string) error {
		if v == "" {
			return nil
		}
		enc, err := s.sealSecret(notifyAAD(name), []byte(v))
		if err != nil {
			if errors.Is(err, ErrMFAKey) && !slices.Contains(secretsChanged, name) {
				// Not entered here (e.g. pmserver.json's webhook_token):
				// it keeps applying from where it came from.
				return nil
			}
			if errors.Is(err, ErrMFAKey) {
				return Errf(ErrConflict, "secrets cannot be stored: the server has no MFA key (mfa_key_file) to encrypt them; use password_file / auth_value_file instead")
			}
			return err
		}
		secrets[name] = enc
		return nil
	}
	if set.Email != nil {
		if err := seal(secretSMTPPassword, set.Email.Password); err != nil {
			return err
		}
	}
	if set.SMS != nil && set.SMS.HTTP != nil {
		if err := seal(secretSMSAuth, set.SMS.HTTP.AuthValue); err != nil {
			return err
		}
	}
	if set.Webhook != nil {
		if err := seal(secretWebhookToken, set.Webhook.Token); err != nil {
			return err
		}
	}
	setJSON := mustJSON(set)
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if _, err := tx.Exec(`INSERT INTO notify_settings(id, settings, secrets, updated_by, updated_at) VALUES(1,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET settings=excluded.settings, secrets=excluded.secrets, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
			setJSON, mustJSON(secrets), actor, now); err != nil {
			return fmt.Errorf("saving notification settings: %w", err)
		}
		var plain map[string]any
		json.Unmarshal([]byte(setJSON), &plain)
		if secretsChanged == nil {
			secretsChanged = []string{}
		}
		return s.audit(tx, Ev{Actor: actor, Action: "notify.settings_changed", ObjectType: "notify", ObjectID: "settings",
			Details: map[string]any{"settings": plain, "secrets_changed": secretsChanged}})
	})
}

// AlertDelivery is the delivery state of one alert on one channel (with
// the alert's kind, severity and message for the delivery log).
type AlertDelivery struct {
	AlertID       int64  `json:"alert_id"`
	Channel       string `json:"channel"`
	Status        string `json:"status"`
	Attempts      int    `json:"attempts"`
	LastError     string `json:"last_error"`
	LastAttemptAt string `json:"last_attempt_at"`
	NextAttemptAt string `json:"next_attempt_at"`
	DeliveredAt   string `json:"delivered_at"`
	// Sent: recipients already reached on a channel that sends to each
	// recipient separately (SMS gateway); a retry skips them.
	Sent []string `json:"sent,omitempty"`

	Kind           string `json:"kind,omitempty"`
	Severity       string `json:"severity,omitempty"`
	Message        string `json:"message,omitempty"`
	AlertCreatedAt string `json:"alert_created_at,omitempty"`
}

// PendingAlerts: up to limit alerts not yet delivered (or given up) on
// every channel, with id > afterID, oldest first. The delivery round pages
// through all of them, so none is ever left behind however many piled up.
func (s *Store) PendingAlerts(ctx context.Context, afterID int64, limit int) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+alertCols+` FROM alerts WHERE delivered=0 AND id>? ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeliveryStates returns the recorded delivery states of the undelivered
// alerts: alert id → channel → state.
func (s *Store) DeliveryStates(ctx context.Context) (map[int64]map[string]AlertDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.alert_id, d.channel, d.status, d.attempts, d.last_error, d.last_attempt_at, d.next_attempt_at, d.delivered_at, d.sent
		FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.delivered=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string]AlertDelivery{}
	for rows.Next() {
		var d AlertDelivery
		var sent string
		if err := rows.Scan(&d.AlertID, &d.Channel, &d.Status, &d.Attempts, &d.LastError, &d.LastAttemptAt, &d.NextAttemptAt, &d.DeliveredAt, &sent); err != nil {
			return nil, err
		}
		if d.Sent, err = decodeSent(sent); err != nil {
			return nil, fmt.Errorf("alert %d %s: %w", d.AlertID, d.Channel, err)
		}
		if out[d.AlertID] == nil {
			out[d.AlertID] = map[string]AlertDelivery{}
		}
		out[d.AlertID][d.Channel] = d
	}
	return out, rows.Err()
}

// decodeSent reads the alert_deliveries.sent column (JSON list of recipients).
func decodeSent(v string) ([]string, error) {
	if v == "" || v == "[]" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return nil, fmt.Errorf("sent recipients: %w", err)
	}
	return out, nil
}

// RecordDelivery stores the delivery state of one alert on one channel.
func (s *Store) RecordDelivery(ctx context.Context, d AlertDelivery) error {
	sent := "[]"
	if len(d.Sent) > 0 {
		sent = mustJSON(d.Sent)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_deliveries(alert_id, channel, status, attempts, last_error, last_attempt_at, next_attempt_at, delivered_at, sent)
		VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(alert_id, channel) DO UPDATE SET status=excluded.status, attempts=excluded.attempts,
		last_error=excluded.last_error, last_attempt_at=excluded.last_attempt_at, next_attempt_at=excluded.next_attempt_at, delivered_at=excluded.delivered_at,
		sent=excluded.sent`,
		d.AlertID, d.Channel, d.Status, d.Attempts, d.LastError, d.LastAttemptAt, d.NextAttemptAt, d.DeliveredAt, sent)
	if err != nil {
		return fmt.Errorf("recording %s delivery of alert %d: %w", d.Channel, d.AlertID, err)
	}
	return nil
}

// ListDeliveries is the delivery log, most recent first (skipped
// deliveries, which were never attempted, are left out).
func (s *Store) ListDeliveries(ctx context.Context, limit int) ([]AlertDelivery, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.alert_id, d.channel, d.status, d.attempts, d.last_error, d.last_attempt_at, d.next_attempt_at, d.delivered_at, d.sent,
		a.kind, a.severity, a.message, a.created_at
		FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE d.status != 'skipped'
		ORDER BY d.last_attempt_at DESC, d.alert_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertDelivery{}
	for rows.Next() {
		var d AlertDelivery
		var sent string
		if err := rows.Scan(&d.AlertID, &d.Channel, &d.Status, &d.Attempts, &d.LastError, &d.LastAttemptAt, &d.NextAttemptAt, &d.DeliveredAt, &sent,
			&d.Kind, &d.Severity, &d.Message, &d.AlertCreatedAt); err != nil {
			return nil, err
		}
		if d.Sent, err = decodeSent(sent); err != nil {
			return nil, fmt.Errorf("alert %d %s: %w", d.AlertID, d.Channel, err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func notifyFailingKey(channel string) string { return "notify_failing:" + channel }

// ChannelFailed raises one notify_failed alert per channel while it keeps
// failing (not again for every alert given up, nor after an operator
// acknowledged it, until the channel has worked again).
func (s *Store) ChannelFailed(ctx context.Context, channel, lastErr string, attempts int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var v string
		err := tx.QueryRow(`SELECT v FROM meta WHERE k=?`, notifyFailingKey(channel)).Scan(&v)
		if err == nil && v == "1" {
			return nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO meta(k,v) VALUES(?,'1') ON CONFLICT(k) DO UPDATE SET v=excluded.v`, notifyFailingKey(channel)); err != nil {
			return err
		}
		msg := fmt.Sprintf("%s notifications are failing: gave up after %d attempts (last error: %s). Check Settings → Notifications.", channel, attempts, lastErr)
		return s.raiseAlert(tx, "critical", "notify_failed", "notify", channel, msg)
	})
}

// ChannelWorks clears the failing state of a channel and closes its
// notify_failed alert.
func (s *Store) ChannelWorks(ctx context.Context, channel string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM meta WHERE k=?`, notifyFailingKey(channel))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return s.resolveAlert(tx, "notify_failed", channel, channel+" notifications are delivered again")
	})
}

// addEvent records an operational event as an alert that is closed at once
// (resolved by system:notify): it is delivered to the notification
// channels that want it but never sits in the open Alerts list.
func (s *Store) addEvent(tx *sql.Tx, kind, objectType, objectID, message string, details map[string]any) error {
	det := "{}"
	if details != nil {
		det = mustJSON(details)
	}
	now := s.now()
	_, err := tx.Exec(`INSERT INTO alerts(created_at,severity,kind,message,object_type,object_id,details,acknowledged_by,acknowledged_at,resolved_at)
		VALUES(?,'info',?,?,?,?,?,'system:notify',?,?)`, now, kind, message, objectType, objectID, det, now, now)
	return err
}

// deploymentCompletedEvent is the deployment_completed event of d (counts filled).
func (s *Store) deploymentCompletedEvent(tx *sql.Tx, d Deployment, reason string) error {
	c := d.Counts
	total := 0
	for _, n := range c {
		total += n
	}
	verified, failed, restart := c["verified"], c["failed"]+c["lost_after_install"], c["pending_reboot"]
	what := "Deployment"
	if d.Operation == "rollback" {
		what = "Rollback"
	}
	msg := fmt.Sprintf("%s %q of %s completed: %d verified, %d failed, %d waiting for a restart (%d target(s); %s)",
		what, d.Name, d.PackageID, verified, failed, restart, total, reason)
	return s.addEvent(tx, EventDeploymentCompleted, "deployment", d.DeploymentID, msg,
		map[string]any{"verified": verified, "failed": failed, "pending_reboot": restart, "targets": total, "package_id": d.PackageID})
}

// DeploymentApproverEmails: the e-mail addresses of the people who may
// approve deployment id: enabled users whose role approves deployments,
// except its creator (who cannot approve their own deployment). None once
// the deployment no longer waits for approval.
func (s *Store) DeploymentApproverEmails(ctx context.Context, deploymentID string) ([]string, error) {
	var creator, state string
	if err := s.db.QueryRowContext(ctx, `SELECT created_by, state FROM deployments WHERE deployment_id=?`, deploymentID).Scan(&creator, &state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading deployment %s: %w", deploymentID, err)
	}
	if state != "pending_approval" {
		// Decided (approved, rejected, cancelled) meanwhile: a retried alert
		// must not ask anyone to approve it.
		return nil, nil
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var out []string
	for _, u := range users {
		if u.Disabled || !CanApproveDeployments(u.Role) || strings.EqualFold(u.Username, trimUser(creator)) {
			continue
		}
		addr := u.Email
		if addr == "" && strings.Contains(u.Username, "@") {
			addr = u.Username
		}
		if addr != "" && !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, addr) }) {
			out = append(out, addr)
		}
	}
	return out, nil
}

// trimUser drops the "user:" actor prefix for messages.
func trimUser(actor string) string { return strings.TrimPrefix(actor, "user:") }

// BackoffUntil is when attempt n+1 may run after n failed attempts:
// base·2^(n-1), at most max.
func BackoffUntil(now time.Time, attempts int, base, max time.Duration) time.Time {
	d := base
	for i := 1; i < attempts && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return now.Add(d)
}

// CanSealSecrets reports whether secrets can be stored (an MFA key is set).
func (s *Store) CanSealSecrets() bool {
	s.mfaKey.mu.RLock()
	defer s.mfaKey.mu.RUnlock()
	return s.mfaKey.aead != nil
}
