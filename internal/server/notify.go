package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"

	"offpatch/internal/store"
)

// Operational alert notifications (docs/runbooks/10-alert-notifications.md).
// By default alerts go to systems INSIDE the isolated zone only: an internal
// SMTP relay, an internal SMS gateway (HTTP or e-mail-to-SMS) and an internal
// SIEM / chat webhook. An egress guard (checkEgress) refuses any destination
// that resolves to a public address, redirects are never followed, and no
// proxy is used. Setting NotifySettings.ExternalDelivery deliberately lifts
// the guard so alerts may reach a service outside the zone (e.g. a cloud SOC
// or paging service), optionally through NotifySettings.ProxyURL; this is a
// documented override of the air-gap invariant and is audited when changed.
//
// Settings come from the database (edited in the console, Settings →
// Notifications) or, while none were saved there, from the pmserver.json
// "notify" block. Saving in the console stores them in the database, which
// then takes precedence over the file.

// NotifyConfig is the pmserver.json "notify" block.
type NotifyConfig struct {
	SMTP         *SMTPFileConfig `json:"smtp"`
	WebhookURL   string          `json:"webhook_url"` // internal SIEM / chat bridge
	MinSeverity  string          `json:"min_severity"`
	WebhookToken string          `json:"webhook_token"`
	WebhookCA    string          `json:"webhook_ca_file"`
	SMS          *SMSFileConfig  `json:"sms"`
	// Events: operational events that notify (absent = the defaults).
	Events     *[]string `json:"events"`
	ConsoleURL string    `json:"console_url"`
	// ExternalDelivery lifts the air-gap guard (see NotifySettings); ProxyURL
	// optionally routes the HTTP channels through an egress proxy.
	ExternalDelivery bool   `json:"external_delivery"`
	ProxyURL         string `json:"proxy_url"`
}

// SMTPFileConfig is the internal mail relay. The password is never written
// in pmserver.json: password_file names a file holding it.
type SMTPFileConfig struct {
	Addr         string   `json:"addr"` // internal relay host:port
	From         string   `json:"from"`
	To           []string `json:"to"`
	Username     string   `json:"username"`
	PasswordFile string   `json:"password_file"`
	TLS          string   `json:"tls"` // starttls | implicit | none | "" (STARTTLS when offered)
	RequireTLS   bool     `json:"require_tls"`
	CAFile       string   `json:"ca_file"`
	MinSeverity  string   `json:"min_severity"`
}

// SMSFileConfig is the SMS channel in pmserver.json (enabled when present).
type SMSFileConfig struct {
	Gateway       string                `json:"gateway"` // http | email
	Recipients    []string              `json:"recipients"`
	MinSeverity   string                `json:"min_severity"`
	IncludeEvents bool                  `json:"include_events"`
	HTTP          *store.SMSHTTPGateway `json:"http"`
}

var sevRank = map[string]int{"info": 1, "warning": 2, "critical": 3}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// Delivery retry policy: attempt n+1 waits notifyBackoff·2^(n-1) (at most
// notifyBackoffMax); after notifyMaxAttempts the channel gives up on the
// alert and raises notify_failed.
var (
	notifyMaxAttempts = 10
	notifyBackoff     = 30 * time.Second
	notifyBackoffMax  = time.Hour
	// notifyBatch: undelivered alerts considered per round.
	notifyBatch = 500
)

// settings converts the file block (paths relative to the config file).
func (n *NotifyConfig) settings(c *Config) store.NotifySettings {
	set := store.NotifySettings{MinSeverity: n.MinSeverity, ConsoleURL: n.ConsoleURL, ExternalDelivery: n.ExternalDelivery, ProxyURL: n.ProxyURL}
	if n.Events != nil {
		set.Events = append([]string{}, (*n.Events)...)
	}
	if m := n.SMTP; m != nil {
		set.Email = &store.EmailChannel{Enabled: true, Addr: m.Addr, From: m.From, To: m.To, Username: m.Username,
			PasswordFile: c.abs(m.PasswordFile), TLS: m.TLS, RequireTLS: m.RequireTLS, CAFile: c.abs(m.CAFile), MinSeverity: m.MinSeverity}
	}
	if m := n.SMS; m != nil {
		sms := &store.SMSChannel{Enabled: true, Gateway: m.Gateway, Recipients: m.Recipients, MinSeverity: m.MinSeverity, IncludeEvents: m.IncludeEvents}
		if m.HTTP != nil {
			h := *m.HTTP
			h.AuthValueFile, h.CAFile = c.abs(h.AuthValueFile), c.abs(h.CAFile)
			sms.HTTP = &h
		}
		set.SMS = sms
	}
	if n.WebhookURL != "" {
		set.Webhook = &store.WebhookChannel{Enabled: true, URL: n.WebhookURL, Token: n.WebhookToken, CAFile: c.abs(n.WebhookCA)}
	}
	return set
}

// Where the effective settings come from.
const (
	notifyFromDB   = "database"
	notifyFromFile = "config_file"
	notifyFromNone = "none"
)

func normalizeNotify(set *store.NotifySettings) {
	set.MinSeverity = orDefault(set.MinSeverity, "warning")
	if set.Events == nil {
		set.Events = append([]string{}, store.DefaultNotifyEvents...)
	}
}

// effectiveNotify: the database settings, else the pmserver.json block.
func (s *Server) effectiveNotify(ctx context.Context) (store.NotifySettings, string, store.NotifyRecord, error) {
	rec, ok, err := s.store.GetNotifySettings(ctx)
	if err != nil {
		return store.NotifySettings{}, "", rec, err
	}
	src := notifyFromDB
	switch {
	case ok:
		// pmserver.json's inline webhook_token still applies to the same
		// webhook when it could not be stored with the console settings
		// (a server without an MFA key).
		if w, f := rec.Settings.Webhook, s.cfg.Notify; w != nil && w.Token == "" && f != nil && f.WebhookToken != "" && f.WebhookURL == w.URL &&
			s.cfg.abs(f.WebhookCA) == w.CAFile {
			w.Token = f.WebhookToken
		}
	case s.cfg.Notify != nil:
		rec.Settings, src = s.cfg.Notify.settings(s.cfg), notifyFromFile
	default:
		src = notifyFromNone
	}
	normalizeNotify(&rec.Settings)
	return rec.Settings, src, rec, nil
}

// enabledChannels in delivery order.
func enabledChannels(set store.NotifySettings) []string {
	var out []string
	if e := set.Email; e != nil && e.Enabled && e.Addr != "" {
		out = append(out, store.ChannelEmail)
	}
	if m := set.SMS; m != nil && m.Enabled {
		out = append(out, store.ChannelSMS)
	}
	if w := set.Webhook; w != nil && w.Enabled && w.URL != "" {
		out = append(out, store.ChannelWebhook)
	}
	return out
}

// channelMin is the minimum severity a channel notifies.
func channelMin(set store.NotifySettings, ch string) string {
	switch ch {
	case store.ChannelSMS:
		if set.SMS != nil && set.SMS.MinSeverity != "" {
			return set.SMS.MinSeverity
		}
		return "critical"
	case store.ChannelEmail:
		if set.Email != nil && set.Email.MinSeverity != "" {
			return set.Email.MinSeverity
		}
	case store.ChannelWebhook:
		if set.Webhook != nil && set.Webhook.MinSeverity != "" {
			return set.Webhook.MinSeverity
		}
	}
	return orDefault(set.MinSeverity, "warning")
}

// wants: does channel ch notify alert a? Operational events notify when
// switched on (SMS only with include_events), whatever their severity;
// every other alert when at or above the channel's minimum severity. A
// notify_failed alert is never sent through the channel it is about.
func wants(set store.NotifySettings, ch string, a store.Alert) bool {
	if a.Kind == "notify_failed" && a.ObjectID == ch {
		return false
	}
	if a.Kind == store.EventDeploymentAwaitingApproval && a.ResolvedAt != "" {
		// Approved, rejected or cancelled before it went out (a relay
		// outage, a retry): nobody is told it still waits for approval.
		return false
	}
	if store.IsOperationalEvent(a.Kind) {
		on := false
		for _, k := range set.Events {
			on = on || k == a.Kind
		}
		if ch == store.ChannelSMS {
			return on && set.SMS != nil && set.SMS.IncludeEvents
		}
		return on
	}
	return sevRank[a.Severity] >= sevRank[channelMin(set, ch)]
}

// deliverAlerts runs one delivery round: every undelivered alert on every
// enabled channel, independently. A channel that fails is not tried again
// this round (an unreachable relay costs one timeout per round, not one per
// alert) and waits with exponential back-off; after notifyMaxAttempts it
// gives up on the alert and raises notify_failed. The alert's delivered flag
// is set once every enabled channel delivered, skipped or gave up on it.
func (s *Server) deliverAlerts(ctx context.Context) {
	set, _, _, err := s.effectiveNotify(ctx)
	if err != nil {
		s.log.Error("notification settings", slog.String("err", err.Error()))
		return
	}
	chans := enabledChannels(set)
	var states map[int64]map[string]store.AlertDelivery
	if len(chans) > 0 {
		if states, err = s.store.DeliveryStates(ctx); err != nil {
			s.log.Error("alert delivery states", slog.String("err", err.Error()))
			return
		}
	}
	r := deliveryRound{s: s, set: set, chans: chans, states: states, down: map[string]bool{}, worked: map[string]bool{}}
	// Page through every undelivered alert, oldest first: a backlog larger
	// than one batch is still worked through, and alerts waiting for their
	// back-off (or on a channel that failed this round) cost no I/O.
	for after := int64(0); ctx.Err() == nil; {
		as, err := s.store.PendingAlerts(ctx, after, notifyBatch)
		if err != nil {
			s.log.Error("alerts", slog.String("err", err.Error()))
			return
		}
		for _, a := range as {
			if ctx.Err() != nil {
				return
			}
			if len(chans) == 0 {
				// Nothing configured: alerts are only shown in the console
				// (and are not all sent later when a channel is configured).
				s.store.MarkDelivered(ctx, a.ID)
				continue
			}
			r.alert(ctx, a)
		}
		if len(as) < notifyBatch {
			break
		}
		after = as[len(as)-1].ID
	}
	for ch := range r.worked {
		if err := s.store.ChannelWorks(ctx, ch); err != nil {
			s.log.Error("notify_failed resolve", slog.String("err", err.Error()))
		}
	}
}

// deliveryRound is the state of one deliverAlerts run.
type deliveryRound struct {
	s      *Server
	set    store.NotifySettings
	chans  []string
	states map[int64]map[string]store.AlertDelivery
	down   map[string]bool // failed this round: not tried again until the next
	worked map[string]bool // delivered at least once this round
}

// alert delivers a on every enabled channel that has not finished with it.
func (r *deliveryRound) alert(ctx context.Context, a store.Alert) {
	s := r.s
	final := true
	for _, ch := range r.chans {
		d := r.states[a.ID][ch]
		switch d.Status {
		case store.DeliveryDelivered, store.DeliverySkipped, store.DeliveryFailed:
			continue
		}
		d.AlertID, d.Channel = a.ID, ch
		now := s.store.Now().UTC()
		if !wants(r.set, ch, a) {
			d.Status, d.LastError = store.DeliverySkipped, ""
			if err := s.store.RecordDelivery(ctx, d); err != nil {
				s.log.Error("alert delivery", slog.String("err", err.Error()))
				final = false
			}
			continue
		}
		if r.down[ch] || (d.NextAttemptAt != "" && now.Before(parseRFC3339(d.NextAttemptAt))) {
			final = false
			continue
		}
		sendErr := s.sendChannel(ctx, r.set, ch, a, "", &d.Sent)
		d.Attempts++
		d.LastAttemptAt = now.Format(time.RFC3339Nano)
		if sendErr == nil {
			d.Status, d.LastError, d.NextAttemptAt, d.DeliveredAt = store.DeliveryDelivered, "", "", d.LastAttemptAt
			r.worked[ch] = true
		} else {
			if !errors.Is(sendErr, errApproversPending) {
				r.down[ch] = true // only approvers deferred: the relay works for the others
			}
			d.LastError = truncateRunes(sendErr.Error(), 1000)
			if d.Attempts >= notifyMaxAttempts {
				d.Status, d.NextAttemptAt = store.DeliveryFailed, ""
				s.log.Error("alert notification gave up", slog.String("channel", ch), slog.Int64("alert_id", a.ID), slog.Int("attempts", d.Attempts), slog.String("err", d.LastError))
				if err := s.store.ChannelFailed(ctx, ch, d.LastError, d.Attempts); err != nil {
					s.log.Error("notify_failed alert", slog.String("err", err.Error()))
				}
			} else {
				d.Status = store.DeliveryPending
				d.NextAttemptAt = store.BackoffUntil(now, d.Attempts, notifyBackoff, notifyBackoffMax).Format(time.RFC3339Nano)
				final = false
				s.log.Warn("alert notification failed; will retry", slog.String("channel", ch), slog.Int64("alert_id", a.ID), slog.Int("attempt", d.Attempts),
					slog.String("next_attempt_at", d.NextAttemptAt), slog.String("err", d.LastError))
			}
		}
		if err := s.store.RecordDelivery(ctx, d); err != nil {
			s.log.Error("alert delivery", slog.String("err", err.Error()))
			final = false
		}
	}
	if final {
		if err := s.store.MarkDelivered(ctx, a.ID); err != nil {
			s.log.Error("alert delivered flag", slog.String("err", err.Error()))
		}
	}
}

// mergeAddrs: a, then the addresses of b not already in a (case-insensitive).
func mergeAddrs(a, b []string) []string {
	out := append([]string{}, a...)
	seen := map[string]bool{}
	for _, x := range a {
		if p, err := mail.ParseAddress(x); err == nil {
			seen[strings.ToLower(p.Address)] = true
		}
	}
	for _, x := range b {
		p, err := mail.ParseAddress(x)
		if err != nil || seen[strings.ToLower(p.Address)] {
			continue // a stored user e-mail that is not an address is skipped, not fatal
		}
		seen[strings.ToLower(p.Address)] = true
		out = append(out, p.Address)
	}
	return out
}

// Markers in AlertDelivery.Sent for an e-mail alert that also goes to the
// approvers: the configured recipients' message went out; an approver
// address the relay refused for good (5xx, or temporarily approverTempTries
// times); one temporary refusal of an approver (counted).
const (
	sentMainMarker = "*"
	sentRefused    = "refused:"
	sentTemp       = "temp:"
)

// approverTempTries: attempts an approver the relay keeps refusing
// temporarily (4xx: greylisting, mailbox full) gets before it is recorded as
// not reached. Far below notifyMaxAttempts, so one approver never makes the
// alert give up (and raise notify_failed) for everyone.
var approverTempTries = 3

// errApproversPending: only approvers wait for a retry (the relay deferred
// them); the channel itself works and is not taken down for the round.
var errApproversPending = errors.New("approvers temporarily refused, retried later")

// mailWithApprovers sends a pending-approval alert to the configured
// recipients (one message) and to the people who can approve it (a second
// message, sent even when the first fails). sent (persisted with the
// delivery) records what is done, so a retry neither mails the configured
// list again nor an approver already reached. An approver the relay refuses
// for good (5xx) is recorded as refused and shown in the delivery log; one
// refused temporarily (4xx) is retried, up to approverTempTries times.
func (s *Server) mailWithApprovers(m *mailer, to, approvers []string, alertID int64, subject, body string, sent *[]string) error {
	var done []string
	if sent != nil {
		done = *sent
	}
	mark := func(v string) {
		done = append(done, v)
		if sent != nil {
			*sent = done
		}
	}
	var mainErr error
	if !slices.Contains(done, sentMainMarker) {
		mainErr = m.send(to, subject, body)
		if mainErr == nil {
			mark(sentMainMarker)
		}
		var te *textproto.Error
		if mainErr != nil && !errors.As(mainErr, &te) {
			// The relay did not answer (connection, TLS): the approvers'
			// message would wait for the same timeout. Both go on the retry.
			return mainErr
		}
	}
	var todo []string
	for _, ap := range mergeAddrs(to, approvers)[len(to):] {
		if !slices.ContainsFunc(done, func(d string) bool { return strings.EqualFold(d, ap) || strings.EqualFold(d, sentRefused+ap) }) {
			todo = append(todo, ap)
		}
	}
	if len(todo) == 0 {
		return mainErr
	}
	refused, err := m.sendWith(nil, todo, subject, body)
	if err != nil && len(refused) < len(todo) {
		// Nobody of todo reached (connection, DATA): all retried.
		return errors.Join(mainErr, fmt.Errorf("mail to the approvers: %w", err))
	}
	var temporary []string
	for _, r := range refused {
		var te *textproto.Error
		permanent := errors.As(r.err, &te) && te.Code >= 500
		if !permanent {
			mark(sentTemp + r.addr)
			if tries := countFold(done, sentTemp+r.addr); tries < approverTempTries {
				temporary = append(temporary, fmt.Sprintf("%s (%v)", r.addr, r.err))
				continue
			}
		}
		mark(sentRefused + r.addr)
		s.log.Warn("approver address refused by the relay; not tried again for this alert",
			slog.String("address", r.addr), slog.String("err", r.err.Error()), slog.Bool("permanent", permanent), slog.Int64("alert_id", alertID))
	}
	for _, ap := range todo {
		if !slices.ContainsFunc(refused, func(r refusedRcpt) bool { return strings.EqualFold(r.addr, ap) }) {
			if p, perr := mail.ParseAddress(ap); perr == nil {
				mark(p.Address)
			}
		}
	}
	if mainErr != nil {
		return mainErr
	}
	if len(temporary) > 0 {
		return fmt.Errorf("%w: %s", errApproversPending, strings.Join(temporary, "; "))
	}
	return nil
}

func countFold(list []string, v string) int {
	n := 0
	for _, x := range list {
		if strings.EqualFold(x, v) {
			n++
		}
	}
	return n
}

func parseRFC3339(v string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t
}

// sendChannel sends alert a through channel ch now. to overrides the
// configured recipients (test sends). sent (may be nil) lists recipients
// already reached by an earlier attempt on a channel that sends to each
// recipient separately; they are skipped and new ones appended.
func (s *Server) sendChannel(ctx context.Context, set store.NotifySettings, ch string, a store.Alert, to string, sent *[]string) error {
	switch ch {
	case store.ChannelEmail:
		e := set.Email
		if e == nil || e.Addr == "" {
			return errors.New("e-mail is not configured (no SMTP relay)")
		}
		m, err := mailerFor(e, set.ExternalDelivery)
		if err != nil {
			return err
		}
		subject, body := alertMail(a, s.alertLink(set, a))
		if to != "" {
			return m.send([]string{to}, subject, body)
		}
		if !(e.NotifyApprovers && a.Kind == store.EventDeploymentAwaitingApproval && a.ObjectType == "deployment") {
			return m.send(e.To, subject, body)
		}
		approvers, err := s.store.DeploymentApproverEmails(ctx, a.ObjectID)
		if err != nil {
			return err
		}
		return s.mailWithApprovers(m, e.To, approvers, a.ID, subject, body, sent)
	case store.ChannelSMS:
		return s.sendSMS(ctx, set, a, to, sent)
	case store.ChannelWebhook:
		if set.Webhook == nil || set.Webhook.URL == "" {
			return errors.New("the webhook is not configured")
		}
		return postWebhook(ctx, set.Webhook, a, set.ExternalDelivery, set.ProxyURL)
	}
	return fmt.Errorf("unknown channel %q", ch)
}

// ---- links ----

// defaultConsoleURL: https://<server_name>:<port>, else the agent URL
// (the server's internal address).
func (s *Server) defaultConsoleURL() string {
	if s.cfg.ServerName == "" {
		return s.agentURL()
	}
	scheme := "https"
	if s.cfg.InsecureHTTP {
		scheme = "http"
	}
	_, port, err := net.SplitHostPort(s.cfg.Listen)
	if err != nil || port == "443" {
		return scheme + "://" + s.cfg.ServerName
	}
	return scheme + "://" + net.JoinHostPort(s.cfg.ServerName, port)
}

// alertLink is the console page of the alert's object (the Alerts page
// when it has none).
func (s *Server) alertLink(set store.NotifySettings, a store.Alert) string {
	base := strings.TrimRight(orDefault(set.ConsoleURL, s.defaultConsoleURL()), "/")
	if base == "" {
		return ""
	}
	p := "/alerts"
	esc := url.PathEscape
	switch a.ObjectType {
	case "deployment":
		p = "/deployments/" + esc(a.ObjectID)
	case "target":
		if dep, _, ok := strings.Cut(a.ObjectID, "/"); ok {
			p = "/deployments/" + esc(dep)
		}
	case "endpoint":
		p = "/endpoints/" + esc(a.ObjectID)
	case "package":
		p = "/patches/catalog/" + esc(a.ObjectID)
	case "bundle":
		p = "/patches/imports"
	case "exception":
		p = "/deployments/exceptions"
	case "notify":
		p = "/settings/notifications"
	}
	return base + p
}

// ---- e-mail ----

// smtpTimeout bounds one whole mail transaction (connect to QUIT).
var smtpTimeout = 30 * time.Second

// mailer sends through one SMTP relay.
type mailer struct {
	addr, from         string
	username, password string
	tlsMode            string // starttls | implicit | none | "" (STARTTLS when offered)
	requireTLS         bool
	roots              *x509.CertPool // nil = system roots
	external           bool           // allow a relay outside the isolated zone
}

func mailerFor(e *store.EmailChannel, external bool) (*mailer, error) {
	pw, err := secretOf(e.Password, e.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("SMTP password: %w", err)
	}
	roots, err := loadCAPool(e.CAFile)
	if err != nil {
		return nil, err
	}
	return &mailer{addr: e.Addr, from: e.From, username: e.Username, password: pw, tlsMode: e.TLS, requireTLS: e.RequireTLS, roots: roots, external: external}, nil
}

// alertMail is the subject and plain-text body of an alert e-mail.
func alertMail(a store.Alert, link string) (subject, body string) {
	sev := strings.ToUpper(orDefault(a.Severity, "info"))
	subject = fmt.Sprintf("[DSS Patcher %s] %s: %s", sev, a.Kind, truncateRunes(oneLine(a.Message), 120))
	var b strings.Builder
	b.WriteString(a.Message + "\n\n")
	fmt.Fprintf(&b, "Severity: %s\n", sev)
	fmt.Fprintf(&b, "Alert:    %s", a.Kind)
	if a.ID > 0 {
		fmt.Fprintf(&b, " (#%d)", a.ID)
	}
	b.WriteString("\n")
	if a.ObjectType != "" || a.ObjectID != "" {
		fmt.Fprintf(&b, "Object:   %s %s\n", a.ObjectType, a.ObjectID)
	}
	if a.CreatedAt != "" {
		fmt.Fprintf(&b, "Raised:   %s\n", a.CreatedAt)
	}
	if link != "" {
		fmt.Fprintf(&b, "\nOpen in the console: %s\n", link)
	}
	b.WriteString("\n-- \nDSS Patcher management server (isolated zone). Automated message; recipients are set in the console under Settings > Notifications.\n")
	return subject, b.String()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(s)), " ")
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	if n <= 3 {
		return string(r[:n])
	}
	return string(r[:n-3]) + "..."
}

// buildMessage is a complete RFC 5322 message: Date, Message-ID and
// MIME-Version headers (strict relays and DLP gateways reject mail
// without them), an RFC 2047 encoded subject and a quoted-printable UTF-8
// body.
func buildMessage(from string, to []string, subject, body string, now time.Time) []byte {
	var b bytes.Buffer
	hdr := func(k, v string) { b.WriteString(k + ": " + oneLine(v) + "\r\n") }
	hdr("Date", now.Format(time.RFC1123Z))
	hdr("From", from)
	hdr("To", strings.Join(to, ", "))
	hdr("Subject", mime.QEncoding.Encode("utf-8", oneLine(subject)))
	hdr("Message-ID", messageID(from, now))
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", `text/plain; charset="utf-8"`)
	hdr("Content-Transfer-Encoding", "quoted-printable")
	hdr("Auto-Submitted", "auto-generated")
	hdr("X-Mailer", "DSS Patcher")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	qp.Write([]byte(body))
	qp.Close()
	return b.Bytes()
}

func messageID(from string, now time.Time) string {
	r := make([]byte, 8)
	rand.Read(r)
	domain := "dss-patcher.invalid"
	if a, err := mail.ParseAddress(from); err == nil {
		if _, d, ok := strings.Cut(a.Address, "@"); ok && d != "" {
			domain = d
		}
	}
	return fmt.Sprintf("<%d.%s@%s>", now.UnixNano(), hex.EncodeToString(r), domain)
}

func (m *mailer) send(to []string, subject, body string) error {
	_, err := m.sendWith(to, nil, subject, body)
	return err
}

// refusedRcpt is an optional recipient the relay refused at RCPT TO.
type refusedRcpt struct {
	addr string
	err  error
}

// sendWith sends one message to the required recipients to (any refusal
// fails the send) and the optional ones extra (a refused one is skipped and
// returned; the message still goes to the others).
func (m *mailer) sendWith(to, extra []string, subject, body string) ([]refusedRcpt, error) {
	if len(to)+len(extra) == 0 {
		return nil, errors.New("no recipients")
	}
	from, err := mail.ParseAddress(m.from)
	if err != nil {
		return nil, fmt.Errorf("from address %q: %w", m.from, err)
	}
	type rcpt struct {
		header, addr string
		optional     bool
	}
	rcpts := make([]rcpt, 0, len(to)+len(extra))
	for i, t := range append(append([]string{}, to...), extra...) {
		a, err := mail.ParseAddress(t)
		if err != nil {
			if i >= len(to) {
				continue // an optional address that does not parse is left out
			}
			return nil, fmt.Errorf("recipient %q: %w", t, err)
		}
		rcpts = append(rcpts, rcpt{header: t, addr: a.Address, optional: i >= len(to)})
	}
	if len(rcpts) == 0 {
		return nil, errors.New("no valid recipients")
	}
	host, _, err := net.SplitHostPort(m.addr)
	if err != nil {
		return nil, fmt.Errorf("relay address %q (want host:port): %w", m.addr, err)
	}
	if err := checkEgress(context.Background(), host, m.external); err != nil {
		return nil, err
	}
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: m.roots}
	dialer := &net.Dialer{Timeout: smtpTimeout}
	deadline := time.Now().Add(smtpTimeout)
	var conn net.Conn
	if m.tlsMode == "implicit" {
		dialer.Deadline = deadline
		conn, err = tls.DialWithDialer(dialer, "tcp", m.addr, tc)
	} else {
		conn, err = dialer.Dial("tcp", m.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", m.addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, fmt.Errorf("SMTP greeting from %s: %w", m.addr, err)
	}
	defer c.Close()
	secure := m.tlsMode == "implicit"
	if !secure && m.tlsMode != "none" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tc); err != nil {
				return nil, fmt.Errorf("STARTTLS: %w", err)
			}
			secure = true
		} else if m.tlsMode == "starttls" || m.requireTLS {
			return nil, fmt.Errorf("the relay %s does not offer STARTTLS, and TLS is required", m.addr)
		}
	}
	if m.requireTLS && !secure {
		return nil, errors.New("TLS is required but tls is \"none\"")
	}
	if m.username != "" {
		if !secure {
			return nil, errors.New("refusing to send the SMTP password without TLS (set tls to starttls or implicit)")
		}
		ok, mechs := c.Extension("AUTH")
		if !ok {
			return nil, fmt.Errorf("the relay %s does not offer SMTP AUTH, but a username is set", m.addr)
		}
		auth, err := pickAuth(mechs, m.username, m.password, host)
		if err != nil {
			return nil, err
		}
		if err := c.Auth(auth); err != nil {
			return nil, fmt.Errorf("SMTP AUTH as %s: %w", m.username, err)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return nil, fmt.Errorf("MAIL FROM %s: %w", from.Address, err)
	}
	var accepted []string
	var refused []refusedRcpt
	for _, r := range rcpts {
		if err := c.Rcpt(r.addr); err != nil {
			if !r.optional {
				return refused, fmt.Errorf("RCPT TO %s: %w", r.addr, err)
			}
			refused = append(refused, refusedRcpt{r.addr, err})
			continue
		}
		accepted = append(accepted, r.header)
	}
	if len(accepted) == 0 {
		return refused, errors.New("the relay refused every recipient")
	}
	wc, err := c.Data()
	if err != nil {
		return refused, fmt.Errorf("DATA: %w", err)
	}
	if _, err := wc.Write(buildMessage(m.from, accepted, subject, body, time.Now())); err != nil {
		return refused, fmt.Errorf("DATA: %w", err)
	}
	if err := wc.Close(); err != nil {
		return refused, fmt.Errorf("message refused: %w", err)
	}
	return refused, c.Quit()
}

// pickAuth chooses PLAIN when offered, else LOGIN (Exchange).
func pickAuth(mechs, user, pass, host string) (smtp.Auth, error) {
	has := map[string]bool{}
	for _, m := range strings.Fields(strings.ToUpper(mechs)) {
		has[m] = true
	}
	switch {
	case has["PLAIN"]:
		return smtp.PlainAuth("", user, pass, host), nil
	case has["LOGIN"]:
		return &loginAuth{user: user, pass: pass, host: host}, nil
	}
	return nil, fmt.Errorf("the relay offers no supported AUTH mechanism (offered: %s; supported: PLAIN, LOGIN)", mechs)
}

// loginAuth is the SMTP AUTH LOGIN mechanism (draft-murchison-sasl-login),
// which Microsoft Exchange offers instead of PLAIN. TLS only.
type loginAuth struct {
	user, pass, host string
	step             int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("refusing LOGIN authentication over an unencrypted connection")
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	p := strings.ToLower(string(fromServer))
	switch {
	case strings.Contains(p, "password"):
		return []byte(a.pass), nil
	case strings.Contains(p, "user"):
		return []byte(a.user), nil
	case a.step == 1:
		return []byte(a.user), nil
	case a.step == 2:
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("unexpected LOGIN challenge %q", fromServer)
}

// ---- SMS ----

// smsText is the compact 160-character text of an alert.
func smsText(a store.Alert) string {
	return truncateRunes(fmt.Sprintf("[DSS Patcher %s] %s: %s", strings.ToUpper(orDefault(a.Severity, "info")), a.Kind, oneLine(a.Message)), 160)
}

// smsData is what the gateway's URL and body templates see.
type smsData struct{ To, Message, Severity, Kind string }

var smsFuncs = template.FuncMap{
	"json": func(v string) string { b, _ := json.Marshal(v); return string(b) },
}

// DefaultSMSBody is the body template when none is set.
const DefaultSMSBody = `{"to":{{json .To}},"message":{{json .Message}}}`

func (s *Server) sendSMS(ctx context.Context, set store.NotifySettings, a store.Alert, to string, sent *[]string) error {
	m := set.SMS
	if m == nil {
		return errors.New("SMS is not configured")
	}
	rcpts := m.Recipients
	if to != "" {
		rcpts = []string{to}
	}
	if len(rcpts) == 0 {
		return errors.New("no SMS recipients")
	}
	switch m.Gateway {
	case "email":
		e := set.Email
		if e == nil || e.Addr == "" {
			return errors.New("e-mail-to-SMS needs the SMTP relay of the e-mail channel")
		}
		ml, err := mailerFor(e, set.ExternalDelivery)
		if err != nil {
			return err
		}
		return ml.send(rcpts, "DSS Patcher "+strings.ToUpper(orDefault(a.Severity, "info")), smsText(a))
	case "http", "":
		if m.HTTP == nil || m.HTTP.URL == "" {
			return errors.New("the SMS HTTP gateway is not configured")
		}
		return sendSMSHTTP(ctx, m.HTTP, rcpts, a, sent, set.ExternalDelivery, set.ProxyURL)
	}
	return fmt.Errorf("unknown SMS gateway %q", m.Gateway)
}

// sendSMSHTTP sends one request per recipient; every recipient is tried.
// Recipients in *sent (an earlier, partly failed attempt) are skipped and
// those reached now are appended, so a retry only texts the ones that
// failed.
func sendSMSHTTP(ctx context.Context, g *store.SMSHTTPGateway, rcpts []string, a store.Alert, sent *[]string, external bool, proxyURL string) error {
	urlT, err := template.New("url").Funcs(smsFuncs).Parse(g.URL)
	if err != nil {
		return fmt.Errorf("SMS gateway URL template: %w", err)
	}
	// Also checked on save; settings saved by an older build, or from
	// pmserver.json, are checked here so a broken URL fails visibly
	// instead of sending truncated or injected parameters.
	if err := checkSMSURLTemplate(urlT); err != nil {
		return fmt.Errorf("SMS gateway URL: %w", err)
	}
	bodyT, err := template.New("body").Funcs(smsFuncs).Parse(orDefault(g.BodyTemplate, DefaultSMSBody))
	if err != nil {
		return fmt.Errorf("SMS body template: %w", err)
	}
	auth, err := secretOf(g.AuthValue, g.AuthValueFile)
	if err != nil {
		return fmt.Errorf("SMS gateway auth value: %w", err)
	}
	client, err := notifyHTTPClient(g.CAFile, external, proxyURL)
	if err != nil {
		return err
	}
	// The gateway host is constant across recipients (checkSMSURLTemplate
	// enforces it), so check egress once rather than per recipient.
	var sample bytes.Buffer
	if err := urlT.Execute(&sample, smsData{To: "+10000000000", Message: "x", Severity: a.Severity, Kind: a.Kind}); err != nil {
		return fmt.Errorf("SMS gateway URL template: %w", err)
	}
	if err := checkEgress(ctx, hostOf(sample.String()), external); err != nil {
		return err
	}
	method := strings.ToUpper(orDefault(g.Method, "POST"))
	var errs []error
	for _, to := range rcpts {
		if sent != nil && slices.Contains(*sent, to) {
			continue
		}
		d := smsData{To: to, Message: smsText(a), Severity: a.Severity, Kind: a.Kind}
		var u, body bytes.Buffer
		if err := urlT.Execute(&u, d); err != nil {
			return fmt.Errorf("SMS gateway URL template: %w", err)
		}
		var rd io.Reader
		if method != "GET" {
			if err := bodyT.Execute(&body, d); err != nil {
				return fmt.Errorf("SMS body template: %w", err)
			}
			rd = &body
		}
		if err := checkHTTPURL(u.String()); err != nil {
			return fmt.Errorf("SMS gateway URL: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
		if err != nil {
			return fmt.Errorf("SMS gateway request: %w", err)
		}
		if rd != nil {
			req.Header.Set("Content-Type", orDefault(g.ContentType, "application/json"))
		}
		for k, v := range g.Headers {
			req.Header.Set(k, v)
		}
		if g.AuthHeader != "" && auth != "" {
			req.Header.Set(g.AuthHeader, auth)
		}
		if err := doHTTP(client, req, "SMS gateway"); err != nil {
			errs = append(errs, fmt.Errorf("to %s: %w", to, err))
		} else if sent != nil {
			*sent = append(*sent, to)
		}
	}
	return errors.Join(errs...)
}

// ---- webhook ----

func postWebhook(ctx context.Context, w *store.WebhookChannel, a store.Alert, external bool, proxyURL string) error {
	if err := checkEgress(ctx, hostOf(w.URL), external); err != nil {
		return err
	}
	b, _ := json.Marshal(a)
	req, err := http.NewRequestWithContext(ctx, "POST", w.URL, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if w.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Token)
	}
	client, err := notifyHTTPClient(w.CAFile, external, proxyURL)
	if err != nil {
		return err
	}
	return doHTTP(client, req, "webhook")
}

// internalHTTPClient: no proxy (nothing leaves the zone through one), no
// redirects, optional internal CA.
func internalHTTPClient(caFile string) (*http.Client, error) {
	return notifyHTTPClient(caFile, false, "")
}

// notifyHTTPClient builds the client for an HTTP channel. Redirects are never
// followed (a redirect could send an alert, and its Bearer token, somewhere
// else). A proxy is used only when external delivery is on and proxyURL is
// set; the air-gap default never opens a path out of the zone through one.
func notifyHTTPClient(caFile string, external bool, proxyURL string) (*http.Client, error) {
	roots, err := loadCAPool(caFile)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	if external && proxyURL != "" {
		pu, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("proxy_url %q: %w", proxyURL, err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// ---- air-gap egress guard ----

// isPrivateIP reports whether ip is on the local network rather than the
// public internet: loopback, link-local, private (RFC 1918 / ULA), or the
// unspecified address.
func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified()
}

// confirmedExternal reports whether host reaches the public internet. It is
// confirmed external when host is (or resolves to) AT LEAST ONE public
// address: the guard fails safe, so a name that resolves to a mix of public
// and private addresses is treated as external (the dialer may connect to the
// public one, and an attacker who can add a private record must not be able to
// smuggle an alert past the guard that way). A purely private literal/result,
// or a lookup that fails (no DNS in the isolated zone), is NOT confirmed
// external — the guard must never block an internal alert because a resolver
// was briefly unavailable.
func confirmedExternal(ctx context.Context, host string) bool {
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !isPrivateIP(ip)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !isPrivateIP(a.IP) {
			return true
		}
	}
	return false
}

// checkEgress blocks a confirmed-external destination unless external
// delivery is switched on. Internal destinations, and hosts that cannot be
// resolved, always pass.
func checkEgress(ctx context.Context, host string, external bool) error {
	if external {
		return nil
	}
	if confirmedExternal(ctx, host) {
		return fmt.Errorf("refusing to send an alert to %q: it resolves to a public address and external delivery is off; enable it under Settings → Notifications to let alerts leave the isolated zone", host)
	}
	return nil
}

// hostOf returns the host (no port) of an http(s) URL, "" if it cannot be parsed.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// doHTTP sends req; errors name the host and path only (a query string
// may carry a gateway key) and quote the start of a refusal body.
func doHTTP(c *http.Client, req *http.Request, what string) error {
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("%s %s %s: %w", what, req.Method, redactURL(req.URL), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		msg := fmt.Sprintf("%s %s %s answered %s", what, req.Method, redactURL(req.URL), resp.Status)
		if t := strings.TrimSpace(oneLine(string(snippet))); t != "" {
			msg += ": " + t
		}
		return errors.New(msg)
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}

func redactURL(u *url.URL) string {
	return u.Scheme + "://" + u.Host + u.Path
}

// ---- shared helpers ----

// secretOf: the stored secret, else the contents of file.
func secretOf(inline, file string) (string, error) {
	if inline != "" || file == "" {
		return inline, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// loadCAPool: the system roots plus the internal CA in caFile (nil = the
// system roots only).
func loadCAPool(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("CA file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("CA file %s: no PEM certificate", caFile)
	}
	return pool, nil
}

func checkHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q: want an http:// or https:// URL with a host", redactURL(u))
	}
	return nil
}

// ---- validation ----

// checkSMSURLTemplate renders the gateway URL template with plain values and
// with values full of URL metacharacters (alert messages hold spaces, '&',
// '#', '?', '/'). Both must give the same scheme, host, path shape and
// query parameter names: a value inserted without urlquery would otherwise
// break the request or inject parameters at send time.
func checkSMSURLTemplate(t *template.Template) error {
	render := func(d smsData) (*url.URL, error) {
		var b bytes.Buffer
		if err := t.Execute(&b, d); err != nil {
			return nil, err
		}
		if err := checkHTTPURL(b.String()); err != nil {
			return nil, err
		}
		return url.Parse(b.String())
	}
	plain, err := render(smsData{To: "+10000000000", Message: "test", Severity: "critical", Kind: "test"})
	if err != nil {
		return err
	}
	odd, err := render(smsData{To: "+1 000&x=1#y", Message: "a b&c=d#e?f/g", Severity: "critical", Kind: "a&b"})
	if err == nil && (odd.Scheme != plain.Scheme || odd.Host != plain.Host || odd.Fragment != "" || odd.RawFragment != "" ||
		strings.Count(odd.EscapedPath(), "/") != strings.Count(plain.EscapedPath(), "/") || !sameKeys(odd.Query(), plain.Query())) {
		err = errors.New("a value is inserted without escaping")
	}
	if err != nil {
		return fmt.Errorf("%v: write {{urlquery .To}} and {{urlquery .Message}} (and urlquery for .Severity and .Kind) in the URL", err)
	}
	return nil
}

func sameKeys(a, b url.Values) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)

func hasCRLF(v string) bool { return strings.ContainsAny(v, "\r\n") }

// validateNotify checks settings before they are saved (and logs problems
// of the pmserver.json block at startup).
func validateNotify(set store.NotifySettings) error {
	bad := func(format string, a ...any) error { return store.Errf(store.ErrInvalid, format, a...) }
	sev := func(field, v string) error {
		if v != "" && sevRank[v] == 0 {
			return bad("%s: %q is not a severity (info, warning or critical)", field, v)
		}
		return nil
	}
	if err := sev("min_severity", set.MinSeverity); err != nil {
		return err
	}
	if set.ConsoleURL != "" {
		if err := checkHTTPURL(set.ConsoleURL); err != nil {
			return bad("console_url: %v", err)
		}
	}
	if set.ProxyURL != "" {
		if err := checkHTTPURL(set.ProxyURL); err != nil {
			return bad("proxy_url: %v", err)
		}
		if !set.ExternalDelivery {
			return bad("proxy_url is only used for external delivery; enable external_delivery or clear proxy_url")
		}
	}
	seen := map[string]bool{}
	for _, k := range set.Events {
		if !store.IsOperationalEvent(k) {
			return bad("events: unknown event %q (known: %s)", k, strings.Join(store.OperationalEvents, ", "))
		}
		if seen[k] {
			return bad("events: %q listed twice", k)
		}
		seen[k] = true
	}
	if e := set.Email; e != nil {
		if err := sev("email.min_severity", e.MinSeverity); err != nil {
			return err
		}
		smsByMail := set.SMS != nil && set.SMS.Enabled && set.SMS.Gateway == "email"
		if e.Enabled || smsByMail || e.Addr != "" {
			if _, port, err := net.SplitHostPort(e.Addr); err != nil || port == "" {
				return bad("email.addr: want host:port of the internal relay (e.g. smtp.bank.internal:587), got %q", e.Addr)
			}
			if _, err := mail.ParseAddress(e.From); err != nil || hasCRLF(e.From) {
				return bad("email.from: %q is not an e-mail address", e.From)
			}
		}
		if e.Enabled && len(e.To) == 0 {
			return bad("email.to: at least one recipient is needed")
		}
		for _, t := range e.To {
			if _, err := mail.ParseAddress(t); err != nil || hasCRLF(t) {
				return bad("email.to: %q is not an e-mail address", t)
			}
		}
		switch e.TLS {
		case "", "starttls", "implicit", "none":
		default:
			return bad("email.tls: %q (want starttls, implicit or none)", e.TLS)
		}
		if e.RequireTLS && e.TLS == "none" {
			return bad("email: require_tls contradicts tls \"none\"")
		}
		if hasCRLF(e.Username) {
			return bad("email.username: line breaks are not allowed")
		}
		if e.Username != "" {
			if e.TLS == "none" {
				return bad("email: SMTP AUTH sends the password, so it needs TLS: set tls to starttls or implicit")
			}
			if e.Password == "" && e.PasswordFile == "" {
				return bad("email: a username needs a password (or password_file)")
			}
		}
		if e.PasswordFile != "" {
			if _, err := os.ReadFile(e.PasswordFile); err != nil {
				return bad("email.password_file: %v", err)
			}
		}
		if _, err := loadCAPool(e.CAFile); err != nil {
			return bad("email.ca_file: %v", err)
		}
	}
	if m := set.SMS; m != nil {
		if err := sev("sms.min_severity", m.MinSeverity); err != nil {
			return err
		}
		switch m.Gateway {
		case "http", "email":
		case "":
			if m.Enabled {
				return bad("sms.gateway: choose http or email")
			}
		default:
			return bad("sms.gateway: %q (want http or email)", m.Gateway)
		}
		if m.Enabled && len(m.Recipients) == 0 {
			return bad("sms.recipients: at least one recipient is needed")
		}
		for _, r := range m.Recipients {
			if strings.TrimSpace(r) == "" || hasCRLF(r) {
				return bad("sms.recipients: %q is not a recipient", r)
			}
			if m.Gateway == "email" {
				if _, err := mail.ParseAddress(r); err != nil {
					return bad("sms.recipients: %q is not an e-mail address (the e-mail-to-SMS gateway sends to addresses)", r)
				}
			}
		}
		if m.Enabled && m.Gateway == "email" && (set.Email == nil || set.Email.Addr == "") {
			return bad("sms: e-mail-to-SMS sends through the SMTP relay; configure the e-mail relay first")
		}
		if h := m.HTTP; h != nil && (m.Gateway == "http" || h.URL != "") {
			if m.Enabled && h.URL == "" {
				return bad("sms.http.url: the gateway URL is required")
			}
			t, err := template.New("url").Funcs(smsFuncs).Parse(h.URL)
			if err != nil {
				return bad("sms.http.url: %v", err)
			}
			if h.URL != "" {
				if err := checkSMSURLTemplate(t); err != nil {
					return bad("sms.http.url: %v", err)
				}
			}
			if _, err := template.New("body").Funcs(smsFuncs).Parse(h.BodyTemplate); err != nil {
				return bad("sms.http.body_template: %v", err)
			}
			switch strings.ToUpper(h.Method) {
			case "", "POST", "PUT", "GET":
			default:
				return bad("sms.http.method: %q (want POST, PUT or GET)", h.Method)
			}
			for k, v := range h.Headers {
				if !headerName.MatchString(k) || hasCRLF(v) {
					return bad("sms.http.headers: %q is not a valid header", k)
				}
			}
			if h.AuthHeader != "" && !headerName.MatchString(h.AuthHeader) {
				return bad("sms.http.auth_header: %q is not a header name", h.AuthHeader)
			}
			if hasCRLF(h.AuthValue) || hasCRLF(h.ContentType) {
				return bad("sms.http: line breaks are not allowed in header values")
			}
			if h.AuthValueFile != "" {
				if _, err := os.ReadFile(h.AuthValueFile); err != nil {
					return bad("sms.http.auth_value_file: %v", err)
				}
			}
			if _, err := loadCAPool(h.CAFile); err != nil {
				return bad("sms.http.ca_file: %v", err)
			}
		} else if m.Enabled && m.Gateway == "http" {
			return bad("sms.http: the HTTP gateway settings are required")
		}
	}
	if w := set.Webhook; w != nil {
		if err := sev("webhook.min_severity", w.MinSeverity); err != nil {
			return err
		}
		if w.Enabled || w.URL != "" {
			if err := checkHTTPURL(w.URL); err != nil {
				return bad("webhook.url: %v", err)
			}
		}
		if hasCRLF(w.Token) {
			return bad("webhook.token: line breaks are not allowed")
		}
		if _, err := loadCAPool(w.CAFile); err != nil {
			return bad("webhook.ca_file: %v", err)
		}
	}
	return nil
}
