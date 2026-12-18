package server

import (
	"context"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"text/template"
	"time"

	"offpatch/internal/store"
)

// Notification settings API (super admin): GET/PUT the settings, send a
// test through one channel, read the delivery log. Secrets are write-only:
// GET says whether one is set ("password_set": true), never its value; on
// PUT an absent secret keeps the current one, "" clears it.

type emailView struct {
	store.EmailChannel
	Password    *string `json:"password,omitempty"`
	PasswordSet bool    `json:"password_set"`
}

type smsHTTPView struct {
	store.SMSHTTPGateway
	AuthValue    *string `json:"auth_value,omitempty"`
	AuthValueSet bool    `json:"auth_value_set"`
}

type smsView struct {
	store.SMSChannel
	HTTP *smsHTTPView `json:"http,omitempty"`
}

type webhookView struct {
	store.WebhookChannel
	Token    *string `json:"token,omitempty"`
	TokenSet bool    `json:"token_set"`
}

type notifySettingsView struct {
	ConsoleURL  string       `json:"console_url"`
	MinSeverity string       `json:"min_severity"`
	Events      []string     `json:"events"`
	Email       *emailView   `json:"email,omitempty"`
	SMS         *smsView     `json:"sms,omitempty"`
	Webhook     *webhookView `json:"webhook,omitempty"`
}

type notifyEventInfo struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

var notifyEventLabels = map[string]string{
	store.EventDeploymentAwaitingApproval: "Deployment waiting for approval",
	store.EventDeploymentActivated:        "Deployment approved and started",
	store.EventDeploymentCompleted:        "Deployment completed (verified / failed / restart counts)",
	store.EventBundleReceived:             "Update bundle received at intake",
}

type notifySettingsResponse struct {
	// Source: database (saved in the console), config_file (pmserver.json
	// "notify"; saving here moves them to the database) or none.
	Source            string             `json:"source"`
	UpdatedBy         string             `json:"updated_by,omitempty"`
	UpdatedAt         string             `json:"updated_at,omitempty"`
	Warnings          []string           `json:"warnings"`
	DefaultConsoleURL string             `json:"default_console_url"`
	KnownEvents       []notifyEventInfo  `json:"known_events"`
	DefaultEvents     []string           `json:"default_events"`
	SecretsStorable   bool               `json:"secrets_storable"`
	DefaultSMSBody    string             `json:"default_sms_body"`
	Settings          notifySettingsView `json:"settings"`
}

func viewOf(set store.NotifySettings) notifySettingsView {
	v := notifySettingsView{ConsoleURL: set.ConsoleURL, MinSeverity: set.MinSeverity, Events: set.Events}
	if v.Events == nil {
		v.Events = []string{}
	}
	if e := set.Email; e != nil {
		v.Email = &emailView{EmailChannel: *e, PasswordSet: e.Password != ""}
		v.Email.EmailChannel.Password = ""
		if v.Email.To == nil {
			v.Email.To = []string{}
		}
	}
	if m := set.SMS; m != nil {
		v.SMS = &smsView{SMSChannel: *m}
		v.SMS.SMSChannel.HTTP = nil
		if v.SMS.Recipients == nil {
			v.SMS.Recipients = []string{}
		}
		if h := m.HTTP; h != nil {
			v.SMS.HTTP = &smsHTTPView{SMSHTTPGateway: *h, AuthValueSet: h.AuthValue != ""}
			v.SMS.HTTP.SMSHTTPGateway.AuthValue = ""
		}
	}
	if w := set.Webhook; w != nil {
		v.Webhook = &webhookView{WebhookChannel: *w, TokenSet: w.Token != ""}
		v.Webhook.WebhookChannel.Token = ""
	}
	return v
}

// settingsOf turns a PUT body into settings, keeping the current secrets
// where the body names none. changed lists the secrets set or cleared.
//
// A stored secret (or a secret file) only ever goes to the destination it
// was entered for: when the relay, gateway or webhook address (or the CA
// that authenticates it, or the SMTP user) changes, the secret must be
// entered again. Secret files (password_file, auth_value_file) are set in
// pmserver.json by whoever runs the server; the console can keep or clear
// them but never point them at another file. Otherwise a console account
// could send a stored password, or any file the server can read (its MFA
// or audit-signing key), to a host of its choosing. A CA file entered here
// (new or changed) must be in one of fileDirs (notify_file_dirs).
func settingsOf(v notifySettingsView, cur store.NotifySettings, fileDirs []string) (store.NotifySettings, []string, error) {
	// Events absent (null) = the defaults; [] = none.
	set := store.NotifySettings{ConsoleURL: v.ConsoleURL, MinSeverity: v.MinSeverity, Events: v.Events}
	changed := []string{}
	bad := func(format string, a ...any) error { return store.Errf(store.ErrInvalid, format, a...) }
	// secret: the new value (in), else the current one when the destination is unchanged.
	secret := func(name string, in *string, old string, moved bool, what string) (string, error) {
		if in == nil {
			if old != "" && moved {
				return "", bad("%s changed: enter the %s again (a stored secret is only sent where it was entered for)", what, name)
			}
			return old, nil
		}
		if *in != old {
			changed = append(changed, name)
		}
		return *in, nil
	}
	file := func(field, in, old string, moved bool, what string) error {
		switch {
		case in == "" || (in == old && !moved):
			return nil
		case in != old:
			return bad("%s: secret files are set in pmserver.json on the server, not in the console (clear it and enter the secret here instead)", field)
		default:
			return bad("%s changed: clear %s and enter the secret again (a secret is only sent where it was configured for)", what, field)
		}
	}
	caFile := func(field, in, old string) error {
		if in == "" || in == old {
			return nil
		}
		return checkNotifyFileDir(field, in, fileDirs)
	}
	if e := v.Email; e != nil {
		c := e.EmailChannel
		var old store.EmailChannel
		if cur.Email != nil {
			old = *cur.Email
		}
		moved := c.Addr != old.Addr || c.Username != old.Username || c.CAFile != old.CAFile
		if err := caFile("email.ca_file", c.CAFile, old.CAFile); err != nil {
			return set, nil, err
		}
		var err error
		if c.Password, err = secret("email.password", e.Password, old.Password, moved, "the SMTP relay, user or CA file"); err != nil {
			return set, nil, err
		}
		if err := file("email.password_file", c.PasswordFile, old.PasswordFile, moved, "the SMTP relay, user or CA file"); err != nil {
			return set, nil, err
		}
		set.Email = &c
	}
	if m := v.SMS; m != nil {
		c := m.SMSChannel
		c.HTTP = nil
		if h := m.HTTP; h != nil {
			g := h.SMSHTTPGateway
			var old store.SMSHTTPGateway
			if cur.SMS != nil && cur.SMS.HTTP != nil {
				old = *cur.SMS.HTTP
			}
			moved := g.URL != old.URL || g.AuthHeader != old.AuthHeader || g.CAFile != old.CAFile
			if err := caFile("sms.http.ca_file", g.CAFile, old.CAFile); err != nil {
				return set, nil, err
			}
			var err error
			if g.AuthValue, err = secret("sms.http.auth_value", h.AuthValue, old.AuthValue, moved, "the SMS gateway URL, auth header or CA file"); err != nil {
				return set, nil, err
			}
			if err := file("sms.http.auth_value_file", g.AuthValueFile, old.AuthValueFile, moved, "the SMS gateway URL, auth header or CA file"); err != nil {
				return set, nil, err
			}
			c.HTTP = &g
		}
		set.SMS = &c
	}
	if w := v.Webhook; w != nil {
		c := w.WebhookChannel
		var old store.WebhookChannel
		if cur.Webhook != nil {
			old = *cur.Webhook
		}
		moved := c.URL != old.URL || c.CAFile != old.CAFile
		if err := caFile("webhook.ca_file", c.CAFile, old.CAFile); err != nil {
			return set, nil, err
		}
		var err error
		if c.Token, err = secret("webhook.token", w.Token, old.Token, moved, "the webhook URL or CA file"); err != nil {
			return set, nil, err
		}
		set.Webhook = &c
	}
	return set, changed, nil
}

func (s *Server) notifyResponse(ctx context.Context) (notifySettingsResponse, error) {
	set, src, rec, err := s.effectiveNotify(ctx)
	if err != nil {
		return notifySettingsResponse{}, err
	}
	out := notifySettingsResponse{Source: src, Warnings: rec.Warnings, DefaultConsoleURL: s.defaultConsoleURL(),
		DefaultEvents: store.DefaultNotifyEvents, SecretsStorable: s.store.CanSealSecrets(), DefaultSMSBody: DefaultSMSBody, Settings: viewOf(set)}
	if src == notifyFromDB {
		out.UpdatedBy, out.UpdatedAt = rec.UpdatedBy, rec.UpdatedAt
	}
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	if m := set.SMS; m != nil && m.HTTP != nil && m.HTTP.URL != "" {
		t, err := template.New("url").Funcs(smsFuncs).Parse(m.HTTP.URL)
		if err == nil {
			err = checkSMSURLTemplate(t)
		}
		if err != nil {
			out.Warnings = append(out.Warnings, "SMS gateway URL: "+err.Error()+"; SMS alerts fail until it is corrected and saved")
		}
	}
	for _, k := range store.OperationalEvents {
		out.KnownEvents = append(out.KnownEvents, notifyEventInfo{Kind: k, Label: notifyEventLabels[k]})
	}
	return out, nil
}

func (s *Server) getNotifySettings(w http.ResponseWriter, r *http.Request) {
	out, err := s.notifyResponse(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) putNotifySettings(w http.ResponseWriter, r *http.Request) {
	var v notifySettingsView
	if !decode(w, r, &v) {
		return
	}
	cur, _, _, err := s.effectiveNotify(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	set, changed, err := settingsOf(v, cur, s.cfg.notifyFileDirs())
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := validateNotify(set); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.store.PutNotifySettings(r.Context(), actor(r), set, changed); err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("notification settings changed", "actor", actor(r), "channels", enabledChannels(set))
	s.getNotifySettings(w, r)
}

type notifyTestBody struct {
	Channel string `json:"channel"` // email | sms | webhook
	To      string `json:"to"`      // optional: instead of the configured recipients
}

type notifyTestResult struct {
	OK         bool     `json:"ok"`
	Channel    string   `json:"channel"`
	Recipients []string `json:"recipients"`
	Error      string   `json:"error,omitempty"`
}

// testNotification sends a test through one channel now (saved settings,
// whether or not the channel is switched on) and returns the exact error.
func (s *Server) testNotification(w http.ResponseWriter, r *http.Request) {
	var b notifyTestBody
	if !decode(w, r, &b) {
		return
	}
	switch b.Channel {
	case store.ChannelEmail, store.ChannelSMS, store.ChannelWebhook:
	default:
		writeErr(w, 400, "channel: want email, sms or webhook")
		return
	}
	if hasCRLF(b.To) {
		writeErr(w, 400, "to: line breaks are not allowed")
		return
	}
	if b.To != "" && b.Channel == store.ChannelWebhook {
		writeErr(w, 400, "to: the webhook has no recipients")
		return
	}
	set, _, _, err := s.effectiveNotify(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	if b.To != "" && (b.Channel == store.ChannelEmail || b.Channel == store.ChannelSMS && set.SMS != nil && set.SMS.Gateway == "email") {
		if _, err := mail.ParseAddress(b.To); err != nil {
			writeErr(w, 400, "to: not an e-mail address")
			return
		}
	}
	res := notifyTestResult{Channel: b.Channel, Recipients: []string{}}
	switch {
	case b.To != "":
		res.Recipients = []string{b.To}
	case b.Channel == store.ChannelEmail && set.Email != nil:
		res.Recipients = append(res.Recipients, set.Email.To...)
	case b.Channel == store.ChannelSMS && set.SMS != nil:
		res.Recipients = append(res.Recipients, set.SMS.Recipients...)
	case b.Channel == store.ChannelWebhook && set.Webhook != nil:
		res.Recipients = []string{redactURLString(set.Webhook.URL)}
	}
	p := r.Context().Value(keyPrincipal).(*principal)
	a := store.Alert{CreatedAt: s.store.Now().UTC().Format(time.RFC3339), Severity: "info", Kind: "notification_test", ObjectType: "notify", ObjectID: b.Channel,
		Message: "Test notification from DSS Patcher, sent by " + p.User + " from Settings > Notifications. If you received this, " + b.Channel + " alerts work."}
	ctx, cancel := context.WithTimeout(r.Context(), 2*smtpTimeout)
	defer cancel()
	sendErr := s.sendChannel(ctx, set, b.Channel, a, b.To, nil)
	res.OK = sendErr == nil
	det := map[string]any{"channel": b.Channel, "recipients": res.Recipients, "ok": res.OK}
	if sendErr != nil {
		res.Error = sendErr.Error()
		det["error"] = truncateRunes(res.Error, 1000)
	}
	s.store.Audit(r.Context(), store.Ev{Actor: actor(r), Action: "notify.test_sent", ObjectType: "notify", ObjectID: b.Channel, Failure: sendErr != nil, Details: det})
	writeJSON(w, 200, res)
}

func redactURLString(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return redactURL(u)
	}
	return ""
}

func (s *Server) listNotifyDeliveries(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ds, err := s.store.ListDeliveries(r.Context(), limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, ds)
}
