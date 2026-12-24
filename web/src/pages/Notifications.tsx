import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, errMsg } from "../api";
import { personName } from "../auth";
import { Empty, ErrorBanner, Mono, PageHeader, Pill, RelTime, Time } from "../components/ui";
import { paths } from "../paths";
import { SeverityPill } from "./Alerts";
import type {
  AlertDelivery, NotifyChannel, NotifyEmail, NotifySettings, NotifySettingsResponse, NotifySeverity, NotifySMS, NotifySMSHTTP,
  NotifyTestResult, NotifyWebhook,
} from "../types";
import { useLoad } from "../util";

// Settings → Notifications (super admin): alert e-mail, SMS and webhook to
// systems inside the isolated zone, the events that notify, test sends and
// the delivery log. Secrets are write-only: the server says whether one is
// set, never its value.

const SETTINGS_PATH = "/api/notifications/settings";

const SEVERITIES: { value: NotifySeverity; label: string }[] = [
  { value: "info", label: "Info and above (everything)" },
  { value: "warning", label: "Warning and critical" },
  { value: "critical", label: "Critical only" },
];

const blankEmail = (): NotifyEmail => ({
  enabled: false, addr: "", from: "", to: [], username: "", password_file: "", tls: "", require_tls: false, ca_file: "", min_severity: "", notify_approvers: false,
});
const blankHTTP = (): NotifySMSHTTP => ({
  url: "", method: "POST", headers: {}, auth_header: "", auth_value_file: "", body_template: "", content_type: "", ca_file: "",
});
const blankSMS = (): NotifySMS => ({ enabled: false, gateway: "http", recipients: [], min_severity: "critical", include_events: false, http: blankHTTP() });
const blankWebhook = (): NotifyWebhook => ({ enabled: false, url: "", min_severity: "", ca_file: "" });

/** Settings as edited here: every channel present, secrets stripped. */
function editable(s: NotifySettings): Required<Pick<NotifySettings, "email" | "sms" | "webhook">> & NotifySettings {
  const { password: _p, password_set: _ps, ...email } = { ...blankEmail(), ...s.email };
  const http = { ...blankHTTP(), ...s.sms?.http };
  const { auth_value: _a, auth_value_set: _as, ...httpClean } = http;
  const sms = { ...blankSMS(), ...s.sms, http: { ...httpClean, headers: http.headers ?? {} } };
  const { token: _t, token_set: _ts, ...webhook } = { ...blankWebhook(), ...s.webhook };
  return { ...s, events: [...(s.events ?? [])], email, sms, webhook };
}

/** Secret edits: undefined = keep, null = clear, string = new value. */
type SecretEdits = { email?: string | null; sms?: string | null; webhook?: string | null };

function secretValue(v: string | null | undefined): string | undefined {
  return v === undefined ? undefined : v === null ? "" : v;
}

const lines = (v: string[] | undefined) => (v ?? []).join("\n");
/** Approver addresses the relay refused for good (AlertDelivery.sent "refused:<address>"). */
const refusedOf = (d: AlertDelivery) => (d.sent ?? []).filter((x) => x.startsWith("refused:")).map((x) => x.slice("refused:".length));
const parseLines = (s: string) => s.split(/[\n,;]/).map((x) => x.trim()).filter(Boolean);
const headerText = (h: Record<string, string> | null | undefined) => Object.entries(h ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
function parseHeaders(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const l of s.split("\n")) {
    const i = l.indexOf(":");
    if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
  }
  return out;
}

export default function NotificationsPage() {
  const loaded = useLoad(() => api.get<NotifySettingsResponse>(SETTINGS_PATH), []);
  const log = useLoad(() => api.get<AlertDelivery[]>("/api/notifications/deliveries?limit=200"), [], 30000);
  const server = loaded.data;
  const [draft, setDraft] = useState<ReturnType<typeof editable> | null>(null);
  const [secrets, setSecrets] = useState<SecretEdits>({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  // Free-text fields keep what is typed; they are parsed on save.
  const [headersText, setHeadersText] = useState("");

  useEffect(() => {
    if (server && !draft) {
      const d = editable(server.settings);
      setDraft(d);
      setHeadersText(headerText(d.sms.http?.headers));
    }
  }, [server, draft]);

  const base = useMemo(() => (server ? editable(server.settings) : null), [server]);
  const d = draft ?? base;
  const dirty = !!draft && !!base && (
    JSON.stringify({ ...draft, sms: { ...draft.sms, http: { ...draft.sms.http, headers: parseHeaders(headersText) } } }) !== JSON.stringify(base)
    || Object.keys(secrets).length > 0);

  const set = (patch: Partial<NotifySettings>) => { setSaved(null); setDraft((x) => ({ ...(x ?? base!), ...patch } as ReturnType<typeof editable>)); };
  const setEmail = (p: Partial<NotifyEmail>) => d && set({ email: { ...d.email, ...p } });
  const setSMS = (p: Partial<NotifySMS>) => d && set({ sms: { ...d.sms, ...p } });
  const setHTTP = (p: Partial<NotifySMSHTTP>) => d && set({ sms: { ...d.sms, http: { ...(d.sms.http ?? blankHTTP()), ...p } } });
  const setWebhook = (p: Partial<NotifyWebhook>) => d && set({ webhook: { ...d.webhook, ...p } });
  const setSecret = (k: keyof SecretEdits, v: string | null | undefined) => {
    setSaved(null);
    setSecrets((s) => {
      const n = { ...s };
      if (v === undefined || v === "") delete n[k]; else n[k] = v;
      return n;
    });
  };

  const save = async () => {
    if (!d) return;
    setSaving(true);
    setSaveError(null);
    try {
      const body: NotifySettings = {
        ...d,
        email: { ...d.email, password: secretValue(secrets.email) },
        sms: { ...d.sms, http: { ...(d.sms.http ?? blankHTTP()), headers: parseHeaders(headersText), auth_value: secretValue(secrets.sms) } },
        webhook: { ...d.webhook, token: secretValue(secrets.webhook) },
      };
      const res = await api.put<NotifySettingsResponse>(SETTINGS_PATH, body);
      loaded.setData(res);
      const next = editable(res.settings);
      setDraft(next);
      setHeadersText(headerText(next.sms.http?.headers));
      setSecrets({});
      setSaved("Saved. Use the test buttons to confirm each channel works.");
    } catch (e) {
      setSaveError(`Save failed: ${errMsg(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const discard = () => {
    if (!base) return;
    setDraft(base);
    setHeadersText(headerText(base.sms.http?.headers));
    setSecrets({});
    setSaveError(null);
    setSaved(null);
  };

  const s = server?.settings;
  return (
    <>
      <PageHeader title="Notifications"
        sub="Alert e-mail, SMS and webhook to systems inside the isolated zone only (internal relay, internal SMS gateway, internal SIEM). Secrets are write-only.">
        <button className="btn" onClick={() => { void loaded.reload(); void log.reload(); }}>Refresh</button>
      </PageHeader>
      <ErrorBanner error={loaded.error} />
      {server && (
        <>
          {server.source === "config_file" && (
            <div className="banner banner-info">
              <b>These settings come from pmserver.json</b> (<Mono>notify</Mono>). Saving here stores them in the database, which then takes precedence over the file.
            </div>
          )}
          {server.source === "none" && (
            <div className="banner banner-warn"><b>No notification channel is configured.</b> Alerts are only shown in the console.</div>
          )}
          {server.warnings.map((w) => <div key={w} className="banner banner-warn">{w}</div>)}
          {!server.secrets_storable && (
            <div className="banner banner-warn">The server has no MFA key, so passwords and tokens cannot be stored here: use the <Mono>…_file</Mono> fields instead.</div>
          )}
          <div className="muted small">
            {server.source === "database" && <>Last saved by {personName(server.updated_by) || "—"} · <Time value={server.updated_at} /></>}
          </div>
        </>
      )}

      {d && s && (
        <>
          <section className="card">
            <h2>Email (SMTP relay)</h2>
            <div className="form">
              <label className="check"><input type="checkbox" checked={d.email.enabled} onChange={(e) => setEmail({ enabled: e.target.checked })} /> Send alerts by e-mail</label>
              <div className="form-grid">
                <Field label="Relay (host:port)" hint="Internal relay only, e.g. smtp.bank.internal:587 (465 for implicit TLS).">
                  <input value={d.email.addr} placeholder="smtp.bank.internal:587" onChange={(e) => setEmail({ addr: e.target.value })} />
                </Field>
                <Field label="From">
                  <input value={d.email.from} placeholder="DSS Patcher <patcher@bank.example>" onChange={(e) => setEmail({ from: e.target.value })} />
                </Field>
                <Field label="Recipients" hint="One address per line.">
                  <textarea rows={3} value={lines(d.email.to)} onChange={(e) => setEmail({ to: parseLines(e.target.value) })} />
                </Field>
                <Field label="Minimum severity">
                  <SeveritySelect value={d.email.min_severity} inherit={`Default (${d.min_severity})`} onChange={(v) => setEmail({ min_severity: v })} />
                </Field>
                <Field label="TLS">
                  <select value={d.email.tls} onChange={(e) => setEmail({ tls: e.target.value as NotifyEmail["tls"] })}>
                    <option value="">STARTTLS when the relay offers it</option>
                    <option value="starttls">STARTTLS (required)</option>
                    <option value="implicit">Implicit TLS (port 465)</option>
                    <option value="none">None (plain SMTP)</option>
                  </select>
                </Field>
                <Field label="Relay CA certificate (PEM file on the server)" hint="For a relay certificate issued by the bank's internal CA. Certificates are always verified.">
                  <input value={d.email.ca_file} placeholder="/etc/offpatch/bank-ca.pem" onChange={(e) => setEmail({ ca_file: e.target.value })} />
                </Field>
                <Field label="Username (SMTP AUTH)" hint="PLAIN or LOGIN (Exchange); sent only over TLS.">
                  <input value={d.email.username} autoComplete="off" onChange={(e) => setEmail({ username: e.target.value })} />
                </Field>
                <SecretField label="Password" isSet={!!s.email?.password_set} edit={secrets.email} onChange={(v) => setSecret("email", v)} />
                <SecretFile label="…or password file on the server" value={d.email.password_file} onClear={() => setEmail({ password_file: "" })} />
              </div>
              <label className="check"><input type="checkbox" checked={d.email.require_tls} onChange={(e) => setEmail({ require_tls: e.target.checked })} /> Never send without TLS</label>
              <label className="check" title="Every enabled bank user and admin with an e-mail address, except the person who created the deployment">
                <input type="checkbox" checked={!!d.email.notify_approvers} onChange={(e) => setEmail({ notify_approvers: e.target.checked })} />
                {" "}Also e-mail the people who can approve when a deployment waits for approval
              </label>
            </div>
            <TestBox channel="email" disabled={dirty} placeholder="other address (optional)" />
          </section>

          <section className="card">
            <h2>SMS</h2>
            <div className="form">
              <label className="check"><input type="checkbox" checked={d.sms.enabled} onChange={(e) => setSMS({ enabled: e.target.checked })} /> Send alerts by SMS</label>
              <div className="form-grid">
                <Field label="Gateway">
                  <select value={d.sms.gateway} onChange={(e) => setSMS({ gateway: e.target.value as NotifySMS["gateway"] })}>
                    <option value="http">Internal HTTP SMS gateway</option>
                    <option value="email">E-mail-to-SMS (through the SMTP relay above)</option>
                  </select>
                </Field>
                <Field label="Minimum severity" hint="Texts are short (160 characters): keep this to critical unless the bank asks otherwise.">
                  <SeveritySelect value={d.sms.min_severity} inherit="Critical (default)" onChange={(v) => setSMS({ min_severity: v })} />
                </Field>
                <Field label="Recipients" hint={d.sms.gateway === "email" ? "Gateway e-mail addresses, one per line (e.g. 9800000001@sms.bank.internal)." : "Phone numbers, one per line (e.g. +919800000001)."}>
                  <textarea rows={3} value={lines(d.sms.recipients)} onChange={(e) => setSMS({ recipients: parseLines(e.target.value) })} />
                </Field>
                <Field label="Events">
                  <label className="check"><input type="checkbox" checked={d.sms.include_events} onChange={(e) => setSMS({ include_events: e.target.checked })} /> Also text the events switched on below</label>
                </Field>
              </div>
              {d.sms.gateway !== "email" && d.sms.http && (
                <fieldset className="fieldset">
                  <legend>HTTP gateway</legend>
                  <div className="form-grid">
                    <Field label="URL" hint="May use {{urlquery .To}} and {{urlquery .Message}} (values in a URL must use urlquery). Internal gateway only; no proxy, no redirects.">
                      <input value={d.sms.http.url} placeholder="https://sms-gw.bank.internal/api/send" onChange={(e) => setHTTP({ url: e.target.value })} />
                    </Field>
                    <Field label="Method">
                      <select value={d.sms.http.method || "POST"} onChange={(e) => setHTTP({ method: e.target.value })}>
                        <option>POST</option><option>PUT</option><option>GET</option>
                      </select>
                    </Field>
                    <Field label="Body template" hint={<>Go template with {"{{.To}} {{.Message}} {{.Severity}} {{.Kind}}"}; <Mono>json</Mono> quotes a value. Empty = <Mono>{server!.default_sms_body}</Mono></>}>
                      <textarea rows={3} className="mono" value={d.sms.http.body_template} onChange={(e) => setHTTP({ body_template: e.target.value })} />
                    </Field>
                    <Field label="Content type" hint="Default application/json.">
                      <input value={d.sms.http.content_type} placeholder="application/json" onChange={(e) => setHTTP({ content_type: e.target.value })} />
                    </Field>
                    <Field label="Auth header name" hint="e.g. Authorization or X-Api-Key">
                      <input value={d.sms.http.auth_header} onChange={(e) => setHTTP({ auth_header: e.target.value })} />
                    </Field>
                    <SecretField label="Auth header value" isSet={!!s.sms?.http?.auth_value_set} edit={secrets.sms} onChange={(v) => setSecret("sms", v)} />
                    <SecretFile label="…or auth value file on the server" value={d.sms.http.auth_value_file} onClear={() => setHTTP({ auth_value_file: "" })} />
                    <Field label="Gateway CA certificate (PEM file on the server)">
                      <input value={d.sms.http.ca_file} onChange={(e) => setHTTP({ ca_file: e.target.value })} />
                    </Field>
                    <Field label="Other headers" hint="One per line: Name: value (not secret; shown here).">
                      <textarea rows={2} className="mono" value={headersText} onChange={(e) => { setSaved(null); setHeadersText(e.target.value); }} />
                    </Field>
                  </div>
                </fieldset>
              )}
            </div>
            <TestBox channel="sms" disabled={dirty} placeholder={d.sms.gateway === "email" ? "other gateway address (optional)" : "other number (optional)"} />
          </section>

          <section className="card">
            <h2>Webhook (SIEM / chat bridge)</h2>
            <div className="form">
              <label className="check"><input type="checkbox" checked={d.webhook.enabled} onChange={(e) => setWebhook({ enabled: e.target.checked })} /> Post alerts as JSON</label>
              <div className="form-grid">
                <Field label="URL"><input value={d.webhook.url} placeholder="https://siem.bank.internal/hooks/patcher" onChange={(e) => setWebhook({ url: e.target.value })} /></Field>
                <Field label="Minimum severity">
                  <SeveritySelect value={d.webhook.min_severity} inherit={`Default (${d.min_severity})`} onChange={(v) => setWebhook({ min_severity: v })} />
                </Field>
                <SecretField label="Bearer token" isSet={!!s.webhook?.token_set} edit={secrets.webhook} onChange={(v) => setSecret("webhook", v)} />
                <Field label="CA certificate (PEM file on the server)"><input value={d.webhook.ca_file} onChange={(e) => setWebhook({ ca_file: e.target.value })} /></Field>
              </div>
            </div>
            <TestBox channel="webhook" disabled={dirty} />
          </section>

          <section className="card">
            <h2>Delivery scope</h2>
            <div className="form">
              <p className="muted small">
                By default this server is air-gapped: an alert is refused if its relay, gateway or webhook
                resolves to a public address, so alerts only ever reach systems inside the isolated zone.
              </p>
              <label className="check">
                <input type="checkbox" checked={d.external_delivery}
                  onChange={(e) => set({ external_delivery: e.target.checked, proxy_url: e.target.checked ? d.proxy_url : "" })} />
                Allow alerts to leave the isolated zone (external delivery)
              </label>
              {d.external_delivery && (
                <>
                  <p className="text-red small">
                    Warning: this overrides the air-gap default. Alerts (including object names and the console
                    link) may then be sent to a destination outside the isolated zone. The change is recorded in
                    the audit log. Only enable this for an approved external service (e.g. a cloud SOC or paging
                    gateway).
                  </p>
                  <Field label="Egress proxy (optional)" hint="http(s):// proxy for the webhook and HTTP SMS channels. Empty = a direct connection.">
                    <input value={d.proxy_url} placeholder="http://proxy.bank.internal:3128"
                      onChange={(e) => set({ proxy_url: e.target.value })} />
                  </Field>
                </>
              )}
            </div>
          </section>

          <section className="card">
            <h2>What notifies</h2>
            <div className="form">
              <div className="form-grid">
                <Field label="Default minimum severity (e-mail and webhook)" hint="Alerts at or above it notify. SMS has its own (critical by default).">
                  <select value={d.min_severity} onChange={(e) => set({ min_severity: e.target.value as NotifySeverity })}>
                    {SEVERITIES.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                  </select>
                </Field>
                <Field label="Console link in e-mails" hint={`Empty = ${server!.default_console_url}`}>
                  <input value={d.console_url} placeholder={server!.default_console_url} onChange={(e) => set({ console_url: e.target.value })} />
                </Field>
              </div>
              <div className="field">
                <span>Operational events <em className="muted">(informational; notify only when switched on, whatever the severity)</em></span>
                {server!.known_events.map((ev) => (
                  <label key={ev.kind} className="check">
                    <input type="checkbox" checked={d.events.includes(ev.kind)}
                      onChange={(e) => set({ events: e.target.checked ? [...d.events, ev.kind] : d.events.filter((k) => k !== ev.kind) })} />
                    {ev.label} <Mono>{ev.kind}</Mono>
                  </label>
                ))}
              </div>
            </div>
          </section>

          <div className="form-actions">
            {saved && <span className="text-green">{saved}</span>}
            {saveError && <span className="text-red">{saveError}</span>}
            {dirty && <span className="muted small">Unsaved changes (save before testing).</span>}
            <button className="btn" disabled={!dirty || saving} onClick={discard}>Discard</button>
            <button className="btn btn-primary" disabled={!dirty || saving} onClick={() => void save()}>{saving ? "Saving…" : "Save"}</button>
          </div>
        </>
      )}

      <section className="card">
        <div className="section-head">
          <h2>Delivery log</h2>
          <button className="btn btn-sm" onClick={() => void log.reload()}>Refresh</button>
        </div>
        <ErrorBanner error={log.error} />
        <DeliveryLog rows={log.data} />
      </section>
    </>
  );
}

function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small className="hint">{hint}</small>}
    </label>
  );
}

/** A secret file set in pmserver.json: shown, and can be cleared, but never pointed at another file from the console. */
function SecretFile({ label, value, onClear }: { label: string; value: string; onClear: () => void }) {
  return (
    <Field label={label} hint={value ? "Set in pmserver.json; read at send time, never shown. Changing the address above needs the secret entered again." : "Set in pmserver.json on the server (not editable here)."}>
      <div className="notify-file">
        <input value={value || "—"} readOnly disabled={!value} />
        {value && <button type="button" className="btn btn-sm" onClick={onClear}>Clear</button>}
      </div>
    </Field>
  );
}

function SeveritySelect({ value, inherit, onChange }: { value: "" | NotifySeverity; inherit: string; onChange: (v: "" | NotifySeverity) => void }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value as "" | NotifySeverity)}>
      <option value="">{inherit}</option>
      {SEVERITIES.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

/** Write-only secret: shows whether one is stored, never its value. */
function SecretField({ label, isSet, edit, onChange }: {
  label: string; isSet: boolean; edit: string | null | undefined; onChange: (v: string | null | undefined) => void;
}) {
  const cleared = edit === null;
  return (
    <label className="field">
      <span>{label} {isSet && !cleared && edit === undefined && <Pill state="verified" label="set" />}{cleared && <Pill state="pending" label="will be cleared" />}</span>
      <input type="password" autoComplete="new-password" value={typeof edit === "string" ? edit : ""} disabled={cleared}
        placeholder={isSet ? "stored (leave empty to keep)" : "not set"} onChange={(e) => onChange(e.target.value)} />
      {(isSet || cleared) && (
        <small className="hint">
          <button type="button" className="btn-link" onClick={() => onChange(cleared ? undefined : null)}>{cleared ? "Keep the stored value" : "Clear the stored value"}</button>
        </small>
      )}
    </label>
  );
}

function TestBox({ channel, disabled, placeholder }: { channel: NotifyChannel; disabled: boolean; placeholder?: string }) {
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<NotifyTestResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const label = { email: "Send test e-mail", sms: "Send test SMS", webhook: "Send test webhook" }[channel];
  const run = async () => {
    setBusy(true);
    setRes(null);
    setErr(null);
    try {
      setRes(await api.post<NotifyTestResult>("/api/notifications/test", { channel, to: to.trim() }));
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="notify-test">
      <div className="notify-test-row">
        {placeholder && <input value={to} placeholder={placeholder} onChange={(e) => setTo(e.target.value)} aria-label={`${label}: recipient`} />}
        <button className="btn" disabled={busy || disabled} title={disabled ? "Save your changes first: tests use the saved settings" : undefined} onClick={() => void run()}>
          {busy ? "Sending…" : label}
        </button>
      </div>
      {res?.ok && <div className="banner banner-ok">Sent to {res.recipients.join(", ") || "the configured recipients"}. Confirm it arrived.</div>}
      {res && !res.ok && <div className="banner banner-error"><b>Failed:</b> <span className="mono notify-error">{res.error}</span></div>}
      {err && <div className="banner banner-error">{err}</div>}
    </div>
  );
}

const DELIVERY_TONE: Record<AlertDelivery["status"], string> = { delivered: "verified", pending: "pending", failed: "failed", skipped: "stale" };

function DeliveryLog({ rows }: { rows: AlertDelivery[] | null }) {
  if (!rows) return null;
  if (rows.length === 0) return <Empty>No notification attempted yet.</Empty>;
  return (
    <table className="table table-compact">
      <thead>
        <tr><th>Alert</th><th>Channel</th><th>Status</th><th>Attempts</th><th>Last attempt</th><th>Last error</th></tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={`${r.alert_id}-${r.channel}`}>
            <td className="detail-cell">
              {r.severity && <SeverityPill s={r.severity} />} {r.message}
              <div className="cell-sub"><Mono>{r.kind}</Mono> · <Link to={paths.alerts}>#{r.alert_id}</Link> · raised <RelTime value={r.alert_created_at} /></div>
            </td>
            <td>{r.channel}</td>
            <td className="nowrap">
              <Pill state={DELIVERY_TONE[r.status]} label={r.status === "failed" ? "gave up" : r.status} />
              {r.status === "pending" && r.next_attempt_at && <div className="cell-sub">retry <RelTime value={r.next_attempt_at} /></div>}
            </td>
            <td>{r.attempts}</td>
            <td className="nowrap">{r.last_attempt_at ? <Time value={r.last_attempt_at} hideRel /> : <span className="muted">—</span>}</td>
            <td className="detail-cell">
              {r.last_error ? <span className="text-red mono notify-error">{r.last_error}</span> : !refusedOf(r).length && <span className="muted">—</span>}
              {refusedOf(r).length > 0 && (
                <div className="text-amber small">Approver not reached (the relay refused the address): {refusedOf(r).join(", ")}</div>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
