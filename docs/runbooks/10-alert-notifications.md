# Runbook 10 — Alert notifications (e-mail and SMS)

**Purpose.** Configure DSS Patcher to send its alerts by e-mail, SMS and (optionally) a SIEM
webhook, prove to the bank that it works, and know what to do when a channel fails.

**When to use.** At installation; whenever the bank's SMTP relay, SMS gateway, recipients or
credentials change; for the bank's sign-off of the alerting requirement.

**Prerequisites and roles.**

| Who | Provides |
|---|---|
| Super admin (vendor) | Console access (Settings → Notifications is super admin only) |
| Bank mail team | Internal relay `host:port`, TLS mode, relay CA certificate (PEM), a service account if AUTH is required, the sender address allowed to relay, recipient addresses |
| Bank SMS gateway owner | Internal gateway URL, method, request body format, auth header name and value, CA certificate, test phone numbers — or the e-mail-to-SMS address format |
| Bank network team | Firewall rules below |
| Bank approver | Signs the checklist at the end |

**Air-gap rule.** Notifications go **only to systems inside the isolated zone**: the bank's
internal SMTP relay, its internal SMS gateway (which may itself forward to an aggregator — that is
the bank's gateway's business, not this server's) and an internal SIEM. Never configure a public
SMS API or a public mail service. The server uses no proxy and follows no redirects for these
calls.

## 1. Firewall

Allow **outbound from the management server only** to:

| Channel | Destination | Port |
|---|---|---|
| E-mail | internal SMTP relay | 587 (STARTTLS) or 465 (implicit TLS); 25 only if the bank's relay offers nothing else |
| SMS (HTTP gateway) | internal SMS gateway | 443 (or the gateway's port) |
| SMS (e-mail-to-SMS) | the same SMTP relay | as above |
| Webhook | internal SIEM / chat bridge | 443 |

No inbound rule is needed. Do not open any route to the internet.

## 2. Configure (console)

Sign in as super admin → **Settings → Notifications**.

1. **Email (SMTP relay).**
   - *Relay*: `smtp.bank.internal:587`. *From*: an address the relay accepts, e.g.
     `DSS Patcher <patcher@bank.example>`. *Recipients*: one per line (IT operations, security desk).
   - *TLS*: **STARTTLS (required)** for 587, **Implicit TLS** for 465. "None" only for a relay on the
     same host that offers nothing else; SMTP AUTH is refused without TLS.
   - *Relay CA certificate*: if the relay's certificate is issued by the bank's internal CA, copy the
     CA PEM to the server (e.g. `/etc/offpatch/bank-ca.pem`, readable by the `offpatch` user) and
     enter its path. Certificates are always verified; there is no "skip verification" option.
   - *Username / Password*: the relay service account (PLAIN or LOGIN — Exchange uses LOGIN). The
     password is encrypted at rest with the server's MFA key and never shown again. Alternatively put
     it in a file (`chmod 600`, owner `offpatch`) and enter *password file*.
   - Tick **Never send without TLS**.
   - Optional: tick **Also e-mail the people who can approve when a deployment waits for approval**. The
     approval request then also goes to every enabled bank user and admin with an e-mail address
     (never to the person who created the deployment).
   - Tick **Send alerts by e-mail**.
2. **SMS.**
   - *Internal HTTP SMS gateway*: *URL* (values in the URL must use `urlquery`, e.g. `{{urlquery .To}}`,
     `{{urlquery .Message}}`; saving refuses a URL that inserts them unescaped), *Method* (POST), *Body template*
     in the gateway's format, e.g. `{"msisdn":{{json .To}},"text":{{json .Message}},"sender":"DSSPATCH"}`
     (empty = `{"to":…,"message":…}`), *Auth header name* (e.g. `Authorization`) and *value*
     (e.g. `Bearer …`; write-only, encrypted at rest), *Gateway CA certificate* if internal.
     Do not put API keys in the URL; use the auth header.
   - *E-mail-to-SMS*: recipients are gateway addresses (e.g. `9800000001@sms.bank.internal`); mail
     goes through the relay of the Email section.
   - *Recipients*: one per line. *Minimum severity*: **critical** (default) unless the bank asks
     otherwise. Texts look like `[DSS Patcher CRITICAL] install_failed: PC-0123: KB5044273 failed …`,
     cut to 160 characters.
   - Tick **Send alerts by SMS**.
3. **Webhook** (optional): the SIEM's internal URL and bearer token.
4. **What notifies.**
   - *Default minimum severity* (e-mail, webhook): **warning** sends warnings and criticals
     (install failures, auto-paused deployments, offline endpoints, signing key compromise, audit
     export failures, certificate expiry, …).
   - *Operational events* (informational; on or off whatever the severity): deployment waiting for
     approval, deployment approved and started (names the approvers), deployment completed
     (verified / failed / restart-pending counts), update bundle received. Defaults: waiting for
     approval and completed. Tick *Also text the events switched on* in the SMS section only if the
     bank wants them by SMS.
   - *Console link in e-mails*: the address bank staff use for the console (default
     `https://<server_name>:<port>`).
5. **Save.** Every save is in the audit log (`notify.settings_changed`, secrets by name only).

**Alternatively (file).** The `notify` block of `pmserver.json` is still read while nothing has
been saved in the console (the page then says "These settings come from pmserver.json"). Passwords
are never written in the file: use `password_file` / `auth_value_file`. The first save in the
console copies the settings into the database, which then takes precedence over the file.

**Secrets stay with their destination.** A stored password, SMS gateway key or webhook token is
only ever sent to the relay / gateway / webhook it was entered for. If you change the relay
address, the SMTP user, a URL, the auth header name or a CA file, enter the secret again (the save
is refused otherwise). Secret files (`password_file`, `auth_value_file`) can only be set in
`pmserver.json` by whoever administers the server; the console shows them and can clear them, but
cannot point them at another file. A CA file (`ca_file`) entered or changed in the console must be
a clean absolute path inside the directory of `pmserver.json` (for example `/etc/offpatch/`), or
inside one of the directories listed in `"notify_file_dirs": ["/etc/offpatch", "/etc/ssl/bank"]` in
`pmserver.json`; anything else is refused on save. CA and secret files must be regular files of at
most 1 MiB.

```json
"notify": {
  "min_severity": "warning",
  "console_url": "https://patcher.bank.example:8443",
  "smtp": {"addr": "smtp.bank.internal:587", "from": "patcher@bank.example", "to": ["it-ops@bank.example"],
           "username": "svc-patcher", "password_file": "/etc/offpatch/smtp.pass", "tls": "starttls",
           "require_tls": true, "ca_file": "/etc/offpatch/bank-ca.pem"},
  "sms": {"gateway": "http", "recipients": ["+919800000001"], "min_severity": "critical",
          "http": {"url": "https://sms-gw.bank.internal/api/send", "auth_header": "Authorization",
                   "auth_value_file": "/etc/offpatch/sms.key", "ca_file": "/etc/offpatch/bank-ca.pem"}},
  "webhook_url": "https://siem.bank.internal/hooks/patcher"
}
```

Restart the server after editing the file (runbook README, "Restart after a config change").

## 3. Verify

1. On the Notifications page press **Send test e-mail**, **Send test SMS** (and **Send test
   webhook**). Each shows *Sent to …* or the exact error from the relay or gateway, for example
   `SMTP AUTH as svc-patcher: 535 5.7.8 authentication credentials invalid`,
   `the relay … does not offer STARTTLS, and TLS is required`,
   `x509: certificate signed by unknown authority` (set the CA file), or
   `SMS gateway POST https://sms-gw…/api/send answered 401 Unauthorized: …`.
   Tests use the saved settings (save first) and work even while a channel is switched off.
   Each test is audited (`notify.test_sent`). Use the optional recipient box to test one phone
   or mailbox.
2. Confirm receipt with the recipients.
3. Trigger a real alert (lab or pilot ring only) — see the checklist.
4. Check the **Delivery log** on the same page: one row per alert and channel with status
   (*delivered*, *pending* with the next retry, *gave up*), attempts and the last error.

## 4. How delivery behaves

- Delivery runs every 30 seconds and after each alert sweep. Each channel is independent: a failing
  SMS gateway never delays e-mail, and the other way round.
- A failure is retried with back-off (30 s, 1 min, 2 min, … at most 1 h). After 10 attempts the
  channel gives up on that alert and raises one **critical `notify_failed`** alert in the console
  (and through the other channels — never through the failing one). It closes itself as soon as
  the channel delivers again.
- Alerts are not re-sent when a channel is added later; only new alerts go to it.
- Informational events (deployment started / completed, bundle received) appear under
  Overview → Alerts with "All" selected, marked *event · notification only*; they never count as
  open alerts.

## 5. Troubleshooting

| Symptom | Check |
|---|---|
| `connect to …: connection refused / i/o timeout` | Firewall (section 1), relay host and port |
| `certificate signed by unknown authority` / `certificate is valid for …, not …` | CA file; the relay name in *Relay* must match its certificate |
| `530` / `535` on AUTH | Service account, password, account allowed to relay |
| `553` / `550` on MAIL FROM or RCPT TO | Sender not allowed to relay, or recipient domain not routed |
| SMS `401` / `403` | Auth header name and value |
| SMS `400` | Body template / content type in the gateway's format |
| *stored secret … cannot be decrypted* banner | The MFA key file was replaced; enter the password / token again and save |
| `notify_failed` alert open | Delivery log → last error for that channel; fix, then **Send test** |

Server log lines: `alert notification failed; will retry` and `alert notification gave up`
(`journalctl -u offpatch-server`).

## 6. Bank sign-off checklist

Record each step with date, time, who, and a screenshot. Keep it with the change record.

| # | Step | Expected | Done / evidence |
|---|---|---|---|
| 1 | Firewall: server → relay / SMS gateway only, nothing to the internet | Change ticket reference | |
| 2 | Settings saved in Settings → Notifications | Audit log shows `notify.settings_changed` by the super admin | |
| 3 | **Send test e-mail** | "Sent to …"; mail received by every recipient; headers show Date, Message-ID; link opens the console | |
| 4 | **Send test SMS** | "Sent to …"; SMS received on each test phone | |
| 5 | (If used) **Send test webhook** | Event visible in the SIEM | |
| 6 | Trigger a failed install in the lab: `make demo` (or a pilot-ring deployment), or enroll a simulated endpoint that fails one KB: `pmagent enroll -server <url> -token <enr_…> -pubkey bundle.pub -platform sim -hostname SIM-FAIL-01 -sim-fail KB5044273 -state-dir /tmp/sim1` then `pmagent run -state-dir /tmp/sim1 -once` after deploying that KB to its group | `install_failed` alert in the console | |
| 7 | Confirm the failure notification arrived | E-mail received (warning and above); SMS received if the SMS minimum severity covers it (set it to *warning* for this test, then back to *critical*) | |
| 8 | Approve and complete a lab deployment | E-mails for "waiting for approval" and "completed" (with counts) | |
| 9 | Stop the relay or block it briefly, raise an alert, then restore | Delivery log shows *pending* with retries, then *delivered*; e-mail never blocked SMS | |
| 10 | Screenshot the **Delivery log** | All rows *delivered* | |
| 11 | Audit log filtered on `notify.` | Settings changes and test sends recorded, no secrets | |

Signed (bank): ______________________  Date: __________

Signed (vendor): ____________________  Date: __________
