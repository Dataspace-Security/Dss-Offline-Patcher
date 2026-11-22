# Bank customer feedback — implementation plan (2026-11-20)

> **Status (2026-11-22, second pass).** Phases 1 and 2 are on `main` (commit `129f7ed`). A deep review of that commit and a check of every bullet in this plan against the code followed; the fixes and the missing pieces are on branch `fix/bank-feedback-review` (not committed yet). That tree passes `go test -race ./...`, `go vet` (Linux and Windows), the `CGO_ENABLED=0` build, the UI typecheck and `scripts/security-check.sh`; `web/dist` is rebuilt.
>
> | # | Item | State | What is left |
> |---|---|---|---|
> | A1 | E-mail / SMS alerts | **Done** (+ optional mail to the people who can approve) | Bank sign-off with their relay and gateway (runbook 10) |
> | A2 + B5 | Who pushed / approved, with comments | **Done** (+ CSV/PDF content tests) | — |
> | A3 | "Remote access" | **Open: waiting on the bank** | Not in this product. The bank must say what they used (Step 0) |
> | A4 + B1 | Catalog layout overlap | **Done** (Kind also hidden while the panel is open) | Visual check at 1280/1440/1920 |
> | A5 | Sorting | **Done**: Reports, accountability, history, and now Catalog, Deployments, Endpoints, Patch updates, Audit (loaded page) | — |
> | B4 | Patch history per endpoint | **Done** (two queries instead of two per deployment) | — |
> | B6 | Inventory filter dropdowns | **Done** | — |
> | B7 | Overview "completed" after OS patch | **Done**: gauge shows the restart-pending share in blue, trend has a restart line, installs a finished deployment never confirmed are `unverified` (not "being patched") | — |
> | B3 | Cumulative update failures (causes 1–8) | **Code done** (+ review fixes, e2e LCU + checkpoint test) | Windows VM pass (runbook 11, cases 1–7) |
> | B2 | Java / Notion / Postman / TeamViewer / OpenSSL / Node.js | **Code done** (+ TeamViewer `/S`, winget fixtures for all six, dependency note shown on the request) | VM pass (runbook 11, cases 8–16); bank decision on OpenSSL 3.x → 4.x vs LTS |
> | — | UpgradeCode matching | **Deferred** (owner decision) | Needs agent 0.11.0, a new bundle generation and an agent gate; the Node.js "same UpgradeCode" rule depends on it |
>
> **Review fixes (second pass).** A restart-first deferral is recognised by its exit code (a note about the Windows Update service no longer hides it); a prerequisite package must cover the parent's builds; only Windows' own "not applicable" (attempts > 0) releases a waiting update; the restart hold keeps a failed target's failure text; a prerequisite cancelled at activation gets no approvals; SMS gateway URLs must `urlquery` their values; a deployment cancelled before approval is not shown as "Approved"; Java name rules apply to Java names only.
>
> **Notes on Phase 1:**
> - **B7.** Restart-pending is its own compliance column ("Restart pending", a subset of Outstanding), so audit figures stay strict. The Overview has an *OS patch status* card.
> - **A1.** It reuses `deployment_awaiting_approval` for pending approvals. The critical `deployment_auto_paused` alert covers the failure threshold.
>
> **Phase 2: what was built.** Only the unit, store and e2e simulation tests have run; nothing is proven on real Windows.
> - **B3 cause 1, Windows Update service disabled:** wusa `0x80070422` → the service is set to Manual for that install, then set back to Disabled and stopped. If that isn't possible (Group Policy), DISM installs the update. The detail says which.
> - **B3 cause 2, checkpoint forgotten:** deploying an LCU creates a linked deployment (`prereq_of`) for each approved prerequisite package (checkpoint, or SSU on build 14393). It is approved, rejected or cancelled with its parent. A prerequisite counts as met once its own target is verified or not applicable.
> - **B3 cause 3, checkpoint revision:** a checkpoint carries its own catalog title, and with it its own revision. An old title embedding the parent's revision is ignored.
> - **B3 cause 4, restart pending:**
>   - An `.msu` waits while another `.msu` on the machine waits for its restart.
>   - `0x80070BC9` → `deferred`, with the attempt given back.
>   - The agent reports a pending restart until the next boot. The server holds the update meanwhile and asks for the restart under the reboot policy.
> - **B3 cause 5, error text:** eight servicing codes are mapped to actionable text.
> - **B3 cause 6, SSU:** for Server 2016 / Windows 10 1607 cumulative updates (not .NET), pmctl also packages that month's SSU, with its supersedes, as a prerequisite.
> - **B3 cause 7, timeout:** the `.msu` timeout is now 4 h.
> - **B3 cause 8, diagnostics:** each wusa run writes `<pkg>-wusa-<t>.evtx`. On failure its error events are quoted before the CBS.log tail.
> - **B2 matching and installers:**
>   - Names keep the Java line (`Java 8 Update N` → `java8`, `21.0.5+11` → `…21`, `8u432-b06` → `…8`).
>   - pmctl picks the installer type the endpoints already have (msi / inno / exe / per-user / msix). The server sends this hint only once every acquisition zone reports the `installer_hint` capability.
>   - Vetted `REMOVEOUTOFDATEJRES=1` (Oracle JRE) and `/S` (Notion).
>   - OpenSSL Light, Dev and LTS ids are in the Library.
> - **B2 install behaviour:**
>   - Per-user installs wait up to 120 s, once for all users, for their Apps & features entries (Postman/Squirrel).
>   - An MSI downgrade guard (Node.js) → `not_applicable` "newer version installed".
>   - "No matching install found" lists the closest Apps & features entries.
>   - The Oracle JDK no-fee advice is shown first.
> - **B2 winget metadata:**
>   - `MinimumOSVersion` becomes `min_build`. Machines that have the app but too old a Windows build say so, and are counted on the catalog page.
>   - `Dependencies` are reported as a pmctl warning.
>
> **Phase 2: left as is, on purpose:**
> - **TeamViewer:** its setup stops and restarts it itself, and waiting for its always-running tray process would block updates.
> - **"N users not signed in":** a per-user install with nobody signed in stays `deferred` ("waiting for the user to sign in"). Counting absent users would mean loading their registry hives.
> - **DISM folder install of checkpoint + LCU:** not needed with linked prerequisite deployments.
>
> **OpenSSL, the bank's choice.** The 3.6 Light line ended at 3.6.2, and winget's next Light release is 4.0.0. The Inno 4.x setup replaces 3.x in place (same `_is1` key). A 4.x MSI installs next to 3.x (new UpgradeCode). The alternative is the 3.5 LTS line, `ShiningLight.OpenSSL.LTS.Light`, which means installing LTS and removing Light.

This plan covers 12 customer items. Two items were asked twice: "catalog layout bug" is A4 and B1, and "who pushed / who approved" is A2 and B5. Each item is traced to the code as it is today.

## Status at a glance

| # | Customer item | Today | Size | Phase |
|---|---|---|---|---|
| A1 | Email / SMS alerts operational | Email: config-only, no auth, no UI or test. SMS: none | M | 1 |
| A2 + B5 | Report shows who pushed / approved and their comments | Data is stored but not shown in reports or after activation | S–M | 1 |
| A3 | Restore "remote access" | **Not in this product, ever** (no code or history on any branch) | ? | Ask bank |
| A4 + B1 | Catalog page layout overlap | Root cause found (CSS grid overflow) | S | 1 |
| A5 | Sort all report table columns | No sorting anywhere in the console | S | 1 |
| B2 | Java / Notion / Postman / TeamViewer / OpenSSL / Node.js updates fail | 6 different root causes | L | 2 |
| B3 | MS security cumulative update failed | 8 candidate causes; we need the exit code from the failed target | M–L | 2 |
| B4 | Patch history per endpoint | Data exists; no view or API | M | 1 |
| B6 | Filter dropdowns in inventory | Text box only | S | 1 |
| B7 | Overview shows "completed" once OS patch is done | Installed-but-restart-pending counts as not compliant | M | 1 |

Phase 1 = console, report and alerting work (low risk, about 1–1.5 weeks).
Phase 2 = agent and acquisition fixes (need endpoint testing, about 2–3 weeks).
Ship Phase 1 as one release so the bank sees progress quickly. Ship Phase 2 per app as each fix is proven on a test VM.

---

## Step 0 — collect evidence from the bank first (do immediately)

Several items depend on what the bank's console actually shows. Ask them for:

1. **B3 (cumulative update):** the target detail line for the failed deployment. It contains the exit code and a CBS.log tail. The exit code decides the fix: `0x80070422`, `0x8024200D`, `0x800F0823`, `0x80070BC9` and a 2 h timeout each mean something different (see B3).
2. **B2 (apps):** for each app, is the target `failed` (with exit code or MSI log) or `not_applicable` ("app not installed")? Also, how was each app originally installed (MSI, EXE, per-user)?
3. **A3 (remote access):** what exactly they used during implementation. See A3.
4. **A1:** their internal SMTP relay details (host:port, auth yes/no, TLS 465 or STARTTLS 587/25), and their SMS gateway type (HTTP API, email-to-SMS, or GSM modem).
5. **A4:** a screenshot and their screen resolution, to confirm the root cause below.

---

## Phase 1 — console, reports and alerting

### A4 / B1 — Catalog page layout overlap (`/patches/catalog`)

**Root cause.** `.split` in [styles.css:516](../../web/src/styles.css) is `grid-template-columns: minmax(0,1fr) 440px`. `.split-main` has no `min-width`/`overflow` rule. When a package is selected, the 10-column catalog table (all headers `white-space: nowrap`) is wider than the left column, so it runs **under the 440px detail panel**. The sticky `th` cells (`z-index: var(--z-sticky)`) then paint over the panel. The bug shows between about 1200px and 1800px viewport width; below 1200px the layout stacks. Long MSI product-code GUIDs and package ids in `<Mono>` cells (`Catalog.tsx:141,145`) widen the table further.

**Fix**
- `.split-main { min-width: 0; overflow-x: auto; }`, plus `.split .table th { position: static }` (or accept sticky headers within the scroll container).
- `.panel { position: relative; z-index: calc(var(--z-sticky) + 1); }`
- `overflow-wrap: anywhere` on `.table td .mono` and `.cell-sub`. Add `min-width: 0` on the `.panel-head` text block (`Catalog.tsx:228`).
- Hide two more low-value columns while the panel is open (as already done for Size and Created).
- Apply the same fix to Library (`Library.tsx:134`), which uses the same `.split` layout.

**Verify:** at 1280, 1440 and 1920 widths, with and without a package open, in light and dark themes. Then `npm run build` to refresh `web/dist`.

### A5 — Sorting on every report column

There is no sorting helper anywhere in the console today.

- Add a reusable `useSortable(rows, columns)` hook and a `<SortTh>` header to `web/src/components/ui.tsx`. Each header click cycles asc, desc, then default. Set `aria-sort` and add keyboard support. Use numeric, date and string comparators; percentages and durations sort as numbers; empty values go last.
- Apply it to the Reports **Packages** table (`Reports.tsx:139-177`), the new Deployments/accountability table (A2), and the endpoint history table (B4).
- Then use it on the other list tables (Catalog, Deployments, Endpoints, Patch updates, Audit) for consistency. The bank's ask is about reports, but the same widget costs nothing extra elsewhere.
- Keep the server's default order (overdue first) as the initial sort.
- The PDF/CSV exports keep the server order. Optionally, pass the current sort to CSV export as a query param.

### A2 + B5 — Who pushed the patch, who approved it, and their comments

**What exists.** `deployments.created_by` is NOT NULL ([store/db.go:82](../../internal/store/db.go)). Approvals are stored in `deployment_approvals(deployment_id, approver, reason, at)` with a **mandatory** reason ([migrate.go:113](../../internal/store/migrate.go), [deploy_approval.go:125](../../internal/store/deploy_approval.go)). The API already returns `approvals[].{by,reason,at}`. No schema change is needed.

**Gaps**
- `ApprovalPanel` hides approvers and comments once a deployment leaves `pending_approval` (`DeploymentApproval.tsx:63`).
- `state_reason` "approved by …" is overwritten by later state changes.
- The Deployments list has no Approved-by column and shows a raw `created_by` instead of `personName`.
- Reports (UI, JSON, compliance CSV, PDF) have no deployment creator or approver.
- `targets.csv` `approved_by` holds **package** approvers only, even though the code comment claims it also covers deployments (`ops.go:81`).

**Changes**
1. **Deployment detail:** always render `ApprovalList` (approver, time, comment), plus KV rows *Created by*, *Approved by*, *Activated at*, and *Rejected by + reason* where relevant.
2. **Deployments list:** add *Created by* (display name) and *Approved by* columns, both sortable.
3. **Reports:**
   - Add a **Deployment accountability** table: deployment, package/KB, created by and when, approvers with time and comment, activated at, state, targets verified/failed.
   - Add the same section to the PDF (`reportpdf.go`).
   - Add a new `deployments.csv` export.
4. **Data:** extend `TargetEvidenceReport` ([store/reports.go:312](../../internal/store/reports.go)) with `deployment_created_by`, `deployment_approved_by` and `deployment_approval_comments` (join `deployments` and `deployment_approvals`). Fix the misleading comment.
5. **Package approvals:** also show package approvals (`package_approvals`, with reason) on the catalog package panel. That is the other "who confirmed the patch" record.
6. **Tests:** a store test for the report join, and a server test that the CSV/PDF contain creator, approvers and comments.

### B4 — Patch history under each endpoint

**What exists.** `GET /api/endpoints/{id}` already returns all `targets` for the endpoint. They are ordered by ring and hostname rather than time, with no deployment name, package title, creator or approver. Per-state timestamps exist only in the audit log (`target.<state>` events, `object_id = "<deployment>/<endpoint>"`).

**Changes**
- **Store:** `EndpointHistory(ctx, endpointID)` joins targets, deployments (name, created_by, created_at, activated_at, operation), packages (title, KB, severity, version) and deployment approvals. It orders by deployment `created_at DESC`.
- **Transitions:** optionally attach per-target transitions from audit. Add an `EndpointID` filter to `AuditQuery` (match `object_id LIKE '%/' || ?`), so a row can expand into "downloading → verifying → installing → pending_reboot → verified" with times.
- **API:** `GET /api/endpoints/{id}/history`, with role-checked access the same as endpoint detail. Add `GET /api/endpoints/{id}/history.csv` for auditors.
- **UI:** in `EndpointDetail.tsx`, replace the "Deployment targets" table with a **Patch history** section: date, package/KB, operation, result, installed/verified time, pushed by, approved by. Make it sortable and filterable by result, with expandable rows for the timeline and the failure detail.
- **Caveat:** audit retention pruning (`audit_retention.go`) limits how far back transitions go. The target row itself (final state) is permanent.

### B6 — Filter dropdowns in inventory

- **Endpoint inventory** (`EndpointDetail.tsx:157-180`, text box only): add dropdowns for **Kind** (KB, MSI product, package, app, Store app, agent), **Source** (machine vs Microsoft Store), **Scope** (machine vs per-user) and **Show hidden components**. All of this is client-side, with no API change. Keep the text box and make the columns sortable.
- **Endpoints list** (`Endpoints.tsx`, already has Group and Site selects): add **OS / release** (reuse `windowsRelease()` from `dashboard/model.ts`), **Agent version**, **Criticality** and **Status** dropdowns. All of these fields are already on `Endpoint`.
- **Confirm with the bank** which "inventory" they meant. The per-machine software list is the likely one; doing both is cheap.

### B7 — Overview shows "completed" when an OS patch is done

**Why it shows as not completed today**
1. **(a) Restart pending.** After an OS cumulative update installs and returns 3010, the endpoint is `pending_reboot`, which never counts as compliant (`store/endpoints.go:188-231`). The UBR does not change until the reboot, so `missing.os` stays > 0. The Reports page counts the target as Outstanding/**Overdue** (`reports.go:191-200`). With the default `reboot_policy: never`, this lasts indefinitely.
2. **(b) Installed but never verified.** If inventory never proves the KB (e.g. a checkpoint CU whose UBR mapping is wrong, see B3 cause 3), the target stays `installed`. `deriveStatus` then returns `noncompliant` even after the deployment is `completed`.
3. **(c) Verified, but a newer CU exists.** The machine shows "Updates available". This is correct, but it isn't explained.

**Changes (product decision on wording, recommended defaults)**
- **New bucket:** add an "**Installed – restart required**" bucket, shown as a completed-but-pending colour rather than a failure, in the Overview gauge (`HeroRow.tsx`), `FleetHealth` (`model.ts:30`) and trends (`trend.go:67`). Count it toward the "patch applied" percentage, with a separate sub-figure.
- **Patch completion tile:** add a tile on the Overview for the latest OS deployment: "OS patch {KB}: N/M completed (X restart pending, Y failed)". Show **Completed** when all targets are verified or not applicable.
- **Reports:** in `Compliance()`, report `installed` and `pending_reboot` as their own column, not as Outstanding/Overdue.
- **Stuck targets:** for (b), stop treating `installed` targets of a `completed` deployment as `noncompliant`. Surface them as "**unverified**" with the reason, and fix the underlying verification (B3 cause 3).
- **Label:** split the `noncompliant` label from "Updates available" in `FLEET_GROUP_DEFS`.
- **Optional:** a console action "Restart now" already exists (commit 5731e37). Link to it from the restart-pending bucket.

### A1 — Email and SMS alert integration

**What exists** (`internal/server/ops.go:144-350`)
- `notify.smtp {addr, from, to[]}` and `notify.webhook_url`/`webhook_token` in `pmserver.json` only.
- Delivery retries every 30s, with a severity filter (default `warning`).
- Alert kinds: install_failed, lost_after_install, audit_export_failed, signing_key_compromised, acquisition_stale, intake_rate_limited, trust/intel/acq-status rejected, exception_expiring, cert expiry.

**Gaps that will stop it working at a bank**
- No SMTP AUTH (most bank relays require it). No implicit TLS (port 465). STARTTLS is only opportunistic, and there is no option to require it or trust the internal CA.
- No `Date:` or `Message-ID:` headers. Strict relays such as Exchange and some DLP gateways reject or spam-score such mail.
- No console page to configure it, no **Send test** button, and no visible delivery status or last error. Failures only go to the server log.
- **No SMS at all.**
- No alerts for events the bank cares about: *deployment awaiting approval*, *deployment approved/activated*, *deployment completed / OS patch completed*, *new bundle received*.

**Changes**
1. **SMTP hardening**
   - Add config `username`, `password_file` (secret kept out of JSON and the DB, or encrypted with the existing `mfa.key` AES-GCM key), `tls: "starttls"|"implicit"|"none"`, `require_tls`, `ca_file`.
   - Add `Date`, `Message-ID` and `MIME-Version` headers, and RFC 2047-encoded subjects.
   - Add a link to the console object in the body.
2. **SMS channel** (the air-gap rule allows only internal gateways):
   - `notify.sms.http`: a generic HTTP gateway (URL template, method, auth header, body template with `{{to}}` and `{{message}}`, recipients). This covers most Indian bank SMS aggregators reached through the bank's internal gateway.
   - `notify.sms.email_gateway`: email-to-SMS through the SMTP relay.
   - Leave GSM modem (AT commands over serial) as an optional later item if the bank has one.
   - SMS gets its own `min_severity` (default `critical`) and a 160-character template.
3. **Per-channel delivery tracking**
   - Replace the single `delivered` flag with an `alert_deliveries(alert_id, channel, status, attempts, last_error, delivered_at)` table (forward migration).
   - A failing SMS must not block email, and email must not block SMS.
   - Apply a back-off and give up after N attempts, raising a `notify_failed` alert that the console still shows.
4. **Console: Server → Notifications page** (super-admin only)
   - Configure channels, recipients per channel and severity, and which event types notify.
   - **Send test email / Send test SMS**, which shows the exact SMTP or gateway error.
   - Delivery log.
   - Every config change is audited. Secrets are write-only (never returned by the API).
5. **New alert events:** `deployment_pending_approval` (notifies approvers), `deployment_activated`, `deployment_completed` (with verified/failed/restart-pending counts), `deployment_failed_threshold`, `bundle_received`.
6. **Proof of operation for the bank**
   - An e2e test against an in-process SMTP server (auth + STARTTLS) and a fake SMS gateway.
   - A runbook `docs/runbooks/10-alert-notifications.md` with a sign-off checklist (send test, trigger a failed install in sim, confirm email and SMS received, screenshot the delivery log). This document is the "confirmation" the bank asked for.

### A3 — "Remote access" (blocked: clarification needed)

The offpatch repo has **never** had a remote-access feature, on any branch or in its history. The design intentionally has no remote execution primitive (CLAUDE.md "Zero Arbitrary Execution", docs/02-architecture.md:44). Send the bank this question:

> During implementation, which remote access did you use: (a) opening the patch console from your admin PCs (e.g. https://dsspatcher.local:8443 from a workstation), or (b) remote control / remote desktop of endpoints from the console? Please share a screenshot or describe the steps you used.

- **If (a), console access from admin workstations.** This is a deployment/config issue, not code. Check:
  - production `listen` (the default is `127.0.0.1:8080`; the installer sets `0.0.0.0:PORT`);
  - firewall on 8443;
  - DNS for `dsspatcher.local`;
  - certificate SANs (recent commits 2c972de and 620b17c);
  - the `console_proxy` loopback listener.

  Fix on site, then add an installer check and a runbook section.
- **If (b), remote desktop to endpoints.** This is a new feature and needs a security design, written up as a separate proposal:
  - an explicit **launcher** for the bank's existing remote tool (RDP `.rdp` file / `mstsc /v:` link, or a VNC/TeamViewer ID shown on the endpoint page), with no traffic through pmagent; or
  - a brokered RDP/VNC tunnel through pmserver, with per-session two-person approval, session audit/recording, and a time limit.

  The launcher option keeps the "no arbitrary execution" invariant intact and could be built in days. The tunnel option is weeks of work and a threat-model change.

---

## Phase 2 — update failures (agent and acquisition)

### B3 — Microsoft security cumulative update failed to deploy

Today the agent runs `wusa.exe <file> /quiet /norestart` with a 2 h timeout. It classifies a few exit codes and appends a CBS.log tail on failure. Fix in priority order; the bank's exit code (Step 0) tells us which cause applies to them.

1. **Windows Update service disabled** (common on hardened or offline images). wusa returns `0x80070422`, which is shown as a generic failure.
   - Fix: on that code, temporarily set `wuauserv` to Manual, retry, then restore its start type (audited).
   - Fallback: `DISM /Online /Add-Package /PackagePath:<msu> /Quiet /NoRestart`.
2. **Checkpoint prerequisite never deployed** (Win11 24H2/25H2, Server 2025). The LCU sits on "waiting for prerequisite KB…" forever if the checkpoint package wasn't approved and deployed.
   - Fix: when creating an LCU deployment, auto-include its prerequisite packages in the same deployment and approval.
3. **Wrong UBR for new checkpoint KBs.** `checkpointUBR` is hard-coded to KB5043080 ([presence.go:383](../../internal/store/presence.go)). New checkpoints inherit the LCU's revision because their title embeds the LCU title (`fetch.go:333`), so they never verify.
   - Fix: give each checkpoint its own `ExpectedUBR` from its catalog row, and don't embed the parent title.
4. **Next .msu offered while a reboot is pending** leads to `0x80070BC9` and other CBS failures, which burn retries.
   - Fix: hold msu assignments while the endpoint reports `reboot_pending`, and classify `0x80070BC9` as *deferred: restart required*.
5. **Unmapped servicing errors.** Map these in `internal/agent/exitcodes.go`, with actionable text:
   - `0x8024200D`: missing checkpoint/baseline;
   - `0x800F0823`: newer SSU needed;
   - `0x800F081F` / `0x800F0831`: missing source/baseline;
   - `0x80073712`: component store corrupt (run DISM /RestoreHealth);
   - `0x800F0922` / `0x80070070`: disk or reserved-partition space.
6. **No standalone SSU acquisition** (needed for Server 2016 and stale builds). Add SSU discovery as a prerequisite for products that still ship SSUs separately.
7. **Timeout and DISM path.** Size the timeout to the payload, or default msu to 4 h. Add a DISM folder install for checkpoint plus LCU (Microsoft's documented method).
8. **Diagnostics.** Pass `/log:<agentdir>\<pkg>.evtx` to wusa and append the relevant Setup event-log entries, so failures before CBS starts are explained.

**Tests:** unit tests for the new exit-code classes and prerequisite gating; a store test for checkpoint UBR; an e2e sim test for "LCU deployment auto-includes checkpoint". Then a real Win11 24H2 VM run with the WU service disabled, and with a pending reboot.

### B2 — Third-party app updates failing

**Shared root cause for Java and Temurin.** Name matching (`intel.Normalize`, [match.go:351](../../internal/intel/match.go)) strips only dotted versions (`\d+(\.\d+)+`). Names like "Java 8 Update 513", "21.0.12**+7**" and "8u432-b06" keep version text, so the installed copy never matches the new package. The target becomes `not_applicable` "app not installed", which the bank sees as "update failed".

A second shared gap: pmctl ignores the winget `AppsAndFeaturesEntries.UpgradeCode`, `Dependencies` and `MinimumOSVersion` fields.

| App | Current behaviour | Fix |
|---|---|---|
| **Java – Oracle JRE 8** | EXE; display name contains "Update N" and the GUID changes per release, so no match. Old JRE may remain installed. | Strip `Update N`, `NuNNN(-bNN)` and `+N` tokens in `Normalize` (with tests on real ARP names). Match by UpgradeCode. Vetted switch `REMOVEOUTOFDATEJRES=1` in `knownswitches.go`. |
| **Java – Oracle JDK 17/21** | Updates beyond No-Fee Terms are rejected by design (`acquire/oracle.go`). | Explain this clearly in the UI. Recommend Temurin or Microsoft OpenJDK. |
| **Java – Temurin** | MSI; name contains `+7` / `u432-b06`, so no match. winget custom `ADDLOCAL` is not passed. | Same `Normalize` fix plus **UpgradeCode matching** (pmctl parses it, the manifest carries it, the agent inventories `Installer\UpgradeCodes`). |
| **Notion** | Endpoints have the per-user NSIS install; pmctl picks MSIX, which matches only by package family, so "not installed". Forcing it would install a 2nd copy. MSIX needs 19041+. | When the installed copy is Win32 per-user, pick the per-user EXE (`/S`, add to `knownSilent`). Parse `MinimumOSVersion` into applicability. |
| **Postman** | Squirrel per-user. `deferred` when nobody is signed in. Version checked the instant Setup.exe exits, before Update.exe finishes. | Poll the user ARP entry for up to 120 s. Wait on the Squirrel child process. Report "N users not signed in" as its own state, not failure. |
| **TeamViewer** | pmctl picks the zipped `update.msi`, which fails (1603) over EXE installs and leaves 2 ARP copies. The quiesce step stops the service mid-session. | Choose the installer by installed technology: NSIS `/S` for EXE installs, MSI for MSI installs. Add a vetted switch entry. Warn before stopping TeamViewer, or skip quiesce for it. |
| **OpenSSL** | Not in the Library. MSI picked over Inno installs, so a conflict or a second copy. "Light" vs full names don't match. 3.x→4.x is a major jump. VCRedist dependency ignored. | Add ShiningLight Light, full and LTS ids to the Library. Use Inno (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`) when inventory shows `_is1`. Pin the major line. Parse `Dependencies` into prerequisites. |
| **Node.js** | `NodeJS` and `NodeJS.LTS` share a name and UpgradeCode, so a downgrade can be offered and the MSI guard exits 1603, shown as a generic failure. | Never offer a package older than the installed version for the same UpgradeCode. Detect the downgrade-guard text in the MSI log and map it to `not_applicable`: "newer version installed". |

**General improvements that come out of this**
- **Installer choice by installed technology.** Choose the installer to match the technology already on the machine (MSI vs EXE vs per-user vs MSIX). Today the choice is a fixed MSI > EXE > MSIX > per-user order (`acquire/winget_exe.go:354`).
- **Clear "not applicable" labels.** In the console, show `not_applicable` "app not installed" as **"No matching install found"**, distinct from a failure, with the inventory names it compared against. That alone turns several of these reports into self-explaining cases.

**Tests:** table tests for `Normalize` with real ARP names for each app; winget-manifest fixtures for each app in `internal/acquire` testdata; agent exit-code tests. Then one Windows VM pass per app: old version installed, deploy, verified.

---

## Delivery order

1. **Day 0:** send the Step 0 questions to the bank (A3 wording above, exit codes, SMTP/SMS details).
2. **Phase 1 release:** A4/B1, A5, A2/B5, B6, B4, B7, then A1.
   - The first four are about 1 week; B4/B7 add about 3 days; A1 adds about 4–5 days.
   - Run `make test`, `./scripts/security-check.sh` and `npm run build`. Demo with `make demo`.
3. **Phase 2:** B3 causes 1, 4 and 5 first (small, high-yield agent changes), then B3 causes 2 and 3 (server), then B2 per app (Normalize/UpgradeCode first, since it fixes Java and Temurin, then TeamViewer, Notion, Postman, Node.js, OpenSSL).
4. **A3:** scheduled once the bank answers.

## Invariants to keep while doing this

- **SMS/email:** go only to systems inside the isolated zone. No public SMS APIs. Secrets are never returned by the API.
- **Windows Update service:** any temporary change to `wuauserv` is a narrow, audited step of the msu install. It is not a general command primitive.
- **Schema:** schema changes (`alert_deliveries`) are forward migrations in `internal/store/migrations.go`.
- **Audit:** every new admin action (notification config, test send) writes a hash-chained audit event.
- **Build:** `CGO_ENABLED=0` builds and Windows `go vet` keep passing.
