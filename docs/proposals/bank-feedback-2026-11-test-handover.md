# Bank feedback 2026-11: test handover (second pass)

For the team that tests the bank-feedback release. The plan and its status table are in
[bank-feedback-2026-11-plan.md](bank-feedback-2026-11-plan.md). The Windows test cases are in
[runbook 11](../runbooks/11-windows-update-fix-validation.md), and the alert sign-off is in
[runbook 10](../runbooks/10-alert-notifications.md).

**What has been verified:** the Go unit, store and e2e simulation tests (race detector on), `go vet`
on Linux and Windows, the `CGO_ENABLED=0` build, the UI typecheck and `scripts/security-check.sh`.

**What has not been verified:** nothing has run on real Windows, against a real SMTP relay or SMS
gateway, or in a browser.

## 1. Console (any browser, `make demo`)

| Area | What to check |
|---|---|
| Sorting (A5) | Click every column header on: Reports → Packages, Reports → Deployment accountability, Endpoint → Patch history, Catalog, Deployments, Endpoints, Patch updates, Audit. Each click goes ascending → descending → original order, and empty values sort last. Audit sorts only the events loaded so far. |
| Catalog layout (A4/B1) | At 1280, 1440 and 1920 px, with a package open: nothing overlaps the right-hand panel. While it is open, Size, Up to date, Created and Kind are hidden. |
| Who pushed / approved (A2/B5) | Deployment page after approval: "Approved · started …" with each approver's comment. For a deployment cancelled while still waiting: "Cancelled before it was approved". The Deployments list shows Pushed by / Approved by. Reports → accountability CSV and the compliance PDF list the creator, approvers and comments. The Catalog panel shows approver names. |
| Restart pending (B7) | With a machine in `pending_reboot`: the Overview gauge has a blue segment, and Trends has an "Installed, restart needed" line (from the second daily snapshot on). |
| Unverified (B7) | A target left `installed` after its deployment completed: the endpoint status is **Installed, not confirmed** (`unverified`), not "Being patched". |
| Notifications (A1) | Settings → Notifications. An SMS URL that uses `{{.Message}}` without `urlquery` is refused on save, and the error says to use `urlquery`. The checkbox "Also e-mail the people who can approve…" sends approval requests to bank users and admins, never to the creator. |
| Dependencies (B2) | Import OpenSSL from the Library. The request row shows a note naming the VC++ runtime, which must be deployed first. |

## 2. Windows VMs (runbook 11)

Run cases 1–16. These changes from the second pass are the most important to watch:

- **Case: WU service disabled plus a restart pending.**
  - Disable `wuauserv`, leave a servicing restart pending, deploy an `.msu`.
  - Expected: the target goes `deferred` with "waiting for restart: … (Windows Update service was disabled: set to Manual … and set back to Disabled afterwards)".
  - It is **not** re-run at every check-in.
  - After the restart it installs.
  - `wuauserv` is Disabled again afterwards.
- **Case: checkpoint for another build.**
  - Approve the checkpoint only for a different build than the LCU.
  - Deploying the LCU creates **no** prerequisite deployment.
  - The LCU target waits with "waiting for prerequisite(s) KB…" instead of failing in wusa.
- **Case: failed `.msu` plus another update waiting for a restart.**
  - The failed target keeps its failure text (e.g. `wusa 0x800F0922: …`) while it is held.
  - It does not raise a new alert each cycle.

## 3. Waiting on the bank

- **A3 "remote access":** what they used (Step 0 in the plan).
- **OpenSSL line:** 3.x → 4.x Light, or the 3.5 LTS line.
- **A1 sign-off** with their relay and SMS gateway (runbook 10 checklist).

## 4. Deferred by the owner

UpgradeCode matching, and with it the Node.js rule "never offer a package older than the installed
version for the same UpgradeCode". It needs agent 0.11.0 and a new bundle generation.

## 5. Notes for reviewers

- The winget fixtures in `internal/acquire/testdata/winget/` for the six B2 apps were written by hand,
  from the public manifests' shape, and their SHA-256 values are placeholders. They test pmctl's
  selection logic, not real downloads. Check against winget-pkgs when importing for real, especially:
  - TeamViewer's installer type (`exe` or `nullsoft`);
  - whether Notion ships an MSIX;
  - OpenSSL's Inno uninstall key.
