# 11 — Validating the Windows update fixes on test VMs (bank feedback B2/B3)

The B2/B3 fixes (see `docs/proposals/bank-feedback-2026-11-plan.md`, Phase 2 status) pass the unit, store
and end-to-end simulation tests. Run this pass on real Windows before any of them reaches the bank's
endpoints, and **one case per app** before that app's fix ships.

**Zone:** isolated test network with a test `pmserver`. **Who:** vendor engineer and the bank's patch owner.
**When:** before each release that changes the agent's install path.

## Setup (once)

1. Test `pmserver` on the release build, with `deployment_approvals: 1`.
2. VMs, each with a snapshot taken **before** the agent is installed:
   - **W11-24H2:** Windows 11 24H2, two months behind on cumulative updates.
   - **W11-24H2-WUOFF:** the same, with `wuauserv` Disabled, by Group Policy for case 3.
   - **S2016:** Windows Server 2016, three months behind on cumulative updates and servicing stack updates.
   - **W10-APPS:** Windows 10 22H2 with the old app versions in the B2 table below, installed the way the bank installs them.
3. Enroll each VM (runbook 09) on the release agent. `pmagent version` must show the release.
4. In `acquire.json`, use the release pmctl. The first status report after the upgrade must show
   `"capabilities": ["installer_hint"]` (Acquisition page → latest report).

Record each case: target state, target detail, the `Patch history` row, and agent log lines.
After each case, revert the VM to its snapshot.

## B3: Windows cumulative updates

| # | Case | Steps | Expected |
|---|---|---|---|
| 1 | Checkpoint comes along | On W11-24H2, request the newest LCU (Patches → Needed). Approve the bundle (LCU + checkpoint). Create one deployment of the LCU. | A second deployment "…: prerequisite KB5043080" exists, linked from the LCU page. It can't be approved on its own page. Approving the LCU starts both. The checkpoint installs; the LCU shows "waiting for prerequisite" until the restart, then installs. Both are verified. |
| 2 | Checkpoint verified from the build number | On a W11-24H2 image that already contains the checkpoint, deploy the LCU. | The checkpoint deployment target is verified "already present" by revision, never offered. The LCU installs. |
| 3 | Windows Update service disabled | On W11-24H2-WUOFF, with GPO **off** (service Disabled locally), deploy the LCU. | The install succeeds. Detail starts "Windows Update service was disabled: set to Manual for this install and set back to Disabled afterwards". `sc qc wuauserv` shows DISABLED again. |
| 3b | Disabled by Group Policy | The same with the GPO forcing Disabled. | Detail says "could not be set to Manual … installed with DISM instead". The target ends installed/pending restart. |
| 4 | Restart pending | Install any `.msu` without restarting (pending restart). Deploy another `.msu` with reboot policy `never`. | The second target stays "waiting for restart: …" and is not run at every check-in (agent log shows no wusa). After a manual restart it installs. With `at_deadline` past the deadline, the server restarts the VM. |
| 4b | wusa 0x80070BC9 | Force 0x80070BC9: start an LCU install, kill nothing, and deploy a second LCU while CBS is mid-operation. | The target is `deferred` "waiting for restart … (0x80070BC9)", attempts unchanged. The agent reports `reboot_pending` until the VM boots again. |
| 5 | Servicing errors | Use DISM to remove the checkpoint on a test image (or use an image missing it). Deploy the LCU without its checkpoint package approved. | Detail "wusa 0x8024200D: a prerequisite update is missing …", followed by "wusa log:" lines and the CBS tail. |
| 6 | Server 2016 SSU | On S2016, request the newest LCU. | The bundle contains the LCU and the same month's SSU ("YYYY-MM Servicing Stack Update for Windows Server 2016 …"). The SSU deployment is created with the LCU and installs first. The LCU installs after it. On a VM that already has a newer SSU, the SSU target is not applicable and the LCU still installs. |
| 7 | Long install | On S2016 (slow disk), deploy the LCU. | No "timed out" before 4 h. The endpoint stays online (heartbeats) throughout. |

## B2: third-party apps

| # | App (installed as) | Expected after deploying the newer package |
|---|---|---|
| 8 | Oracle JRE 8 Update N (EXE) | Offered (not "no matching install found"). The install removes the old JRE (`REMOVEOUTOFDATEJRES=1`). Verified; Apps & features shows one Java 8. |
| 9 | Temurin 17 **and** Temurin 21 (MSI), deploy a Temurin 21 package | Only the 21 copy is updated. The 17 copy is untouched and its endpoint is not targeted by the 21 package. |
| 10 | Oracle JDK 21 beyond the no-fee terms | The request result says "Oracle no longer offers this JDK update … Use Eclipse Temurin or Microsoft Build of OpenJDK …". |
| 11 | Notion, per-user NSIS | pmctl picks the per-user EXE (not MSIX). Installed for each signed-in user, and deferred "waiting for the user to sign in" while nobody is. No second machine-wide copy. On a build older than the MSIX minimum, the MSIX package is "not applicable". |
| 12 | Postman (Squirrel, per user) | Verified within 2 minutes of Setup exiting (no "Apps & features shows no Postman" failure). With 3 users signed in, the whole install finishes in one 2-minute window, not 3. |
| 13 | TeamViewer (EXE install) | pmctl picks the NSIS EXE (`/S`), not the MSI. No 1603, and one TeamViewer entry in Apps & features. |
| 14 | OpenSSL Light 3.6 (Inno) | The request warns that it needs the VC++ runtime. pmctl picks the Inno EXE. It upgrades **in place** to 4.x (same `_is1` key); this is the bank's 3.x → 4.x decision, see the plan. |
| 15 | Node.js Current installed, LTS package deployed | Target `not_applicable` "newer version installed: the MSI's downgrade guard stopped it", not failed. |
| 16 | An app with a renamed entry | Target `not_applicable` "no matching install found: this package updates "X" … closest entries: …". |

## Sign-off

Each case above: pass / fail / not run, with the evidence (screenshot of the target detail or CSV export
of Patch history). Attach the agent log (`C:\ProgramData\offpatch\agent.log`) for every failure.
A failed B3 case blocks the release; a failed B2 case blocks only that app's fix.
