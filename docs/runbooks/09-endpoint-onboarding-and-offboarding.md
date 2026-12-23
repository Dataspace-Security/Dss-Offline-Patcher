# Runbook 09 — Endpoint onboarding and offboarding

## Purpose

Enroll endpoints (one at a time or in bulk) so they get a unique identity and an mTLS client
certificate, and retire them cleanly when they leave.

## When to use

- New endpoints, site rollouts, rebuilt machines.
- Re-enrollment after a `401` (retired, restored server, expired certificate) or a key change.
- Decommissioning, reimaging or renaming a machine.

## How enrollment works (from the code)

- A bank user (role `user` or higher) creates an **enrollment token** (`enr_…`) bound to a set of groups and a site.
  Only its hash is stored; the token is shown once.
- `pmagent enroll` (over `https://`) generates a private key on the endpoint (it never leaves the
  machine), sends a CSR with the token, and receives a client certificate signed by the server's
  internal CA, valid **365 days**. Over `http://` (lab mode only) it receives a bearer secret.
- The agent pins the bundle signing key(s) given with `-pubkey`, the server CA from `-ca`, and the
  root key from `-root-pubkey`. All are stored in `agent.json` in the state directory.
- The agent verifies the server certificate against the pinned CA **and** the host name in the
  server URL (the name or IP must be in the server certificate; if not, reissue it with that name:
  `pmserver reissue-server-cert`). Escape hatch for an already-enrolled endpoint whose server URL
  the certificate does not cover, until the certificate is reissued: set
  `"insecure_skip_hostname_check": true` in its `agent.json` (the certificate must still be issued
  by the pinned CA; only the name check is skipped). Off by default; remove it after the reissue.
- The agent renews its certificate automatically during the last 30 days, at check-in
  (`endpoint.cert_renewed`). The old certificate stops working immediately. If a certificate is
  within 14 days of expiry and not renewed (agent not checking in), the server raises a
  `cert_expiring` alert; after expiry the endpoint must be re-enrolled.
- Token limits: `max_uses` 1 (default) to 10,000; single-use tokens valid up to 720 h, multi-use
  tokens up to 336 h (14 days); default 24 h.

Default state directories: Windows `C:\ProgramData\offpatch`, Linux `/var/lib/offpatch`, macOS
`/Library/Application Support/offpatch`.

## Prerequisites and roles

| Item | Notes |
|---|---|
| Console role `user` (or higher) | Create tokens, edit endpoint groups, retire endpoints. |
| Local admin / root on the endpoint | Enrollment and service install. |
| `bundle.pub`, `ca.pem`, `root.pub` | Console → **Agent setup** offers `bundle.pub` and `ca.pem`; `root.pub` comes from the acquisition zone (runbook 02). |
| Agent binary or package | From `<data_dir>/agent-dist/` (Agent setup page) or your software distribution. |
| Network | Endpoint → server `listen` port only. Endpoint → internet denied. |
| Groups decided | Group names drive rings and maintenance windows (e.g. `pilot`, `broad`, `servers-prod`). Lower case; normalised by the server. |

## Onboarding — Windows, with a double-click (no command line)

For a PC user or desk-side technician who should not type commands (agent 0.10.6 and later on the
server; HTTPS server set up by `install-ubuntu.sh`):

1. Console **Endpoints → Create enrollment token** (set *max uses* to cover several PCs and a short
   expiry). The page shows **Install with a double-click**.
2. **Download DSS-Patcher-Agent-Setup.exe** and **Download the setup code file**, and put both in
   the same folder on the PC (Downloads, a USB stick or a share). The exe is the server's own
   `pmagent.exe` under another name: a bank-signed agent stays signed.
3. On the PC, double-click `DSS-Patcher-Agent-Setup.exe` and choose **Yes** at the administrator
   prompt (UAC). If SmartScreen says "Windows protected your PC": **More info → Run anyway** (an agent
   signed with the bank's certificate avoids this; see the signing section below).
4. The **DSS Patcher Agent Setup** window has the code filled in from the file (or paste the code
   shown in the console). Click **Install**.

The setup code is `DSS1-…`: the agent URL, the SHA-256 fingerprint of the server CA and the
enrollment token. The setup trusts the server only if its certificate chain ends in that CA and is
valid for the address, then reads `GET /api/agent-setup/bootstrap/setup.json` (enrollment token),
downloads `pmagent.exe` and checks its SHA-256, installs it in `C:\Program Files\offpatch`, enrolls
into `C:\ProgramData\offpatch` and installs/repairs and starts the `offpatch-agent` service: the same
steps and safeguards as the one-line command (folders owned by someone else moved aside, a PC
enrolled with another server or an old CA re-enrolled with the old identity kept and restored on
failure, the service checked 15 s after it starts, with what Windows recorded when antivirus stops
it). Scripted equivalent: `pmagent.exe setup -code DSS1-…` in an elevated prompt. The code holds a
token: treat the code file like the token (it stops working when the token is used up or expires).

## Onboarding — single endpoint

1. **Token** (console **Endpoints → Create enrollment token**, or API signed in as a `user`, cookie
   jar from `POST /api/auth/login`, see [runbooks/README.md](README.md#conventions-used-in-the-runbooks)):

   ```bash
   curl --cacert ca.pem -b jar -H 'X-Offpatch-CSRF: 1' -H 'Content-Type: application/json' \
     -d '{"groups":["pilot"],"site":"hq","expires_in_hours":24,"max_uses":1}' \
     https://pm.corp.internal:8443/api/enrollment-tokens
   # {"token":"enr_…","expires_at":"…","max_uses":1}
   ```

   Or on the server shell, without a console session (one use, audited as created by `system:cli`):

   ```bash
   sudo runuser -u offpatch -- /opt/offpatch/bin/pmserver enroll-token \
     -config /etc/offpatch/pmserver.json -groups pilot -site hq -hours 1
   # token: enr_…
   # expires_at: …
   ```

2. **Windows** (elevated PowerShell, binary and key files in the current directory):

   ```powershell
   .\pmagent.exe enroll -server https://pm.corp.internal:8443 -token enr_… `
     -pubkey bundle.pub -ca ca.pem -root-pubkey root.pub
   .\pmagent.exe service install       # registers "offpatch-agent" (or repairs an existing one in place): auto start, restart on failure (incl. non-crash)
   sc.exe start offpatch-agent
   ```

   Install the binary in a protected location (e.g. `C:\Program Files\offpatch\`) **before**
   `service install`: the service runs the binary from where `service install` was run. Running
   `service install` again repairs the existing service (path, Automatic start, recovery actions) and
   undoes a `Disabled` start type; it never deletes the service. Avoid `service uninstall` while the
   Services window is open: Windows then keeps the service "marked for deletion" (shown as Disabled)
   until every program holding it closes or the PC restarts.
3. **Linux** (root):

   ```bash
   install -m 0755 pmagent /usr/sbin/pmagent
   pmagent enroll -server https://pm.corp.internal:8443 -token enr_… \
     -pubkey /etc/offpatch/bundle.pub -ca /etc/offpatch/ca.pem -root-pubkey /etc/offpatch/root.pub -platform linux
   pmagent service install             # writes /etc/systemd/system/offpatch-agent.service, enables and starts it
   ```

4. **macOS** (root): `pmagent enroll … -platform macos`, then `pmagent service install`
   (`/Library/LaunchDaemons/com.offpatch.agent.plist`, started immediately). The macOS agent installs
   `.pkg` packages only; it does not handle macOS system updates.
5. Several bundle keys: `-pubkey a.pub,b.pub`.

Always give `-root-pubkey`. Without it the endpoint cannot follow key rotation or revocation and must
be re-enrolled when keys change (runbooks 03, 04).

## Endpoint security (antivirus) exceptions — Windows

The agent runs as SYSTEM, registers a service, may set the Windows Update service to Manual for
one `.msu` install, and starts `wusa.exe`, `msiexec.exe`, `dism.exe` and vendor installers. Endpoint
security that blocks unknown services (e.g. Trend Micro Apex One behaviour monitoring /
Unauthorized Change Prevention) can stop or disable the `offpatch-agent` service right after it
starts: Services then shows it **Disabled**, or starting it fails (e.g. "Error 87: The parameter is
incorrect"), and the endpoint goes offline. The enrollment command checks the service 15 s after
starting it and, if it is not running or not Automatic, prints what Windows recorded (event 7040
names the account that changed it) and the list below.

Ask the security team to allow, before the rollout:

| Item | Value |
|---|---|
| Program (trusted / approved, incl. child processes) | `C:\Program Files\offpatch\pmagent.exe` |
| Child processes it starts | `wusa.exe`, `msiexec.exe`, `dism.exe` (Windows), the approved vendor installers |
| Folders (exclude from real-time scan; content is verified by SHA-256 before use) | `C:\Program Files\offpatch\`, `C:\ProgramData\offpatch\` |
| Service (may be created and changed) | `offpatch-agent` ("offpatch Endpoint Agent") |
| Network | `https://<server IP>:8443` (the management server only) |

Then run the enrollment command again on the affected PCs: it repairs the service in place.

Antivirus that **quarantines or deletes** `pmagent.exe` itself (a machine-learning or reputation
detection, e.g. Trend Micro `TROJ.Win32.TRX.*`) treats an unsigned, never-seen program as suspicious.
Check the quarantined file's SHA-256 against the server's copy (console → Settings → Agent versions),
add the exceptions above (for machine-learning detections: the file's SHA-256, or better the signing
certificate), restore it, and sign the agent (next section) so trust follows the publisher instead
of each build. `pmagent.exe` from releases after 0.10.25 carries publisher and version information
(Company "Dataspace Security", Product "DSS Patcher", Description "DSS Patcher Agent") and the DSS
Patcher icon, visible in Explorer → Properties → Details and in antivirus consoles. Prefer the release
tarball over building on the server: every release file is the same everywhere, so its hash and
reputation are known.

### Signing the agent on-premises with the bank's own certificate (optional, recommended)

A path exception trusts whatever sits at that path; endpoint security can instead trust the
**publisher** of a signed program, which also survives upgrades of the same publisher. The bank can
sign `pmagent.exe` itself, fully on-premises, with a code-signing certificate from its internal CA
(Active Directory Certificate Services, "Code Signing" template). No public CA and no internet.

1. Get the code-signing certificate (with its private key) into the signing admin's store
   (Current User → Personal) on a Windows admin PC.
2. Download `pmagent.exe` from the console (Endpoints → Add endpoints / Agent setup), or take
   `bin/agent-dist/pmagent.exe` from the release folder. It must be **this release's** agent.
3. Sign it in PowerShell (built into Windows; no extra tools):

   ```powershell
   $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
   Set-AuthenticodeSignature -FilePath .\pmagent.exe -Certificate $cert -HashAlgorithm SHA256
   Get-AuthenticodeSignature .\pmagent.exe    # Status must be Valid
   ```

   With an internal time-stamping server add `-TimestampServer <its URL>`; without one the
   signature counts only while the signing certificate is valid, so sign again before it expires.
4. Copy the signed file to the server and run the installer with it:

   ```bash
   sudo ./install-ubuntu.sh --backup-keep 3 --agent-exe /path/to/pmagent.exe
   ```

   The installer refuses the file unless it is exactly this release's `pmagent.exe`, only signed
   (`pmserver check-agent-exe`), and shows the signer. Later runs of the same release keep it.
5. In the endpoint security console, trust programs signed by that certificate.
6. On the PCs, run the console's enrollment command once: it installs the signed agent and
   repairs the service.

After each **upgrade** the agent is a new build: sign the new `pmagent.exe` and run the installer
with `--agent-exe` again (it reminds you loudly until you do). Releases that ship the vendor-signed
agent (next section) need nothing signed on site.

### The vendor-signed agent (the company's EV certificate)

Releases can ship `pmagent.exe` already signed by **DATASPACE SECURITY PRIVATE LIMITED** with the
company's EV code-signing certificate (issued by SSL.com, publicly trusted by Windows). The bank
then only trusts that publisher in its endpoint security; nothing is signed or installed on site,
and the installer says so in its summary. A server that used to sign the agent itself
(`--sign-agent`) keeps the vendor's signature, stops offering its own certificate, and the
Windows installers no longer import it.

How the vendor produces it (release PC; the private key never leaves Azure Key Vault):

1. On GitHub, run **Actions → Sign the Windows agent** (`.github/workflows/sign-agent.yml`) on
   the commit to be released. It builds `pmagent.exe` with `scripts/dist.sh` itself
   (`AGENT_EXE_ONLY`, the toolchain `go.mod` pins), signs it in the `release-signing`
   environment, checks it with `pmserver check-agent-exe -roots … -publisher … -timestamped`,
   and has a Windows runner confirm `Get-AuthenticodeSignature` is **Valid** and timestamped.
   It publishes nothing.
2. Download the artifact `pmagent-<agent version>-signed` and save the file as
   `~/.config/offpatch/signed-agent/pmagent-<agent version>.exe`. Keep it.
3. `make dist` (or `scripts/dist.sh`) packs that file into the release, after proving it is
   exactly the `pmagent.exe` it built, signed by that publisher, verifying to the committed
   SSL.com root (`packaging/certs`) with a verified timestamp. Anything else is refused.
   `REQUIRE_SIGNED_AGENT=1` refuses to build a release with an unsigned agent.

Sign **once per agent version** and reuse the same file in every release of that version: the same
agent version builds the same bytes, while signing again would add a new timestamp and change the
file's hash, so the hash exceptions banks added would stop matching. A new agent version needs a
new run of the workflow. PCs pick up the signed agent with the next agent version they upgrade to
(runbook 08), or at once by re-running the enrollment command.

### Signing by the DSS Patcher server itself (automatic, offline, no purchased certificate)

Simpler than the steps above when the bank has no code-signing template or does not want to sign
every release by hand: the server signs `pmagent.exe` itself at every install and every upgrade
(also from the console).

1. Nothing to turn on: a server signs the agent by default, at every install and every console
   upgrade. A server installed before this was the default starts signing the next time the
   installer runs, so a console upgrade is enough; `--sign-agent` asks for it explicitly.

   The first such run creates the server's **agent-signing certificate**: RSA 3072, self-signed, valid
   10 years, usable **only for code signing** (it cannot vouch for websites, even when trusted as a
   root). Key in `/etc/offpatch/codesign/agent-signing.key` (root only; the running pmserver never
   reads it). Each run signs the agent, verifies the signature with that certificate and proves the
   signed file is exactly the built program, and shows the thumbprint. A `pmagent.exe` that is
   already signed (vendor) is kept; a bank-signed `--agent-exe` takes precedence.
2. Console → Endpoints → **Agent setup** (Windows) shows "pmagent.exe is signed by this server" with the
   thumbprint; **Download the certificate** (`dss-patcher-agent-signing.cer`).
3. The bank's IT makes the PCs trust it **once**, by Group Policy (Group Policy Management → the
   policy for the PCs → Computer Configuration → Policies → Windows Settings → Security Settings →
   Public Key Policies), importing the `.cer` into **both**:
   - **Trusted Root Certification Authorities** (the certificate is its own root), and
   - **Trusted Publishers** (software from this publisher is trusted).

   PCs outside the domain, as an administrator:

   ```bat
   certutil -addstore -f Root dss-patcher-agent-signing.cer
   certutil -addstore -f TrustedPublisher dss-patcher-agent-signing.cer
   ```
4. In the endpoint security console (e.g. Trend Micro Apex One), trust programs signed by this
   certificate (by its thumbprint or the exported certificate). One exception covers every future
   agent version.
5. On PCs installed before, run the console's enrollment command (or the double-click setup) once:
   it installs the signed agent and repairs the service. New PCs get it signed from the start.
6. Check on a PC (PowerShell):

   ```powershell
   Get-AuthenticodeSignature "C:\Program Files\offpatch\pmagent.exe" | Format-List Status, SignerCertificate
   ```

   `Status` must be **Valid** and the certificate's thumbprint the one the console shows.
   `UnknownError` / "A certificate chain processed, but terminated in a root certificate which is not
   trusted" means step 3 has not reached that PC yet.

Notes:
- The signature carries no timestamp (no time-stamping service offline): it is valid while the
  certificate is (10 years). A new certificate (e.g. a rebuilt server) must be deployed again (step 3).
- Back up `/etc/offpatch/codesign` with the other server keys (it is root-only, so the
  scheduled backup run as the `offpatch` account does not include it). Keep it as protected as the
  CA key: a program signed with it is trusted by every PC that trusts the certificate. The server
  can already install any approved software on those PCs, so signing adds little it could not do.
- Agent versions shipped as `kind: agent` bundles (runbook 08) are installed exactly as built (their
  SHA-256 is fixed in the signed bundle); sign that binary before `pmctl build`, or upgrade agents by
  re-running the enrollment command, which takes the server-signed copy.
- Turn it off with `--no-sign-agent` (the certificate stays in `/etc/offpatch/codesign`).

## Onboarding — Linux endpoint, with one command

A Linux endpoint installs from one pasted line, like a Windows PC. Console → Endpoints →
**Agent setup** → **Linux endpoint** shows it with the token filled in:

```bash
T='enr_…'; C=$(mktemp) && curl -fsSk 'https://10.0.0.5:8443/api/agent-setup/bootstrap/ca.pem' -o "$C" && \
  [ "$(grep -v CERTIFICATE----- "$C" | base64 -d | sha256sum | cut -d' ' -f1)" = '<CA SHA-256>' ] && \
  curl -fsS --cacert "$C" -H "X-Enrollment-Token: $T" \
  'https://10.0.0.5:8443/api/agent-setup/bootstrap/linux.sh' | sudo bash
```

It fetches the CA unverified, checks it against the fingerprint the console put in the command,
and only then sends the token — over a connection verified with that CA. Then it downloads the
agent for this machine's architecture (`uname -m`), checks its SHA-256, enrols, and installs and
starts the `offpatch-agent` systemd unit. Re-running it repairs an existing agent and keeps the
enrolment.

It installs exactly what `install-ubuntu.sh --role agent` installs — `/opt/offpatch/bin/pmagent`,
the identity in `/var/lib/offpatch`, the unit written by `pmagent service install` — so a machine
set up either way is the same machine afterwards, and `install-ubuntu.sh --status` recognises it.

Requirements on the endpoint: `curl`, coreutils (`sha256sum`, `base64`) and systemd. It refuses to
run as a non-root user, and stops without installing anything if the agent fails its SHA-256 check.

Code signing has no part here. It is an Authenticode mechanism: nothing on Linux judges an ELF
binary by its publisher, so the agent is proven by its hash instead. The signing certificate
(above) is for Windows PCs only.

Where the one command is not available — a lab server on plain HTTP, no CA, or a release that
staged no Linux agent — use:

```bash
sudo ./install-ubuntu.sh --role agent --server https://10.0.0.5:8443 \
     --token enr_… --ca ca.pem --pubkey bundle.pub
```

Later upgrades need no arguments: `sudo ./install-ubuntu.sh` keeps the role, server and keys.

## Onboarding — mass rollout

1. **One token per site and group set**, `max_uses` slightly above the machine count, short expiry:

   ```json
   {"groups":["broad","site-plant2"],"site":"plant2","expires_in_hours":168,"max_uses":450}
   ```

   Anyone with the token can enroll machines into those groups until it expires or is used up.
   Distribute it through your deployment tool's secret handling, not in scripts on shares.
2. **Windows — MSI** (`packaging/windows/`, being written; check that folder for the current
   properties and build steps). As written now: built per environment with `build-msi.ps1 -Version
   <v> -ConfigDir <dir>` where the directory holds `bundle.pub` (required), `ca.pem` and `root.pub`
   (baked into the MSI). It installs `pmagent.exe` under `C:\Program Files\offpatch\`, registers and
   starts the `offpatch-agent` service, and on first install with both properties set, enrolls:

   ```powershell
   msiexec /i offpatch-agent-1.2.0.msi SERVER=https://pm.corp.internal:8443 TOKEN=enr_… /qn /l*v install.log
   ```

   `TOKEN` is marked hidden so it is not written to the MSI log. Without `TOKEN`/`SERVER` the agent is
   installed but not enrolled. Sign the MSI before distribution. Deploy via GPO, SCCM or Intune.
   The MSI also sets the service's restart-on-non-crash-failure flag (`sc.exe failureflag
   offpatch-agent 1`), needed for agent self-upgrade (runbook 08). Agents installed with an older
   MSI need that command run once.
3. **Linux — `.deb` / `.rpm`** (`packaging/linux/`, built with `make linux-packages`): before
   installing the package, place `/etc/offpatch/enroll.env` (mode 0600) and the key files with your
   configuration management:

   ```sh
   SERVER=https://pm.corp.internal:8443
   TOKEN=enr_…
   PUBKEY=/etc/offpatch/bundle.pub
   CA=/etc/offpatch/ca.pem
   ROOT=/etc/offpatch/root.pub
   ```

   On install, if the device is not yet enrolled, the post-install script runs `pmagent enroll …
   -platform linux`, deletes `enroll.env` on success, and installs/starts the systemd unit. If
   enrollment fails it prints a message and the package install still succeeds; fix `enroll.env` and
   run `pmagent enroll …` and `pmagent service install` by hand.
4. **Track progress:** Endpoints page (filter by site/group), `GET /api/reports/endpoints.csv`, and
   audit `endpoint.enrolled` / `endpoint.enroll_denied` events.

## After enrollment

- Check owner, criticality, site and groups on the endpoint page (role `user` can edit). Changing
  groups adds the endpoint to rings of active deployments.
- First check-in sends inventory; status leaves `stale` once inventory arrives.

## Verification

- Endpoint appears with the expected hostname, OS, groups and site; status is not `stale`/`offline`
  after one check-in interval.
- `cert_not_after` is about one year ahead (TLS mode).
- Agent log shows `checked in` lines without errors.

## Offboarding

1. **Retire** in the console (Endpoint → Retire, role `user`, reason) or, signed in as a `user`:

   ```bash
   curl --cacert ca.pem -b jar -H 'X-Offpatch-CSRF: 1' -H 'Content-Type: application/json' \
     -d '{"reason":"CHG-2201 decommissioned"}' \
     https://pm.corp.internal:8443/api/endpoints/e-…/retire
   ```

   Effects: certificate and secret invalid at once; outstanding targets in active/paused deployments
   become `not_applicable` ("endpoint retired: …"); history kept; excluded from fleet totals; status
   `retired`. Retirement cannot be undone.
2. **Remove the agent** from the machine (if it still exists):

| Platform | Commands |
|---|---|
| Windows (MSI) | Uninstall "offpatch Endpoint Agent" (Programs and Features, or `msiexec /x` with the MSI) |
| Windows (manual) | `sc.exe stop offpatch-agent` then `pmagent.exe service uninstall` (it only deletes the service; stop it first) |
| Linux (package) | `apt remove offpatch-agent` / `dnf remove offpatch-agent` (the pre-remove script stops and removes the unit) |
| Linux (manual) | `pmagent service uninstall` |
| macOS | `pmagent service uninstall` |

3. Delete the state directory (`agent.json`, client key, cache). The package removal keeps
   `/var/lib/offpatch`; delete it yourself.

## Re-enrollment (rebuilt, renamed, restored, or 401)

1. Retire the old endpoint record if it is still active.
2. Stop the agent, delete (or move aside) the old state directory.
3. Enroll with a new token as above. The endpoint gets a **new** endpoint ID; its history stays
   under the old one.

## Rollback / escape hatch

- Wrong groups or site on a token: retire the endpoints enrolled with it, create a correct token,
  re-enroll. Or simply edit the endpoints' groups/site (role `user`).
- Token leaked: there is no API to revoke an enrollment token. It stops working when it expires or
  its uses are spent. Watch `endpoint.enrolled` events and retire unexpected endpoints. Keep expiry
  short.

## Evidence to keep

- Token creation events (`enrollment_token.created`: groups, site, expiry, max uses, creator).
- Enrollment events and the endpoint list per rollout wave.
- Retirement reason and change reference per decommissioned endpoint.
