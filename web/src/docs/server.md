# Server and deployments

The isolated server, `pmserver`, receives bundles, keeps them in quarantine, lets people approve them, and rolls them out in stages. Endpoints download only approved content, over mutual TLS.

## Intake and quarantine [x]

- The server watches its inbox and keeps an evidence copy of every bundle, including rejected ones.
- It unpacks safely, refusing files that try to escape their folder.
- It checks the bundle format, the Ed25519 signature against trusted keys, every file's SHA-256, the sequence number, the expiry and duplicate IDs.
- An optional virus-scan hook (for example ClamAV) and inbox rate limiting.
- Quarantined files are never served to endpoints.

## Catalog and approval [x]

- A package is quarantined, then approved or rejected, and later revoked if needed.
- Each package shows its title, KB or product code, severity, applicability, what it supersedes, its prerequisites, its signer, its size and its SHA-256.
- Every approval needs a reason. Several approvers can be required per severity, and the same person cannot approve twice. Separation of duties is optional.
- Superseded or revoked packages can be deleted to free space. Only one copy of each approved patch is kept.

## Staged rollouts [x]

- 1 to 10 stages (rings), each targeting endpoint groups. Advance by hand, or automatically when a stage finishes within its failure limit.
- A stage pauses itself when failures pass the limit. Retries go from 0 to 10, and "installer busy" does not use one up.
- Pause, resume, cancel, retry failed machines. Cancelling or pausing also stops a download already in progress.
- Emergency deployments need a justification and go first. **Patch this** deploys to every compatible machine that needs the update.
- Every deployment and rollback waits for approval by someone other than its creator. Agent upgrades are approved by bank admins only.

## Scheduling and network limits [x]

- A deployment window and an optional deadline. Maintenance windows per group, with days, times, time zone and whether a restart is allowed.
- A restart policy (never, in a window, or at the deadline), with a 10-minute warning.
- Limits on how many machines download at once, fleet-wide and per site, and a speed limit per machine or per site.

## Install safety [x]

- Before installing, the agent checks free disk space and, on laptops, the battery. A failed check defers the install instead of failing it.
- After installing, health checks confirm a service is running or a port is listening. There are no arbitrary commands.
- A machine that goes silent after installing raises a critical alert and pauses the rollout. An install the inventory has not confirmed after 6 hours is flagged.
- Prerequisites get their own linked deployment first.

## Rollback and exceptions [~]

Roll back creates an uninstall deployment with the same stages and approvals. It works for MSU, MSI, DEB, RPM, portable apps and EXE installers that register a silent uninstall. It is not possible for macOS `.pkg`, MSIX and per-user installers, and the console says so.

Exceptions are per endpoint, with an owner, a reason, compensating controls and an expiry of at most a year. They are never counted as patched. Group-wide exceptions are not built.

## Live progress [x]

Each machine reports its stage as it happens: downloading, verifying, installing, restart needed, verified. A failure shows the reason and the installer's exit code.
