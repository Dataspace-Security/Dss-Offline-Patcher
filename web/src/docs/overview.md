# DSS Patcher

DSS Patcher keeps endpoints patched in networks with no internet access: banks, critical infrastructure, defence. Updates are downloaded on a connected machine, signed, carried one way into the isolated network, checked again, approved by people, and installed by an agent on each endpoint. Every step is recorded in a tamper-evident audit log.

Release **0.10.27** (agent 0.10.7), 2 December 2026. It is separate from the patch management built into Dataspace One: DSS Patcher runs entirely on the bank's own servers and never needs the internet inside the bank.

## The three programs [x]

| Program | Where it runs | Job |
|---|---|---|
| `pmctl` | Connected (acquisition) zone | Finds, downloads, checks and signs updates, then sends them across the boundary |
| `pmserver` | Isolated management zone | Intake, quarantine, approval, repository, deployments, reports, audit, web console, upgrades |
| `pmagent` | Each endpoint: Windows, Linux, macOS | Inventory; downloads from the server only; re-verifies; installs; reports |

## Two layouts [x]

- **Single server** (`--role all`). Server, console, downloader and backups on one Ubuntu machine. An egress lock lets only the downloader's account reach the internet.
- **Two machines.** An internet-facing downloader (`--role acquisition`) and an isolated server (`--role server`), with a one-way transfer between them: a data diode or a drop folder.

## What never changes [x]

- Quarantined content is never served to endpoints.
- Every update is verified twice: by the server, and again by the agent with its own pinned key.
- Agents never reach the internet, and there is no Windows Update fallback.
- The agent has no remote command execution. The only instruction it accepts is "install package X from deployment Y".
- Bundles cannot be replayed: sequence numbers only go up, and every bundle expires within 90 days.
- People approve updates, with several approvers where the bank requires it.
- The audit log is hash-chained, so editing the database is detectable.

## Where to start

1. Install the server: `sudo ./install-ubuntu.sh` on Ubuntu 22.04, 24.04 or 26.04 (runbook 01 in the product repository).
2. Read [Getting updates](/docs/dss-patcher/acquisition/) to set what the downloader fetches.
3. Enrol the first PCs from [Endpoints and the agent](/docs/dss-patcher/endpoints/). Before rolling out widely, agree the antivirus exceptions in [Antivirus and code signing](/docs/dss-patcher/antivirus/) with the bank's security team.
4. Approve and deploy from [Server and deployments](/docs/dss-patcher/server/).

How every update is checked on its way is on [Verification, end to end](/docs/dss-patcher/verification/). What is not built yet is on [What is not built](/docs/dss-patcher/not-built/).
