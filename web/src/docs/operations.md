# Running the server

Installing, backing up, monitoring and finding your way around the DSS Patcher server.

## Install [x]

- `install-ubuntu.sh` sets up a single server or the two-machine layout. It also upgrades, and has `--status`, `--uninstall` and `--purge`.
- On a single server, an egress lock lets only the downloader's account reach the internet.
- The console's name is published by mDNS (`dsspatcher.local`), so admin PCs on the same network need no DNS entry.

## Certificates and access [x]

- TLS is required. Plain HTTP is allowed only with a lab flag.
- The server runs its own certificate authority for agents.
- For browsers, the console can also use the bank's own certificate, or one from Let's Encrypt. Agents keep using the internal certificate authority.
- A console-only listener can sit behind a reverse proxy.

## Backup and restore [x]

- Backups are encrypted to the bank's own key and signed. `pmserver verify-backup` and `decrypt-backup` check and open them.
- The daily job keeps a set number of copies and deletes the oldest when disk space runs low.
- A verified backup is taken before every upgrade.

## Monitoring [x]

- The Server page shows the version, uptime, security settings, signing keys, storage, intake, audit and agent settings, and the software upgrade.
- A Prometheus `/metrics` endpoint, protected by a token.
- About 2,000 check-ins a second have been measured, which is roughly 60,000 endpoints on one server.

## Console [x]

| Area | Tabs |
|---|---|
| Overview | Summary, Alerts |
| Patches | Needed, Library, Catalog, Imports |
| Deployments | Deployments, Maintenance windows, Exceptions |
| Endpoints | Endpoints, Add endpoints |
| Reports | Patch compliance, Compliance report, Report profile, Audit |
| Settings | Server (with Software upgrade), Notifications, Auto-download, Agent versions, Users |

## Quality [x]

- Pure Go with no native dependencies, so the same code builds for Linux, Windows and macOS.
- Fuzzing, a software bill of materials, govulncheck and npm audit run before each release.
- Runbooks cover install, the monthly acquisition run, key rotation, a compromised signing key, backup and restore, failed-update recovery, audit evidence, agent upgrades, onboarding and offboarding PCs, alert notifications and Windows validation.
