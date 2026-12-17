# Endpoints and the agent

The agent, `pmagent`, runs as a service on each endpoint. It reports inventory, downloads approved updates from its own server only, checks them again with its own pinned key, installs them with the operating system's tools, and reports every stage.

## Enrolling Windows PCs [~]

Every way starts with an enrolment token from Endpoints → Add endpoints: single use, or up to 10,000 PCs, limited by groups, site and expiry.

1. **Double-click setup, no command line.** Download `DSS-Patcher-Agent-Setup.exe` and the setup-code file into the same folder on the PC. Double-click the setup and approve the administrator prompt. The window shows the server the code points to; confirm it and click **Install**. The setup trusts the server only through the certificate fingerprint in the code, downloads and verifies the agent, enrols the PC, and installs and starts the service. It is built and tested, and has not yet run on a real Windows PC.
2. **One-line command.** Paste one line into Command Prompt or PowerShell as administrator. It pins the server's certificate, downloads and checks the agent, enrols and starts the service.
3. **Manual steps** on the same page, for locked-down machines.

Running the enrolment again repairs the agent and keeps its identity. A PC enrolled with another server, or one that trusts a certificate authority the server has replaced, enrols again by itself and keeps the old identity aside in case that fails.

## Linux and macOS [x]

A Linux endpoint installs from one pasted line too, from Agent setup → **Linux endpoint**: it checks this server against the CA fingerprint in the command before it sends the token, downloads the agent for the machine's architecture, checks its SHA-256, enrols and starts the `offpatch-agent` systemd unit. It installs exactly what `install-ubuntu.sh --role agent` installs, so either route leaves the same machine behind. Needs `curl`, coreutils and systemd; `install-ubuntu.sh --role agent` still works where those are missing or the server has no CA.

Code signing does not apply on Linux — it is a Windows mechanism — so the agent is proven by its hash instead.

macOS: a launchd service, from the documented `pmagent enroll` steps. `.deb` and `.rpm` packages are also built. Endpoints connect by IP address, so no DNS or hosts-file entry is needed.

## Machine identity [x]

The server's internal certificate authority gives each machine its own client certificate, which renews itself in its last 30 days. Retiring a machine stops its certificate at once and keeps its history.

## Inventory and status [x]

- Windows KBs, MSI and Apps & features entries (64-bit and 32-bit), per-user, Store and MSIX apps; Linux packages; macOS receipts and apps; hardware, OS build, and whether a restart is pending.
- One status per machine: compliant, updates available, Windows no longer updated, restart needed, failed, not compliant, offline, inventory stale, lost after install, waiting for first check-in, or retired. A machine that stops reporting is never shown as compliant.
- What is missing: each machine is matched against the newest winget apps and Windows cumulative updates, including ones not yet imported (Patches → Needed).

## How the agent protects itself and the PC [x]

- It never contacts the internet: only its own server, over TLS pinned to that server's certificate.
- It has no remote command execution.
- On Windows, its program and state folders belong to SYSTEM and Administrators only. Junctions, links and folders someone else created are refused or moved aside.
- The Windows service is repaired in place and never deleted. Re-running the enrolment undoes a "Disabled" start type.
- `pmagent.exe` carries the publisher's details: Company "Dataspace Security", Product "DSS Patcher", the version and the DSS Patcher icon, visible in Explorer and in antivirus consoles.

## Installing [x]

- **Windows**: `wusa` for MSU (DISM as a fallback), `msiexec` with a verbose log, silent EXE installers, MSIX for all users, per-user installers in each signed-in session, portable apps with an Apps & features entry.
- **Linux and macOS**: `dpkg`, `rpm`, `installer`.
- Running apps and their services are closed first and started again afterwards.
- Failures are explained: installer exit codes are mapped, and the reason is read from the Windows CBS or MSI log.
- A fresh inventory is sent about 20 seconds after an install, so the machine shows as verified quickly.

## Agent upgrades [x]

A new agent arrives as a signed agent package, approved by bank admins and deployed in rings like any patch. The agent swaps its own program and the service manager restarts it. The old program is put back if the new one does not start. Re-running the enrolment on a PC also installs the server's current agent.
