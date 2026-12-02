# Release history

What changed in each DSS Patcher release from 0.10.15 to 0.10.27. The agent's version only changes when the agent itself changes.

## 0.10.15 to 0.10.27

| Release | Agent | What changed |
|---|---|---|
| 0.10.15 | 0.10.2 | Old patches can be deleted. Backups never fill the disk |
| 0.10.16 | 0.10.2 | Deleting a patch frees its space. Each patch is stored once |
| 0.10.17 | 0.10.2 | A clear message when sign-in codes fail because of the server's clock or time zone |
| 0.10.18 | 0.10.2 | The installer sets the server's clock and time zone |
| 0.10.19 | 0.10.3 | Cancel and pause stop downloads already in progress. The Windows service is repaired in place, so it no longer ends up "Disabled" |
| 0.10.20 | 0.10.3 | A future-dated server certificate is reissued, with an alert. The agent describes clock errors in plain words |
| 0.10.21 | 0.10.3 | The clock is set from the network's own time sources. The server reissues future-dated certificates itself |
| 0.10.22 | 0.10.4 | A future-dated certificate authority is replaced automatically, and PCs enrol again by themselves |
| 0.10.23 | 0.10.5 | Command Prompt enrolment fixed. A certificate authority in use is never replaced. The enrolment command explains antivirus blocks |
| 0.10.24 | 0.10.5 | GitHub rate limits handled. No false "Not picked up". The bank can sign the agent with its own certificate |
| 0.10.25 | 0.10.6 | Server upgrade from the console, with checks before and after. Double-click Windows setup. App details verified from Microsoft's CDN. Retry limits and site health. `pmctl doctor`. Try now. Signed releases |
| 0.10.26 | 0.10.7 | The agent carries Dataspace Security's publisher details, version and icon. Dependency updates |
| 0.10.27 | 0.10.7 | The server can sign the agent itself, offline, with no purchased certificate |
