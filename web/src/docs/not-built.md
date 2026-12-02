# What is not built

What DSS Patcher does not do yet, or has not yet done on real hardware. A plan should not assume any of these.

## Not yet run for real [~]

- The console upgrade has not yet run on a real bank server.
- The double-click Windows setup and the server's signing of the agent have not yet run on a real Windows PC. Both are built, and their logic is tested on Linux.
- The full Windows validation of the agent (runbook 11) is still to be done on real machines. Linux and macOS have been tested on real systems.

## Antivirus reputation [~]

The agent is not yet signed with a publicly trusted certificate. Until it is, a new release can be flagged by antivirus software, unless the server or the bank signs it and the bank trusts that certificate. See [Antivirus and code signing](/docs/dss-patcher/antivirus/).

## Not built [ ]

- A Windows MSI for the agent, and a Docker image for the server. Both are written and not built.
- macOS `.dmg` and `.zip` apps. Only `.pkg` is supported.
- Exceptions for a whole group. Exceptions are per endpoint.
- Revoking an unused enrolment token from the console. Tokens expire.
- PostgreSQL, high availability and replication across sites. One server handles about 60,000 endpoints.
- Importing a WSUS export.
- Matching MSI upgrade codes.
- Agent packages that the server signs. Packages shipped as signed agent bundles are installed exactly as built; with server signing, upgrade agents by re-running the enrolment.
