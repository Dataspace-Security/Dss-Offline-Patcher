# Security, audit and compliance

Who can do what, how sign-in is protected, what the audit log proves, and the reports an auditor receives.

## Roles [x]

Viewer, User, Admin (the bank) and Super admin (the vendor). The server enforces every role, and every refused action is recorded. The console only shows each role what it can use.

## Sign-in [x]

- Local accounts use an email and password plus an authenticator app, which is required by default. There are 10 one-time recovery codes, and authenticator secrets are encrypted at rest.
- Lockouts per address and per account, rate limits, and no hint of which emails exist.
- On first start, the default password must be changed. An optional one-time setup code can be required, and `pmserver reset-admin` recovers access from the server.
- Single sign-on through OIDC: AD FS, Entra ID, Okta, Keycloak. Roles come from groups.
- Nobody can change their own account, and the last super admin cannot be removed.

## Audit [x]

- Every administrative and deployment action is written to an append-only log in which each entry carries the hash of the one before.
- The Audit page filters and verifies the chain, and exports it to PDF. A lifecycle export covers one patch from its arrival to verified endpoints.
- The log can be exported to WORM storage with signed checkpoints, which also detects a fully rewritten chain.
- Upgrades are recorded too: who asked, what happened, and any upgrade that was not asked for in the console.

## Reports [x]

- Compliance by severity against deadlines: critical 7 days, important 30, moderate 60, low 90. Machines that need an update but were never targeted count as outstanding.
- Reports on compliance, deployments (with who created and who approved them), endpoints, and the evidence for each machine and package, as CSV and PDF.
- An auditor compliance report as a PDF with a signed evidence archive, mapped to SOC 2, ISO 27001 and Indian banking regulators (RBI, SEBI, IRDAI, PFRDA, CERT-In). Regulatory rows stay "not assessed" until a reviewer records them.

## Alerts [x]

More than 25 kinds, for example a paused rollout, a machine lost after an install, a compromised key, a failed signature check, stale endpoints, an expiring or future-dated certificate, or a pending approval. They are delivered in the console, by email (internal SMTP), by SMS, and to a SIEM webhook, only to systems inside the isolated network.
