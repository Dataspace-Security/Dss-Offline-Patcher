# Verification, end to end

Every update is checked at each hand-over, by a different program each time. Nothing that fails a check moves on.

## The chain [x]

| Step | Where | What is checked | On failure |
|---|---|---|---|
| 1. Source | Downloader | Only allowlisted official hosts, also on every redirect. For winget, the index carries Microsoft's signature under Microsoft's own root | Refused. For winget, no fallback after a failed signature |
| 2. Download | Downloader | SHA-256 equals the vendor's published hash; Authenticode, Developer ID or MSIX signature; revocation; the pinned signer | Item refused, retried next run |
| 3. Bundle | Downloader | A manifest lists every file's SHA-256, signed with the bank's Ed25519 key (file or HSM), with a sequence number and an expiry | Not built |
| 4. Transfer | Boundary | One way only; signed receipts are reconciled | Missing bundles are flagged |
| 5. Intake | Server | Signature against trusted keys, sequence increasing, not expired, ID unique, every SHA-256, safe unpacking, optional virus scan | Rejected, kept as evidence, alert raised |
| 6. Quarantine | Server | Never served to endpoints | Not applicable |
| 7. Approval | Server | People, with per-severity approvers and optional separation of duties; audited | Not deployable |
| 8. Repository | Server | Stored read-only under its SHA-256 | Not applicable |
| 9. Deployment | Server | Two-person approval, rings, automatic pause, windows | Paused |
| 10. Download to the PC | Agent | Only from its own server, over TLS pinned to the server's certificate, with the machine's client certificate | Retried |
| 11. Before install | Agent | The manifest signature with the agent's own pinned key, every SHA-256, the code signature, no external URLs | Refused, critical alert |
| 12. After install | Agent and server | Health checks; verified only when the machine's inventory shows the update (KB, version or Windows build) | Flagged, rollout paused |
| 13. Evidence | Server | Every step in the hash-chained audit log; a lifecycle export per patch | Audit verification fails |

## Two independent checks [x]

The server checks a bundle when it arrives. The agent checks the same package again, with the signing key it pinned when it was enrolled, before running anything. A server that was tampered with cannot make an agent install something the bank's key did not sign.

## Verified means installed [x]

A target counts as verified only when the machine's own inventory shows the update: the KB, the installed version, or the Windows build number. An installer's "success" exit code is not enough.
