# Getting updates

The downloader, `pmctl`, runs in the connected zone. It finds updates, downloads them only from official sources, checks them against the vendor's checksums and signatures, and packs them into a bundle signed with the bank's own key.

## Windows updates from Microsoft [x]

- **MSRC feed** (`pmctl msrc`): each month's KBs with severity and CVE count, filtered to your Windows products and architecture.
- **Microsoft Update Catalog**: finds the exact KB file for a product, architecture and build range, downloads it and checks it.
- **Cumulative updates**: servicing stack and checkpoint updates are added as prerequisites automatically, in order. Last month's cumulative update is skipped once this month's is available.
- **Build check**: the server confirms a cumulative update by the Windows build number the machine reports.

## Third-party applications [x]

- **winget catalog**: about 16,600 apps. The newest version is tracked and imported in the right installer form.
- **Installer types**: MSI; EXE (Inno Setup, NSIS, WiX Burn, plain EXE with a documented silent switch); MSIX; per-user installers; portable apps; installers that need the other files in their zip.
- **Known silent switches** for apps whose winget entry does not document them.
- **Oracle Java**: the download that keeps the update under Oracle's no-fee terms.
- **Vendor links** (`pmctl fetch-url`): any MSI, MSU, DEB, RPM or PKG from a vendor URL, accepted only if it matches the SHA-256 you supply.
- **Linux and macOS**: `.deb`, `.rpm` and `.pkg`.

## App details from Microsoft's own CDN [x]

App details come from the same source the `winget` client uses, `cdn.winget.microsoft.com`, checked end to end:

1. The index must carry Microsoft's Windows Store signature under Microsoft's own root certificate, pinned by fingerprint. A certificate authority the machine trusts for other reasons, such as a TLS-inspecting proxy, can never vouch for it.
2. Its signed block map vouches for the index database.
3. The index vouches for each app's version list, the version list for each manifest, and the manifest for the installer's SHA-256.

GitHub is only a fallback when the CDN lacks an app version. A hash mismatch, or an index that fails its signature check, never falls back: winget items wait for the next run, with a SECURITY warning in the run report.

## Checks on every download [x]

- The SHA-256 must match the vendor's or winget's published hash.
- Code signatures are checked: Windows Authenticode (also from Linux), macOS Developer ID and notarization, and MSIX.
- The signing certificate is checked against its revocation list.
- The first signer seen for each app is remembered. A later version signed by someone else is refused until an operator approves it.
- Downloads come only from an allowlist of official hosts, checked again on every redirect.

## Retries, limits and site health [x]

| What | Limit |
|---|---|
| Attempts per request | 3, or 5 once the site answered HTTP 429 |
| Wait between attempts | 2, 8, 18, 32 seconds, each randomly 0.5× to 1.5× |
| The site's `Retry-After` | Honoured up to 2 minutes. A longer wait fails the item for this run and pauses the site |
| Requests to one site at once | 4 |
| Circuit breaker | 5 failures in a row pause that site for the rest of the run |
| Never retried | 404 and other 4xx, certificate errors, a full disk, a hash or signature mismatch |

Every run report has the health of each site. `pmctl doctor` checks every site the downloader uses (DNS, proxy, TLS including inspection, HTTP) and names the cause of a failure.

## Signed bundles [x]

- `pmctl keygen` creates the Ed25519 signing key. It can stay in a file or in an HSM through an external signer command.
- `pmctl build` packs updates into a signed `.pmb` bundle, splitting large runs automatically.
- Every bundle has an increasing sequence number, a unique ID and an expiry of at most 90 days.
- Root-signed trust documents rotate or revoke signing keys. A key revoked as compromised revokes its packages on the server.

## Unattended runs and requests [x]

- `pmctl auto` runs hourly: check feeds, download, verify, build, sign and send. It is safe to interrupt, and anything that failed is retried on the next run.
- The auto-download policy is set in the console by the super admin and approved before it takes effect.
- People ask for packages from the console. A failed import says when it will be retried, and super admins get **Try now**.
- After each run the downloader sends a signed status report, shown on the Acquisition page.

## Across the boundary [x]

A drop directory stands in for a data diode, or any vendor gateway command does the transfer. Every send has a signed receipt that the server reconciles. The isolated server never sends anything back.
