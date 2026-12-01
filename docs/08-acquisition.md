# 08 — Patch acquisition (connected zone)

Roadmap item **C4**. `pmctl` can now find vendor updates, download and verify them, and write the
`spec.json` entries that `pmctl build` turns into a signed bundle. Before this, an operator downloaded
`.msu`/`.msi` files by hand and wrote `spec.json` manually.

**These commands run only on the acquisition host in the connected zone.** Nothing here runs in the
isolated zone. The isolated zone still receives only signed `.pmb` bundles, and the server and agents
check them exactly as before (see 02 and 04).

Code: `internal/acquire/` (catalog client, MSRC client, downloader, spec writer) and `cmd/pmctl/fetch.go`.

## Commands

```text
pmctl msrc           -month 2026-Oct [-product "Windows 10"] [-arch x64]
pmctl catalog-search -q "<query>"
pmctl fetch          -kb KB5044273 -product "Windows 10 Version 22H2" -arch x64
                     -min-build 19045 -max-build 19045
                     [-severity critical | -msrc-month 2026-Oct]
                     [-match <title substring>] [-file <file name substring>]
                     [-package-id ID] [-product-code {GUID}]
                     -out downloads/ -spec spec.json
pmctl fetch-url      -url https://vendor/x.msi -sha256 <hex> -package-id X -title T -vendor V
                     [-kind msu|msi|deb|rpm|pkg|agent] [-kb KB… | -product-code {GUID} | -package-name N]
                     [-os windows|linux|macos] -severity important
                     [-version v] [-release-date YYYY-MM-DD] [-arch any] [-supersedes KB1,KB2]
                     [-min-build n] [-max-build n] [-file name] -out downloads/ -spec spec.json
pmctl doctor         [-config acquire.json] [-timeout 20s]
```

`pmctl doctor` checks that this host can reach every site `pmctl auto` uses: see
[Checking connectivity](#checking-connectivity-pmctl-doctor).

`fetch-url` kinds and their required flags:

| `-kind` | Inferred from | Required | `applicability.os` (default; override with `-os`) |
|---|---|---|---|
| `msu` | `.msu` | `-kb` | `windows` |
| `msi` | `.msi` | `-product-code` | `windows` |
| `deb` | `.deb` | `-package-name`, `-version` | `linux` |
| `rpm` | `.rpm` | `-package-name`, `-version` | `linux` |
| `pkg` | `.pkg` | `-package-name` (receipt id), `-version` | `macos` |
| `agent` | — (pass `-kind agent`) | `-version` (e.g. `1.2.3`) | `windows`; set `-os` for Linux/macOS agent binaries |

`applicability.editions` has no flag; add it to the spec entry by hand. `fetch` fills `prerequisites` itself for
checkpoint cumulative updates (see below); add other prerequisites by hand.

| Command | What it does |
|---|---|
| `msrc` | Reads `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/<YYYY-Mon>` and prints KB, severity, CVE count and products, so you know what to fetch. `-product`/`-arch` limit the list to matching products and work out severity for those products only. |
| `catalog-search` | Searches the Microsoft Update Catalog and prints update ID, date, classification, size, version, products and title. Only the first page is shown (up to 25 rows). |
| `fetch` | Searches the catalog for the KB and selects the **single** row that matches the KB, the `-product` text (in the title or products column) and `-arch` (in the title). If no row or more than one row matches, it fails and lists the candidates. Then it downloads the file, verifies it and adds or replaces the spec entry. |
| `fetch-url` | For third-party vendors and for Linux, macOS and agent packages. Downloads over HTTPS only. The download must match the SHA-256 you supply. Then it adds or replaces the spec entry. |

### What `fetch` writes into spec.json

| Field | Source |
|---|---|
| `package_id` | `<KB>-<arch>` (override with `-package-id`) |
| `title` | catalog title |
| `vendor` / `kind` | `Microsoft` / `msu` (`msi` if the file is an `.msi`; `-product-code` is then required) |
| `kb`, `version` | `-kb`; catalog version column (omitted when the catalog shows `n/a`) |
| `severity` | `-severity`. If not given: MSRC (`-msrc-month`), for the matching product and arch. If not given: the "MSRC severity" field on the catalog details page (with a warning). Otherwise `important` (with a warning). |
| `release_date` | catalog "Last Updated" date, as YYYY-MM-DD |
| `supersedes` | "This update replaces the following updates" on the catalog details page. If that is empty, the MSRC `Supercedence` field. Checkpoint KBs (below) are never listed here. |
| `prerequisites` | the checkpoint cumulative update KBs listed in the same download dialog (Windows 11 24H2 and later), see "Checkpoint cumulative updates" |
| `applicability` | `{os: windows, arch, min_build, max_build}` from the flags |
| `source_url` | the catalog download URL |
| `path` | the downloaded file, relative to the directory of spec.json |
| `acquired` | provenance: time, method, catalog update ID, SHA-1, SHA-256, size, and which checks passed. `pmctl build` ignores this field. |

`fetch` leaves out `file` and `vendor_signature`. `pmctl build` computes `file`. For `msu`/`msi`
entries it also fills in `vendor_signature` by running Authenticode (`Get-AuthenticodeSignature`)
on Windows, or records `not_checked` on other systems. `deb`, `rpm`, `pkg` and `agent` entries are
always recorded as `not_checked`.

Rules for writing spec.json:

- The new entry is checked with `manifest.ValidateSchema` before it is written, so a bad entry fails at
  fetch time and not later at build time.
- Other entries are kept exactly as they were, including fields `pmctl` does not know about.
- An existing entry with the same `package_id` is replaced.
- The file is written to a temp file and then renamed, so the update is atomic.
- A spec.json that is not a JSON array is never overwritten.

## Trust model

| Source | Integrity controls |
|---|---|
| Microsoft Update Catalog | All pages and downloads use HTTPS. Redirects to plain HTTP are refused, and `http://*.windowsupdate.com` links are upgraded to HTTPS. Catalog file names end in `_<sha1>.msu`, and the download dialog also gives a base64 SHA-1 `digest`. The two must agree, or `fetch` fails. The downloaded file must match that SHA-1, and the exact byte size from the search row when the update has a single file. The download dialog sometimes includes a SHA-256; when it does, that is checked too. If the catalog gives no hash at all, `fetch` refuses the download. |
| Authenticode | When `pmctl build` runs on a Windows acquisition host, it checks the Microsoft signature and records the result in the signed manifest. The server rejects packages recorded as `invalid`. |
| Third-party vendors (`fetch-url`) | HTTPS only. `-sha256` is required. The operator gets it from the vendor through a separate channel, such as the vendor's release notes or a signed checksum file. A mismatch deletes the download and leaves spec.json untouched. |
| Everything fetched | Treated as untrusted data. Pages are size-limited and only parsed. Downloads are only hashed and never executed. File names must be `[A-Za-z0-9._-]`. Each file is capped at 16 GiB (Windows 11 cumulative updates already exceed 4 GiB). |

SHA-1 alone is a weak hash. Here it binds the file to what the catalog page advertised over HTTPS.
Authenticode at build time is the vendor-level check. After build, the bundle's own SHA-256 and Ed25519
signature protect the file all the way to the endpoint.

## Downloads

- Files are written to `<out>/<name>.part`, flushed to disk, verified, and only then renamed into place.
- If the connection breaks or stalls, or the site answers HTTP 429 or 5xx, the download is retried in
  the same run (up to 3 attempts, 5 after a 429; see [Retries, limits and site health](#retries-limits-and-site-health)),
  each attempt resuming the `.part` file with an HTTP `Range` request. A full disk is not retried.
- If a run is interrupted (for example with Ctrl-C), the `.part` file is kept. The next run
  resumes it with an HTTP `Range` request.
  - If the server ignores `Range`, the download restarts from the beginning.
  - If a resumed file fails verification, it is deleted and downloaded once more from scratch.
- A stall watchdog aborts a download after 2 minutes with no data.
- A `.part` that does not fit what the server now serves (the reported size differs from the expected
  size) is deleted, so the next run starts over instead of failing on every run.
- If the target file already exists and matches the expected hash, it is reused. If it does not match
  (an unversioned vendor URL now serves a new build under the same file name, or the file is damaged),
  it is deleted and downloaded again; the new file must match the expected hash like any download.
- Page and API requests (Catalog, MSRC, winget) are retried on transport errors, timeouts, HTTP 429
  and 5xx: see [Retries, limits and site health](#retries-limits-and-site-health). A 404 is not retried.
- **Oracle JDK** (`download.oracle.com/java/<release>/...`, e.g. winget `Oracle.JDK.21`). Oracle serves
  the current update of a release only at `/java/21/latest/jdk-21_<platform>_bin.msi` and moves an
  update to `/java/21/archive/jdk-21.0.12_<platform>_bin.msi` once a newer one ships. winget manifests
  name one of the two (`internal/acquire/oracle.go`):
  - pmctl reads the SHA-256 Oracle publishes next to the `/latest/` file (`.sha256`, at most 512 bytes,
    15 s timeout). If it equals the manifest's hash, pmctl downloads from `/latest/`; otherwise it uses
    `/archive/`.
  - The other location is tried on a 404. It is also tried when an unversioned `/latest/` URL serves a
    different build.
  - Whichever URL serves the file, it must match the manifest's SHA-256. The spec's `source_url`
    records the URL that served it.
  - An update that neither location serves is reported as **unsupported**, with the reason, and is
    not retried as a failure. It is not available under Oracle's No-Fee Terms. Example: Oracle JDK 21
    from 21.0.13 (October 2026) is under the OTN license and only downloadable with an Oracle account,
    although winget lists `Oracle.JDK.21` 21.0.13.0 with an `/archive/` URL Oracle never published.
    Import an earlier no-fee update, or an OpenJDK build such as Eclipse Temurin or Microsoft OpenJDK.

### Checkpoint cumulative updates

From Windows 11 24H2, a cumulative update can require a **checkpoint** cumulative update to be installed
first, and the catalog download dialog lists both `.msu` files. `fetch` picks the file whose name
contains the KB (or `-file`) as the package, and packages **every other `.msu` that names its own KB**
as a separate package `<checkpoint KB>-<arch>` (same severity, release date and applicability, verified
by the catalog SHA-1 like the main file). The main package lists those KBs in `prerequisites`; the
isolated server holds it back on endpoints that do not have them yet. Checkpoint KBs are never put in
`supersedes`. Any other extra file (not `.msu`, or without its own KB) is skipped with a warning.
`pmctl auto` does not download or send a checkpoint package again once it was delivered (it stays a
prerequisite of later updates).

### Retries, limits and site health

Every request of a `pmctl auto` run (pages, APIs, winget details, installer downloads, redirects
included) goes through one per-run layer (`internal/acquire/hosthealth.go`, `http.go`):

| What | Limit |
|---|---|
| Attempts per request | 3; 5 once the site answered HTTP 429 |
| Wait between attempts | 2 s, 8 s, 18 s, 32 s, each randomly 0.5× to 1.5× (so parallel workers do not retry together) |
| Server's `Retry-After` | honoured when longer than that wait, up to 2 minutes. A site asking for longer is not waited for: the item fails at once with "the site asked to wait 1h0m0s (more than the 2m0s limit), next run will retry", and the site is paused |
| Requests to one site at once | 4 (a slot is held until the response is read, so a long download counts) |
| Circuit breaker | after 5 failed attempts in a row to one site (connection errors, timeouts, HTTP 429, 5xx), the site is **paused for the rest of the run**: further requests fail at once ("raw.githubusercontent.com paused for the rest of this run: 5 failed attempts in a row (last: HTTP 429)") and are retried next run. Any successful answer (including a 404) resets the count. Requests refused by the network policy, and runs cancelled by us, do not count |
| Not retried | 404 and other 4xx answers, the network policy's refusals, a paused site, the policy's per-run download limit, certificate errors (untrusted, expired, wrong name), a full disk, a hash or signature mismatch |

5 attempts is the 429 budget of a single request, so one rate-limited request may use all of its
retries before its site is paused. Other sites are not affected by a paused one. Every run starts
with all sites available.

**Site health in the run report.** The report (`pmctl auto` output and `auto-log.jsonl`) has
`source_health`: per site, `requests` (attempts), `failures`, `rate_limited`, and `paused` with
`pause_reason`. Each site with failures also adds a warning, which the console shows with the run:
`site raw.githubusercontent.com: 5 of 7 requests failed (5 rate-limited); paused for the rest of the run: ...`.

### Checking connectivity: `pmctl doctor`

Run it on the acquisition host when downloads fail, after a firewall or proxy change, or before
going live:

```text
$ pmctl doctor -config /etc/offpatch/acquire.json
SITE                                  DNS     PROXY  TLS ISSUED BY                    HTTP  TIME    RESULT
cdn.winget.microsoft.com              2 addr  none   Microsoft TLS G2 RSA CA OCSP 02  206   31ms    ok
raw.githubusercontent.com             8 addr  none   YR1                              404   25ms    ok
www.catalog.update.microsoft.com      2 addr  none   Microsoft TLS G2 RSA CA OCSP 16  200   893ms   ok
api.msrc.microsoft.com                2 addr  none   GeoTrust TLS RSA CA G1           404   1.006s  ok
catalog.s.download.windowsupdate.com  4 addr  none   Microsoft TLS G2 ECC CA OCSP 02  206   64ms    ok
download.microsoft.com                2 addr  none   Microsoft TLS G2 RSA CA OCSP 04  400   26ms    ok

TLS inspection: not detected.
Proxy: none (HTTPS_PROXY / NO_PROXY not set).
6 of 6 sites reachable.
```

- **Sites:** the winget index, the winget manifests, the Catalog and its download host, MSRC,
  download.microsoft.com, the hosts of the configured `apps`, and the exact names in
  `allowed_source_hosts`. Without a config file it checks the built-in sites.
- **One request per site**, no retries: a 1-byte range request through the same guarded client as
  `pmctl auto`, so the winget index is not downloaded and rate limits are not spent. Any answer from
  200 to 499 means reachable (a 404 for the probe address is fine).
- **Causes it names:** DNS failure, proxy login required (407), rate limited now (429, with
  `Retry-After`), the site's own error (5xx), a timeout (a firewall dropping the connection), a
  certificate not trusted (a TLS-inspecting firewall whose CA is not installed here), a certificate
  for another name, an expired certificate (with this machine's clock).
- **TLS inspection** is reported as likely when a certificate comes from a known inspecting
  firewall or proxy (Fortinet, Palo Alto, Zscaler, Sophos, Check Point, Forcepoint, Netskope, Trend
  Micro, ...), or when every site has a certificate from the same issuer (GitHub and Microsoft use
  different public CAs). It does not weaken pmctl's checks (signatures and SHA-256), but the firewall
  must allow these sites and its CA must be trusted by this machine.
- Exit code 0 when every site is reachable, 1 otherwise.

## Limits and known gaps

- **The catalog has no official API.** `fetch` and `catalog-search` scrape `Search.aspx`,
  `DownloadDialog.aspx` and `ScopedViewInline.aspx`. If Microsoft changes those pages, parsing fails with
  `unexpected Microsoft Update Catalog page format`. It fails clearly rather than picking a wrong file.
  To check the scraper, run the live smoke test (it reads pages and sends one HEAD request; it never
  downloads a payload):
  `go test -tags live -run Live -v ./internal/acquire/`. You can choose what it checks with
  `LIVE_KB`, `LIVE_PRODUCT` and `LIVE_MONTH`.
- `pmctl` sends `Accept-Language: en-US`. Without it, the catalog translates titles based on where the
  client is, and product/arch matching breaks.
- Only the first page of search results is read (25 rows). A KB search normally returns far fewer.
- One file per package. When an update lists several files, `fetch` picks the file whose name contains
  the KB, or the one you name with `-file`; checkpoint `.msu` files become their own packages (above).
- `fetch` (Microsoft Update Catalog) handles `.msu` and `.msi` files. `fetch-url` also handles
  `deb`, `rpm`, `pkg` and `agent` packages. There is no feed integration for Linux distributions
  or macOS vendors: you choose the URL and supply the SHA-256.
- Importing a WSUS export (WsusContent plus metadata) is **not implemented**.
- No automatic monthly selection. You decide what to fetch from the `msrc` output.
- Authenticode is checked only for `msu`/`msi` and only when `pmctl build` runs on Windows. Otherwise
  the manifest records `not_checked`.

## Example monthly workflow (Patch Tuesday)

```sh
# 1. What shipped this month for our fleet?
pmctl msrc -month 2026-Oct -product "Windows 10 Version 22H2" -arch x64

# 2. Optional: look at the catalog rows for a KB
pmctl catalog-search -q KB5126657

# 3. Fetch each needed KB (severity comes from MSRC for this product)
pmctl fetch -kb KB5126657 -product "Windows 10 Version 22H2" -arch x64 \
    -min-build 19045 -max-build 19045 -msrc-month 2026-Oct \
    -out acq/downloads -spec acq/spec.json
pmctl fetch -kb KB5127683 -product "Windows 10 Version 22H2" -arch x64 \
    -min-build 19045 -max-build 19045 -msrc-month 2026-Oct \
    -out acq/downloads -spec acq/spec.json

# 4. Third-party app (SHA-256 copied from the vendor's release notes)
pmctl fetch-url -url https://downloads.acme.example/agent/acme-agent-2.2.msi \
    -sha256 3f5c...e1 -package-id AcmeAgent-2.2 -title "Acme Endpoint Agent 2.2" -vendor Acme \
    -kind msi -product-code {11111111-2222-3333-4444-555555555555} -version 2.2.0 -severity important \
    -out acq/downloads -spec acq/spec.json

# 5. Review acq/spec.json, then sign (on Windows, Authenticode is recorded here)
pmctl build -key acq/bundle.key -spec acq/spec.json -out acq/out/2026-10.pmb -config acq/acquire.json
pmctl inspect -bundle acq/out/2026-10.pmb -pub acq/bundle.pub
pmctl send -bundle acq/out/2026-10.pmb -to <drop dir>
```

Running a `fetch` again is safe. A verified file is reused and its spec entry is replaced. To leave a
package out of the next bundle, remove its entry from spec.json.

### Bundle sequence numbers (`pmctl build` and `pmctl auto`)

The isolated server accepts a bundle only if its `sequence` is above the last one it accepted for that
`source`. The next sequence comes from a **sequence state file** (`{"sequences": {"<source>": N}}`):

- `pmctl auto` uses `sequence_state` from `acquire.json` (default `<work_dir>/sequence.json`).
- `pmctl build` uses `-state` (default **`./.pmctl-state.json` in the current directory**), or, with
  `-config acquire.json`, the same `sequence_state` and `source` as `pmctl auto`. **Use one state file per
  source for both**; otherwise a manual bundle reuses numbers the server has already seen and is
  rejected as a replay. `pmctl build` warns when its state file has no sequence for the source but
  another known state file does (`./.pmctl-state.json`, `./sequence.json`, `./work/sequence.json`, or
  the `sequence_state` of `./acquire.json`).

Rules: the number is reserved under a lock file (`<state>.lock`) and written (temp file, fsync, rename)
**before** the bundle is signed, so two builds never share a number; a build that fails afterwards
leaves a gap, which the server accepts. The stored value never decreases. `-seq N` must be above the
stored value. A state file that cannot be parsed stops the build (it never restarts at 1): repair it by
hand with a value above the last bundle sent.

## Unattended acquisition: `pmctl auto`

`pmctl auto -config acquire.json` does the whole monthly run on its own, and is meant to run from a schedule on the acquisition host:

1. **Microsoft:** for each product in `microsoft.products`, it reads the MSRC release for the current month and the `months − 1` before it. It keeps the KBs at or above `min_severity` and **drops a KB that another candidate supersedes**, so last month's cumulative update is not fetched once this month's is out, but only once the superseding KB is available (fetched in this run or sent earlier): if this month's update fails, last month's is fetched meanwhile, with a warning. A checkpoint prerequisite is never dropped. It then fetches each remaining KB from the Update Catalog, with the same verification as `pmctl fetch`, including its checkpoint packages.
   - The **newest** month returns 404 until Patch Tuesday; that is a warning, not an error.
   - Any other MSRC error (after retries), or no month readable at all, is a failure: the Microsoft feeds show `failed`, the run report lists it under `failures.msrc`, and the run is `partial` (exit 2), so an unread feed never looks like "nothing new".
2. **Third-party apps:** for each entry in `apps`, it reads the current version from the vendor feed (`version.url` with `json_path` or `regex`). If that version was not sent before, it downloads `download_url` (`{version}` is substituted) and verifies it. Two verification modes:
   - `sha256`: the vendor's checksum document (`url`, plus an optional `regex` or `json_path`; by default it finds the `<hash>  <file>` line). **Preferred.**
   - `authenticode_signer`: for vendors that publish no checksum. The file is accepted only if Windows reports a Valid Authenticode signature from that signer. Requires a Windows acquisition host.
   - `pkg_signer`: for macOS `.pkg` installers with no published checksum. The file is accepted only if `pkgutil --check-signature` reports a valid, notarized Developer ID signature whose certificate contains this text. Include the Team ID, e.g. `Developer ID Installer: Google LLC (EQHXZ8M8AV)`. Requires a macOS acquisition host.

   For `.pkg` files, pmctl reads the version **inside the installer** and labels the package with it, because vendor feeds can run ahead of a fixed download link. A mismatch is reported as a warning. Set `label_from_pkg: true` when the feed value is only a change trigger (a release tag or build number such as Office `16.114.26101123` or Brave `1.97.59`); the package then takes the app version from the installer without a warning.

   An app without any of these is refused at config load; unverified downloads are never accepted. For `.msi` installers whose product code changes per version, set `product_code_from_msi: true`, or give a fixed `product_code`. pmctl reads the product code from the MSI's Property table itself (pure Go, `internal/msi`), on Linux, macOS and Windows alike.

   An app with a winget package id can also set `"winget_id": "Vendor.App"`: the app is then listed in the console's Library (see [The Library](#the-library-update-intelligence)).
3. **Each package is checked on its own** before building: the payload must exist, the manifest schema must pass, and on a Windows acquisition host its Authenticode status must not be invalid (e.g. `NotSigned`). A package that fails is left out with the reason under `failures` (retried next run); the rest is still built and sent. Without this, one bad package would make the server refuse the whole bundle.
4. It builds signed bundles from everything new, named after their bundle IDs: **one bundle, or several** when the pending packages exceed `max_bundle_bytes` (default 28 GiB, below the server's 32 GiB) or `max_bundle_packages` (default 450, below the server's `max_files` 500). Packages keep their order (checkpoint prerequisites first). Each bundle gets its own sequence. A single package larger than `max_bundle_bytes` is a failure. Before building, the run directory's volume must hold twice the pending bytes plus a 2 GiB reserve.
5. Each bundle is **sent automatically** through the configured adapter (`send.via`: `dropdir` or `command`) with a signed receipt, and the receipt is appended to `send.log`. If a send fails, the remaining bundles are not sent; their packages are retried next run.
6. A bundle's packages are recorded as done in `work_dir/state.json` **right after that bundle was sent**, before anything else happens. If the bundle was delivered but the receipt or the sender log failed, that is a warning and the packages are still done (a resend would only be a duplicate). Anything that failed (download, verification, build, send) is retried on the next run. Each run appends a JSON report to `work_dir/auto-log.jsonl` (`bundles` lists every bundle ID sent).

Other behaviour:

- **Overlapping runs:** a lock file (`work_dir/.auto.lock`) prevents them. It records the owner's pid, and the owner refreshes its time stamp every minute. A lock is taken over only if it has not been refreshed for 15 minutes **and** its pid is not running (or it is older than `run_timeout` + 1 h, i.e. the pid was reused).
- **Timeouts:** the whole run stops after `run_timeout` (default `6h`): what was delivered stays recorded, the rest is reported as failed and retried. An `exec:` signer call is killed after 60 s; a `command` transfer after `send.timeout` (default `2h`). The shipped systemd unit and Task Scheduler task allow 7 h, so pmctl stops itself first.
- **Stopping:** SIGINT/SIGTERM (Ctrl-C, `systemctl stop`) stop fetching; delivered packages are saved to `state.json` and the status report is still sent.
- **Corrupt `state.json`:** the run stops with an error instead of treating every package as new (which would fetch and send everything again). Restore it from a backup or repair the JSON.
- **Retention:** at the end of each real run, `runs/<time>-*/` directories (spec and bundles as built) older than `keep_runs_days` (default 14) are deleted, as are the `downloads/` files of packages sent more than `keep_downloads_days` (default 14) ago (unless the current run uses them) and `.part` / unverified leftovers not touched for that long. A negative value keeps everything.
- **Drop directory:** a `<name>.part` left by an interrupted send is removed once it is older than 1 h; a younger one is treated as a send in progress and the send fails (retried next run).
- **Exit codes:** `0` means sent, or nothing new. `2` means some items failed, or a feed (MSRC, update intelligence) could not be read; they are retried. `1` means the run failed (e.g. build or send).
- **`-dry-run`:** checks the feeds and prints what would be fetched. It downloads, builds and sends nothing.
- **Approval is unchanged:** bundles still arrive in quarantine on the isolated side and still need approval there. Automation only removes the manual download work.

`acquire.json` keys for these limits (all optional):

| Key | Default | Meaning |
|---|---|---|
| `github_token_file` | — | file with a GitHub token (any account, no scopes), one line, mode 0600. Sent only to GitHub's hosts (`raw.githubusercontent.com`, `api.github.com`, `github.com`): GitHub then allows far more manifest requests per hour than for anonymous clients. Rarely needed now that winget details come from Microsoft's CDN (below); it helps only for the GitHub fallback |
| `max_bundle_bytes` | `30064771072` (28 GiB) | maximum size of one bundle; keep it below the server's `max_bundle_bytes` (32 GiB) |
| `max_bundle_packages` | `450` | maximum packages per bundle (1–500; the server's `max_files` is 500) |
| `run_timeout` | `"6h"` | deadline for the whole run |
| `send.timeout` | `"2h"` | `command` adapter: kill the gateway command after this long |
| `keep_runs_days` | `14` | delete run directories older than this (negative: keep) |
| `keep_downloads_days` | `14` | delete downloads of packages sent longer ago than this (negative: keep) |
| `expected_ubr` | `false` | record `expected_ubr` in Windows cumulative update packages (server verifies by build revision). Enable only after every agent runs 0.6.5 or later: agents up to 0.6.2 refuse bundles with the field. `pmctl fetch -expected-ubr` is the manual equivalent. |

`send.command` and `exec:` signer commands are split on spaces; quote a path that contains spaces:
`"command": "\"C:\\Program Files\\Gateway\\push.exe\" --to outbound {file}"`.

Files: [packaging/acquisition/acquire.example.json](../packaging/acquisition/acquire.example.json) (Windows 10/11/Server 2022, Firefox with Mozilla's SHA256SUMS, Chrome with Authenticode), [register-task.ps1](../packaging/acquisition/register-task.ps1) (Windows Task Scheduler, daily 03:00), and [offpatch-acquire.service](../packaging/acquisition/offpatch-acquire.service) + [.timer](../packaging/acquisition/offpatch-acquire.timer) (systemd, daily 03:00).

**Verify the vendor URLs and regexes in the example before relying on them:** vendors change their download and checksum locations.

Tested:

- `cmd/pmctl/auto_test.go` against the recorded Microsoft fixtures and a fake vendor: dry run, first run (CU + app → one signed bundle + receipt), no-op second run, a new vendor version, checksum-mismatch refusal and retry, and the lock.
- `cmd/pmctl/robust_test.go`: sequence state (only grows, `-seq` checks, corrupt file refused, warnings, `build -config`), splitting into several bundles, checkpoint packages end to end, a package with an invalid signature left out, receipt/log failure after delivery, MSRC failure → partial, corrupt `state.json`, retention, lock takeover and refresh, quoted commands, signer timeout, supersedence only when the superseding KB is available.
- `internal/acquire/robust_test.go`: checkpoint packaging from a synthetic two-file download dialog (`testdata/downloaddialog-checkpoint.html`), stale same-name file replaced, mismatched `.part` dropped, retries on 503, 404 detection. `internal/transfer/robust_test.go`: stale `.part` in the drop directory, gateway command timeout.
- A live **dry run** (read-only) against the real MSRC feed and the Firefox/Chrome version feeds listed the expected KBs and versions, and skipped three superseded September CUs. No live payload was downloaded.

### winget app details: Microsoft's signed index and CDN

Installer details for winget apps (requests, policy apps and the Library) come from the same place
the `winget` client itself uses: Microsoft's CDN (`cdn.winget.microsoft.com`), checked end to end
against Microsoft's signature. GitHub (`raw.githubusercontent.com`, which rate-limits anonymous
clients per address: the HTTP 429 "Import failed" items) is only a fallback.

At the start of each run (before any app is fetched), pmctl loads the winget index
(`https://cdn.winget.microsoft.com/cache/source2.msix`, about 20 MB; reused within a run and for
2 hours) and verifies every link of this chain:

1. **The index package's signature.** `source2.msix` is an MSIX package signed by Microsoft. pmctl
   checks its `AppxSignature.p7x` in pure Go: the PKCS#7 signature, the signing certificate chained
   to a Microsoft root (Microsoft Marketplace CA G 022 → Microsoft MarketPlace PCA 2011 → Microsoft
   Root Certificate Authority 2011; Windows Store code-signing usage), and the signer organisation
   `Microsoft Corporation`.
2. **The block map.** The signature covers the SHA-256 of `AppxBlockMap.xml`; the block map holds the
   SHA-256 of every 64 KiB block of every file in the package. pmctl checks every block of
   `Public/index.db` (the package's database) against it. A single changed byte is refused.
3. **The app's version list.** `index.db` holds, for each app, the SHA-256 of its version list
   (`packages/<id>/<hash>/versionData.mszyml`). pmctl downloads that file from the CDN and accepts
   it only if its SHA-256 matches.
4. **The manifest.** The version list gives, per version, the manifest's path and SHA-256. pmctl
   downloads the manifest (one merged file: installers and en-US texts) and accepts it only if its
   SHA-256 matches.
5. **The installer.** As before, the installer must match the manifest's `InstallerSha256`, and EXE,
   MSIX and portable installers must also carry a valid, pinned Authenticode signature.

So every installer detail is traced back to Microsoft's signature, not just to TLS. Each lookup is
two small requests to Microsoft's CDN, which does not rate-limit like GitHub (a live check of 214
apps took 429 requests to the CDN and none to GitHub).

**Fallback rules:**

- **GitHub is used only when the CDN cannot answer:** the index could not be loaded this run (a
  warning: "winget index not loaded (...): app details come from GitHub this run"), the app is not
  in the index, the index has no version list for it, the requested version is not listed (e.g. a
  version winget has since removed), or the CDN answers 404.
- **A failed check never falls back.** A version list or manifest whose SHA-256 differs from what the
  signed index says, an index whose signature or block map does not verify, or a bad manifest path
  is an error for that item (`winget CDN content does not match the signed index`); pmctl does not
  try GitHub instead, so an attacker cannot force the weaker path by tampering.
- `winget_manifests_url` (a mirror) or a policy-set manifests address turns the CDN off for manifests:
  pmctl then reads the configured address, as before.
- An index that does not verify is not used for the app list either: the intelligence feed reports
  it instead of sending an unverified list.

Code: `internal/acquire/wingetcdn.go` (version lists, manifests, MSZIP), `msix.go` (block map),
`authenticode/appx.go` (MSIX signature), `intel.go` (index load and reuse).

### The Library (update intelligence)

Besides the newest version of every winget package (`apps`), update intelligence carries `resolved`: installer and description details for a chosen set of packages, so the console's **Library** can show what can be imported, and how, before anyone requests it. For each package pmctl reads the newest version's winget installer manifest and its defaultLocale manifest (`<id>.locale.en-US.yaml`, else the `DefaultLocale` the version manifest names) and records:

- `publisher`, `homepage` (PackageUrl), `publisher_url`, `license`, `description` (ShortDescription). Community text: control characters dropped, length capped, https links only.
- `installers`: every installer pmctl could fetch (`arch`, `type` msi/wix/exe/inno/nullsoft/burn/msix/zip/portable, `scope`, `url`, `sha256`, `product_code` for MSIs when the manifest states it, `silent: true` for a plain `exe` whose manifest documents `InstallerSwitches.Silent`). Installers without an https URL, and MSIs without a SHA-256, are left out: pmctl could not fetch them. (Update the isolated server before pmctl: servers without EXE support refuse an intelligence document that has the `silent` field.)

**Which packages:** the configured ones (`intel.library` and the `winget_id` of `apps` entries), every app id an acquisition request ever asked for (kept in `state.json` `requested_apps`; on the first run also read from `<requests>/done/`), and a built-in list of 288 common enterprise packages (browsers, archivers, PDF readers, meeting clients, Java runtimes, Python, Git, PuTTY, WinSCP, KeePass, Wireshark, VS Code, Visual C++ runtimes, ...; `cmd/pmctl/library_common.go`). Ids missing from the winget index are skipped (a warning for configured and requested ones).

**Cost:** each package version is looked up once: entries are cached by `id@version` in `state.json` (`library`; only the newest version of each id is kept). At most 60 new lookups happen per run by default (`library_max_lookups`, up to 300; configured first, then requested, newest first, then the built-in list); the rest follow on the next runs. Each lookup is two requests to Microsoft's CDN ([above](#winget-app-details-microsofts-signed-index-and-cdn)), or to `raw.githubusercontent.com` in the fallback cases. The first HTTP 429 ("too many requests"), or a [paused](#retries-limits-and-site-health) site, stops the lookups for that run (one warning; the rest next run), and every request retries a 429 within the [limits](#retries-limits-and-site-health). Microsoft updates, configured apps, policy apps and acquisition requests are all fetched before the Library in each run, so a busy Library never delays them. A GitHub token (`github_token_file`) raises GitHub's limit for the fallback. A failed lookup is a warning (at most 10 listed, then "+N more") and is retried next run; it never marks the intelligence feed failed. The feed shows e.g. `..., 212 in the library` and `library: 212 packages (131 importable), 37 looked up`.

**Importable** (the rule the console shows; `intel.Importable`, which `acquire.LibraryImportable` and pmctl's installer choice `acquire.PickInstaller` apply too, so they always agree): "yes" if, for the architecture needed (for an app nobody has installed yet: any architecture),

1. there is an MSI-type installer (`msi`, `wix`), matched as when fetching: a neutral MSI fits x64 and x86, a 32-bit MSI fits x64. The manifest need not state a product code; pmctl reads it from the MSI. Reason `MSI installer (x64)`; or
2. there is an EXE installer (`exe`, `inno`, `nullsoft`, `burn`) for that architecture (or neutral, not arm64) with machine or unspecified scope, an https URL, a SHA-256 and a silent switch: the manifest's `InstallerSwitches.Silent`, or the type's documented default for inno, nullsoft and burn. Reason `EXE installer (inno)`. See [EXE installers](#exe-installers-kind-exe); or
3. there is an MSIX package (`msix`, `appx`) with an https URL and a SHA-256. Reason `MSIX package (provisioned for all users)`. See [MSIX packages](#msix-packages-kind-msix); or
4. there is a per-user EXE installer (`Scope: user`, otherwise as 2). Reason `per-user installer (installs for signed-in users) (nullsoft)`. See [Per-user installers](#per-user-installers-exescope-user); or
5. there is a portable app (`portable`, or a zip with `NestedInstallerType: portable`) with an https URL and a SHA-256. Reason `portable app (copied to Program Files)`. See [Portable apps](#portable-apps-kind-portable).

The first that applies wins, in this order (pmctl picks the same one). Kinds 3 to 5, and archive packages (below), need agents 0.10.0 or later.

Otherwise "no" with the reason: `EXE installer without a documented silent switch`, `EXE installer without a SHA-256 in the winget manifest`, `EXE installer URL is not HTTPS`, `MSIX package without a SHA-256 in the winget manifest`, `portable app URL is not HTTPS`, `no supported installer (pwa)`, `no installer for arm64 (only x64)`, `MSI installer without a ProductCode`. (`installs per user only` and `zip with a portable app (no installer)` are what servers and documents from before agent 0.10.0 say.) Not resolved yet: unknown. The same verdict is on every row of `GET /api/updates` and `GET /api/fleet/status` and on each app of `GET /api/endpoints/{id}/updates` (`importable`, `importable_reason`); the console shows "Can't import: <reason>" instead of the Import button, and the server refuses a request for such an app (400 with the reason, no request created).

`intel` keys in `acquire.json` (all optional):

| Key | Default | Meaning |
|---|---|---|
| `library` | `[]` | extra winget ids to describe |
| `no_library` | `false` | send no `resolved` section |
| `library_no_common` | `false` | only configured and requested ids, not the built-in list |
| `library_max_lookups` | `60` | new manifest lookups per run (at most 300) |

`pmctl intel` (manual) resolves the built-in list too, without a cache; `-no-library` skips it, `-library a.b,c.d` adds ids and `-winget-manifests-url` points at a mirror.

### Status reports and the console

After every real run (not `-dry-run`), `pmctl auto` signs a **status report** with the bundle key and sends it through the same transfer adapter (`acq-<source>-<time>.status.json`). The report covers the outcome (ok / partial / failed), each feed's latest version found, new packages, failures, warnings and the bundle ID.

On the isolated side:

- **Intake** verifies the signature against the trusted bundle keys and keeps a history.
- The console's **Acquisition** page shows the latest report per source and the run history.
- **Alerts:**
  - `acquisition_partial` and `acquisition_failed` when a run reports failures.
  - `acquisition_status_rejected` when a report's signature does not verify.
  - `acquisition_stale` when no report arrives for `acquisition_stale_after` in `pmserver.json` ("silence is not success"): default 3 h with `"deployment_mode": "single-server"` (hourly runs on the same machine), else 26 h.
- Set `"schedule": "every hour (systemd timer)"` (what the installer writes) in `acquire.json` to show the schedule on that page. The installer's `offpatch-acquire.timer` runs hourly; a run that finds the previous one still holding the run lock exits 3 ("skipped"), which the units treat as success.

The isolated server cannot start a run (there is no reverse path), so **Refresh** only re-reads the latest report. To run now, start `pmctl auto` on the acquisition host, or `launchctl kickstart gui/$(id -u)/com.offpatch.acquire` for the launchd job installed by `packaging/acquisition/install-launchd.sh`.

The console's **Server** page (`GET /api/system`) shows the management server's version, uptime, security mode, signing keys, intake state, storage, audit and agent settings. No secrets are included.

## Acquisition requests from the console

The console's **Updates** page lists everything the fleet is missing according to update intelligence: newer winget application versions and Windows cumulative updates. This includes updates that are not in the catalog yet ("not imported"). An acquisition request turns that list into work for `pmctl auto`, so nobody has to hand-write `fetch-url` specs or `apps` entries.

**The boundary stays one-way.** The isolated server never sends anything out. In production the request leaves only as a file the operator downloads in the browser and carries to the acquisition zone on approved media.

**Direct when co-located.** With `acquisition_requests_dir` set in `pmserver.json` (absolute path), the server also writes each exported request into that folder (`<request_id>.json`, temp file + fsync + rename, mode 0640) and the response says `queued_to`. Production with separate hosts keeps it **unset** (strict one-way: carry the file). Set it only when acquisition runs on the same machine — the single-server install (`--role all`) sets it to `/var/lib/offpatch-acq/requests` — or the organisation approves an outbound folder. See [07-admin-guide.md](07-admin-guide.md) §3.9.

### Workflow

1. **Select and export (isolated zone, role `user`).** On **Updates**, tick the outdated apps and missing KBs that are not imported yet. "Select all" ticks every visible row that is not in the catalog. Click **Export acquisition request**. The browser saves `acq-request-<time>-<id>.json` (`POST /api/acquisition-requests`, see [05-api.md](05-api.md)). Every export is written to the audit log as `acquisition.request_exported`, with the user, the request id, every `winget_id@version` and every `KB/arch`.
2. **Carry it across.** Move the file on approved media into the requests directory on the acquisition host: `"requests": "requests"` in `acquire.json`, or `pmctl auto -requests <dir>`. With `acquisition_requests_dir` (co-located only) the server has already put it there.
   - `pmctl auto -only-requests` handles just the requests directory: no Microsoft feeds, configured apps or update intelligence. Bundles, retention, the run lock and the status report work as usual; the report carries the warning "requests-only run" and only `request` feeds. The single-server install runs it from `offpatch-acquire-requests.path` as soon as a request appears; the hourly run still does everything.
3. **Fetch (acquisition zone).** The next `pmctl auto` run reads every `*.json` in that directory:
   - **Apps:** for each `winget_id` and each requested architecture (`x64`, `x86`, `arm64`, taken from the endpoints that have the app; for an app no endpoint has, the architecture the operator chose when importing it from the Library):
     - pmctl reads the version's winget manifest from Microsoft's CDN, verified against the Microsoft-signed index ([details](#winget-app-details-microsofts-signed-index-and-cdn)). Only when the CDN does not have it, it falls back to the winget community repository on GitHub (`manifests/<l>/<Publisher>/<Name>/<version>/<id>.installer.yaml`, falling back to the singleton `<id>.yaml`) over HTTPS.
     - It picks the **MSI** installer for that architecture (`InstallerType` `msi` or `wix`; machine scope and a neutral or en-US locale preferred). Without one it takes, in the importable rule's order, a machine-wide **EXE** installer (`acquire.PickEXE`, a `kind: exe` package: see [EXE installers](#exe-installers-kind-exe)), an **MSIX** package (`kind: msix`), a **per-user** EXE installer (`kind: exe`, `exe.scope: user`) or a **portable** app (`kind: portable`).
     - x64 endpoints fall back to a 32-bit MSI, with a warning, when no x64 MSI exists.
     - It downloads the installer over HTTPS and accepts it only if it matches the manifest's `InstallerSha256`.
     - It adds a spec entry: `kind: msi`, `product_code` from the manifest or, when the manifest states none (Microsoft Edge, for example), read from the downloaded MSI on any OS, `version` (the Apps & features `DisplayVersion` if the manifest gives one, else the winget version), and `package_name`.
     - `package_name` is the Apps & features name: the manifest's `DisplayName` if present. Otherwise it is the name the endpoints report, when they agree and it contains no version. Otherwise it is the winget name.
     - The package id is `<winget id>-<version>` (`-<arch>` when not x64).
     - Ids with characters outside `[A-Za-z0-9._-]` (`Notepad++`) or longer than 64 characters get a short hash suffix, so two packages never share an id.
   - **KBs:** each KB goes through the Update Catalog exactly like `pmctl fetch`, as `<KB>-<arch>`.
     - The request lists a KB once per architecture that misses it (x64 and arm64 machines can need the same KB number).
     - The catalog title from the intelligence selects the row.
     - The build pins applicability, unless one KB serves several builds: then the build is left open (`build: 0`).
     - `expected_ubr` (**only with `"expected_ubr": true` in `acquire.json`, default off; enable only after every agent runs 0.6.5 or later**: agents up to 0.6.2 refuse a bundle whose manifest has the field, with a critical alert): the build revision the update brings that build to (the `6899` of `26100.6899`), from the catalog title or, when the title does not state it, from the last update intelligence (`state.json` `windows_ubr`). The server then also confirms the update by the endpoint's build revision when Windows does not list the KB. The Microsoft feed (`microsoft.products`) fills it the same way for `min_build`.
   - The packages join the same signed bundle as the rest of the run and are sent automatically.
4. **Approve (isolated zone).** The bundle arrives through intake. Its packages wait in the **Catalog** as quarantined, and the Updates page's **Catalog** column changes from "not imported" to "in catalog · awaiting approval". Approval and deployment work as for any other package.

### Warnings, failures and the requests directory

- **Warnings, not failures:** items offpatch cannot package are listed under `warnings` in the run report and status report, and are not retried. Examples:
  - Installer types offpatch does not deploy (`no supported installer for x64 in winget (only pwa)`); EXE installers without a documented silent switch or a SHA-256 (`EXE installer without a documented silent switch (winget EXE installer (exe) for x64)`); an unsigned portable app; an MSIX package that is not the one winget names.
  - An EXE installer whose Authenticode signature does not verify (`the installer's Authenticode signature is not valid: ...`; the download is deleted).
  - An MSI whose Property table has no valid `ProductCode` (`MSI has no ProductCode`). A manifest without one is fine: pmctl reads it from the downloaded MSI, on any OS.
  - A version that is no longer in the winget repository.
  - A KB the Update Catalog does not list for the requested product, build and architecture.
- **Failures (retried next run):**
  - Network errors.
  - Installers that do not match `InstallerSha256`.
  - Manifests pmctl cannot parse. These are kept for retry; report them.
- **Request files:**
  - A request is moved to `<requests>/done/` once all its items were sent (or were sent earlier, or are warnings).
  - A request with a failed item stays in place and is retried on the next run.
  - A file that is not a valid request is moved to `<requests>/rejected/` with a warning.
  - `-dry-run` lists the candidate packages and moves nothing.
- **Status report:** each request appears as a feed of type `request` on the console's **Acquisition** page.
- **Per-item results:** the status report also lists every requested item under `items` (one entry per app, all its architectures folded together, and one per KB/arch), so the console can show the outcome on the row the operator clicked:

  | `result` | Meaning | Example `reason` |
  |---|---|---|
  | `fetched` | Downloaded and carried by a bundle sent this run. | |
  | `already_sent` | Sent for this same request by an earlier run (the request was kept because another item failed). | `sent for this request in bundle b-20261017-0003` |
  | `unsupported` | Can never be fetched this way; not retried. Console: "Can't import: <reason>". | `no supported installer for x86 in winget (only pwa)`, `EXE installer without a documented silent switch (winget EXE installer (exe) for x64)`, `the installer's Authenticode signature is not valid: ...`, `winget no longer lists version 1.2.3`, `MSI has no ProductCode`, `KB5044273 not in the Microsoft Update Catalog for build 22000 x64` |
  | `failed` | Transient; the request stays and the next run retries it. Console: "Import failed: <reason>". | `SHA-256 mismatch: the download does not match the published hash`, `GET https://...: HTTP 503`, `downloaded but not sent: ...`, `the run reached its time limit before this finished; retried next run` |

  A `failed` item also has `cause` when the failure was a network one (`rate_limited`: HTTP 429; `site_paused`: the run paused the site, see [Retries, limits and site health](#retries-limits-and-site-health); `site_error`: HTTP 5xx; `connection`: the connection failed, broke, stalled or timed out) and `retry_after` (RFC 3339) when the site said how long to wait. The report's `sites` lists every site the run used with `requests`, `failures`, `rate_limited`, `paused`, `pause_reason` and `retry_after`. Older servers ignore these fields.

  **What the console shows for a failed import.** Under "Import failed: <reason>" (Imports, Updates, Library) it says when the item is tried again, without anyone asking:
  - "Retries automatically at the next download run, expected around 15:00 (in 38 min)". The server estimates the next run from the usual gap between recent scheduled runs (runs started by a request or by Run now are left out); past that time it says the run is overdue and to check the downloader.
  - With `retry_after` in the future: "The site limited our requests. It asked us to wait until 15:02 (in 23 min); the first download run after that retries it automatically".
  - **Try now** (super admins, when this server hands runs to the downloader: `acquisition_requests_dir`, e.g. the single-server install) queues a download run at once (`POST /api/acquisition/run`), which retries every failed import. It is disabled, with a countdown ("Try now · in 23 min"), while a site's wait lasts: a try before then fails again. After a click every hint says a run was requested until a status report shows it ran.
  - When the downloader runs on another machine, the hint says to ask its team to run `pmctl auto` there if it is urgent: the console cannot start it across the one-way transfer.
  - A failed item no longer offers "Try again" (a new request): its request is still queued and the next run retries it anyway. "Ask again" stays for items **not picked up**.

  The Imports page also shows the **Next run** estimate for each acquisition source and a **Sites with problems** table (requests, failures, rate limits, paused or not, and when each site can be retried).

  A package fetched this run counts as `fetched` only if a sent bundle carried it; a failed send or a package left out at build time makes it `failed`. For an app with several architectures, any failed architecture makes the item `failed`, else any fetched one `fetched`; reasons are prefixed with the architecture (`x86: no MSI installer for x86 in winget`). The full error text stays under `failures` and `warnings`.
- **A request is explicit:** its items are fetched and sent again even if `state.json` says an earlier run, or the regular Microsoft/app feeds, already sent them. This is how a package that was rejected on the isolated side is imported again: export a new request for it. Only what was already sent for *this* request (while it is retried because of a failed item) is not sent twice; that is kept in `state.json` under `request_sent` and dropped once the request moves to `done/` or its file is gone.
- **Duplicates within a run are fetched once:** an item listed by more than one request, or also brought by the Microsoft feed in the same run, is downloaded once and travels in the same bundle.

### EXE installers (kind exe)

Apps whose winget manifest has no MSI for an architecture (WebView2, OneDrive, the VC++ redistributables, Git, Notepad++ on arm64, ...) are imported as **`kind: exe`** packages when the EXE installer passes the importable rule above. Agents 0.9.0 and later run them.

**What pmctl does** (`cmd/pmctl/requests_exe.go`):

1. Reads the winget installer fields `InstallerType`, `Scope`, `InstallerSwitches` (`Silent`, `Custom`), `InstallerSuccessCodes`, `ExpectedReturnCodes`, `ProductCode`, `AppsAndFeaturesEntries` and `UnsupportedOSArchitectures`. Root values are defaults for each installer; installer values win.
2. Downloads the installer over HTTPS and accepts it only if it matches `InstallerSha256`.
3. Verifies its **Authenticode signature in pure Go** on any acquisition host, Linux included (see below), and records the verified signer's CommonName.
4. Writes the package with an `exe` block (fields in [04-bundle-format.md](04-bundle-format.md)):
   - `installer_type`: exe | inno | nullsoft | burn.
   - `silent_args`: the argv (no shell). The manifest's `Silent` switch, split like a Windows command line (double quotes group and are removed; `& | < > ^` are refused), else the type's default: inno `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`, nullsoft `/S`, burn `/quiet /norestart`. `Custom` switches are appended. A plain `exe` without `Silent` is not importable.
   - `success_codes`: 0, 3010, 1641, `InstallerSuccessCodes`, and `ExpectedReturnCodes` whose response is `alreadyInstalled`, `rebootRequiredToFinish` or `rebootRequiredForInstall`. 3010 and 1641 mean "installed, restart needed".
   - `busy_codes`: `ExpectedReturnCodes` with `installInProgress`, `packageInUse` or `packageInUseByApplication`, plus 1618 for burn. These mean "retry later", not a failure.
   - `signer`: the verified Authenticode signer (also `vendor_signature.signer`, status `valid`).
   - `detect.display_name` (= `package_name`): the manifest's `AppsAndFeaturesEntries.DisplayName`, else the name the endpoints report when they all name the same app (a version in it is fine), else the locale manifest's `PackageName`.
   - `detect.display_version`: `AppsAndFeaturesEntries.DisplayVersion`, if stated. `detect.product_code`: the ARP key, winget `ProductCode` (e.g. `Microsoft EdgeWebView`, or a Burn bundle `{GUID}`). `detect.publisher`.
   - `uninstall.quiet_uninstall`: true for burn and inno (they register a `QuietUninstallString`), false otherwise. Without it, rollback is unsupported ("rollback not supported for this installer (no silent uninstall)") and pmctl warns.
   - `scope`: `machine`, or `user` for a [per-user installer](#per-user-installers-exescope-user) (agents 0.10.0+).
5. Puts EXE packages in **bundles of their own**, never mixed with msu, msi or agent packages, so agents up to 0.6.5 (strict manifest parsing) keep accepting every other bundle.
6. `pmctl build` verifies the signature again and refuses a payload whose signer is not the manifest's `exe.signer`.

`acquire.json` options:

| Key | Meaning |
|---|---|
| `authenticode_roots` | PEM file of extra trust anchors (e.g. a vendor's private code-signing root), added to the system roots and the shipped ones. |
| `exe_signers` | If set, only EXE installers whose verified signer is in this list are accepted. Each entry is an exact CommonName (`"Google LLC"`) or a subject DN whose CN and O must both match (`"CN=Google LLC, O=Google LLC"`); never a substring. A CN listed here also approves a signer change (below). |
| `exe_signer_pins` | Per package, the exact signer: `{"Google.Chrome": {"cn": "Google LLC", "o": "Google LLC"}, "vendor:tool": {"cn": "..."}}`. Overrides the signer pmctl pinned on first use. |
| `require_revocation_check` | `true`: refuse an installer whose CRL cannot be fetched. Default `false`: recorded as `revocation unknown`. |
| `allowed_source_hosts` | Hosts an auto-download policy may download from (see "Auto-download policy"). Default: the official hosts. |
| `allowed_private_hosts` | Host names that may resolve to private / loopback addresses (an internal mirror). |

**Signer pinning (trust on first use).** For winget EXE installers (any host), winget MSIs (Windows acquisition hosts only: elsewhere an MSI's signature cannot be checked and `vendor_signature` stays `not_checked`) and vendor-url downloads verified by `signer`, pmctl records the verified signer per package in `work_dir/signer-pins.json`: leaf certificate SHA-256, CN and O. A later version is accepted if CN and O are unchanged (a renewed certificate only changes the fingerprint, which is updated). A different CN or O is refused, the file deleted, and the package reported as failed in the status report until the operator approves it with `pmctl trust-signer -config acquire.json <winget id | vendor:<source id>>` (`-list` shows pins and pending changes), an `exe_signer_pins` entry, or the new CN in `exe_signers`.

**Revocation.** The signing certificate is checked against the CRL in its CRLDistributionPoints (downloaded over http or https, at most 32 MiB and 30 s, SSRF-guarded, verified against the issuing certificate, cached in `work_dir/crl-cache` until its NextUpdate). Revoked: refused (a certificate revoked for a reason other than key compromise after a timestamped signature does not count, as on Windows). CRL unavailable: `revocation unknown`, refused only with `require_revocation_check`.

**What approvers see.** `vendor_signature.signer` (the Catalog's **Signer**) reads e.g. `Google LLC (O=Google LLC; winget publisher "Google LLC" matches; cert sha256 1a2b3c4d5e6f7a8b; revocation good; matches the pinned signer)`. A winget Publisher that does not name the signer shows `DIFFERS` and adds a warning to the run.

**Authenticode on Linux (and every other OS).** `internal/acquire/authenticode` uses only the Go standard library:

1. **PE layout.** The certificate table (data directory 4) must be the last thing in the file, so no unsigned data follows the signature. It must hold exactly one `WIN_CERT_TYPE_PKCS_SIGNED_DATA` entry, with only zero padding after the PKCS#7 blob.
2. **Image digest.** The Authenticode hash of the file must equal the digest in `SpcIndirectDataContent` (type `SPC_PE_IMAGE_DATA`). The hash covers everything except the optional header CheckSum, the certificate-table directory entry and the table. SHA-256, SHA-384 or SHA-512 only.
3. **Signer.** The authenticated attributes must state `contentType` = SPC_INDIRECT_DATA and `messageDigest` = hash of the content. The signature over them must verify with the signer certificate (RSA PKCS#1 v1.5 or ECDSA).
4. **Chain.** The signer certificate must chain, through the certificates in the signature, to a trusted root with the **code-signing** extended key usage. The chain is checked at the time of a verified **timestamp** (RFC 3161 token or PKCS#9 countersignature, whose TSA certificate must chain with the time-stamping usage), else at the current time. A signature made while the certificate was valid stays valid after it expires, as on Windows.
5. **Several signatures.** A file may carry nested signatures. As on Windows, it is valid if one of them passes steps 2–4 on its own (the primary is tried first). Typical case: a SHA-1 primary with a SHA-256 nested signature.

Trust anchors are the host's system roots plus the code-signing roots shipped in `internal/acquire/authenticode/roots.pem`: Microsoft Root Certificate Authority 2010 and 2011, Microsoft Identity Verification Root CA 2020, DigiCert Trusted Root G4, DigiCert Assured ID Root CA, USERTrust RSA, and Sectigo Public Code Signing Root R46 and E46. Their SHA-256 fingerprints are pinned in the tests. Microsoft's code-signing roots are not in the Mozilla-derived bundles Linux distributions use, hence the shipped set.

The Sectigo roots are needed for installers signed under Sectigo's current code-signing hierarchy, for example Proton AG (Proton VPN, Mail, Pass and Drive): leaf, then Sectigo Public Code Signing CA (EV) R36, then Root R46. Such files embed R46 only as a cross-certificate from AAA Certificate Services, which current Linux bundles no longer trust. Without the self-signed R46 they failed with "signer certificate (Proton AG) not trusted for code signing ... certificate signed by unknown authority". Both roots are in Microsoft's Trusted Root Program for code signing only (the fingerprints were checked against the CCADB report). Intermediates are not fetched over the network (no AIA). A vendor whose chain ends at a root outside this set needs that root in `authenticode_roots`.

**Not checked by this package:** revocation (pmctl auto checks the CRL, see above; OCSP is not used). SHA-1-only signatures and SHA-1 timestamps are refused, which is stricter than Windows. The recorded signer is shown on the package for approval. The agent verifies the signature again (WinVerifyTrust) and checks that the signer is `exe.signer` before it runs the installer.

**On the isolated server:**

- An EXE deployment target on an endpoint whose agent is older than 0.9.0 is `not_applicable` with detail "agent too old for EXE packages: upgrade the agent to 0.9.0 or later". The package is never offered to that agent. The target comes back in scope when the agent reports 0.9.0 or later.
- Needs, targeting and verification match Apps & features the way the agent does:
  - by `detect.product_code` (the ARP key) when set;
  - else by display name, normalised like intelligence matching, with the same architecture tag, so the x86 and x64 VC++ runtimes never satisfy each other;
  - per-user entries do not count (for a per-user installer, only per-user entries count).
- A target is verified when the `DisplayVersion` reaches `detect.display_version` (else the package version).

### Installers inside a zip

Some winget apps ship their installer in a zip (`InstallerType: zip`). pmctl imports them when the manifest says what is inside: `NestedInstallerType` msi or wix (an MSI package) or exe, inno, nullsoft or burn (an EXE package), and exactly one `NestedInstallerFiles[].RelativeFilePath` (root or per installer), or `portable` with one or more files (a [portable app](#portable-apps-kind-portable); the first file is its program). The rest of the rule is the plain installer's (architecture, machine scope, silent switch), plus an https URL and a `InstallerSha256` for the zip. A plain MSI or EXE for the same architecture is preferred over one in a zip. The Library shows e.g. "MSI installer in a zip (x64)" or "EXE installer in a zip (inno)".

**What pmctl does** (`cmd/pmctl/requests_zip.go`, `internal/acquire/zipnested.go`):

1. Downloads the zip over HTTPS and accepts it only if it matches the manifest's SHA-256.
2. Checks every entry before writing anything: no absolute paths, drive letters, `..` or `.` elements, symbolic links or other special files, encrypted entries, or names that differ only in case (Windows would merge them). Caps: 4 GB uncompressed in total, 20,000 entries, and a compression ratio of 200:1 for any entry over 1 MiB (zip bombs).
3. **Installer on its own** (the zip holds nothing else but documentation: `.txt`, `.md`, `.pdf`, `.rtf`, `.htm(l)`, `.url`, macOS metadata): extracts only the named file, matched case-insensitively, into a private temporary directory, checking the CRC-32 and the declared size. It becomes `downloads/<package id>.msi|.exe`; the zip is then deleted. That file is handled exactly like a downloaded MSI or EXE: ProductCode read from the MSI when the manifest has none, Authenticode verification, signer pin and revocation check. The package's file and SHA-256 are the extracted installer's; every agent installs it.
4. **Installer that needs the zip's other files** (an *archive package*; Adobe Acrobat: `Adobe Acrobat\setup.exe` next to `AcroPro.msi`, cabinets, patches and `setup.ini`): the package's payload is the verified zip itself (`downloads/<package id>.zip`, its SHA-256 the winget one). pmctl extracts the whole tree into a private temporary directory with the same checks, then:
   - verifies the installer inside like a plain one (ProductCode, Authenticode, signer pin and revocation);
   - verifies every other signed program: each `.exe` that carries an Authenticode signature must verify (an unsigned helper is accepted; its SHA-256 is pinned in the signed manifest), and on Windows acquisition hosts each signed `.msi` must be `Valid`;
   - writes an `archive` block: `entry` (the installer's path in the zip) and `files` (every file with its size and SHA-256; at most 5,000 files, paths at most 240 characters).

   `pmctl build` extracts the zip again and refuses it unless it holds exactly the listed files with the listed hashes, and verifies the signatures again. Archive packages need agents 0.10.0 or later (below).
5. Records the origin: `source_url` is the zip's URL, and the spec's `acquired` block has `method: "zip"`, `zip_sha256`, `zip_size` and `zip_path`, and `verified` reads e.g. `sha256(winget manifest URL)+unzipped(Tool/setup.exe)+authenticode(Contoso Ltd)` or, for an archive package, `...+archive(Adobe Acrobat/setup.exe, 42 files)+authenticode(Adobe Inc.)`.

**On the endpoint (archive packages, agents 0.10.0+).** The agent checks the payload's SHA-256 as for every package, checks that the disk has room for the payload plus the extracted files, then extracts the zip into a fresh run folder only SYSTEM and Administrators can open, with the same entry rules as pmctl (no absolute paths, `..`, drive letters, links, special or encrypted entries, case-insensitive duplicates; size, entry count and compression ratio capped). The zip must hold exactly the files the signed manifest lists, each with the listed size and SHA-256; any difference fails the install with "archive does not match signed manifest: … — possible tampering" (a critical alert, like a tampered payload) before anything runs. An EXE entry's Authenticode signature and signer are checked (WinVerifyTrust), then it runs with the manifest's silent arguments from its own folder (setup.exe finds `setup.ini` and its `.msi` there), `%TEMP%` in the run folder; an MSI entry runs with `msiexec /i … /qn /norestart`. Exit codes, busy codes, logs and rollback are those of the plain EXE or MSI. The run folder is deleted afterwards.

Intelligence documents carry the zip's contents in two optional fields of each resolved installer (`nested_type`, `nested_path`). Servers before this change refuse documents that contain them, so update the server before pmctl.

### Portable apps (kind portable)

Apps without an installer (`InstallerType: portable`, one program; or a zip with `NestedInstallerType: portable`) are imported as **`kind: portable`** packages, for agents 0.10.0 and later.

**What pmctl does** (`cmd/pmctl/requests_formats.go`):

1. Downloads the exe, or the zip, over HTTPS and accepts it only if it matches `InstallerSha256`. A zip is always an archive package (all its files are the app), checked as above.
2. Requires a valid **Authenticode signature on the main program** (the exe, or the zip's first `NestedInstallerFiles` entry), verified in pure Go on any host, with the signer pin and revocation check of EXE installers. An unsigned portable app is unsupported ("the portable app's program is not validly signed"). Other signed programs in a zip must verify too.
3. Writes a `portable` block: `folder` (the winget id, the folder under `%ProgramFiles%\DSS Patcher Apps`), `command` (the main program: its path in the zip, or for a single exe the URL's file name), `signer`, `arp_key` (`DSSPatcher.<winget id>`), `display_name` (the locale manifest's product name; also `package_name`), `display_version` (the winget version), `publisher`, `shortcut` (the Start-menu shortcut name). `PortableCommandAlias` is not put on the PATH.

**On the endpoint:** the agent stages the files next to the app's folder (`%ProgramFiles%\DSS Patcher Apps\<folder>.new-…`, inheriting the Program Files permissions: users read and run, only Administrators and SYSTEM change), verifies every file (archive) or the program's SHA-256, checks the main program's signature and signer, then swaps the folder in. Nothing from the package is run. It writes the Apps & features entry `HKLM\…\Uninstall\<arp_key>` (`DisplayName`, `DisplayVersion`, `Publisher`, `InstallLocation`, `DisplayIcon`, `UninstallString` = `"pmagent.exe" portable-remove <arp_key>`, `NoModify`, `NoRepair`; no `SystemComponent`), so the inventory, verification and the console see the version, and the all-users Start-menu shortcut. An update replaces the whole folder; while a program runs from it (or a file in it is in use) the target fails with "retry later: installer busy (the app is running: …)" and is retried at later check-ins like other busy installs. Rollback (and `portable-remove`) removes the folder, the shortcut and the entry, only for entries the agent wrote.

**On the server:** an endpoint has the app if its inventory shows the entry `arp_key`, or a per-machine Apps & features entry with the same display name (an earlier copy, e.g. a winget portable install registered for the machine); only those endpoints are offered it, as for every third-party package. A target is verified when that entry's version reaches `display_version`.

### MSIX packages (kind msix)

Apps winget publishes as `InstallerType: msix` or `appx` (packages and bundles) are imported as **`kind: msix`** packages, for agents 0.10.0 and later.

**What pmctl does:** downloads the package over HTTPS and accepts it only if it matches `InstallerSha256`; reads its identity from the package itself (`AppxManifest.xml`, or `AppxMetadata/AppxBundleManifest.xml` for a bundle: Name, Publisher, Version; for a bundle the highest application package version) and computes the **package family name** (`<Name>_<publisher id>`); refuses it if winget's `PackageFamilyName` says otherwise. On a **Windows acquisition host** the package signature is verified (Get-AuthenticodeSignature), pinned and revocation-checked like an EXE installer, and the signer recorded (`msix.signer`). **On Linux** the signature cannot be checked: the winget SHA-256 is the check, `vendor_signature` stays `not_checked`, and the run warns; the agent still requires a valid signature (below). The `msix` block holds `package_family_name`, `name`, `publisher`, `version`, `bundle` and `signer`; the package `version` is the identity version.

**On the endpoint:** the agent copies the package into a private run folder, re-hashes it, requires `Get-AuthenticodeSignature` to report `Valid` (and the signer, when the manifest names one), then runs `Add-AppxProvisionedPackage -Online -PackagePath … -SkipLicense`: the package is provisioned for every user of the machine. Users get the new version **at their next sign-in**; signed-in users keep the running version until then (`Add-AppxPackage` per user is not used). "Package in use" or "another deployment in progress" errors are retried later. The inventory lists the Store/MSIX apps of all users and the provisioned packages (kind `appx`, id = package family name, the highest version of the two), so the target is verified by package family name and version right after provisioning. Rollback is not supported (remove the app with `Remove-AppxProvisionedPackage` and `Remove-AppxPackage -AllUsers`). Server Core without the Appx deployment cmdlets cannot install them (the target fails with PowerShell's error).

### Per-user installers (exe.scope user)

EXE installers that only install per user (`Scope: user`, e.g. balenaEtcher, many Electron apps) are imported as `kind: exe` packages with `exe.scope: user`, for agents 0.10.0 and later. pmctl handles them like other EXE installers (silent switch, Authenticode, signer pin); a machine-wide installer of the same app is preferred, and a per-user installer inside a zip is not supported. Per-user **MSIs** get no special handling (pmctl takes a machine-scope MSI first, as before; an MSI whose manifest says only user scope is installed by msiexec as SYSTEM like any MSI).

**On the endpoint:** run as SYSTEM, such an installer would install into the SYSTEM profile. The agent instead lists the signed-in users (WTSEnumerateSessions: active and disconnected sessions, one per user) and, for each user whose own Apps & features (`HKU\<SID>\…\Uninstall`) does not already show the version: stages the installer in a private run folder, checks its SHA-256 and signature, gives that user read and execute access to it (and nothing more), runs it with the user's token (WTSQueryUserToken, CreateProcessAsUser on the user's desktop, hidden, the user's environment, the manifest's silent arguments, the usual 2-hour limit), and then requires the user's Apps & features entry to show the version. An installer that asks for administrator rights fails ("not a per-user installer"). With nobody signed in the target is `deferred` ("waiting for the user to sign in (per-user installer)"), which uses no attempt and is retried at every check-in. Users who are not signed in are not reached; the inventory reports per-user entries of the loaded profiles (the lowest version across them), so the target verifies once every signed-in user has the version, and an endpoint where a user later signs in with an old copy needs the update again. Rollback is not supported for per-user installers.

### Agent versions and bundles

Archive, portable, MSIX and per-user packages need **agent 0.10.0** or later. Agents parse manifests strictly, so pmctl builds three kinds of bundles and never mixes them: packages every agent understands; EXE packages (agents 0.9.0+); and the app formats (agents 0.10.0+). The server never offers a package to an agent too old for it: the target is `not_applicable` with "agent too old for archive packages / portable apps / MSIX packages / per-user installers: upgrade the agent to 0.10.0 or later", and comes back in scope (pending) by itself when the agent reports a new enough version. Upgrade in this order: **server, then pmctl, then agents**.

After every install, update or rollback the agent refreshes its inventory (machine, per-user and appx parts) and checks in again about 20 seconds later, so the target is verified and the console shows the new version without waiting for the inventory cache (15 minutes) or the check-in interval.

### The request file

Unsigned JSON, at most 1 MB and 500 items. `pmctl` parses it strictly: unknown fields are refused, and winget ids, versions, KBs, architectures and product codes are checked against fixed patterns.

The file is **advisory**. pmctl only takes ids and versions from it. Every URL and hash comes from the vendor sources, and everything fetched still arrives in quarantine. A forged or edited request can at most make pmctl fetch genuine winget or Microsoft packages that someone then has to approve.

The file contains no host names or endpoint ids. It carries only the ids, versions, installed product codes, names and versions, architectures and endpoint counts.

```json
{
  "format": "offpatch.acquisition-request", "version": 1,
  "request_id": "acq-request-20261017T101500Z-1a2b3c",
  "created_at": "2026-10-17T10:15:00Z", "created_by": "user:otto",
  "intel_generated_at": "2026-10-17T03:05:12Z",
  "apps": [{"winget_id": "Google.Chrome", "name": "Google Chrome", "version": "155.0.8059.85",
            "architectures": ["x64"], "endpoints": 12,
            "installed": [{"product_code": "{0228B730-26AA-39E9-B2E1-0FC0E3EA58C8}", "name": "Google Chrome", "version": "155.0.8059.82"}]}],
  "kbs": [{"kb": "KB5044280", "product": "Windows 11 Version 21H2",
           "title": "2024-10 Cumulative Update for Windows 11 for x64-based Systems (KB5044280)",
           "build": 22000, "arch": "x64", "endpoints": 3}]
}
```

`installed[].installer` (optional): how that copy was installed. Values: `msi`, `inno`, `exe` (another machine-wide EXE), `user` (per-user) or `msix`. When every entry agrees, pmctl tries the winget installer of that technology first, so the update replaces the installed copy. Otherwise it uses the usual MSI → EXE → MSIX → per-user → portable order. The server writes this field only once every acquisition zone's latest status report lists `"capabilities": ["installer_hint"]`. pmctl decodes requests strictly, so an older pmctl would refuse a request that carries it.

`acquire.json` keys:
- `"requests"`: the directory, relative to the config file.
- `"winget_manifests_url"`: optional. Defaults to `https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests`; set it to point at an internal mirror.

### How the Catalog column finds imported packages

- **Windows updates** match by KB.
- **Applications** match by MSI product code, newest version first. This covers apps such as Chrome, whose enterprise MSI keeps its product code across versions.
- **Otherwise by name:** many MSIs (for example 7-Zip) get a new product code with every version, so an application also matches by `package_name`. The name is compared after normalising it the same way the intelligence does (`7-Zip` matches `7-Zip 26.03 (x64 edition)`), and the package must be newer than the installed version.

**Known gap:** an endpoint's own "available updates" list (catalog packages it needs) still compares `package_name` with the installed name **exactly**. An app whose Apps & features name contains its version (7-Zip) shows as "in catalog" on the Updates page, but is not offered automatically on the endpoint page; deploy it from the catalog.

Tested:
- `internal/acquire/winget_test.go`: recorded winget-pkgs manifests for Chrome, 7-Zip, VLC, Notepad++ and VS Code (MSI selection, root defaults, manifest URLs, 404 fallback, https only).
- `internal/acquire/winget_exe_test.go`: recorded manifests for Microsoft.EdgeWebView2Runtime (exe), Microsoft.VCRedist.2015+.x64 (burn), Notepad++ arm64 (nullsoft), 7-Zip (MSI on x64, exe on arm64), Git and VS Code (inno): installer choice, silent args, exit codes, ARP key, rollback support, per-user / no-switch / no-SHA reasons.
- `internal/acquire/authenticode`: synthetic signed PE files (valid, tampered, untrusted root, wrong usage, appended data, SHA-1, expired with and without a timestamp) and, where the host has them, real Microsoft-signed files verified against the shipped roots only.
- `internal/msi/msi_test.go`: the pure-Go MSI reader on synthetic compound files built in the test (512- and 4096-byte sectors, mini stream and regular sectors, 2- and 3-byte string references, a string over 64 KiB) and broken ones (not an MSI, truncated, looping sector chain, no or invalid ProductCode, no string pool). `OFFPATCH_MSI_DIR=<dir>` (optionally `OFFPATCH_MSI_EXPECT="file=CODE;..."`) reads real MSIs: checked against the Windows Installer API on 168 MSIs (24 version 3, 144 version 4) and the Microsoft Edge enterprise MSI 155.0.4283.62 from winget (`{6E669770-C655-388E-835E-C146C8EC6A2E}`).
- `internal/acquire/library_test.go` and `cmd/pmctl/library_test.go`: the Library from the recorded Edge manifests (no ProductCode, still importable), locale fallbacks and free text the YAML reader refuses, the import rule, the lookup order, the `id@version` cache, the per-run budget and warnings; a request for Edge with no endpoint having it becomes an MSI package whose product code is read from the (synthetic) MSI.
- `cmd/pmctl/onlyrequests_test.go`: `pmctl auto -only-requests` fetches only the request (no configured app, no Microsoft feed), sends the bundle and status report, archives the request, honours the run lock, and refuses to run without a requests directory.
- `internal/e2e/acq_queue_test.go`: with `acquisition_requests_dir`, the export is queued as exactly the parsed document (0640, no temp file left), audited with `queued_to`; a failed write still returns 200 and is audited with `queued_error`.
- `cmd/pmctl/requests_test.go`: a full `pmctl auto` run with a request. Chrome and 7-Zip MSIs and a KB go into one signed bundle. VS Code (Inno only) and an unknown id become warnings and `unsupported` items with short reasons. The request is archived and a garbage file is rejected. The same request carried again is fetched and sent again. A tampered installer fails (`failed`, "SHA-256 mismatch") and its request is kept. The tests use no live network.
- `cmd/pmctl/requestitems_test.go`: per-item results. A KB not in the catalog for the build/arch is `unsupported`; on the retry of a request with a failed item, the item already sent for it is `already_sent` and not sent again, and `request_sent` is cleared once the request is done. A KB the Microsoft feed sent earlier is sent again when a request names it, and fetched once when feed and request bring it in the same run. Unit tests cover error classification (hash, timeout, network, catalog), MSI reasons, folding architectures, and "downloaded but not sent".
- `internal/e2e/acq_request_test.go`: export permissions, an audit record with who and what, a file that pmctl parses with no host names, unknown selections refused, and the Catalog link for winget-sourced Chrome (by product code) and 7-Zip (by name).

## Auto-download policy

The installer writes `acquire.json` with sensible defaults (Windows 11 24H2 security updates,
update intelligence, acquisition requests). The **super admin** changes what the downloader
fetches from the console, **Settings → Auto-download**, without editing files on the
acquisition host. `acquire.json` stays the **base**; the policy is merged over it on every run.

What the policy holds (`internal/acqpolicy`):

| Part | Entries | Effect in `pmctl auto` |
|---|---|---|
| Windows updates | `{product, build, arch, classification: security\|all, enabled}`, chosen from the releases the downloader knows plus those in the update intelligence | Adds the release to the Microsoft feed (`catalog_product` from the known list; Windows Server entries get the package suffix `-server`), or re-classifies the matching `acquire.json` product (`all` = every severity, `security` = `acquire.json`'s `min_severity`, `important` if `acquire.json` has no Microsoft section). `enabled: false` removes the matching `acquire.json` product. |
| Apps | `{source: winget, id, arch[], channel: latest, enabled, note}` | Kept at the newest version the update intelligence's Library knows (the id is added to the Library list, so its newest version is looked up by the same run's intelligence and downloaded on the next run). One MSI per architecture, checked against the winget manifest's SHA-256, package id `<id>-<version>[-<arch>]`. An app that an `acquire.json` app feed covers (same `winget_id`) is left to that feed; `enabled: false` also skips that feed. |
| Sources | `winget` (index `url`, `manifests_url`), `microsoft-catalog` / `msrc` (`url`), `vendor-url`, `internal-mirror` | URL overrides replace `intel.winget_url`, `winget_manifests_url`, `catalog_url`, `msrc_url`. Switching off `microsoft-catalog` or `msrc` stops all Windows downloads; switching off `winget` stops policy apps. `internal-mirror {url, replaces: winget-index\|winget-manifests\|microsoft-catalog\|msrc}` wins over the source's own URL. `vendor-url {name, url, kind msi\|msu, version, expected_sha256 and/or signer, product_code?, kb (msu), arch?, vendor?}` is fetched like `pmctl fetch-url`: the file must carry a valid Authenticode signature (from exactly `signer` when given: a CN, or `CN=…, O=…` with both compared; never a substring), pass the signer pin and CRL check, and also match `expected_sha256` when given (S-4: the hash is an additional check, never a replacement). Where Authenticode cannot be checked (MSI / MSU on a Linux downloader) the source is refused (`unsupported`) unless `acquire.json` `vendor_sha256_pins` (`{"<source id>": "<sha256>"}`, set by the acquisition host's operator) confirms its `expected_sha256`. Never from `raw.githubusercontent.com` (see below); package id `<source id>-<version>`; an MSI without `product_code` has it read from the file. EXE installers are refused. |
| Limits | `max_download_gb_per_run` (0 = none), `keep_last_n_versions` (0 = by age) | A run stops downloading once this much was read (the rest fails for this run and is retried next run). Downloaded files of policy apps and vendor downloads beyond the newest N sent versions are deleted (state `families`). |
| Schedule | read-only | Shown from the status report (`schedule` in `acquire.json`); the timer belongs to the installer. |

Validation (server and pmctl run the same code): https only, a host, no user name or password,
no `#fragment`, no query parameter that looks like a credential (`token`, `key`, `secret`,
`sig`, `auth`, …), SHA-256 as 64 hex characters, winget ids and versions as for requests, at
most 50 Windows entries, 500 apps and 100 sources, one enabled source per type (vendor
downloads excepted) and per mirrored upstream, limits 0–10000 GB and 0–100 versions.

**What only `acquire.json` decides (the policy cannot extend it).** pmctl bounds what even a
correctly signed policy can do (`cmd/pmctl/netpolicy.go`):

- `allowed_source_hosts`: every address a policy sets (winget index / manifests, catalog, MSRC,
  internal mirrors, vendor-url) must be https on a listed host: exact names or `*.domain`
  (which does not match `domain` itself); `"default"` stands for the built-in official hosts,
  which also apply when the key is absent: `cdn.winget.microsoft.com`,
  `raw.githubusercontent.com`, `www.catalog.update.microsoft.com`,
  `catalog.update.microsoft.com`, `api.msrc.microsoft.com`, `download.windowsupdate.com`,
  `*.download.windowsupdate.com`, `*.delivery.mp.microsoft.com`, `download.microsoft.com`. A
  source outside the list is **refused**: status report result `failed`, detail `refused: …`,
  and a `policy_error`; the default address stays. Once accepted, every request to that
  upstream, **redirects included**, and the download links a mirrored catalog page returns
  must stay on the list.
- **No shared hosting for vendor downloads** (S-4): `raw.githubusercontent.com` and
  `gist.githubusercontent.com` serve files anyone can publish. They stay allowed for the
  winget index / manifests feed (checked against the manifest hashes), but a `vendor-url`
  source, or a redirect of its download, to them is refused even when `allowed_source_hosts`
  lists them.
- **SSRF guard** on every request pmctl auto makes: https only, never to loopback, RFC 1918,
  link-local (169.254/16, cloud metadata), CGNAT, multicast or reserved addresses. IP literals
  are refused before sending; host names are resolved at dial time and the connection goes to
  the checked address. Hosts in `acquire.json`'s own URLs (`catalog_url`, `msrc_url`,
  `winget_manifests_url`, `intel.winget_url`, `apps[]`) and in `allowed_private_hosts` may be
  private (an internal mirror). With a proxy the target name is checked before sending.
- **Installer URLs from winget manifests** point at each vendor's own host, so they are not held
  to `allowed_source_hosts`: they get the SSRF guard and https, the manifest SHA-256 (from an
  allowlisted manifest source) and, for EXE and (on Windows hosts) MSI, the signer pin and CRL
  check (see "EXE installers").
- **Version jumps**: pmctl remembers the last accepted `policy_version` (`state.json`
  `policy_version`, and the active `policy.json`). A file more than 100 versions past it is
  refused (moved to `rejected/`, reported as `policy_error`); older ones are ignored. The first
  policy a downloader ever sees is accepted at any version.

### How the policy reaches the downloader

Every save is a new **version** (who, when, SHA-256 of the content, a plain summary of what
changed), audited `acquisition.policy_updated`. The delivered file is
`policy-<version, 6 digits>.json`:

```json
{ "format": "offpatch.acquisition-policy", "version": 1, "policy_version": 3,
  "edited_by": "user:sam@vendor", "edited_at": "2026-10-18T10:00:00Z",
  "sha256": "<hex SHA-256 of the compact policy JSON>", "policy": { "windows": [], "apps": [], "sources": [], "limits": {} },
  "signature": { "alg": "ed25519", "key_id": "ed25519:<16 hex>", "value": "<base64>" } }
```

**Signed policy files (S-4).** pmserver signs every file it writes or offers for download with
its policy signing key `<data_dir>/policy-signing.key` (Ed25519, created on first use, owned by
the server user, mode 0600; backed up in `keys.tar.age`). The signature covers format, version,
`policy_version`, `edited_by`, `edited_at` and `sha256` (which covers the content).
`pmserver policy-key -config pmserver.json` prints the public key; the console shows it under
Status → Signing key. pmctl pins it in `acquire.json`: `"policy_public_keys": ["<base64 key>"]`
(a list, for key rotation). The installer writes it for `--role all` on every run and prints it
for `--role server`; on a separate acquisition host add it by hand. With a pin, an unsigned
file, a file signed by another key or one whose envelope was edited is refused (`rejected/`,
`policy_error`) and the last good policy stays in force; an unsigned **active** policy (from
before the upgrade) is dropped and the signed copy of the same version, which pmserver queues
once at start-up (`acquisition.policy_queued`, actor `system:server`), is taken. Without a pin
(upgrades of a separate acquisition host) files are accepted, a `WARN` is logged and the status
report says `policy_signature: "not verified: …"` (amber in the console); otherwise
`policy_signature` is the verifying key id. Two machines: upgrade the acquisition host first (an
older pmctl refuses the new `signature` field).

**Two-person rule for download sources (S-4).** A save that **adds a source, or changes a
source's address or verification data** (any field but `enabled` and `note`: vendor-url,
mirrors, winget / catalog / MSRC URLs) is not applied: it becomes the **pending change** (HTTP
202, audited `acquisition.policy_change_proposed`), shown to every super admin under
**Waiting for approval**. Another super admin approves it (`POST
/api/acquisition/policy/pending/approve {"sha256": "<reviewed change>"}`, audited
`acquisition.policy_change_approved`); the version is then saved as edited by the proposer
(`approved_by` in `acquisition.policy_updated`) and handed to the downloader. The proposer cannot
approve, but can withdraw; another super admin can reject (`…/pending/reject {"reason"}`,
audited `acquisition.policy_change_rejected`). Switching sources on or off, removing them and
every other edit save directly. One pending change at a time (a new proposal replaces it); a
direct save in between makes it stale (approve answers 409: reject and propose again). With a
single super admin no source can be added.

- **One server** (the usual layout: `pmctl` as `offpatch-acq`, `pmserver` as `offpatch`):
  with `acquisition_requests_dir` set, the server writes the file into that folder on every
  save, exactly like acquisition requests (temp file, fsync, rename, mode 0640, group
  `offpatch-inbox` through the folder's setgid bit), audited `acquisition.policy_queued`. The
  request watcher (`offpatch-acquire-requests.path`, `PathExistsGlob=*.json`) starts
  `pmctl auto -only-requests`, which applies the policy at once; downloads follow on the next
  timer run. **Run now** writes `run-<id>.json` (audited `acquisition.run_requested`): a
  requests-only run that finds one does a full run.
- **Two machines**: nothing is written; the super admin clicks **Download policy file** and
  carries it, like a request file, into the downloader's `requests` folder. It is applied on
  the next scheduled run. Run now is not offered (409).

`pmctl auto` on every run (also `-only-requests`):

1. reads every `policy-*.json` in the requests folder strictly (unknown fields refused,
   SHA-256 checked, the policy validated and required to be in normalized form). Invalid files
   go to `rejected/` and the reason is reported as `policy_error`; the previous version stays
   in force. Valid ones go to `done/`; the newest one newer than the active version becomes
   active in `work_dir/policy.json` (with `applied_at`); older ones are ignored with a warning;
2. merges the active policy over `acquire.json`, so later timer runs keep applying it without
   the file;
3. reports in the signed status report: `policy_version`, `policy_sha256`, `policy_edited_by`,
   `policy_applied_at`, `policy_error`, `sources` (per entry: `kind` source / app / windows,
   `id`, `result` new / up_to_date / failed / unsupported / waiting / disabled / applied,
   `detail`, `packages`), `run_request`, and `defaults` (what `acquire.json` configures, as
   policy entries, plus the names of its custom app feeds).

The console shows **Applied by the downloader at …** when the newest status report names the
saved version, and **waiting for version N** otherwise (with **Hand over again** on one
server).

**Starting point.** Until the first save the page offers the installer's settings:
`acquire.json` itself if pmserver can read it (`/etc/offpatch/acquire.json`, or the path in the
environment variable `OFFPATCH_ACQUIRE_CONFIG`; the file is normally readable only by the
acquisition user), else the `defaults` from the newest status report, else an empty policy with
a banner. Nothing is stored or sent until Save. `acquire.json` app feeds with their own version
URLs are listed as "Also from the installer's settings" and keep running.

**Trust.** With `policy_public_keys` set, only files signed by the server are applied: whoever
can merely write to the requests folder, or carries the file, cannot change it. The signing key
lives on the management server, so a compromised pmserver can still sign (in the single-server
layout it also shares the requests folder: security review S-8). The policy cannot make the
downloader accept anything unverified: every download is still checked (winget manifest
SHA-256, catalog hashes, vendor Authenticode signer pin plus SHA-256) and arrives on the
isolated side as a signed bundle in **quarantine**, where package approval applies.

Tested:
- `internal/acqpolicy/acqpolicy_test.go`: normalisation, every validation rule (https,
  credentials, SHA-256, EXE refused, duplicates, one enabled source per type), the file's
  hash and tamper check, run requests, the `acquire.json` import and the change summary.
- `internal/store/acqpolicy_test.go`: versions, conflict on a stale `base_version`, invalid
  content refused, history, audit.
- `cmd/pmctl/policy_test.go`: the merge (add / re-classify / switch off Windows releases, app
  feeds switched off, URL overrides, mirrors, catalog off stops Windows), a full run with a
  delivered policy (vendor download by SHA-256, Chrome through a winget-manifests mirror, a
  release switched off, policy archived and kept, status report signed with version, results
  and defaults), a damaged version refused with the previous one kept, Run now turning a
  requests-only run into a full run, the per-run download limit and keep-last-N, and the known
  Windows list matching `acquire.DefaultWindowsProducts`.
- `internal/e2e/acq_policy_test.go`: super admin only (403 for viewer, user, admin), the
  starting point from `acquire.json` / the downloader's report / empty, save → file in
  `acquisition_requests_dir` that pmctl parses → status report → "applied", conflict, history,
  audit, Run now, the carried file on two machines.
