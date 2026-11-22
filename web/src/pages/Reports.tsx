import { useState } from "react";
import { Link } from "react-router-dom";
import { api, downloadFile, downloadFileNamed, errMsg } from "../api";
import { paths } from "../paths";
import { SortTh, useSort } from "../components/sortable";
import { Empty, ErrorBanner, PageHeader, Pill, RelTime, Time } from "../components/ui";
import { personName } from "../auth";
import type { ComplianceReport, DeploymentRecord, SeverityStats } from "../types";
import { fmtShortTime, fmtTime, useLoad } from "../util";
import { Severity } from "./Catalog";

const SEVERITIES = ["critical", "important", "moderate", "low"];

/** Sorts severities by risk: ascending puts critical first. */
export function severityRank(s: string | undefined): number {
  const i = SEVERITIES.indexOf((s ?? "").toLowerCase());
  return i < 0 ? SEVERITIES.length : i;
}

/** Days as a sort value: "not reached yet" (negative) sorts last. */
function daysKey(n: number | undefined): number | null {
  return n === undefined || n === null || n < 0 ? null : n;
}

/** Go time.Duration string ("336h0m0s", "72h", "30m") → "14 days" / "3 days" / "30m". */
export function fmtGoDuration(s: string | undefined): string {
  if (!s) return "—";
  const m = /^(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m)?(?:(\d+(?:\.\d+)?)s)?$/.exec(s);
  if (!m || !s.length) return s;
  const hours = Number(m[1] ?? 0) + Number(m[2] ?? 0) / 60 + Number(m[3] ?? 0) / 3600;
  if (hours >= 24 && hours % 24 === 0) return `${hours / 24} day${hours === 24 ? "" : "s"}`;
  if (hours >= 1) return `${Math.round(hours * 10) / 10} h`;
  return s;
}

function days(n: number | undefined): string {
  if (n === undefined || n === null || n < 0) return "—";
  return n.toFixed(1);
}

function pctTone(p: number): string {
  if (p >= 95) return "green";
  if (p >= 80) return "amber";
  return "red";
}

/** Machines counted for a package or severity: those that need it (P2), else the targets (older servers). */
function base(x: { needed?: number; targets: number; verified: number; outstanding: number; exceptions: number }): number {
  if (typeof x.needed === "number") return x.needed;
  return Math.max(x.targets, x.verified + x.outstanding);
}

function today(): string {
  return new Date().toISOString().slice(0, 10);
}

export default function Reports() {
  const { data: r, error, loadedAt, reload } = useLoad(() => api.get<ComplianceReport>("/api/reports/compliance"), [], 60000);
  const [dl, setDl] = useState<string | null>(null);
  const [dlError, setDlError] = useState<string | null>(null);

  // named: keep the server's file name (DSS-Patcher-…-<id>.pdf); name is the fallback.
  const download = async (path: string, name: string, named = false) => {
    setDl(name);
    setDlError(null);
    try {
      if (named) await downloadFileNamed(path, name);
      else await downloadFile(path, name);
    } catch (e) {
      setDlError(`Download failed: ${errMsg(e)}`);
    } finally {
      setDl(null);
    }
  };

  type Pkg = ComplianceReport["packages"][number];
  const pkgSort = useSort<Pkg>(r?.packages, {
    package: (p) => p.title || p.package_id,
    severity: (p) => severityRank(p.severity),
    state: (p) => p.state,
    released: (p) => p.release_date,
    deadline: (p) => p.deadline,
    need: (p) => base(p),
    verified: (p) => p.verified,
    outstanding: (p) => p.outstanding,
    restart: (p) => p.pending_restart ?? 0,
    overdue: (p) => p.overdue,
    exc: (p) => p.exceptions,
    compliant: (p) => (base(p) ? p.pct_compliant : null),
    relrecv: (p) => daysKey(p.days_release_to_received),
    recvappr: (p) => daysKey(p.days_received_to_approved),
    apprfirst: (p) => daysKey(p.days_approved_to_first_verified),
    rel90: (p) => daysKey(p.days_release_to_90pct_verified),
  });

  const sevKeys = r ? [...SEVERITIES.filter((s) => r.by_severity?.[s]), ...Object.keys(r.by_severity ?? {}).filter((s) => !SEVERITIES.includes(s))] : [];

  return (
    <div className="report">
      <PageHeader
        title="Compliance report"
        sub={r ? <>Generated <Time value={r.generated_at} /> · loaded <RelTime value={new Date(loadedAt || Date.now()).toISOString()} /></> : "Loading…"}
      >
        <div className="no-print actions-inline">
          <button className="btn" onClick={() => void reload()}>Refresh</button>
          <button className="btn" disabled={!!dl} onClick={() => void download("/api/reports/compliance.csv", `offpatch-compliance-${today()}.csv`)}>
            {dl?.includes("compliance") ? "Downloading…" : "Download compliance CSV"}
          </button>
          <button className="btn" disabled={!!dl} onClick={() => void download("/api/reports/endpoints.csv", `offpatch-endpoints-${today()}.csv`)}>
            {dl?.includes("endpoints") ? "Downloading…" : "Download endpoints CSV"}
          </button>
          <button className="btn" disabled={!!dl} title="Every install: machine, package, state, when it was confirmed, the inventory line that proves it, who approved it"
                  onClick={() => void download("/api/reports/targets.csv", `offpatch-evidence-${today()}.csv`)}>
            {dl?.includes("evidence") ? "Downloading…" : "Download evidence (CSV)"}
          </button>
          <button className="btn" disabled={!!dl} title="Every deployment: who pushed it, who approved it and their comments, and the outcome"
                  onClick={() => void download("/api/reports/deployments.csv", `offpatch-deployments-${today()}.csv`)}>
            {dl?.includes("deployments") ? "Downloading…" : "Download accountability CSV"}
          </button>
          <button className="btn btn-primary" disabled={!!dl} title="This report as a PDF file made by the server"
                  onClick={() => void download("/api/reports/compliance.pdf", `DSS-Patcher-patch-compliance-${today()}.pdf`, true)}>
            {dl?.endsWith(".pdf") ? "Preparing…" : "Download PDF"}
          </button>
        </div>
      </PageHeader>
      <ErrorBanner error={error} />
      <ErrorBanner error={dlError} />
      {r && (
        <>
          <section className="section">
            <h2>Compliance by severity <span className="muted">· confirmed installs out of the machines that need each update, against the deadline from vendor release</span></h2>
            {sevKeys.length === 0 ? <Empty>No machine needs a catalog package yet.</Empty> : (
              <div className="tiles tiles-4">
                {sevKeys.map((sev) => <SevTile key={sev} sev={sev} st={r.by_severity[sev]} deadline={r.deadlines?.[sev]} />)}
              </div>
            )}
          </section>

          <div className="grid-3 report-grid">
            <section className="section">
              <h2>Fleet</h2>
              <table className="table table-compact">
                <tbody>
                  <tr><td>Endpoints</td><td className="num"><b>{r.fleet.total}</b></td></tr>
                  <tr><td>Reporting</td><td className="num"><b className={`text-${pctTone(r.fleet.pct_reporting)}`}>{r.fleet.pct_reporting.toFixed(1)}%</b> <span className="muted">({r.fleet.reporting})</span></td></tr>
                  <tr><td><Link to="/endpoints?status=offline">Offline</Link></td><td className={`num ${r.fleet.offline ? "text-red" : ""}`}><b>{r.fleet.offline}</b></td></tr>
                  <tr><td><Link to="/endpoints?status=stale">Stale</Link></td><td className={`num ${r.fleet.stale ? "text-amber" : ""}`}><b>{r.fleet.stale}</b></td></tr>
                  <tr><td><Link to="/endpoints?status=pending_reboot">Restart needed</Link></td><td className="num"><b>{r.fleet.pending_reboot}</b></td></tr>
                </tbody>
              </table>
            </section>
            <section className="section">
              <h2>Exceptions</h2>
              <table className="table table-compact">
                <tbody>
                  <tr><td><Link to={paths.exceptions}>Active</Link></td><td className="num"><b>{r.exceptions.active}</b></td></tr>
                  <tr><td>Expiring in 7 days</td><td className={`num ${r.exceptions.expiring_in_7d ? "text-amber" : ""}`}><b>{r.exceptions.expiring_in_7d}</b></td></tr>
                  <tr><td>Oldest active</td><td className="num"><b>{r.exceptions.active ? `${days(r.exceptions.oldest_age_days)} d` : "—"}</b></td></tr>
                </tbody>
              </table>
            </section>
            <section className="section">
              <h2>Intake</h2>
              <table className="table table-compact">
                <tbody>
                  <tr><td><Link to={paths.imports}>Bundles validated</Link></td><td className="num"><b>{r.intake.validated}</b></td></tr>
                  <tr><td>Bundles rejected</td><td className={`num ${r.intake.rejected ? "text-red" : ""}`}><b>{r.intake.rejected}</b></td></tr>
                </tbody>
              </table>
            </section>
          </div>

          <section className="section">
            <h2>Packages <span className="muted">· {r.packages.length} · latency in days</span></h2>
            {r.packages.length === 0 ? <Empty>No packages.</Empty> : (
              <div className="table-scroll">
              <table className="table table-compact report-table">
                <thead>
                  <tr>
                    <SortTh sort={pkgSort} k="package">Package</SortTh>
                    <SortTh sort={pkgSort} k="severity">Severity</SortTh>
                    <SortTh sort={pkgSort} k="state">State</SortTh>
                    <SortTh sort={pkgSort} k="released">Released</SortTh>
                    <SortTh sort={pkgSort} k="deadline">Deadline</SortTh>
                    <SortTh sort={pkgSort} k="need" className="num" title="Machines that need this package, whether a deployment targets them or not">Need it</SortTh>
                    <SortTh sort={pkgSort} k="verified" className="num" title="Installed and confirmed by inventory">Verified</SortTh>
                    <SortTh sort={pkgSort} k="outstanding" className="num" title="Still missing it, including machines no deployment targets yet">Outstanding</SortTh>
                    <SortTh sort={pkgSort} k="restart" className="num" title="Of the outstanding machines: the package is installed, only a restart is left">Restart pending</SortTh>
                    <SortTh sort={pkgSort} k="overdue" className="num">Overdue</SortTh>
                    <SortTh sort={pkgSort} k="exc" className="num">Exc.</SortTh>
                    <SortTh sort={pkgSort} k="compliant" className="num">Compliant</SortTh>
                    <SortTh sort={pkgSort} k="relrecv" className="num" title="Vendor release → received in the isolated zone">Rel→recv</SortTh>
                    <SortTh sort={pkgSort} k="recvappr" className="num" title="Received → approved">Recv→appr</SortTh>
                    <SortTh sort={pkgSort} k="apprfirst" className="num" title="Approved → first verified install">Appr→1st</SortTh>
                    <SortTh sort={pkgSort} k="rel90" className="num" title="Vendor release → 90% of targets verified">Rel→90%</SortTh>
                  </tr>
                </thead>
                <tbody>
                  {pkgSort.sorted.map((p) => (
                    <tr key={p.package_id} className={p.overdue > 0 ? "row-overdue" : ""}>
                      <td>
                        <Link to={paths.catalog(p.package_id)} className="cell-title">{p.title || p.package_id}</Link>
                        {p.title && <div className="cell-sub mono">{p.package_id}</div>}
                      </td>
                      <td><Severity s={p.severity} /></td>
                      <td><Pill state={p.state} /></td>
                      <td className="nowrap">{p.release_date ? p.release_date.slice(0, 10) : "—"}</td>
                      <td className="nowrap"><Time value={p.deadline} hideRel /></td>
                      <td className="num">{base(p)}</td>
                      <td className="num">{p.verified}</td>
                      <td className="num">{p.outstanding}</td>
                      <td className={`num ${p.pending_restart ? "text-blue" : ""}`}>{p.pending_restart ?? 0}</td>
                      <td className={`num ${p.overdue > 0 ? "text-red" : ""}`}><b>{p.overdue}</b></td>
                      <td className="num">{p.exceptions}</td>
                      <td className={`num text-${pctTone(p.pct_compliant)}`}>{base(p) ? `${p.pct_compliant.toFixed(1)}%` : "—"}</td>
                      <td className="num">{days(p.days_release_to_received)}</td>
                      <td className="num">{days(p.days_received_to_approved)}</td>
                      <td className="num">{days(p.days_approved_to_first_verified)}</td>
                      <td className="num">{days(p.days_release_to_90pct_verified)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
            <div className="hint">“—” means the milestone has not been reached yet. Rows with overdue machines are highlighted. Machines that need a package but are not in any deployment count as outstanding. “Restart pending” are outstanding machines where the package is already installed and only a restart is left.</div>
          </section>

          <DeploymentAccountability />
        </>
      )}
    </div>
  );
}

function SevTile({ sev, st, deadline }: { sev: string; st: SeverityStats; deadline?: string }) {
  const tone = st.overdue > 0 ? "red" : pctTone(st.pct_compliant);
  return (
    <div className={`tile tile-${tone} ${st.overdue > 0 ? "tile-alert" : ""}`}>
      <div className="tile-label"><Severity s={sev} /> · deadline {fmtGoDuration(deadline)}</div>
      <div className="tile-value">{base(st) ? `${st.pct_compliant.toFixed(1)}%` : "—"}</div>
      <div className="tile-foot">
        {st.verified}/{base(st)} verified · {st.outstanding} outstanding
        <br />
        <span className={st.overdue ? "text-red" : ""}><b>{st.overdue}</b> overdue</span> · {st.exceptions} exceptions
      </div>
    </div>
  );
}

/** Who pushed each patch, who approved the package and the deployment, and what they wrote. */
function DeploymentAccountability() {
  const { data, error } = useLoad(() => api.get<DeploymentRecord[]>("/api/reports/deployments"), [], 60000);
  const [q, setQ] = useState("");
  const needle = q.trim().toLowerCase();
  const rows = (data ?? []).filter((d) => !needle || [d.name, d.deployment_id, d.package_id, d.title, d.kb, d.state, d.created_by,
    ...d.approvals.flatMap((a) => [a.by, a.reason]), ...d.package_approvals.flatMap((a) => [a.by, a.reason])]
    .some((v) => (v ?? "").toLowerCase().includes(needle)));
  const sort = useSort<DeploymentRecord>(rows, {
    deployment: (d) => d.name || d.deployment_id,
    package: (d) => d.title || d.package_id,
    severity: (d) => severityRank(d.severity),
    state: (d) => d.state,
    pushed: (d) => personName(d.created_by),
    created: (d) => d.created_at,
    approved: (d) => d.approvals.map((a) => personName(a.by)).join(", "),
    pkgapproved: (d) => d.package_approvals.map((a) => personName(a.by)).join(", "),
    started: (d) => d.activated_at,
    verified: (d) => d.verified,
    failed: (d) => d.failed,
    restart: (d) => d.pending_reboot,
  });
  return (
    <section className="section">
      <div className="section-head">
        <h2>Deployment accountability <span className="muted">· who pushed each patch, who approved it and their comments</span></h2>
        <div className="filters no-print">
          <input type="search" placeholder="Filter by person, package, comment…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>
      <ErrorBanner error={error} />
      {data && data.length === 0 && <Empty>No deployments yet.</Empty>}
      {data && data.length > 0 && rows.length === 0 && <Empty>No deployments match “{q}”.</Empty>}
      {rows.length > 0 && (
        <div className="table-scroll">
        <table className="table table-compact report-table">
          <thead>
            <tr>
              <SortTh sort={sort} k="deployment">Deployment</SortTh>
              <SortTh sort={sort} k="package">Package</SortTh>
              <SortTh sort={sort} k="severity">Severity</SortTh>
              <SortTh sort={sort} k="state">State</SortTh>
              <SortTh sort={sort} k="pushed" title="The person who created (pushed) the deployment">Pushed by</SortTh>
              <SortTh sort={sort} k="created">Pushed at</SortTh>
              <SortTh sort={sort} k="approved" title="The people who approved the deployment, with the comment each one gave">Approved by · comment</SortTh>
              <SortTh sort={sort} k="pkgapproved" title="The people who approved the package into the repository">Package approved by</SortTh>
              <SortTh sort={sort} k="started">Started</SortTh>
              <SortTh sort={sort} k="verified" className="num">Verified</SortTh>
              <SortTh sort={sort} k="failed" className="num">Failed</SortTh>
              <SortTh sort={sort} k="restart" className="num" title="Installed, waiting for a restart">Restart</SortTh>
            </tr>
          </thead>
          <tbody>
            {sort.sorted.map((d) => (
              <tr key={d.deployment_id}>
                <td>
                  <Link to={`/deployments/${encodeURIComponent(d.deployment_id)}`} className="cell-title">{d.name || d.deployment_id}</Link>
                  {d.operation === "rollback" && <div className="cell-sub">rollback</div>}
                  {d.emergency && <div className="cell-sub text-red" title={d.justification}>emergency</div>}
                </td>
                <td>
                  <Link to={paths.catalog(d.package_id)}>{d.title || d.package_id}</Link>
                  {d.kb && <div className="cell-sub mono">{d.kb}</div>}
                </td>
                <td><Severity s={d.severity} /></td>
                <td><Pill state={d.state} /></td>
                <td><b>{personName(d.created_by)}</b></td>
                <td className="nowrap"><span title={fmtTime(d.created_at)}>{fmtShortTime(d.created_at)}</span></td>
                <td>
                  {d.approvals.length === 0 && !d.rejected_by && <span className="muted">—</span>}
                  {d.approvals.map((a, i) => (
                    <div key={`${a.by}-${i}`}>
                      <b>{personName(a.by)}</b> <span className="muted small">· <span title={fmtTime(a.at)}>{fmtShortTime(a.at)}</span></span>
                      {a.reason && <div className="cell-sub">“{a.reason}”</div>}
                    </div>
                  ))}
                  {d.rejected_by && (
                    <div className="text-red">
                      Rejected by <b>{personName(d.rejected_by)}</b>
                      {d.reject_reason && <div className="cell-sub">“{d.reject_reason}”</div>}
                    </div>
                  )}
                </td>
                <td>
                  {d.package_approvals.length === 0 && <span className="muted">—</span>}
                  {d.package_approvals.map((a, i) => (
                    <div key={`${a.by}-${i}`}>
                      <b>{personName(a.by)}</b>
                      {a.reason && <div className="cell-sub">“{a.reason}”</div>}
                    </div>
                  ))}
                </td>
                <td className="nowrap">{d.activated_at ? <span title={fmtTime(d.activated_at)}>{fmtShortTime(d.activated_at)}</span> : "—"}</td>
                <td className="num">{d.verified}</td>
                <td className={`num ${d.failed ? "text-red" : ""}`}>{d.failed}</td>
                <td className="num">{d.pending_reboot}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </section>
  );
}
