import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, downloadFile, enc, errMsg } from "../api";
import { personName } from "../auth";
import { paths } from "../paths";
import type { PatchHistoryEntry } from "../types";
import { fmtShortTime, fmtTime, useLoad } from "../util";
import { Severity } from "../pages/Catalog";
import { TargetDetailText } from "./exeParts";
import { SortTh, severityRank, useSort } from "./sortable";
import { Empty, ErrorBanner, Mono, Pill, TargetPill, Time, expandRowProps, targetLabel } from "./ui";

/** Result groups for the filter: what an operator asks ("what failed on this PC?"). */
const RESULT_GROUPS: { value: string; label: string; states: string[] }[] = [
  { value: "done", label: "Installed / verified", states: ["verified", "installed"] },
  { value: "restart", label: "Restart needed", states: ["pending_reboot"] },
  { value: "failed", label: "Failed", states: ["failed", "lost_after_install", "rolled_back"] },
  { value: "running", label: "In progress", states: ["pending", "downloading", "downloaded", "installing", "deferred"] },
  { value: "skipped", label: "Not applicable / exception", states: ["not_applicable", "exception"] },
];

/** Endpoint page: every deployment that targeted this machine, newest first, with who pushed and approved it. */
export function PatchHistory({ endpointId, hostname }: { endpointId: string; hostname: string }) {
  const { data, error } = useLoad(() => api.get<PatchHistoryEntry[]>(`/api/endpoints/${enc(endpointId)}/history`), [endpointId], 30000);
  const [result, setResult] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [dlError, setDlError] = useState<string | null>(null);
  const group = RESULT_GROUPS.find((g) => g.value === result);
  // Memoised: useSort re-sorts whenever it gets a new array.
  const rows = useMemo(() => (data ?? []).filter((h) => !group || group.states.includes(h.state)), [data, group]);
  const sort = useSort<PatchHistoryEntry>(rows, {
    date: (h) => h.created_at,
    package: (h) => h.title || h.package_id,
    severity: (h) => severityRank(h.severity),
    operation: (h) => h.operation,
    stage: (h) => h.ring,
    result: (h) => targetLabel(h.state, h.operation),
    installed: (h) => h.installed_at,
    verified: (h) => h.verified_at,
    pushed: (h) => personName(h.created_by),
    approved: (h) => h.approvals.map((a) => personName(a.by)).join(", "),
    deployment: (h) => h.deployment_name || h.deployment_id,
  });
  const download = async () => {
    setDlError(null);
    try {
      await downloadFile(`/api/endpoints/${enc(endpointId)}/history.csv`, `patch-history-${hostname || endpointId}.csv`);
    } catch (e) {
      setDlError(`Download failed: ${errMsg(e)}`);
    }
  };
  const COLS = 11;

  return (
    <section className="section">
      <div className="section-head">
        <h2>Patch history <span className="muted">· {(data ?? []).length} deployment{(data ?? []).length === 1 ? "" : "s"}</span></h2>
        <div className="filters">
          <select value={result} onChange={(e) => setResult(e.target.value)} aria-label="Filter by result">
            <option value="">All results</option>
            {RESULT_GROUPS.map((g) => <option key={g.value} value={g.value}>{g.label}</option>)}
          </select>
          <button className="btn btn-sm" onClick={() => void download()} disabled={!data?.length}>Download CSV</button>
        </div>
      </div>
      <ErrorBanner error={error} />
      <ErrorBanner error={dlError} />
      {data && data.length === 0 && <Empty>No deployment has targeted this machine yet.</Empty>}
      {data && data.length > 0 && rows.length === 0 && <Empty>No deployment matches this result.</Empty>}
      {rows.length > 0 && (
        <div className="table-scroll">
        <table className="table table-compact">
          <thead>
            <tr>
              <SortTh sort={sort} k="date" title="When the deployment was pushed">Date</SortTh>
              <SortTh sort={sort} k="package">Package</SortTh>
              <SortTh sort={sort} k="severity">Severity</SortTh>
              <SortTh sort={sort} k="operation">Operation</SortTh>
              <SortTh sort={sort} k="stage" className="num" title="Rollout stage (ring) this machine is in">Stage</SortTh>
              <SortTh sort={sort} k="result">Result on this machine</SortTh>
              <SortTh sort={sort} k="installed">Installed</SortTh>
              <SortTh sort={sort} k="verified" title="Confirmed by this machine's inventory">Verified</SortTh>
              <SortTh sort={sort} k="pushed">Pushed by</SortTh>
              <SortTh sort={sort} k="approved">Approved by</SortTh>
              <SortTh sort={sort} k="deployment">Deployment</SortTh>
            </tr>
          </thead>
          <tbody>
            {sort.sorted.map((h) => {
              const isOpen = open === h.deployment_id;
              return (
                <Fragment key={h.deployment_id}>
                  <tr {...expandRowProps(isOpen, () => setOpen(isOpen ? null : h.deployment_id))}>
                    <td className="nowrap"><span title={fmtTime(h.created_at)}>{fmtShortTime(h.created_at)}</span></td>
                    <td>
                      <Link to={paths.catalog(h.package_id)} onClick={(e) => e.stopPropagation()} className="cell-title">{h.title || h.package_id}</Link>
                      <div className="cell-sub">{h.kb && <Mono>{h.kb}</Mono>}{h.version && <> · {h.version}</>}</div>
                    </td>
                    <td><Severity s={h.severity} /></td>
                    <td>{h.operation === "rollback" ? <span className="text-amber">rollback</span> : "install"}</td>
                    <td className="num">{h.ring + 1}</td>
                    <td>
                      <TargetPill state={h.state} operation={h.operation} />
                      {h.state === "failed" && h.exit_code !== 0 && <div className="cell-sub">exit code <Mono>{h.exit_code}</Mono></div>}
                    </td>
                    <td className="nowrap">{h.installed_at ? <span title={fmtTime(h.installed_at)}>{fmtShortTime(h.installed_at)}</span> : "—"}</td>
                    <td className="nowrap">{h.verified_at ? <span title={fmtTime(h.verified_at)}>{fmtShortTime(h.verified_at)}</span> : "—"}</td>
                    <td><b>{personName(h.created_by)}</b></td>
                    <td>{h.approvals.length ? h.approvals.map((a) => personName(a.by)).join(", ") : <span className="muted">—</span>}</td>
                    <td>
                      <Link to={`/deployments/${enc(h.deployment_id)}`} onClick={(e) => e.stopPropagation()}>{h.deployment_name || <Mono>{h.deployment_id}</Mono>}</Link>
                      <div className="cell-sub"><Pill state={h.deployment_state} /></div>
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="expand">
                      <td colSpan={COLS}>
                        <div className="expand-grid">
                          <div>
                            <h3>On this machine</h3>
                            {h.detail && <div className="detail-cell"><TargetDetailText detail={h.detail} /></div>}
                            <div className="small muted">{h.attempts} attempt{h.attempts === 1 ? "" : "s"} · last update <Time value={h.updated_at} /></div>
                            {h.timeline.length > 0 ? (
                              <ol className="small history-timeline">
                                {h.timeline.map((c, i) => (
                                  <li key={i}>
                                    <span title={fmtTime(c.at)}>{fmtShortTime(c.at)}</span> · {c.event ? <i>{c.event}</i> : <b>{targetLabel(c.state, h.operation)}</b>}
                                    {c.exit_code ? <> · exit <Mono>{c.exit_code}</Mono></> : null}
                                    {c.detail && <div className="cell-sub">{c.detail}</div>}
                                  </li>
                                ))}
                              </ol>
                            ) : <div className="small muted">Step-by-step history is older than the audit retention period.</div>}
                          </div>
                          <div>
                            <h3>Accountability</h3>
                            <ul className="small">
                              <li>Pushed by <b>{personName(h.created_by)}</b> · <span title={fmtTime(h.created_at)}>{fmtShortTime(h.created_at)}</span></li>
                              {h.approvals.map((a, i) => (
                                <li key={`${a.by}-${i}`}>Approved by <b>{personName(a.by)}</b> · <span title={fmtTime(a.at)}>{fmtShortTime(a.at)}</span>{a.reason && <> — “{a.reason}”</>}</li>
                              ))}
                              {h.activated_at && <li>Started <span title={fmtTime(h.activated_at)}>{fmtShortTime(h.activated_at)}</span></li>}
                            </ul>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
        </div>
      )}
    </section>
  );
}
