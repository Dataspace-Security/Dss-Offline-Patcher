import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, errMsg } from "../api";
import { paths } from "../paths";
import { ErrorBanner, KV, Modal, Mono, Pill, Time } from "./ui";

// One-click server upgrade (super admin). The server only queues the request;
// a root helper on the machine downloads the signed release, verifies it and
// re-runs install-ubuntu.sh (backup first, data and settings kept).

type Release = { version: string; published_at?: string; url?: string; notes?: string; signed: boolean };
type Check = { phase: "before" | "after"; name: string; result: "ok" | "warn" | "fail"; detail?: string };
type Status = {
  request_id: string; action: "check" | "apply" | ""; state: string; message: string; by?: string;
  current: string; target?: string; latest?: Release; checks?: Check[]; started_at: string; updated_at: string; finished_at?: string;
};

const PILL: Record<string, string> = { ok: "verified", warn: "pending_reboot", fail: "failed" };

function Checklist({ checks }: { checks: Check[] }) {
  const failed = checks.filter((c) => c.result === "fail").length;
  return (
    <details open={failed > 0} style={{ margin: "8px 0" }}>
      <summary>
        Checks: {checks.length - failed} of {checks.length} passed{failed > 0 && <b className="text-amber"> · {failed} failed</b>}
      </summary>
      <table className="table table-compact">
        <thead><tr><th>When</th><th>Check</th><th>Result</th><th>Detail</th></tr></thead>
        <tbody>
          {checks.map((c, i) => (
            <tr key={i}>
              <td>{c.phase === "before" ? "before install" : "after install"}</td>
              <td>{c.name}</td>
              <td><Pill state={PILL[c.result] ?? "stale"} label={c.result} /></td>
              <td className="muted">{c.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
type View = {
  available: boolean; reason?: string; current: string; repo_url: string;
  status: Status | null; queued?: { action: string; version?: string; by: string; at: string } | null; stalled?: boolean; log: string;
};

const RUNNING = new Set(["checking", "downloading", "verifying", "installing"]);

function newer(a: string, b: string): boolean {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  if (pa.some(isNaN)) return false;
  if (pb.some(isNaN)) return true;
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0, y = pb[i] ?? 0;
    if (x !== y) return x > y;
  }
  return false;
}

export default function UpgradeCard() {
  const [v, setV] = useState<View | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const firstVersion = useRef<string | null>(null);
  const lastV = useRef<View | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await api.get<View>("/api/system/upgrade");
      firstVersion.current ??= r.current;
      lastV.current = r;
      setV(r);
      setUnreachable(false);
      setError(null);
    } catch (e) {
      // While an upgrade installs, the server restarts: not an error to show.
      const l = lastV.current;
      if (l && (l.queued?.action === "apply" || (l.status?.action === "apply" && RUNNING.has(l.status.state)))) setUnreachable(true);
      else setError(errMsg(e));
    }
  }, []);

  const st = v?.status ?? null;
  const working = !!v && ((!!v.queued && !v.stalled) || (!!st && RUNNING.has(st.state)));
  useEffect(() => {
    void load();
    const t = window.setInterval(() => void load(), working || unreachable ? 3000 : 30000);
    return () => window.clearInterval(t);
  }, [load, working, unreachable]);

  const post = async (action: "check" | "apply", body: unknown = {}) => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<View>(`/api/system/upgrade/${action}`, body);
      lastV.current = r;
      setV(r);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
      setConfirm(false);
    }
  };

  if (!v) return <section className="card"><h2>Software upgrade</h2><ErrorBanner error={error} />{!error && <p className="muted">Loading…</p>}</section>;

  const latest = st?.latest;
  const canUpgrade = v.available && !working && !!latest && latest.signed && newer(latest.version, v.current);
  const upgradedNow = firstVersion.current !== null && firstVersion.current !== v.current;
  let state: ReactNode = <span className="muted">never checked</span>;
  if (unreachable) state = <><Pill state="installing" label="restarting" /> The server is restarting with the new version…</>;
  else if (v.queued && v.stalled) state = <><Pill state="failed" label="no answer" /> The upgrade helper did not pick up the request. On the server: <Mono>sudo systemctl status offpatch-upgrade.path</Mono>; if it
    says the trigger limit was hit, <Mono>sudo systemctl reset-failed offpatch-upgrade.path &amp;&amp; sudo systemctl start offpatch-upgrade.path</Mono>, then try again.</>;
  else if (v.queued) state = <><Pill state="pending" label="queued" /> {v.queued.action === "apply" ? `Upgrade to ${v.queued.version} requested` : "Checking for updates"}…</>;
  else if (st) state = <>
    <Pill state={st.state === "failed" ? "failed" : st.state === "attention" ? "pending_reboot" : st.state === "done" || st.state === "checked" ? "verified" : "installing"} label={st.state === "attention" ? "installed, needs attention" : st.state} /> {st.message}
    {st.finished_at && <span className="muted"> · <Time value={st.finished_at} /></span>}
  </>;

  return (
    <section className="card">
      <h2>Software upgrade</h2>
      <ErrorBanner error={error} />
      {upgradedNow && (
        <div className="banner banner-ok">The server now runs <b>{v.current}</b>. <button className="btn" onClick={() => window.location.reload()}>Reload the console</button></div>
      )}
      <KV rows={[
        ["Installed", <Mono>{v.current}</Mono>],
        ["Newest release", latest ? <>
          <Mono>{latest.version}</Mono>
          {latest.published_at && <span className="muted"> · <Time value={latest.published_at} /></span>}
          {!latest.signed && <span className="text-amber"> · not signed (install it with install-ubuntu.sh)</span>}
          {latest.url && <> · <a href={latest.url} target="_blank" rel="noreferrer">release notes</a></>}
        </> : <span className="muted">check to find out</span>],
        ["Status", state],
      ]} />
      {!v.available && <p className="text-amber">{v.reason}</p>}
      <div style={{ margin: "8px 0" }}>
        <button className="btn" disabled={!v.available || working || busy} onClick={() => void post("check")}>Check for updates</button>{" "}
        {canUpgrade && <button className="btn btn-primary" disabled={busy} onClick={() => setConfirm(true)}>Upgrade to {latest!.version}</button>}
      </div>
      <p className="muted">
        Releases come from <a href={v.repo_url} target="_blank" rel="noreferrer">GitHub</a> and are installed only if their signature verifies with
        the release key built into this server. A verified backup is taken first; users, endpoints, keys, certificates, settings and data are kept,
        and the previous version is put back if the install fails. Every request is in the audit log.{" "}
        <Link to={paths.docs("upgrades")}>How console upgrades work →</Link>
      </p>
      {st?.action === "apply" && !!st.checks?.length && <Checklist checks={st.checks} />}
      {v.log && st?.action === "apply" && (
        <div className="codeblock">
          <div className="codeblock-head"><span>Upgrade log</span></div>
          <pre style={{ maxHeight: 320, overflowY: "auto" }}>{v.log}</pre>
        </div>
      )}
      {confirm && latest && (
        <Modal title={`Upgrade to ${latest.version}?`} onClose={() => setConfirm(false)} footer={<>
          <button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
          <button className="btn btn-primary" disabled={busy} onClick={() => void post("apply", { version: latest.version })}>{busy ? "Requesting…" : `Upgrade to ${latest.version}`}</button>
        </>}>
          <p>The server downloads release <b>{latest.version}</b>, checks its signature and checksums, takes a verified backup and installs it
            with the same settings. The console is unavailable for a minute or two while the server restarts; agents keep working and catch up afterwards.</p>
          <p>Before installing, the new release checks this server: it migrates a <b>copy</b> of the database and checks its integrity, the audit
            chain and the data the console reads, plus settings, certificates and disk space. If any check fails, nothing is changed. After installing,
            it checks the version, that every offpatch service runs again, and the migrated database.</p>
          <p className="muted">Installed now: {v.current}. If the install fails, the previous version stays or is put back.</p>
        </Modal>
      )}
    </section>
  );
}
