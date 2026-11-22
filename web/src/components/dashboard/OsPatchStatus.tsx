import { Link } from "react-router-dom";
import { personName } from "../../auth";
import { paths } from "../../paths";
import type { Deployment, Package } from "../../types";
import { Pill, RelTime } from "../ui";
import { DashCard, EmptyState, ProgressBar, Skeleton } from "./charts";
import { plural } from "./model";

const MAX_ROWS = 4;

export type OsPatchPhase = "completed" | "restart" | "failed" | "running";

/** Where an OS patch rollout stands, in the words the bank uses: completed, installed (restart pending), failed, in progress. */
export function osPatchProgress(d: Pick<Deployment, "counts" | "state">) {
  const c = (d.counts ?? {}) as Record<string, number | undefined>;
  const v = (k: string) => c[k] ?? 0;
  const total = Object.values(c).reduce<number>((a, x) => a + (x ?? 0), 0);
  // Machines that do not need the patch, have an exception, or had it removed by a rollback are not waited for.
  const applicable = total - v("not_applicable") - v("exception") - v("rolled_back");
  const verified = v("verified");
  // Restart pending = pending_reboot, as on the rest of the dashboard and in the reports;
  // "installed" (waiting for the inventory to confirm the update) is still in progress.
  const restart = v("pending_reboot");
  const failed = v("failed") + v("lost_after_install");
  const working = v("downloading") + v("downloaded") + v("installing") + v("installed");
  const waiting = Math.max(0, applicable - verified - restart - failed - working);
  let phase: OsPatchPhase;
  if (total === 0) phase = "running"; // just started: no machine assigned yet
  else if (verified >= applicable) phase = "completed";
  else if (verified + restart >= applicable) phase = "restart";
  else if (failed > 0 && working + waiting === 0) phase = "failed";
  else phase = "running";
  return { total, applicable, verified, restart, failed, working, waiting, phase };
}

const PHASE_PILL: Record<OsPatchPhase, { state: string; label: (p: ReturnType<typeof osPatchProgress>) => string }> = {
  completed: { state: "verified", label: () => "Completed" },
  restart: { state: "pending_reboot", label: (p) => `Installed · restart pending on ${p.restart}` },
  failed: { state: "failed", label: (p) => `Finished · ${p.failed} failed` },
  running: { state: "installing", label: () => "In progress" },
};

/** OS patch rollouts (Windows .msu): the latest ones, each marked Completed once every machine that needs it has it. */
export function OsPatchStatus({ deployments, packages }: { deployments: Deployment[] | null; packages: Package[] | null }) {
  if (!deployments || !packages) {
    return <DashCard title="OS patch status"><Skeleton lines={3} /></DashCard>;
  }
  const byId = new Map(packages.map((p) => [p.package_id, p]));
  const os = deployments
    .filter((d) => byId.get(d.package_id)?.kind === "msu" && (d.operation ?? "install") !== "rollback")
    .filter((d) => d.state === "active" || d.state === "paused" || d.state === "completed")
    .sort((a, b) => (b.activated_at || b.created_at).localeCompare(a.activated_at || a.created_at));
  const shown = os.slice(0, MAX_ROWS).map((d) => ({ d, p: byId.get(d.package_id)!, prog: osPatchProgress(d) }));
  const done = shown.filter((x) => x.prog.phase === "completed").length;
  return (
    <DashCard title="OS patch status"
              sub={os.length ? <>{done} of {plural(shown.length, "recent OS patch", "recent OS patches")} completed on every machine that needs {shown.length === 1 ? "it" : "them"}</> : undefined}
              action={<Link to={paths.deployments} className="dash-link">Deployments →</Link>}>
      {shown.length === 0 ? <EmptyState title="No Windows update has been deployed yet" /> : (
        <ul className="dash-list">
          {shown.map(({ d, p, prog }) => {
            const pill = PHASE_PILL[prog.phase];
            return (
              <li key={d.deployment_id} className="dash-row">
                <div className="dash-row-main">
                  <div className="dash-row-line">
                    <Link to={paths.deployment(d.deployment_id)} className="dash-row-title">
                      {p.kb ? `${p.kb} · ` : ""}{p.title || d.name || d.deployment_id}
                    </Link>
                    <Pill state={pill.state} label={pill.label(prog)} />
                  </div>
                  <ProgressBar done={prog.verified} working={prog.restart + prog.working} failed={prog.failed} waiting={prog.waiting}
                               label={`${prog.verified} of ${prog.applicable} machines completed`} />
                  <div className="dash-row-meta">
                    <span className="num"><b>{prog.verified}</b> of <b>{prog.applicable}</b></span> machines completed
                    {prog.restart > 0 && <> · <span className="num">{prog.restart}</span> installed, waiting for restart</>}
                    {prog.failed > 0 && <span className="text-red"> · <span className="num">{prog.failed}</span> failed</span>}
                    <span className="muted"> · pushed by {personName(d.created_by)} · <RelTime value={d.activated_at || d.created_at} /></span>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </DashCard>
  );
}
