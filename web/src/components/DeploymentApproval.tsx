import { useState } from "react";
import { Link } from "react-router-dom";
import { api, enc } from "../api";
import { deploymentApprovalStatus, deploymentApprovalsRequired, personName, useMe } from "../auth";
import type { Deployment, Policy } from "../types";
import { fmtTime } from "../util";
import { Pill, ReasonModal, Time } from "./ui";

/** "Waiting for approval (1 of 2 people)": the creator counts as the first person. */
export function waitingText(d: Deployment, policy?: Policy | null): string {
  const n = (d.approvals ?? []).length;
  return `Waiting for approval (${n + 1} of ${deploymentApprovalsRequired(policy, d) + 1} people)`;
}

/** State pill for lists: amber "Waiting for approval (N of M)" with who approved, or the plain state. */
export function DeploymentStatePill({ d, policy }: { d: Deployment; policy?: Policy | null }) {
  if (d.state === "pending_approval") {
    const names = (d.approvals ?? []).map((a) => personName(a.by));
    return (
      <>
        <Pill state="pending_approval" label={waitingText(d, policy)} />
        {names.length > 0 && <div className="cell-sub">approved by {names.join(", ")}</div>}
      </>
    );
  }
  if (d.state === "rejected") {
    return (
      <>
        <Pill state="rejected" label="Rejected" />
        {d.rejected_by && <div className="cell-sub">by {personName(d.rejected_by)}</div>}
      </>
    );
  }
  return <Pill state={d.state} />;
}

/** "Ann, Bob" — the people who approved a deployment, for list columns. */
export function approvedByText(d: Deployment): string {
  return (d.approvals ?? []).map((a) => personName(a.by)).join(", ");
}

type Decision = "approve" | "reject";

/**
 * Deployment page: who approved, and Approve / Reject for people who may
 * (User or Admin, not the creator, not already approved). Once approved, it
 * keeps showing who pushed it, who approved it and their comments.
 */
export function ApprovalPanel({ d, policy, onChanged }: { d: Deployment; policy?: Policy | null; onChanged: () => void | Promise<void> }) {
  const me = useMe();
  const [decision, setDecision] = useState<Decision | null>(null);
  const rollback = d.operation === "rollback";
  const what = rollback ? "rollback" : "deployment";

  if (d.state === "rejected") {
    return (
      <section className="approval-box approval-rejected">
        <h2>Rejected</h2>
        <div>
          {d.rejected_by ? <>Rejected by <b>{personName(d.rejected_by)}</b></> : "Rejected"}
          {d.rejected_at && <> · <Time value={d.rejected_at} /></>}.
          {d.state_reason && <> Reason: {d.state_reason}</>}
        </div>
        <div className="small muted">Nothing was installed. Create a new {what} if it is still needed.</div>
        <ApprovalList d={d} />
      </section>
    );
  }
  if (d.state !== "pending_approval") {
    // Approved (active, paused, completed, cancelled): who approved it and why stays on the page.
    if ((d.approvals ?? []).length === 0) return null;
    // Only a deployment that started was approved; one cancelled while it
    // waited keeps its partial approvals on record, but under that title.
    // activated_at is empty on deployments approved before it was recorded:
    // a cancelled one started if its approvals reached the number required
    // (the approval that reaches it starts the deployment).
    const started = !!d.activated_at || d.state !== "cancelled"
      || (d.approvals ?? []).length >= Math.max(d.approvals_required ?? 1, 1);
    return (
      <section className={`approval-box${started ? " approval-done" : ""}`}>
        <h2>{started ? <>Approved{d.activated_at && <> · started <Time value={d.activated_at} /></>}</> : <>Cancelled before it was approved</>}</h2>
        <ApprovalList d={d} done={started} />
      </section>
    );
  }

  if (d.prereq_of) {
    // Decided with its parent: the parent's approval starts it, rejecting the parent ends it.
    return (
      <section className="approval-box">
        <h2>Approved together with its cumulative update</h2>
        <div>
          This {what} installs a prerequisite (checkpoint update) of deployment{" "}
          <Link to={`/deployments/${enc(d.prereq_of)}`}><b>{d.prereq_of}</b></Link>. It starts when that deployment is approved,
          and ends if it is rejected or cancelled. Approve or reject it there.
        </div>
      </section>
    );
  }

  const st = deploymentApprovalStatus(d, me, policy);
  const left = Math.max(st.required - st.approvals.length, 0);

  return (
    <section className="approval-box">
      <h2>{waitingText(d, policy)}</h2>
      <div>
        This {what} needs <b>{st.required + 1} people</b>: <b>{personName(d.created_by)}</b> created it (the first person), and
        {" "}{st.required === 1 ? "one other person approves it" : `${st.required} other people approve it`} before it starts. {left > 0 && <>{left} more needed.</>}
      </div>
      <ApprovalList d={d} />
      {(d.prereq_deployments ?? []).length > 0 && (
        <div className="small">
          Approving also starts {(d.prereq_deployments ?? []).length === 1 ? "the deployment" : "the deployments"} of its prerequisite checkpoint update:{" "}
          {(d.prereq_deployments ?? []).map((id, i) => <span key={id}>{i > 0 && ", "}<Link to={`/deployments/${enc(id)}`}>{id}</Link></span>)}.
        </div>
      )}
      {st.canApprove ? (
        <div className="form-actions">
          <button className="btn btn-danger-ghost" onClick={() => setDecision("reject")}>Reject…</button>
          <button className="btn btn-primary" onClick={() => setDecision("approve")}>Approve…</button>
        </div>
      ) : st.mine ? (
        <div className="small"><b>You created this, so you are the first person. {st.required === 1 ? "Another person" : `${st.required} other people`} must approve.</b></div>
      ) : st.iApproved ? (
        <div className="small"><b>You approved this.</b> Waiting for someone else.</div>
      ) : me && me.role !== "viewer" ? (
        <div className="small muted">{st.whyNot}</div>
      ) : null}
      {decision && (
        <ReasonModal
          title={decision === "approve" ? `Approve this ${what}` : `Reject this ${what}`}
          description={decision === "approve"
            ? <>Your approval is recorded with your name.{" "}
                {st.approvals.length + 1 >= st.required
                  ? <b>This is the last approval needed: the {what} starts right away.</b>
                  : <>After you, {st.required - st.approvals.length - 1} more approval{st.required - st.approvals.length - 1 === 1 ? " is" : "s are"} needed.</>}</>
            : <>Rejecting stops this {what} for good. Nothing is installed.</>}
          confirmLabel={decision === "approve" ? "Approve" : `Reject ${what}`}
          danger={decision === "reject"}
          onClose={() => setDecision(null)}
          onSubmit={async (reason) => {
            await api.post(`/api/deployments/${enc(d.deployment_id)}/${decision}`, { reason });
            await onChanged();
          }}
        />
      )}
    </section>
  );
}

function ApprovalList({ d, done }: { d: Deployment; done?: boolean }) {
  const approvals = d.approvals ?? [];
  return (
    <ul className="small">
      <li>{done ? "Pushed" : "Created"} by <b>{personName(d.created_by)}</b> <span className="muted">{fmtTime(d.created_at)}</span> <span className="muted">(first person)</span></li>
      {approvals.length === 0 && <li className="muted">No other approval yet.</li>}
      {approvals.map((a, i) => (
        <li key={`${a.by}-${i}`}>
          Approved by <b>{personName(a.by)}</b> <span className="muted">{fmtTime(a.at)}</span>{a.reason && <> — {a.reason}</>}
        </li>
      ))}
    </ul>
  );
}
