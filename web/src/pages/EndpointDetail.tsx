import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { api, enc, errMsg } from "../api";
import { useCan } from "../auth";
import { Empty, ErrorBanner, KV, Mono, PageHeader, Pill, ReasonModal, RelTime, Time } from "../components/ui";
import { EndpointUpdatesTable } from "../components/AvailablePatches";
import { HardwareCard } from "../components/Hardware";
import { PatchHistory } from "../components/PatchHistory";
import { SortTh, useSort } from "../components/sortable";
import type { Endpoint, EndpointDetail, InventoryItem } from "../types";
import { parseTime, splitList, useLoad, useNow } from "../util";

/** "Restart needed" and why it has not happened yet (the pending_reboot target detail from the server). */
function RestartNeeded({ e }: { e: EndpointDetail }) {
  const why = Array.from(new Set(e.targets.filter((t) => t.state === "pending_reboot").map((t) => t.detail).filter(Boolean)));
  return (
    <>
      <Pill state="pending_reboot" />
      {why.map((d) => <div key={d} className="cell-sub text-amber">{d}</div>)}
    </>
  );
}

/** Inventory kinds as an operator reads them. */
const INVENTORY_KINDS: Record<string, string> = {
  kb: "Windows update (KB)", product: "MSI product", pkg: "Package", app: "Application", appx: "Store / MSIX app", agent: "DSS Patcher agent",
};

const INVENTORY_SORT: Record<string, (i: InventoryItem) => string> = {
  kind: (i) => i.kind, id: (i) => i.id, name: (i) => i.name, version: (i) => i.version,
};

export default function EndpointDetailPage() {
  const { id = "" } = useParams();
  const canEdit = useCan("user");
  // Restart now bypasses maintenance-window policy (RequestReboot), so the
  // server requires admin — same minimum as revoke/exceptions.
  const canRestart = useCan("admin");
  const { data: e, error, reload } = useLoad(() => api.get<EndpointDetail>(`/api/endpoints/${enc(id)}`), [id], 15000);
  const [invFilter, setInvFilter] = useState("");
  const [invKind, setInvKind] = useState("");
  const [invSource, setInvSource] = useState("");
  const [invScope, setInvScope] = useState("");
  const [invHidden, setInvHidden] = useState("");
  const [retiring, setRetiring] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const now = useNow(60000);

  const allInv = e?.inventory ?? [];
  const inv = allInv
    .filter((i) => !invFilter || `${i.id} ${i.name} ${i.version}`.toLowerCase().includes(invFilter.toLowerCase()))
    .filter((i) => !invKind || i.kind === invKind)
    .filter((i) => !invSource || (invSource === "machine" ? !i.source : i.source === invSource))
    .filter((i) => !invScope || (invScope === "user" ? i.scope === "user" : i.scope !== "user"))
    .filter((i) => !invHidden || (invHidden === "hidden" ? !!i.hidden : !i.hidden));
  const invKinds = [...new Set(allInv.map((i) => i.kind))].sort();
  const invSources = [...new Set(allInv.map((i) => i.source).filter(Boolean))] as string[];
  const hasPerUser = allInv.some((i) => i.scope === "user");
  const hasHidden = allInv.some((i) => i.hidden);
  const invFiltered = !!(invFilter || invKind || invSource || invScope || invHidden);
  const invSort = useSort(inv, INVENTORY_SORT);

  if (!e) {
    return (
      <>
        <PageHeader title="Endpoint" sub={<Link to="/endpoints">← Endpoints</Link>} />
        <ErrorBanner error={error} />
      </>
    );
  }

  const retired = e.status === "retired";
  // Actionable by "Restart now": a target genuinely waiting on a reboot
  // under a deployment still active/paused (what RequestReboot itself
  // requires) — not e.reboot_pending alone, an independent OS-level flag
  // with no DSS Patcher deployment behind it, and not a target left behind
  // by a deployment that's since completed/cancelled/rejected.
  const pendingRestart = e.targets.some((t) => t.state === "pending_reboot" && (t.deployment_state === "active" || t.deployment_state === "paused"));
  const restartOverridden = !!e.reboot_override_by;
  // Anything restart-related worth telling the admin about in the System
  // card below, including signals pendingRestart (and so "Restart now")
  // can't act on: a bare OS-level flag with no DSS Patcher target behind
  // it, or a target left by a deployment that's since moved on.
  const restartSignal = e.reboot_pending || e.targets.some((t) => t.state === "pending_reboot");


  return (
    <>
      <PageHeader title={<>{e.hostname} <Pill state={e.status} /></>}
                  sub={<><Link to="/endpoints">← Endpoints</Link> · <Mono>{e.endpoint_id}</Mono></>}>
        {canRestart && !retired && pendingRestart && (
          <button className="btn" disabled={restartOverridden} onClick={() => setRestarting(true)}>
            {restartOverridden ? "Restart requested…" : "Restart now…"}
          </button>
        )}
        {canEdit && !retired && (
          <button className="btn btn-danger" onClick={() => setRetiring(true)}>Retire endpoint…</button>
        )}
      </PageHeader>
      <ErrorBanner error={error} />
      {retired && (
        <div className="banner banner-info">
          <b>Retired</b> <Time value={e.retired_at} />{e.retired_reason && <> — {e.retired_reason}</>}. Its credentials no longer work and it is
          excluded from compliance totals and new deployments.
        </div>
      )}
      {e.status === "lost_after_install" && (
        <div className="banner banner-error">
          <b>Lost after install:</b> this endpoint stopped checking in after installing
          {" "}{e.targets.filter((t) => t.state === "lost_after_install").map((t) => t.package_id).join(", ")}.
          {" "}Check it (boot failure, blue screen, network stack?). It counts as a failure towards its deployment's auto-pause and recovers
          automatically when the agent checks in and the install verifies.
        </div>
      )}
      {e.status === "awaiting_checkin" && (
        <div className="banner banner-info">
          <b>Waiting for first check-in.</b> The agent is enrolled but has not sent its inventory yet, so its patch state is not known.
          It normally reports within a few minutes; check that the agent service is running if it stays like this.
        </div>
      )}
      {(e.status === "offline" || e.status === "stale") && (
        <div className="banner banner-warn">
          This endpoint is <b>{e.status}</b>. Its patch state is unknown — silence is never compliance.
        </div>
      )}
      <div className="grid-2">
        <section className="card">
          <h2>System</h2>
          <KV rows={[
            ["OS", <>{e.os} {e.os_version}{e.missing?.os_support === "out_of_support" && (
              <div className="banner banner-error" style={{ marginTop: 6 }}>
                <b>This Windows version no longer receives updates from Microsoft</b> (last cumulative update {e.missing.os_last_update}).
                No Windows patch will apply to it; upgrade Windows to keep this machine secure.
              </div>)}</>],
            ["Edition", e.edition],
            ["Build", String(e.build || "—")],
            ["Arch", e.arch],
            ["Agent", e.agent_outdated
              ? <span className="text-amber">{e.agent_version} — update available{e.agent_latest ? ` (latest ${e.agent_latest})` : ""}</span>
              : e.agent_version],
            ["Last seen", <Time value={e.last_seen} />],
            ["Inventory", <Time value={e.inventory_at} />],
            ["Restart", restartSignal ? <RestartNeeded e={e} /> : "not needed"],
            ...(e.targets.some((t) => t.state === "deferred") ? [["Deferred", <span className="text-amber">{e.targets.filter((t) => t.state === "deferred").map((t) => t.detail).filter(Boolean)[0] ?? "pre-install check not met"}</span>] as [string, ReactNode]] : []),
            ["Enrolled", <Time value={e.enrolled_at} />],
            ["Certificate", <CertExpiry value={e.cert_not_after} now={now} />],
            ...(e.reboot_requested_at && parseTime(e.reboot_requested_at) ? [["Reboot requested", <Time value={e.reboot_requested_at} />] as [string, ReactNode]] : []),
            ...(restartOverridden ? [["Restart now", <span className="text-amber">requested by {e.reboot_override_by} — applies at the next check-in</span>] as [string, ReactNode]] : []),
          ]} />
        </section>
        <HardwareCard hw={e.hardware} now={now} />
        <section className="card">
          <h2>Assignment</h2>
          <EditForm e={e} canEdit={canEdit && !retired} onSaved={() => void reload()} />
        </section>
      </div>

      <EndpointUpdatesTable endpointId={e.endpoint_id} hostname={e.hostname} os={e.os} />

      <PatchHistory endpointId={e.endpoint_id} hostname={e.hostname} />

      <section className="section">
        <div className="section-head">
          <h2>Inventory <span className="muted">· {invFiltered ? `${inv.length} of ` : ""}{allInv.length} items · reported <RelTime value={e.inventory_at} /></span></h2>
          <div className="filters">
            <select aria-label="Kind" value={invKind} onChange={(ev) => setInvKind(ev.target.value)}>
              <option value="">All kinds</option>
              {invKinds.map((k) => <option key={k} value={k}>{INVENTORY_KINDS[k] ?? k}</option>)}
            </select>
            <select aria-label="Source" value={invSource} onChange={(ev) => setInvSource(ev.target.value)}>
              <option value="">All sources</option>
              <option value="machine">Installed on the machine</option>
              {invSources.map((src) => <option key={src} value={src}>{src === "msstore" ? "Microsoft Store" : src === "appstore" ? "App Store" : src}</option>)}
            </select>
            {hasPerUser && (
              <select aria-label="Scope" value={invScope} onChange={(ev) => setInvScope(ev.target.value)}>
                <option value="">Machine and per-user</option>
                <option value="machine">Whole machine</option>
                <option value="user">Per user</option>
              </select>
            )}
            {hasHidden && (
              <select aria-label="Hidden components" value={invHidden} onChange={(ev) => setInvHidden(ev.target.value)}>
                <option value="">Visible and hidden</option>
                <option value="visible">Visible in Apps &amp; features</option>
                <option value="hidden">Hidden components only</option>
              </select>
            )}
            <input className="search" placeholder="Filter inventory…" value={invFilter} onChange={(ev) => setInvFilter(ev.target.value)} />
            {invFiltered && (
              <button className="btn btn-sm" onClick={() => { setInvFilter(""); setInvKind(""); setInvSource(""); setInvScope(""); setInvHidden(""); }}>Clear</button>
            )}
          </div>
        </div>
        {inv.length === 0 ? <Empty>{allInv.length ? "No inventory items match the filter." : "No inventory items."}</Empty> : (
          <table className="table table-compact">
            <thead>
              <tr>
                <SortTh sort={invSort} k="kind">Kind</SortTh><SortTh sort={invSort} k="id">ID</SortTh>
                <SortTh sort={invSort} k="name">Name</SortTh><SortTh sort={invSort} k="version">Version</SortTh>
              </tr>
            </thead>
            <tbody>
              {invSort.sorted.map((i, n) => (
                <tr key={`${i.kind}-${i.id}-${n}`}>
                  <td className="nowrap"><span className="tag">{i.kind}</span>{i.source === "appstore" && <span className="tag" title="Installed from the Mac App Store, which keeps it updated">App Store</span>}{i.source === "msstore" && <span className="tag" title="Microsoft Store / MSIX app: listed for completeness; the Store keeps it updated">Microsoft Store</span>}{i.hidden && <span className="tag" title="Marked as a system component, so Apps &amp; features does not list it (e.g. Microsoft Edge WebView2 Runtime); it is patched and verified like any other app">hidden component</span>}</td>
                  <td><Mono>{i.id}</Mono></td>
                  <td>
                    {i.name}
                    {i.scope === "user" && <span className="muted small" title="Installed for one user only (in that user's profile), not for the whole machine"> (per user)</span>}
                  </td>
                  <td>{i.version}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {restarting && (
        <ReasonModal
          title={`Restart ${e.hostname} now`}
          description={
            <div className="banner banner-warn">
              <b>Restarts at its next check-in</b>, not immediately — within the usual check-in interval. This overrides the
              deployment's reboot policy and maintenance window for this one machine; anything open and unsaved on it may be lost.
            </div>
          }
          confirmLabel="Restart now"
          danger
          onClose={() => setRestarting(false)}
          onSubmit={async (reason) => {
            await api.post<Endpoint>(`/api/endpoints/${enc(e.endpoint_id)}/reboot`, { reason });
            await reload();
          }}
        />
      )}
      {retiring && (
        <ReasonModal
          title={`Retire ${e.hostname}`}
          description={
            <>
              <div className="banner banner-warn">
                <b>Its credentials stop working immediately.</b> The agent's certificate and device secret are revoked, its open
                deployment targets are closed, and it drops out of compliance totals. To bring the machine back it must be
                re-enrolled with a new enrollment token.
              </div>
            </>
          }
          confirmLabel="Retire endpoint"
          danger
          onClose={() => setRetiring(false)}
          onSubmit={async (reason) => {
            await api.post<Endpoint>(`/api/endpoints/${enc(e.endpoint_id)}/retire`, { reason });
            await reload();
          }}
        />
      )}
    </>
  );
}

function CertExpiry({ value, now }: { value: string; now: number }) {
  const d = parseTime(value);
  if (!d) return <span className="muted">no client certificate (lab mode or not yet issued)</span>;
  const days = Math.floor((d.getTime() - now) / 86400000);
  return (
    <>
      <Time value={value} />
      {days < 0 ? <Pill state="failed" label="expired" />
        : days < 14 ? <Pill state="pending" label={`expires in ${days}d`} /> : null}
    </>
  );
}

function EditForm({ e, canEdit, onSaved }: { e: Endpoint; canEdit: boolean; onSaved: () => void }) {
  const [groups, setGroups] = useState((e.groups ?? []).join(", "));
  const [site, setSite] = useState(e.site);
  const [owner, setOwner] = useState(e.owner);
  const [criticality, setCriticality] = useState(e.criticality);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [dirty, setDirty] = useState(false);
  // Names already in use, so this machine can join an existing group or site.
  const { data: fleet } = useLoad(() => api.get<Endpoint[]>("/api/endpoints"), []);
  const live = (fleet ?? []).filter((x) => x.status !== "retired");
  const knownGroups = [...new Set((fleet ?? []).flatMap((x) => x.groups ?? []))].filter((g) => g !== "all").sort();
  const knownSites = [...new Set((fleet ?? []).map((x) => x.site).filter(Boolean))].sort();
  const count = (pred: (x: Endpoint) => boolean) => live.filter(pred).length;
  const machines = (n: number) => `${n} machine${n === 1 ? "" : "s"}`;

  // Keep the form in sync with polled data unless the user is editing.
  useEffect(() => {
    if (dirty) return;
    setGroups((e.groups ?? []).join(", "));
    setSite(e.site);
    setOwner(e.owner);
    setCriticality(e.criticality);
  }, [e, dirty]);

  const mark = <T,>(fn: (v: T) => void) => (v: T) => { fn(v); setDirty(true); setSaved(false); };

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.patch<Endpoint>(`/api/endpoints/${enc(e.endpoint_id)}`, {
        groups: splitList(groups), site: site.trim(), owner: owner.trim(), criticality: criticality.trim(),
      });
      setDirty(false);
      setSaved(true);
      onSaved();
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="form" onSubmit={submit}>
      <label className="field">
        <span>Groups <em className="muted">comma-separated</em></span>
        <input value={groups} disabled={!canEdit} onChange={(ev) => mark(setGroups)(ev.target.value)} />
        {canEdit && knownGroups.some((g) => !splitList(groups).includes(g)) && (
          <select className="known-select" value="" aria-label="Add an existing group"
                  onChange={(ev) => ev.target.value && mark(setGroups)([...splitList(groups), ev.target.value].join(", "))}>
            <option value="">Add an existing group…</option>
            {knownGroups.filter((g) => !splitList(groups).includes(g)).map((g) => (
              <option key={g} value={g}>{g} ({machines(count((x) => (x.groups ?? []).includes(g)))})</option>
            ))}
          </select>
        )}
      </label>
      <div className="form-grid">
        <label className="field">
          <span>Site</span>
          <input value={site} disabled={!canEdit} onChange={(ev) => mark(setSite)(ev.target.value)} />
          {canEdit && knownSites.length > 0 && (
            <select className="known-select" value={knownSites.includes(site.trim()) ? site.trim() : ""} aria-label="Pick an existing site"
                    onChange={(ev) => mark(setSite)(ev.target.value)}>
              <option value="">Pick an existing site…</option>
              {knownSites.map((st) => (
                <option key={st} value={st}>{st} ({machines(count((x) => x.site === st))})</option>
              ))}
            </select>
          )}
        </label>
        <label className="field">
          <span>Owner</span>
          <input value={owner} disabled={!canEdit} onChange={(ev) => mark(setOwner)(ev.target.value)} />
        </label>
        <label className="field">
          <span>Criticality</span>
          <input list="criticality-opts" value={criticality} disabled={!canEdit} onChange={(ev) => mark(setCriticality)(ev.target.value)} />
          <datalist id="criticality-opts">
            <option value="low" /><option value="medium" /><option value="high" /><option value="critical" />
          </datalist>
        </label>
      </div>
      <ErrorBanner error={error} />
      {canEdit ? (
        <div className="form-actions">
          {saved && <span className="text-green small">Saved</span>}
          {dirty && <button type="button" className="btn" onClick={() => setDirty(false)}>Discard</button>}
          <button className="btn btn-primary" disabled={!dirty || busy}>{busy ? "Saving…" : "Save changes"}</button>
        </div>
      ) : null}
    </form>
  );
}
