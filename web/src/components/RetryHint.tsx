import { useEffect, useState } from "react";
import { api, errMsg } from "../api";
import { useCan } from "../auth";

/**
 * When a failed import is tried again, and "Try now".
 *
 * A failed item stays in its acquisition request, so the next download run
 * (pmctl auto, on its schedule) retries it by itself. This says when: the
 * next run the server expects from the recent run history, or, when the
 * site asked us to wait (HTTP 429 / a paused site with Retry-After), the
 * first run after that. "Try now" queues a download run at once (super
 * admins, when this server can hand runs to the downloader); it stays
 * disabled while the site's wait lasts, since an earlier try fails again.
 */

export type RetryCause = "rate_limited" | "site_paused" | "site_error" | "connection";

type RunNow = { available: boolean; run_id?: string; requested_at?: string; done: boolean };
type AcqRunInfo = { sources: { next_run_expected?: string; run_every_minutes?: number }[]; run_now?: RunNow };

// One shared copy for every hint on the page (a list can have many failed rows).
let cache: { at: number; data: AcqRunInfo | null; p: Promise<void> | null } = { at: 0, data: null, p: null };
const listeners = new Set<() => void>();

function load(force = false): Promise<void> {
  if (cache.p) return cache.p;
  if (!force && Date.now() - cache.at < 60_000) return Promise.resolve();
  cache.p = api.get<AcqRunInfo>("/api/acquisition?limit=1")
    .then((d) => { cache = { at: Date.now(), data: d, p: null }; })
    .catch(() => { cache = { ...cache, at: Date.now(), p: null }; })
    .finally(() => listeners.forEach((f) => f()));
  return cache.p;
}

function useAcqRunInfo(): AcqRunInfo | null {
  const [, bump] = useState(0);
  useEffect(() => {
    const f = () => bump((n) => n + 1);
    listeners.add(f);
    void load();
    const t = window.setInterval(() => void load(), 60_000);
    return () => { listeners.delete(f); window.clearInterval(t); };
  }, []);
  return cache.data;
}

function useNow(everyMs: number): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), everyMs);
    return () => window.clearInterval(t);
  }, [everyMs]);
  return now;
}

export function clockTime(ms: number, now: number): string {
  const d = new Date(ms);
  const t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return new Date(now).toDateString() === d.toDateString() ? t : `${d.toLocaleDateString([], { day: "numeric", month: "short" })} ${t}`;
}

export function inTime(ms: number, now: number): string {
  const min = Math.ceil((ms - now) / 60_000);
  if (min <= 1) return "in about a minute";
  if (min < 60) return `in ${min} min`;
  const h = Math.floor(min / 60), m = min % 60;
  return m ? `in ${h} h ${m} min` : `in ${h} h`;
}

const causeText: Record<RetryCause, string> = {
  rate_limited: "The site limited our requests",
  site_paused: "The site kept failing, so that run stopped asking it",
  site_error: "The site had an error",
  connection: "The connection failed",
};

/** Earliest expected next scheduled run of any acquisition source (ms), or null. */
function nextRun(info: AcqRunInfo | null): number | null {
  const ts = (info?.sources ?? []).map((s) => Date.parse(s.next_run_expected ?? "")).filter((t) => !Number.isNaN(t));
  return ts.length ? Math.min(...ts) : null;
}

/** A run asked for from the console that no status report has answered yet (for at most 6 h). */
function runPending(rn: RunNow | undefined, now: number): boolean {
  if (!rn?.run_id || rn.done) return false;
  const at = Date.parse(rn.requested_at ?? "");
  return !Number.isNaN(at) && now - at < 6 * 3600_000;
}

export function RetryHint({ cause, retryAfter }: { cause?: string; retryAfter?: string }) {
  const info = useAcqRunInfo();
  const now = useNow(30_000);
  const isSuper = useCan("super_admin");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const waitUntil = retryAfter ? Date.parse(retryAfter) : NaN;
  const waiting = !Number.isNaN(waitUntil) && waitUntil > now;
  const next = nextRun(info);
  const rn = info?.run_now;
  const pending = runPending(rn, now);
  const why = cause && cause in causeText ? causeText[cause as RetryCause] : null;

  let when: string;
  if (pending) {
    when = "A download run was requested from the console; it retries this when it starts.";
  } else if (waiting) {
    when = `It asked us to wait until ${clockTime(waitUntil, now)} (${inTime(waitUntil, now)}); the first download run after that retries it automatically`
      + (next !== null && next > waitUntil ? ` (next run expected ${clockTime(next, now)}).` : ".");
  } else if (next !== null && next > now) {
    when = `Retries automatically at the next download run, expected around ${clockTime(next, now)} (${inTime(next, now)}).`;
  } else if (next !== null) {
    when = `Retries automatically at the next download run (it was expected at ${clockTime(next, now)}: if none arrives soon, check that the downloader is running).`;
  } else {
    when = "Retries automatically at the next download run.";
  }

  const tryNow = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<{ run_id: string; requested_at: string }>("/api/acquisition/run", {});
      // Show it as pending at once (a fetch started before the click would
      // still say "not requested"), then read the server's view afresh.
      if (cache.data) cache.data = { ...cache.data, run_now: { available: true, run_id: r.run_id, requested_at: r.requested_at, done: false } };
      listeners.forEach((f) => f());
      if (cache.p) await cache.p;
      await load(true);
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="retry-hint cell-sub">
      {why && <>{why}. </>}{when}
      {isSuper && rn?.available && !pending && (
        <>
          {" "}
          <button className="btn btn-sm" disabled={busy || waiting} onClick={() => void tryNow()}
                  title={waiting
                    ? "The site asked us to wait: a try before then fails again"
                    : "Start a download run now; it retries every failed import"}>
            {busy ? "Starting…" : waiting ? `Try now · ${inTime(waitUntil, now)}` : "Try now"}
          </button>
        </>
      )}
      {isSuper && rn && !rn.available && !pending && (
        <span className="muted"> The downloader runs on another machine: if it is urgent, ask its team to run <code>pmctl auto</code> there.</span>
      )}
      {err && <span className="text-red"> Could not start a run: {err}</span>}
    </span>
  );
}
