// Two-step sign-in screens: the code step after the password, first-time
// set-up (QR code, key, confirm, recovery codes) and the recovery-code list.
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, errMsg, saveBlob } from "../api";
import { ErrorBanner } from "../components/ui";
import { CodeInput } from "./CodeInput";
import "./mfa.css";
import { QrCode } from "./QrCode";
import { confirmEnroll, groupSecret, isOtpauthUri, startEnroll, verifyCode, verifyRecoveryCode, type EnrollStart } from "./mfaApi";

function Spinner() {
  return <span className="spinner" aria-hidden="true" />;
}

/** Server: 401/400 "wrong or expired code"; 401 "sign-in expired; …"; 403 disabled; 429 rate limit. */
function codeError(e: unknown): string {
  if (e instanceof ApiError && e.status === 429) {
    return /two-step sign-in is locked/i.test(e.message)
      ? "Too many wrong codes: two-step sign-in is locked for a while (15 minutes, longer if it happens again). Try later or ask an administrator to unlock your account."
      : "Too many attempts. Wait a few minutes and try again.";
  }
  if (e instanceof ApiError) {
    const clock = clockMessage(e.message);
    if (clock) return clock;
  }
  if (e instanceof ApiError && /wrong or expired code/i.test(e.message)) {
    return "That code is not right. Use the newest code (each code works once). After 3 wrong codes you sign in again with your password; after 5 in a row two-step sign-in is locked for 15 minutes.";
  }
  return errMsg(e);
}

/** "5 h 30 min", "7 min". */
function fmtOffset(sec: number): string {
  const m = Math.round(Math.abs(sec) / 60);
  if (m < 60) return `${m} min`;
  return m % 60 === 0 ? `${m / 60} h` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

/**
 * Server: "wrong or expired code (server clock offset <s>s; server time <RFC 3339>)" when the code
 * matches another time (store.ClockOffsetError): the server's clock or time zone, or the phone's
 * clock, is wrong. The code is still refused.
 */
export function clockMessage(msg: string): string | null {
  const m = /server clock offset (-?\d+)s; server time (\S+?)\)/.exec(msg);
  if (!m) return null;
  const off = Number(m[1]); // authenticator ahead of the server (negative: behind)
  const server = new Date(m[2]);
  const at = Number.isNaN(server.getTime())
    ? m[2]
    : `${server.toISOString().slice(0, 16).replace("T", " ")} UTC (${server.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} in this computer's time zone)`;
  const dir = off > 0 ? "behind" : "ahead of";
  // Time zones are whole or quarter hours apart: a gap of 30 min or more within a few minutes of
  // that is almost always a wrong time zone (local time stored as UTC), not a drifting clock.
  const abs = Math.abs(off);
  const quarter = 15 * 60;
  const zone = abs >= 30 * 60 && Math.abs(abs - Math.round(abs / quarter) * quarter) <= 3 * 60;
  return (
    `Time-zone or clock error: the code is not accepted because the server's clock is about ${fmtOffset(off)} ${dir} your authenticator app. ` +
    `Server time: ${at}. ` +
    (zone
      ? "A difference of whole or half hours like this usually means the server's time zone is set wrong (its clock shows local time but treats it as UTC). "
      : "") +
    "Ask the server administrator to correct the server's clock and time zone (timedatectl), and check that your phone sets its time automatically. Then try again with a new code."
  );
}

/** 401 "sign-in expired; enter your email and password again": the pre-auth step timed out. */
function signInExpired(e: unknown): boolean {
  return e instanceof ApiError && e.status === 401 && /sign-in expired/i.test(e.message);
}

/** After the password: "Enter the 6-digit code from your authenticator app" (or a recovery code). */
/** `onCancel(reason)`: back to e-mail and password (reason shown there, e.g. the step expired). */
export function MfaChallenge({ onDone, onCancel }: { onDone: () => Promise<void>; onCancel: (reason?: string) => void }) {
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submitCode = async (c: string) => {
    if (busy || c.length !== 6) return;
    setBusy(true);
    setError(null);
    try {
      await verifyCode(c);
      await onDone();
    } catch (e) {
      if (signInExpired(e)) { onCancel(errMsg(e)); return; }
      setError(codeError(e));
      setCode("");
      setBusy(false);
    }
  };

  const submitRecovery = async (e: FormEvent) => {
    e.preventDefault();
    const r = recovery.trim();
    if (!r || busy) return;
    setBusy(true);
    setError(null);
    try {
      await verifyRecoveryCode(r);
      await onDone();
    } catch (err) {
      if (signInExpired(err)) { onCancel(errMsg(err)); return; }
      setError(err instanceof ApiError && err.status === 401 ? "That recovery code is not valid or was already used." : codeError(err));
      setBusy(false);
    }
  };

  if (useRecovery) {
    return (
      <form className="login-token" onSubmit={submitRecovery} aria-busy={busy}>
        <label className="field">
          <span>Recovery code</span>
          <input className="mono" autoFocus autoComplete="off" spellCheck={false} value={recovery} onChange={(e) => setRecovery(e.target.value)} />
          <small className="hint">Each recovery code works once. Afterwards, ask an Admin to reset two-step sign-in if you lost your phone.</small>
        </label>
        <ErrorBanner error={error} />
        <button className="btn btn-primary btn-block btn-lg" disabled={busy || !recovery.trim()}>{busy ? <><Spinner /> Checking…</> : "Sign in"}</button>
        <p className="login-alt">
          <button type="button" className="btn-link" onClick={() => { setUseRecovery(false); setError(null); }}>Use the authenticator app instead</button>
          {" · "}<button type="button" className="btn-link" onClick={() => onCancel()}>Back</button>
        </p>
      </form>
    );
  }
  return (
    <form className="login-token" onSubmit={(e) => { e.preventDefault(); void submitCode(code); }} aria-busy={busy}>
      <CodeInput value={code} onChange={setCode} onComplete={(c) => void submitCode(c)} disabled={busy} autoFocus invalid={!!error} />
      <ErrorBanner error={error} />
      <button className="btn btn-primary btn-block btn-lg" disabled={busy || code.length !== 6}>{busy ? <><Spinner /> Checking…</> : "Verify"}</button>
      <p className="login-alt">
        <button type="button" className="btn-link" onClick={() => { setUseRecovery(true); setError(null); }}>Use a recovery code instead</button>
        {" · "}<button type="button" className="btn-link" onClick={() => onCancel()}>Back</button>
      </p>
    </form>
  );
}

/** Recovery codes, shown once: copy, download .txt, and "I saved them" before continuing. */
export function RecoveryCodes({ codes, account, onContinue, continueLabel = "Continue" }: {
  codes: string[]; account: string; onContinue: () => void; continueLabel?: string;
}) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);
  const text = `DSS Patcher recovery codes for ${account}\nEach code works once. Keep them somewhere safe, away from your phone.\n\n${codes.join("\n")}\n`;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked (plain http): the codes are selectable */
    }
  };
  const download = () => saveBlob(new Blob([text], { type: "text/plain;charset=utf-8" }), "dss-patcher-recovery-codes.txt");
  return (
    <div className="mfa-recovery">
      <p className="login-sub">
        If you lose your phone, each of these codes lets you sign in once. <b>They are shown only now.</b> Print them or keep them in a password manager.
      </p>
      {codes.length === 0 ? <div className="banner banner-warn">The server returned no recovery codes. Ask an Admin to reset two-step sign-in if you lose your phone.</div> : (
        <ol className="mfa-codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol>
      )}
      <div className="mfa-actions">
        <button type="button" className="btn" onClick={() => void copy()} disabled={codes.length === 0}>{copied ? "Copied" : "Copy"}</button>
        <button type="button" className="btn" onClick={download} disabled={codes.length === 0}>Download .txt</button>
      </div>
      <label className="check mfa-saved">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I saved my recovery codes
      </label>
      <button type="button" className="btn btn-primary btn-block btn-lg" disabled={!saved} onClick={onContinue}>{continueLabel}</button>
    </div>
  );
}

/** First-time set-up: scan the QR code (or type the key), confirm a code, then save the recovery codes. */
export function MfaSetupFlow({ account, onFinished, onCancel }: { account: string; onFinished: () => void | Promise<void>; onCancel?: () => void }) {
  const [enroll, setEnroll] = useState<EnrollStart | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const started = useRef(false);

  const start = async () => {
    setError(null);
    try {
      setEnroll(await startEnroll());
    } catch (e) {
      setError(`Could not start set-up: ${errMsg(e)}`);
    }
  };
  useEffect(() => {
    if (started.current) return; // StrictMode / re-render: one secret per visit
    started.current = true;
    void start();
  }, []);

  const confirm = async (c: string) => {
    if (busy || c.length !== 6) return;
    setBusy(true);
    setError(null);
    try {
      const r = await confirmEnroll(c);
      setCodes(r.recovery_codes);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // The pending key expired (15 min) or was never started: begin again with a new key.
        setEnroll(null);
        setError(`${errMsg(e)}. Press Try again for a new key, then scan it again.`);
      } else if (e instanceof ApiError && /wrong or expired code/i.test(e.message) && !clockMessage(e.message)) {
        // Not a clock problem (that has its own message): almost always an entry from an
        // earlier set-up in the authenticator app, or a mistyped key.
        setError("That code does not match the key on this screen. In the authenticator app, delete any earlier DSS Patcher entries, " +
          "scan this QR code again (or type the key and choose Time-based), then enter the newest code. The phone's date and time must be set automatically. " +
          "After 3 wrong codes you sign in again with your password (this key stays the same for 15 minutes).");
      } else {
        setError(codeError(e));
      }
      setCode("");
    } finally {
      setBusy(false);
    }
  };

  if (codes) return <RecoveryCodes codes={codes} account={account} onContinue={() => void onFinished()} />;
  return (
    <div className="mfa-setup">
      <ol className="mfa-steps">
        <li>Open an authenticator app on your phone (for example Microsoft Authenticator, Google Authenticator or FreeOTP).</li>
        <li>Add an account and scan this QR code.</li>
        <li>Enter the 6-digit code the app shows.</li>
      </ol>
      {!enroll && !error && <div className="muted" role="status"><Spinner /> Preparing…</div>}
      {enroll && (
        <>
          <div className="mfa-qr">
            {isOtpauthUri(enroll.otpauth_uri)
              ? <QrCode text={enroll.otpauth_uri} size={196} label="QR code for your authenticator app" />
              : <div className="banner banner-warn">The server sent an unexpected set-up link; type the key by hand.</div>}
          </div>
          <div className="field">
            <span>Can't scan? Type this key</span>
            <code className="mfa-secret" aria-label="Set-up key">{groupSecret(enroll.secret_base32)}</code>
            <small className="hint">Time-based, 6 digits, every 30 seconds.</small>
          </div>
          <form className="login-token" onSubmit={(e) => { e.preventDefault(); void confirm(code); }} aria-busy={busy}>
            <div className="field"><span>Code from the app</span></div>
            <CodeInput value={code} onChange={setCode} onComplete={(c) => void confirm(c)} disabled={busy} invalid={!!error} />
            <ErrorBanner error={error} />
            <button className="btn btn-primary btn-block btn-lg" disabled={busy || code.length !== 6}>{busy ? <><Spinner /> Checking…</> : "Turn on two-step sign-in"}</button>
          </form>
        </>
      )}
      {!enroll && error && (
        <>
          <ErrorBanner error={error} />
          <button type="button" className="btn btn-block" onClick={() => void start()}>Try again</button>
        </>
      )}
      {onCancel && <p className="login-alt"><button type="button" className="btn-link" onClick={onCancel}>Cancel</button></p>}
    </div>
  );
}
