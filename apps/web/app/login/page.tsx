"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { DEMO, demoLogin, startLogin } from "@/lib/api";
import { Icon, type IconName } from "@/components/icons";
import { ErrorBox } from "@/components/ui";

const POINTS: [IconName, string, string][] = [
  ["bolt", "Agents triage and investigate", "Tiered triage closes noise cheaply and escalates what matters, with evidence for every verdict."],
  ["lock", "Policy decides what may run", "OPA checks each containment action. Tier-0 assets and wide blast radius always need a human."],
  ["scroll", "Every decision is on the record", "Agent, policy and human decisions land in a hash-chained, exportable audit log."],
];
const ACCOUNTS = ["analyst", "approver", "auditor", "admin", "readonly"];

export default function Login() {
  const router = useRouter();
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [user, setUser] = useState("");
  const [pw, setPw] = useState("");
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true); setErr("");
    try { await demoLogin(user, pw); router.replace("/"); }
    catch (x) { setErr((x as Error).message); setBusy(false); }
  }
  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <aside className="hidden flex-col justify-between border-r border-hairline bg-surface p-12 lg:flex">
        <div className="flex items-center gap-2.5">
          <span aria-hidden="true" className="grid h-9 w-9 place-items-center rounded-lg bg-brand text-white"><Icon name="shield" /></span>
          <span className="text-lg font-semibold">SecOps Workbench</span>
        </div>
        <div>
          <p className="max-w-md text-3xl font-semibold leading-tight tracking-tight">Humans govern. Machines execute.</p>
          <ul className="mt-10 max-w-md space-y-6">
            {POINTS.map(([i, h, t]) => (
              <li key={h} className="flex gap-4">
                <span aria-hidden="true" className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-surface-3 text-info"><Icon name={i} /></span>
                <div><p className="font-medium">{h}</p><p className="mt-0.5 text-muted">{t}</p></div>
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-faint">Multi-tenant · Row-level isolation · OIDC sign-in</p>
      </aside>

      <main className="flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <h1 className="text-2xl font-semibold tracking-tight">Sign in to SecOps Workbench</h1>
          <p className="mt-1 text-muted">Use your organisation account.</p>
          {!DEMO && (
            <div className="mt-8 space-y-4">
              {err && <ErrorBox msg={err} />}
              <button disabled={busy} onClick={() => { setBusy(true); startLogin().catch(() => { setErr("Sign-in needs a secure (https) connection."); setBusy(false); }); }}
                className="h-11 w-full rounded-lg bg-brand font-medium text-white transition-colors hover:bg-brand-hover disabled:opacity-60">
                {busy ? "Opening sign-in…" : "Continue to sign in"}
              </button>
            </div>
          )}
          {DEMO && <><form onSubmit={submit} className="mt-8 space-y-4">
            <label className="block text-sm font-medium">Username
              <input name="username" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" required
                className="mt-1.5 h-10 w-full rounded-lg border border-hairline bg-surface px-3 font-normal" />
            </label>
            <label className="block text-sm font-medium">Password
              <input name="password" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required
                className="mt-1.5 h-10 w-full rounded-lg border border-hairline bg-surface px-3 font-normal" />
            </label>
            {err && <ErrorBox msg={err} />}
            <button disabled={busy} className="h-10 w-full rounded-lg bg-brand font-medium text-white transition-colors hover:bg-brand-hover disabled:opacity-60">
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
          <div className="mt-8 rounded-lg border border-hairline bg-surface p-3">
            <p className="text-xs text-muted">Demo realm accounts (development only; password equals username):</p>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {ACCOUNTS.map((d) => (
                <button key={d} type="button" onClick={() => { setUser(d); setPw(d); }}
                  className="rounded-md border border-hairline px-2 py-1 font-mono text-xs text-muted hover:bg-surface-2 hover:text-ink">{d}</button>
              ))}
            </div>
          </div></>}
        </div>
      </main>
    </div>
  );
}
