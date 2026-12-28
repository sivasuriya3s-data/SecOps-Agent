"use client";
import { useCallback, useEffect, useState } from "react";
import { API, api, can, post } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Badge, Button, Card, Empty, ErrorBox, FIELD, Loading, PageHeader, TableWrap, ago } from "@/components/ui";

type Field = { name: string; label: string; secret: boolean; required: boolean; type?: string; default?: string | boolean };
type Conn = { vendor: string; config: Record<string, string | boolean>; last_ok: boolean | null; last_error: string | null; last_test_at: string | null };
type Policy = { require_approval: boolean; auto_propose: boolean; blast_threshold: number; correlation_minutes: number; monthly_llm_budget_usd: number; retention_days: number };
type Setup = {
  tenant: { id: string; name: string }; policy: Policy; secrets_ready: boolean; assets: number; active_keys: number;
  catalog: Record<string, { label: string; vendors: Record<string, { label: string; fields: Field[] }> }>;
  connectors: Record<string, Conn>;
};
type Asset = { name: string; kind: string; tier: number; depends_on: string[] };
type ApiKey = { id: string; name: string; scopes: string[]; created_at: string; expires_at: string; revoked_at: string | null };
type Done = (ok: string) => void;

const TABS = [["start", "Get started"], ["connectors", "Connectors"], ["assets", "Assets"], ["policy", "Response policy"], ["keys", "API keys"]] as const;
type Tab = (typeof TABS)[number][0];
const TIER = ["Critical (never automatic)", "High", "Medium", "Low"];

function Start({ s, go }: { s: Setup; go: (t: Tab) => void }) {
  const steps: [boolean, string, string, Tab][] = [
    [s.assets > 0, "Import your assets", "Policy needs to know which hosts are critical. Unknown hosts are treated as critical and never touched automatically.", "assets"],
    [s.active_keys > 0, "Send your first alert", "Create an ingest key and point your SIEM or EDR at it.", "keys"],
    [!!s.connectors.edr, "Connect your EDR", "Without it, isolating a host fails and is recorded as failed.", "connectors"],
    [!!s.connectors.model, "Connect an AI model", "Claude or your own server. Without one, rules triage and people decide the rest.", "connectors"],
    [!!s.connectors.response, "Connect response tooling", "A signed webhook to your SOAR, firewall or identity provider, for blocking and revoking.", "connectors"],
    [!s.policy.require_approval, "Decide when agents may act alone", "Until then, a person approves every action.", "policy"],
  ];
  const left = steps.filter(([d]) => !d).length;
  return (
    <Card title={left ? `${left} of ${steps.length} steps left` : "Setup is complete"} id="start">
      <ol className="-my-2 divide-y divide-hairline">
        {steps.map(([done, t, d, tab]) => (
          <li key={t} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3.5">
            <span className={`grid h-7 w-7 shrink-0 place-items-center rounded-full border ${done ? "border-ok/50 bg-ok/10 text-ok" : "border-hairline text-faint"}`}>
              {done ? <Icon name="check" className="h-3.5 w-3.5" /> : <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-faint" />}
              <span className="sr-only">{done ? "Done" : "To do"}</span>
            </span>
            <div className="min-w-48 flex-1"><p className="font-medium">{t}</p><p className="text-muted">{d}</p></div>
            <Button onClick={() => go(tab)}>{done ? "Review" : "Set up"}</Button>
          </li>
        ))}
      </ol>
    </Card>
  );
}

function Connector({ kind, s, done }: { kind: string; s: Setup; done: Done }) {
  const spec = s.catalog[kind];
  const cur = s.connectors[kind];
  const [vendor, setVendor] = useState(cur?.vendor ?? Object.keys(spec.vendors)[0]);
  const [edit, setEdit] = useState(false);
  const [v, setV] = useState<Record<string, string | boolean>>({});
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const fields = spec.vendors[vendor].fields;
  const same = cur?.vendor === vendor;
  const val = (f: Field) => v[f.name] ?? (same ? cur.config[f.name] : undefined) ?? f.default ?? "";

  async function run(f: () => Promise<string>) {
    setBusy(true); setErr("");
    try { done(await f()); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  }
  const test = async () => {
    const r = await post<{ ok: boolean; error: string | null }>(`/api/v1/setup/connectors/${kind}/test`);
    if (!r.ok) { done(""); throw new Error(`${spec.label}: ${r.error}`); }
    return `${spec.label}: connection works.`;
  };
  const save = async () => {
    const values = Object.fromEntries(fields.map((f) => [f.name, val(f)]));
    await post(`/api/v1/setup/connectors/${kind}`, { vendor, values });
    setEdit(false); setV({});
    return test();
  };

  return (
    <Card title={spec.label} id={`c-${kind}`} action={
      !cur ? <Badge tone="muted">Not connected</Badge> : cur.last_ok === false ? <Badge tone="danger">Failing</Badge> : cur.last_ok ? <Badge tone="ok">Working</Badge> : <Badge tone="warn">Not tested</Badge>}>
      {cur && !edit && (
        <div className="mb-3">
          <p className="font-medium">{spec.vendors[cur.vendor].label}</p>
          {cur.config.url && <p className="break-all font-mono text-xs text-muted">{String(cur.config.url)}</p>}
          {cur.last_test_at && <p className={`mt-1 text-xs ${cur.last_ok ? "text-faint" : "text-danger"}`}>{cur.last_ok ? "Checked" : cur.last_error} {ago(cur.last_test_at)}</p>}
        </div>
      )}
      {edit ? (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(save); }}>
          {Object.keys(spec.vendors).length > 1 && (
            <label className="block font-medium">System
              <select value={vendor} onChange={(e) => { setVendor(e.target.value); setV({}); }} className={`${FIELD} mt-1 w-full font-normal`}>
                {Object.entries(spec.vendors).map(([k, x]) => <option key={k} value={k}>{x.label}</option>)}
              </select>
            </label>
          )}
          {fields.map((f) => f.type === "bool" ? (
            <label key={f.name} className="flex items-center gap-2">
              <input type="checkbox" className="h-4 w-4 accent-brand" checked={!!val(f)} onChange={(e) => setV({ ...v, [f.name]: e.target.checked })} /> {f.label}
            </label>
          ) : (
            <label key={f.name} className="block font-medium">{f.label}
              <input type={f.secret ? "password" : "text"} autoComplete={f.secret ? "new-password" : "off"} value={String(val(f))}
                required={f.required && !(f.secret && same)} placeholder={f.secret && same ? "Unchanged" : f.name === "url" ? "https://" : ""}
                onChange={(e) => setV({ ...v, [f.name]: e.target.value })} className={`${FIELD} mt-1 w-full font-normal`} />
            </label>
          ))}
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={() => { setEdit(false); setV({}); setErr(""); }}>Cancel</Button>
            <Button variant="primary" type="submit" disabled={busy}>{busy ? "Checking…" : "Save and test"}</Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => setEdit(true)} disabled={!s.secrets_ready}>{cur ? "Edit" : "Connect"}<span className="sr-only"> {spec.label}</span></Button>
          {cur && <Button onClick={() => run(test)} disabled={busy}>{busy ? "Checking…" : "Test"}<span className="sr-only"> {spec.label}</span></Button>}
          {cur && <Button variant="danger" disabled={busy} onClick={() => {
            if (window.confirm(`Disconnect ${spec.label}? Actions that need it will fail.`)) run(async () => { await post(`/api/v1/setup/connectors/${kind}/remove`); return `${spec.label} disconnected.`; });
          }}>Remove<span className="sr-only"> {spec.label}</span></Button>}
        </div>
      )}
      {err && <div className="mt-3"><ErrorBox msg={err} /></div>}
    </Card>
  );
}

function Assets({ done }: { done: Done }) {
  const [rows, setRows] = useState<Asset[] | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api<Asset[]>("/api/v1/setup/assets").then(setRows).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  async function upload(file: File | undefined) {
    if (!file) return;
    if (rows?.length && !window.confirm(`Replace all ${rows.length} assets with the contents of ${file.name}?`)) return;
    setBusy(true); setErr("");
    try {
      const r = await post<{ imported: number }>("/api/v1/setup/assets", { csv: await file.text() });
      await load(); done(`${r.imported} assets imported.`);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  }
  return (
    <div className="space-y-4">
      <Card title="Import from CSV" id="imp">
        <p className="text-muted">Columns: <code className="font-mono text-ink">name,kind,tier,depends_on</code>. Tier runs from 0 (critical, such as a domain controller) to 3 (low). Separate several dependencies with a semicolon. The file replaces the whole list.</p>
        <pre tabIndex={0} aria-label="Example CSV" className="my-3 overflow-x-auto rounded-lg border border-hairline bg-canvas p-3 font-mono text-xs">{"name,kind,tier,depends_on\nweb-1,host,2,app-1\napp-1,host,1,dc-1\ndc-1,host,0,"}</pre>
        <label className="block font-medium">CSV file
          <input type="file" accept=".csv,text/csv" disabled={busy} onChange={(e) => { upload(e.target.files?.[0]); e.target.value = ""; }}
            className="mt-1 block w-full text-sm font-normal text-muted file:mr-3 file:min-h-9 file:cursor-pointer file:rounded-lg file:border file:border-solid file:border-hairline file:bg-surface-2 file:px-3 file:text-ink" />
        </label>
        {err && <div className="mt-3"><ErrorBox msg={err} /></div>}
      </Card>
      {!rows ? !err && <Loading what="assets" /> : rows.length === 0 ? <Empty title="No assets yet" hint="Until you import them, agents will not touch any host on their own." /> : (
        <TableWrap label="Assets"><table className="data"><caption className="sr-only">Assets, most critical first</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">Kind</th><th scope="col">Tier</th><th scope="col">Depends on</th></tr></thead>
          <tbody>{rows.map((a) => <tr key={a.name}><td className="font-mono">{a.name}</td><td>{a.kind}</td>
            <td><Badge tone={a.tier === 0 ? "danger" : a.tier === 1 ? "warn" : "muted"}>{a.tier} · {TIER[a.tier]}</Badge></td><td className="font-mono text-muted">{a.depends_on.join(", ") || "—"}</td></tr>)}</tbody></table></TableWrap>
      )}
    </div>
  );
}

function PolicyForm({ s, done }: { s: Setup; done: Done }) {
  const [p, setP] = useState(s.policy);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const num = (k: keyof Policy, label: string, hint: string, min: number, max: number) => (
    <div className="grid grid-cols-1 gap-2 border-t border-hairline py-4 sm:grid-cols-[1fr_10rem] sm:items-center">
      <div><label htmlFor={k} className="font-medium">{label}</label><p id={`${k}-h`} className="text-muted">{hint}</p></div>
      <input id={k} aria-describedby={`${k}-h`} type="number" required min={min} max={max} value={Number.isNaN(p[k]) ? "" : Number(p[k])}
        onChange={(e) => setP({ ...p, [k]: e.target.valueAsNumber })} className={`${FIELD} w-full`} />
    </div>
  );
  return (
    <Card title="How far agents may go" id="pol">
      <form onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr("");
        try { await post("/api/v1/setup/policy", p); done("Response policy saved."); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
      }}>
        <fieldset className="pb-4">
          <legend className="mb-2 font-medium">Automatic response</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {([[true, "A person approves everything", "Agents investigate and propose. Nothing runs without an approver."],
              [false, "Safe actions run on their own", "Reversible actions with a small blast radius run at once. Critical assets, patches and reboots still need a person."]] as const).map(([k, l, d]) => (
              <label key={l} className="flex cursor-pointer items-start gap-3 rounded-lg border border-hairline p-3 has-checked:border-info has-checked:bg-info/10">
                <input type="radio" name="auto" className="mt-1 accent-brand" checked={p.require_approval === k} onChange={() => setP({ ...p, require_approval: k })} />
                <span><span className="block font-medium">{l}</span><span className="text-muted">{d}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        <label className="flex items-start gap-3 border-t border-hairline py-4">
          <input type="checkbox" className="mt-1 h-4 w-4 accent-brand" checked={p.auto_propose} onChange={(e) => setP({ ...p, auto_propose: e.target.checked })} />
          <span><span className="block font-medium">Agents propose containment</span><span className="text-muted">Turn off to use triage and investigation only.</span></span>
        </label>
        {num("blast_threshold", "Blast radius limit", "If a host can reach more assets than this, isolating it needs a person.", 0, 1000)}
        {num("correlation_minutes", "Group alerts for (minutes)", "New alerts on a host join its open incident for this long. 0 opens a new incident each time.", 0, 1440)}
        {num("monthly_llm_budget_usd", "Monthly AI budget (USD)", "When it is spent, triage falls back to a person. Nothing is closed automatically by a model.", 0, 100000)}
        {num("retention_days", "Keep raw events for (days)", "Incidents, evidence and the audit trail are kept.", 30, 3650)}
        {err && <div className="mb-3"><ErrorBox msg={err} /></div>}
        <div className="flex justify-end border-t border-hairline pt-4"><Button variant="primary" type="submit" disabled={busy}>Save policy</Button></div>
      </form>
    </Card>
  );
}

function Keys({ done }: { done: Done }) {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [fresh, setFresh] = useState("");
  const [name, setName] = useState("");
  const [scope, setScope] = useState("ingest");
  const [err, setErr] = useState("");
  const load = useCallback(() => api<ApiKey[]>("/api/v1/setup/keys").then(setKeys).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const base = API || (typeof window === "undefined" ? "" : window.location.origin);
  const curl = `curl -X POST ${base}/api/v1/alerts \\\n  -H "Authorization: ApiKey ${fresh || "YOUR_KEY"}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"alerts":[{"title":"Suspicious PowerShell","severity":"high","host":"web-1","external_id":"evt-1","events":["powershell -enc SQBFAFgA"]}]}'`;
  async function create(e: React.FormEvent) {
    e.preventDefault(); setErr("");
    try { setFresh((await post<{ key: string }>("/api/v1/setup/keys", { name, scope })).key); setName(""); await load(); done(""); }
    catch (x) { setErr((x as Error).message); }
  }
  const state = (k: ApiKey) => k.revoked_at ? "Revoked" : new Date(k.expires_at) < new Date() ? "Expired" : "Active";
  return (
    <div className="space-y-4">
      <Card title="Create a key" id="mk">
        <form onSubmit={create} className="flex flex-wrap items-end gap-3">
          <label className="min-w-48 flex-1 font-medium">Name
            <input required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Wazuh production" className={`${FIELD} mt-1 w-full font-normal`} />
          </label>
          <label className="font-medium">Can do
            <select value={scope} onChange={(e) => setScope(e.target.value)} className={`${FIELD} mt-1 block font-normal`}>
              <option value="ingest">Send alerts only</option><option value="read-only">Read everything</option><option value="analyst">Work incidents</option>
            </select>
          </label>
          <Button variant="primary" type="submit">Create key</Button>
        </form>
        <p className="mt-2 text-xs text-muted">Keys last one year. No key can approve an action: that is always a person.</p>
        {err && <div className="mt-3"><ErrorBox msg={err} /></div>}
        {fresh && (
          <div role="status" className="mt-4 rounded-lg border border-ok/40 bg-ok/10 p-3">
            <p className="font-medium text-ok">Copy this key now. It is not shown again.</p>
            <div className="mt-2 flex items-start gap-2"><code className="flex-1 break-all font-mono text-xs">{fresh}</code>
              <Button onClick={() => navigator.clipboard.writeText(fresh).then(() => done("Key copied."), () => setErr("Copy failed. Select the key and copy it."))}>Copy</Button></div>
          </div>
        )}
      </Card>
      <Card title="Send an alert" id="how">
        <p className="text-muted">Anything that can post JSON works. Repeating an <code className="font-mono text-ink">external_id</code> is ignored, so retries are safe. Wazuh can post its own format to <code className="font-mono text-ink">/api/v1/alerts/wazuh</code>.</p>
        <pre tabIndex={0} aria-label="Example request" className="mt-3 overflow-x-auto rounded-lg border border-hairline bg-canvas p-3 font-mono text-xs">{curl}</pre>
      </Card>
      {!keys ? !err && <Loading what="keys" /> : keys.length > 0 && (
        <TableWrap label="API keys"><table className="data"><caption className="sr-only">API keys</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">Scope</th><th scope="col">State</th><th scope="col">Expires</th><th scope="col"><span className="sr-only">Revoke</span></th></tr></thead>
          <tbody>{keys.map((k) => <tr key={k.id}><td className="font-medium">{k.name}</td><td>{k.scopes.join(", ")}</td>
            <td><Badge tone={state(k) === "Active" ? "ok" : "muted"}>{state(k)}</Badge></td><td className="text-muted">{new Date(k.expires_at).toLocaleDateString()}</td>
            <td className="text-right">{state(k) === "Active" && <Button variant="danger" onClick={async () => {
              if (!window.confirm(`Revoke ${k.name}? Anything using it stops working at once.`)) return;
              try { await post(`/api/v1/setup/keys/${k.id}/revoke`); await load(); done("Key revoked."); } catch (x) { setErr((x as Error).message); }
            }}>Revoke<span className="sr-only"> {k.name}</span></Button>}</td></tr>)}</tbody></table></TableWrap>
      )}
    </div>
  );
}

function Settings() {
  const [s, setS] = useState<Setup | null>(null);
  const [tab, setTab] = useState<Tab>("start");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Setup>("/api/v1/setup").then(setS).catch((e) => setErr(e.message)), []);
  useEffect(() => {
    load();
    const h = window.location.hash.slice(1);
    if (TABS.some(([k]) => k === h)) setTab(h as Tab);
  }, [load]);
  const go = (t: Tab) => { setTab(t); setMsg(""); window.history.replaceState(null, "", `#${t}`); };
  const done: Done = (m) => { setMsg(m); load(); };
  if (err && !s) return <ErrorBox msg={err} />;
  if (!s) return <Loading what="settings" />;
  return (
    <div className="max-w-5xl">
      <PageHeader title="Settings" desc={`${s.tenant.name}. Every change here is recorded in the audit trail.`} />
      <nav aria-label="Settings sections" className="mb-5 flex gap-1 overflow-x-auto border-b border-hairline">
        {TABS.map(([k, l]) => (
          <button key={k} aria-current={tab === k ? "true" : undefined} onClick={() => go(k)}
            className={`-mb-px min-h-10 whitespace-nowrap border-b-2 px-3 font-medium ${tab === k ? "border-info text-ink" : "border-transparent text-muted hover:text-ink"}`}>{l}</button>
        ))}
      </nav>
      <p role="status" aria-live="polite" className={msg ? "mb-4 rounded-lg border border-ok/40 bg-ok/10 p-3 text-ok" : "sr-only"}>{msg}</p>
      {tab === "start" && <Start s={s} go={go} />}
      {tab === "connectors" && <>
        {!s.secrets_ready && <div className="mb-4"><ErrorBox msg="Connectors are off: the server has no SECOPS_SECRET_KEY to encrypt credentials with." /></div>}
        <div className="grid grid-cols-1 items-start gap-4 md:grid-cols-2">{Object.keys(s.catalog).map((k) => <Connector key={k} kind={k} s={s} done={done} />)}</div>
      </>}
      {tab === "assets" && <Assets done={done} />}
      {tab === "policy" && <PolicyForm s={s} done={done} />}
      {tab === "keys" && <Keys done={done} />}
    </div>
  );
}

export default function Page() {
  return <Shell>{(s) => can(s, "admin") ? <Settings /> : <Empty title="Admins only" hint="Ask an administrator in your organisation to change settings." />}</Shell>;
}
