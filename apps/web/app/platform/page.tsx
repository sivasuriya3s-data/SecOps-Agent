"use client";
import { useCallback, useEffect, useState } from "react";
import { api, can, post } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Dialog } from "@/components/CaseWork";
import { NOBODY, OneTime, PersonFields, RolePicker } from "@/components/People";
import { Badge, Button, Card, Empty, ErrorBox, FIELD, LiveTag, Loading, PageHeader, Stats, TableWrap, ago, usePoll } from "@/components/ui";

type Tenant = { id: string; name: string; status: string; purge_after: string | null; open: number; alerts_30d: number; llm_usd_30d: number; assets: number; connectors: number; last: string | null; yours: boolean };
type Health = { services: { name: string; ok: boolean; ms: number; detail: string }[]; queue: { waiting: number | null; failed: number | null }; backup: { files: { name: string; bytes: number }[]; last_error?: string; running: boolean; available: boolean } };
type Failed = { seq: number; at: string | null; customer: string; source: string; error: string };

const stamp = (n: string) => n.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, "$1-$2-$3T$4:$5:$6Z");
const size = (b: number) => (b > 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b > 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.ceil(b / 1e3)} KB`);
const VERB: Record<string, [string, string, string]> = {
  suspended: ["Suspend", "Everyone there is signed out and their alerts are refused. Nothing is deleted.", "danger"],
  active: ["Resume", "People can sign in again and alerts are accepted.", "primary"],
  deleted: ["Delete", "Access ends now. Their data, including the audit trail, is kept until the retention period ends.", "danger"],
};

function Platform() {
  const [tenants, setTenants] = useState<Tenant[] | null>(null);
  const [h, setH] = useState<Health | null>(null);
  const [failed, setFailed] = useState<Failed[]>([]);
  const [err, setErr] = useState("");
  const [dlgErr, setDlgErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [person, setPerson] = useState(NOBODY);
  const [change, setChange] = useState<{ t: Tenant; to: string; typed: string } | null>(null);
  const [secret, setSecret] = useState<{ who: string; pw: string } | null>(null);

  const load = useCallback(async () => {
    try {
      const [t, hh] = await Promise.all([api<Tenant[]>("/api/platform/tenants"), api<Health>("/api/platform/health")]);
      setTenants(t); setH(hh); setErr("");
      setFailed(hh.queue.failed ? await api<Failed[]>("/api/platform/failed-alerts") : []);
    } catch (e) { setErr((e as Error).message); }
  }, []);
  const at = usePoll(load, 20000);
  const running = h?.backup.running;
  useEffect(() => { if (!running) return; const t = setInterval(load, 4000); return () => clearInterval(t); }, [running, load]);

  async function run(what: string, f: () => Promise<string>, inDialog = false) {
    setBusy(what); setErr(""); setDlgErr("");
    try { setMsg(await f()); setAdding(false); setChange(null); await load(); }
    catch (e) { (inDialog ? setDlgErr : setErr)((e as Error).message); }
    finally { setBusy(""); }
  }

  if (err && !tenants) return <ErrorBox msg={err} />;
  if (!tenants || !h) return <Loading what="platform" />;
  const down = h.services.filter((x) => !x.ok);
  const live = tenants.filter((t) => t.status === "active");
  const last = h.backup.files[0];

  return (
    <div className="space-y-5">
      <PageHeader title="Platform" desc="Every customer on this server, and how the server itself is doing." actions={<><LiveTag at={at} />
        <Button variant="primary" onClick={() => { setName(""); setPerson({ ...NOBODY, roles: ["admin", "analyst", "approver"] }); setDlgErr(""); setAdding(true); }}>Add customer</Button></>} />
      <p role="status" aria-live="polite" className={msg && !secret ? "rounded-lg border border-ok/40 bg-ok/10 p-3 text-ok" : "sr-only"}>{msg}</p>
      {secret && <OneTime {...secret} onClose={() => setSecret(null)} />}
      {err && <ErrorBox msg={err} />}
      {down.length > 0 && <ErrorBox msg={`Not working: ${down.map((x) => x.name.toLowerCase()).join(", ")}.`} />}

      <Stats label="Platform totals" items={[
        { label: "Active customers", value: String(live.length), hint: `${tenants.length} in total` },
        { label: "Alerts, last 30 days", value: tenants.reduce((a, t) => a + Number(t.alerts_30d), 0).toLocaleString(), hint: "all customers" },
        { label: "Waiting to be processed", value: h.queue.waiting?.toLocaleString() ?? "—", hint: "alerts in the queue" },
        { label: "Failed alerts", value: h.queue.failed?.toLocaleString() ?? "—", hint: "kept for 30 days", tone: h.queue.failed ? "warn" : undefined },
        { label: "AI cost, last 30 days", value: `$${tenants.reduce((a, t) => a + t.llm_usd_30d, 0).toFixed(2)}`, hint: "all customers" },
      ]} />

      <TableWrap label="Customers"><table className="data"><caption className="sr-only">Customers</caption>
        <thead><tr><th scope="col">Customer</th><th scope="col">State</th><th scope="col">Alerts, 30 days</th><th scope="col">Open incidents</th><th scope="col">Assets</th><th scope="col">Connectors</th><th scope="col">AI cost, 30 days</th><th scope="col">Last incident</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>{tenants.map((t) => (
          <tr key={t.id}>
            <td><p className="font-medium">{t.name} {t.yours && <span className="font-normal text-muted">(yours)</span>}</p><p className="font-mono text-xs text-faint">{t.id}</p></td>
            <td><Badge tone={t.status === "active" ? "ok" : t.status === "suspended" ? "warn" : "danger"}>{t.status}</Badge>{t.status === "deleted" && t.purge_after && <p className="mt-1 text-xs text-muted">erasable from {new Date(t.purge_after).toLocaleDateString()}</p>}</td>
            <td>{Number(t.alerts_30d).toLocaleString()}</td><td>{t.open}</td><td>{t.assets}</td><td>{t.connectors}</td><td>${t.llm_usd_30d.toFixed(2)}</td>
            <td className="whitespace-nowrap text-muted">{t.last ? ago(t.last) : "never"}</td>
            <td className="text-right">{!t.yours && <span className="inline-flex gap-2">
              {t.status !== "active" && <Button onClick={() => { setDlgErr(""); setChange({ t, to: "active", typed: t.name }); }}>Resume<span className="sr-only"> {t.name}</span></Button>}
              {t.status === "active" && <Button onClick={() => { setDlgErr(""); setChange({ t, to: "suspended", typed: t.name }); }}>Suspend<span className="sr-only"> {t.name}</span></Button>}
              {t.status !== "deleted" && <Button variant="danger" onClick={() => { setDlgErr(""); setChange({ t, to: "deleted", typed: "" }); }}>Delete<span className="sr-only"> {t.name}</span></Button>}
            </span>}</td>
          </tr>))}</tbody></table></TableWrap>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card title="Services" id="p-svc" action={down.length ? <Badge tone="danger">{down.length} down</Badge> : <Badge tone="ok">All working</Badge>}>
          <ul className="-my-2 divide-y divide-hairline">
            {h.services.map((x) => (
              <li key={x.name} className="flex items-center gap-3 py-2.5">
                <span aria-hidden="true" className={`h-2 w-2 rounded-full ${x.ok ? "bg-ok" : "bg-danger"}`} />
                <span className="flex-1 font-medium">{x.name}<span className="sr-only">: {x.ok ? "working" : "not working"}</span></span>
                <span className="text-muted">{x.detail}</span>
                {x.ok && <span className="tabular w-16 text-right text-xs text-faint">{x.ms} ms</span>}
              </li>
            ))}
          </ul>
          <div className="mt-4 border-t border-hairline pt-4">
            <Button disabled={!!busy} onClick={() => run("audit", async () => {
              const r = await post<{ rows: number; broken: string[] }>("/api/platform/verify-audit");
              if (r.broken.length) throw new Error(`The audit trail has been altered: ${r.broken.join("; ")}`);
              return `All ${r.rows.toLocaleString()} audit entries are intact.`;
            })}>{busy === "audit" ? "Checking…" : "Verify every audit trail"}</Button>
          </div>
        </Card>

        <Card title="Backups" id="p-bak" action={<Button disabled={!h.backup.available || running || !!busy} onClick={() => run("backup", async () => { await post("/api/platform/backup"); return "Backup started."; })}>{running ? "Backing up…" : "Back up now"}</Button>}>
          {h.backup.last_error && <div className="mb-3"><ErrorBox msg={h.backup.last_error} /></div>}
          {!h.backup.available ? <Empty title="No backup service" hint="The production install includes one. This server does not have it." /> : !last ? <p className="text-muted">The first backup has not finished yet.</p> : <>
            <p>Last backup <span className="font-medium">{ago(stamp(last.name))}</span>, {size(last.bytes)}.</p>
            <ul className="mt-3 max-h-40 space-y-1.5 overflow-y-auto text-muted" tabIndex={0} aria-label="Stored backups">
              {h.backup.files.map((f) => <li key={f.name} className="flex justify-between gap-3"><span>{new Date(stamp(f.name)).toLocaleString()}</span><span className="tabular">{size(f.bytes)}</span></li>)}
            </ul>
            <p className="mt-3 text-xs text-faint">Stored on this server. Copy them elsewhere too. Restoring stops the product, so it is done from the server with ./secops restore.</p>
          </>}
        </Card>
      </div>

      {failed.length > 0 && (
        <Card title={`Alerts that could not be processed (${h.queue.failed})`} id="p-dlq" action={<span className="flex gap-2">
          <Button disabled={!!busy} onClick={() => run("replay", async () => `${(await post<{ count: number }>("/api/platform/failed-alerts/replay")).count} alerts sent again.`)}>Try again</Button>
          <Button variant="danger" disabled={!!busy} onClick={() => { if (window.confirm("Discard these alerts for good?")) run("discard", async () => `${(await post<{ count: number }>("/api/platform/failed-alerts/discard")).count} alerts discarded.`); }}>Discard</Button></span>}>
          <TableWrap label="Failed alerts" className="-m-4"><table className="data"><caption className="sr-only">Failed alerts, oldest first</caption>
            <thead><tr><th scope="col">Customer</th><th scope="col">Source</th><th scope="col">Reason</th></tr></thead>
            <tbody>{failed.map((f) => <tr key={f.seq}><td>{f.customer}</td><td>{f.source}</td><td className="max-w-xl break-words font-mono text-xs text-muted">{f.error}</td></tr>)}</tbody></table></TableWrap>
        </Card>
      )}

      <Dialog title="Add a customer" open={adding} onClose={() => setAdding(false)}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run("add", async () => {
          const r = await post<{ temporary_password: string }>("/api/platform/tenants", { name, admin: person });
          setSecret({ who: `${person.username}, administrator of ${name}`, pw: r.temporary_password });
          return `${name} was added.`;
        }, true); }}>
          <label className="block font-medium">Organisation<input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} className={`${FIELD} mt-1 w-full font-normal`} /></label>
          <h3 className="border-t border-hairline pt-4 font-medium">First administrator</h3>
          <PersonFields p={person} set={setPerson} />
          <RolePicker value={person.roles} onChange={(roles) => setPerson({ ...person, roles })} />
          <p className="text-xs text-muted">They add the rest of their team. New customers approve every action by hand until they change it.</p>
          {dlgErr && <ErrorBox msg={dlgErr} />}
          <div className="flex justify-end"><Button variant="primary" type="submit" disabled={!!busy || !person.roles.length}>{busy ? "Adding…" : "Add customer"}</Button></div>
        </form>
      </Dialog>
      <Dialog title={change ? `${VERB[change.to][0]} ${change.t.name}` : ""} open={!!change} onClose={() => setChange(null)}>
        {change && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run("status", async () => {
          await post(`/api/platform/tenants/${change.t.id}/status`, { status: change.to, confirm_name: change.typed });
          return `${change.t.name} is ${change.to}.`;
        }, true); }}>
          <p>{VERB[change.to][1]}</p>
          {change.to === "deleted" && <label className="block font-medium">Type <span className="font-mono">{change.t.name}</span> to confirm
            <input required autoComplete="off" value={change.typed} onChange={(e) => setChange({ ...change, typed: e.target.value })} className={`${FIELD} mt-1 w-full font-normal`} /></label>}
          {dlgErr && <ErrorBox msg={dlgErr} />}
          <div className="flex justify-end"><Button variant={VERB[change.to][2] as "danger"} type="submit" disabled={!!busy || change.typed !== change.t.name}>{VERB[change.to][0]} customer</Button></div>
        </form>}
      </Dialog>
    </div>
  );
}

export default function Page() {
  return <Shell>{(s) => can(s, "platform-admin") ? <Platform /> : <Empty title="Operators only" hint="This page is for whoever runs the server." />}</Shell>;
}
