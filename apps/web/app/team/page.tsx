"use client";
import { useCallback, useEffect, useState } from "react";
import { api, can, post } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Dialog } from "@/components/CaseWork";
import { NOBODY, OneTime, PersonFields, ROLES, RolePicker } from "@/components/People";
import { Badge, Button, Empty, ErrorBox, Loading, PageHeader, TableWrap } from "@/components/ui";

type Person = { id: string; username: string; email: string; name: string; enabled: boolean; mfa: boolean; pending: boolean; roles: string[]; operator: boolean; you: boolean };
const roleName = (k: string) => ROLES.find((r) => r[0] === k)?.[1] ?? k;

function Team() {
  const [rows, setRows] = useState<Person[] | null>(null);
  const [err, setErr] = useState("");
  const [dlgErr, setDlgErr] = useState("");
  const [msg, setMsg] = useState("");
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState(NOBODY);
  const [edit, setEdit] = useState<Person | null>(null);
  const [secret, setSecret] = useState<{ who: string; pw: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api<Person[]>("/api/team").then(setRows).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);

  async function run(f: () => Promise<string>, inDialog = false) {
    setBusy(true); setErr(""); setDlgErr("");
    try { setMsg(await f()); setAdding(false); setEdit(null); await load(); }
    catch (e) { (inDialog ? setDlgErr : setErr)((e as Error).message); }
    finally { setBusy(false); }
  }
  const change = (p: Person, what: string, done: string, ask?: string) => {
    if (ask && !window.confirm(ask)) return;
    run(async () => {
      const r = await post<{ temporary_password?: string }>(`/api/team/${p.id}/${what}`);
      if (r.temporary_password) setSecret({ who: p.name || p.username, pw: r.temporary_password });
      return done;
    });
  };

  if (err && !rows) return <ErrorBox msg={err} />;
  if (!rows) return <Loading what="team" />;
  const approvers = rows.filter((r) => r.enabled && r.roles.includes("approver")).length;
  return (
    <div className="max-w-6xl">
      <PageHeader title="Team" desc="Who can sign in, and what they may do. Everyone uses an authenticator app."
        actions={<Button variant="primary" onClick={() => { setDraft(NOBODY); setDlgErr(""); setAdding(true); }}>Add person</Button>} />
      <p role="status" aria-live="polite" className={msg && !secret ? "mb-5 rounded-lg border border-ok/40 bg-ok/10 p-3 text-ok" : "sr-only"}>{msg}</p>
      {secret && <OneTime {...secret} onClose={() => setSecret(null)} />}
      {err && <div className="mb-5"><ErrorBox msg={err} /></div>}
      {approvers === 0 && <p className="mb-5 rounded-lg border border-warn/40 bg-warn/10 p-3 text-warn">Nobody can approve response actions yet. Give someone the Approver role.</p>}

      {rows.length === 0 ? <Empty title="No one here yet" hint="Add the first person to your organisation." /> : (
        <TableWrap label="Team members"><table className="data"><caption className="sr-only">Team members</caption>
          <thead><tr><th scope="col">Person</th><th scope="col">Roles</th><th scope="col">State</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>{rows.map((p) => (
            <tr key={p.id} className={p.enabled ? "" : "opacity-70"}>
              <td><p className="font-medium">{p.name || p.username} {p.you && <span className="font-normal text-muted">(you)</span>}</p><p className="text-xs text-muted">{p.username} · {p.email}</p></td>
              <td><span className="flex flex-wrap gap-1.5">{p.operator && <Badge tone="info">Platform operator</Badge>}{p.roles.map((r) => <Badge key={r} tone="muted">{roleName(r)}</Badge>)}</span></td>
              <td>{!p.enabled ? <Badge tone="danger">Disabled</Badge> : p.pending ? <Badge tone="warn">Invited</Badge> : p.mfa ? <Badge tone="ok">Active</Badge> : <Badge tone="warn">No authenticator</Badge>}</td>
              <td className="text-right">{!p.you && !p.operator && (
                <span className="inline-flex flex-wrap justify-end gap-2">
                  <Button disabled={busy} onClick={() => { setDlgErr(""); setEdit(p); }}>Roles<span className="sr-only"> of {p.username}</span></Button>
                  <Button disabled={busy} onClick={() => change(p, "reset-password", "Password reset.", `Reset the password of ${p.username}? They are signed out now.`)}>Reset password<span className="sr-only"> of {p.username}</span></Button>
                  {p.mfa && <Button disabled={busy} onClick={() => change(p, "reset-mfa", `${p.username} sets up a new authenticator at next sign-in.`, `Remove the authenticator of ${p.username}? Do this only if you are sure who is asking.`)}>Reset authenticator<span className="sr-only"> of {p.username}</span></Button>}
                  {p.enabled ? <Button variant="danger" disabled={busy} onClick={() => change(p, "disable", `${p.username} is disabled and signed out. A page they have open stops working within 5 minutes.`, `Disable ${p.username}?`)}>Disable<span className="sr-only"> {p.username}</span></Button>
                    : <Button disabled={busy} onClick={() => change(p, "enable", `${p.username} can sign in again.`)}>Enable<span className="sr-only"> {p.username}</span></Button>}
                </span>)}</td>
            </tr>))}</tbody></table></TableWrap>
      )}

      <Dialog title="Add a person" open={adding} onClose={() => setAdding(false)}>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run(async () => {
          const r = await post<{ temporary_password: string }>("/api/team", draft);
          setSecret({ who: `${draft.first_name} ${draft.last_name} (${draft.username})`, pw: r.temporary_password });
          return `${draft.username} was added.`;
        }, true); }}>
          <PersonFields p={draft} set={setDraft} />
          <RolePicker value={draft.roles} onChange={(roles) => setDraft({ ...draft, roles })} />
          {dlgErr && <ErrorBox msg={dlgErr} />}
          <div className="flex justify-end"><Button variant="primary" type="submit" disabled={busy || !draft.roles.length}>{busy ? "Adding…" : "Add person"}</Button></div>
        </form>
      </Dialog>
      <Dialog title={`Roles of ${edit?.name || edit?.username}`} open={!!edit} onClose={() => setEdit(null)}>
        {edit && <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run(async () => {
          await post(`/api/team/${edit.id}/roles`, { roles: edit.roles });
          return `Roles saved. ${edit.username} gets them within 5 minutes.`;
        }, true); }}>
          <RolePicker value={edit.roles} onChange={(roles) => setEdit({ ...edit, roles })} />
          {dlgErr && <ErrorBox msg={dlgErr} />}
          <div className="flex justify-end"><Button variant="primary" type="submit" disabled={busy || !edit.roles.length}>Save roles</Button></div>
        </form>}
      </Dialog>
    </div>
  );
}

export default function Page() {
  return <Shell>{(s) => can(s, "admin") ? <Team /> : <Empty title="Admins only" hint="Ask an administrator in your organisation to change the team." />}</Shell>;
}
