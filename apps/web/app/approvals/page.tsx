"use client";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, can, type Session } from "@/lib/api";
import type { Approval } from "@/lib/types";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { actorName } from "@/components/Activity";
import { Badge, Button, Empty, ErrorBox, Loading, PageHeader, human } from "@/components/ui";

function Inbox({ s }: { s: Session }) {
  const [items, setItems] = useState<Approval[] | null>(null);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  const load = useCallback(() => api<Approval[]>("/api/v1/approvals").then(setItems).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  const canApprove = can(s, "approver");
  const canReject = can(s, "admin", "approver");

  async function decide(a: Approval, how: "approve" | "reject") {
    setErr(""); setBusy(a.id);
    try {
      const r = await api<{ status: string; reasons?: string }>(`/api/v1/approvals/${a.id}/${how}`, { method: "POST" });
      setMsg(how === "reject" ? `Rejected ${human(a.type)} on ${a.target}. It will not run.`
        : r.status === "executed" ? "Approved and executed." : r.status === "failed" ? `Approved, but it did not run: ${r.reasons}` : `Not approved: ${human(r.reasons ?? r.status)}`);
      await load();
    } catch (e) { setErr((e as Error).message); }
    finally { setBusy(""); }
  }

  if (err && !items) return <ErrorBox msg={err} />;
  if (!items) return <Loading what="approvals" />;
  return (
    <div className="max-w-4xl">
      <PageHeader title="Approval inbox"
        desc="Actions the policy will not run on its own. Separation of duties: whoever proposed an action cannot approve it." />
      <p role="status" aria-live="polite" className={msg ? "mb-4 rounded-lg border border-ok/40 bg-ok/10 p-3 text-ok" : "sr-only"}>{msg}</p>
      {err && <div className="mb-4"><ErrorBox msg={err} /></div>}
      <div className="space-y-3">
        {items.length === 0 ? <Empty title="Nothing to approve" hint="Actions that need a human decision will appear here." /> :
          items.map((i) => (
            <article key={i.id} className="rounded-xl border border-hairline bg-surface p-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0">
                  <div className="mb-1 flex flex-wrap items-center gap-2">
                    <Badge tone="warn">awaiting approval</Badge>
                    {typeof i.decision.blast_radius === "number" && <Badge tone="muted">blast radius {i.decision.blast_radius}</Badge>}
                  </div>
                  <h2 className="text-base font-semibold">{human(i.type)} on <span className="font-mono">{i.target}</span></h2>
                  <p className="mt-1 text-muted">Requested by {actorName(i.requester, i.requested_by)}. Policy: {i.decision.reasons.map(human).join(", ")}.</p>
                  {i.reason && <p className="mt-1">“{i.reason}”</p>}
                  {i.case_id && <Link href={`/incidents/${i.case_id}`} className="mt-2 inline-flex items-center gap-1 text-sm text-link hover:underline">View incident <Icon name="arrow" className="h-3.5 w-3.5" /></Link>}
                </div>
                {canReject ? (
                  <div className="flex shrink-0 flex-col items-end gap-2">
                    <div className="flex gap-2">
                      <Button variant="danger" disabled={!!busy} onClick={() => decide(i, "reject")}>Reject</Button>
                      {canApprove && <Button variant="primary" disabled={!!busy} onClick={() => decide(i, "approve")}>Approve {human(i.type)}</Button>}
                    </div>
                    {!canApprove && <p className="max-w-56 text-right text-xs text-muted">Only an approver can approve this. Give someone the Approver role under Team.</p>}
                  </div>
                ) : <p className="shrink-0 text-muted">Only an approver can approve this.</p>}
              </div>
            </article>
          ))}
      </div>
    </div>
  );
}

export default function Page() { return <Shell>{(s) => <Inbox s={s} />}</Shell>; }
