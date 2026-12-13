"use client";
import { useCallback, useEffect, useState } from "react";
import { api, can, type Session } from "@/lib/api";
import { Empty, ErrorBox, Shell } from "@/components/Shell";

type Item = { id: string; case_id: string | null; type: string; target: string; requester: string; decision: { reasons: string[] } };

function Inbox({ s }: { s: Session }) {
  const [items, setItems] = useState<Item[] | null>(null);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Item[]>("/api/v1/approvals").then(setItems).catch((e) => setErr(e.message)), []);
  useEffect(() => { load(); }, [load]);
  async function approve(id: string) {
    setErr("");
    try {
      const r = await api<{ status: string; reasons?: string }>(`/api/v1/approvals/${id}/approve`, { method: "POST" });
      setMsg(r.status === "executed" ? "Approved and executed." : `Not approved: ${r.reasons ?? r.status}`);
      load();
    } catch (e) { setErr((e as Error).message); }
  }
  if (err) return <ErrorBox msg={err} />;
  if (!items) return <p role="status" className="text-muted">Loading approvals…</p>;
  return (
    <div>
      <h1 className="text-2xl font-semibold">Approval inbox</h1>
      <p aria-live="polite" className="mt-2 text-ok">{msg}</p>
      <div className="mt-4 space-y-3">
        {items.length === 0 ? <Empty title="Nothing to approve" hint="Actions that need a human decision will appear here." /> :
          items.map((i) => (
            <article key={i.id} className="rounded-lg border border-hairline bg-surface p-4">
              <h2 className="font-medium">{i.type.replace("_", " ")} on <span className="font-mono">{i.target}</span></h2>
              <p className="text-muted">Proposed by {i.requester}. Policy: {i.decision.reasons.join(", ").replace(/_/g, " ")}.</p>
              {can(s, "admin", "approver")
                ? <button onClick={() => approve(i.id)} className="mt-3 rounded-md bg-brand px-3 py-1.5 font-medium text-white hover:bg-brand-hover">Approve {i.type.replace("_", " ")}</button>
                : <p className="mt-3 text-muted">Only an approver can approve this.</p>}
            </article>
          ))}
      </div>
    </div>
  );
}

export default function Page() { return <Shell>{(s) => <Inbox s={s} />}</Shell>; }
