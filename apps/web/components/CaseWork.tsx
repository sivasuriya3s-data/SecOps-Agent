"use client";
import { useEffect, useRef, useState } from "react";
import { post } from "@/lib/api";
import { Icon } from "./icons";
import { Button, Card, ErrorBox, FIELD } from "./ui";

/** Native dialog: the browser handles focus trapping, Escape and the backdrop. */
export function Dialog({ title, open, onClose, children }: { title: string; open: boolean; onClose: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (open && d && !d.open) d.showModal();
    if (!open && d?.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="dlg-t"
      className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-2xl border border-hairline bg-surface p-5 text-ink shadow-float">
      <div className="mb-4 flex items-center justify-between gap-3">
        <h2 id="dlg-t" className="text-base font-semibold">{title}</h2>
        <button aria-label="Close" onClick={onClose} className="grid h-9 w-9 place-items-center rounded-lg hover:bg-surface-2"><Icon name="x" /></button>
      </div>
      {open && children}
    </dialog>
  );
}

const ACTIONS: [string, string, string][] = [
  ["isolate_host", "Isolate host", "Host name"],
  ["block_domain", "Block domain", "evil.example"],
  ["block_hash", "Block file hash", "SHA-256"],
  ["block_url", "Block URL", "https://…"],
  ["revoke_session", "Revoke user sessions", "User name"],
  ["patch", "Patch host", "Host name"],
  ["reboot", "Reboot host", "Host name"],
];

function useSubmit(done: (msg: string) => void) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  return {
    busy, err,
    run: async (f: () => Promise<string>) => {
      setBusy(true); setErr("");
      try { done(await f()); } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
    },
  };
}

function RequestAction({ id, host, done }: { id: string; host: string | null; done: (m: string) => void }) {
  const [type, setType] = useState("isolate_host");
  const [target, setTarget] = useState(host ?? "");
  const [reason, setReason] = useState("");
  const s = useSubmit(done);
  const [, label, hint] = ACTIONS.find((a) => a[0] === type)!;
  return (
    <form className="space-y-4" onSubmit={(e) => {
      e.preventDefault();
      s.run(async () => {
        const r = await post<{ status: string; reasons: string[] }>(`/api/v1/cases/${id}/actions`, { type, target, reason });
        return { executed: `${label} is done.`, pending_approval: `${label} is waiting for an approver.`, denied: `Policy refused: ${r.reasons.join(", ").replace(/_/g, " ")}.`,
          failed: `${label} was allowed but did not run. See the action for the reason.` }[r.status] ?? r.status;
      });
    }}>
      <label className="block font-medium">Action
        <select value={type} className={`${FIELD} mt-1 w-full font-normal`}
          onChange={(e) => { setType(e.target.value); setTarget(["isolate_host", "patch", "reboot"].includes(e.target.value) ? host ?? "" : ""); }}>
          {ACTIONS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
      </label>
      <label className="block font-medium">Target
        <input required maxLength={500} value={target} placeholder={hint} onChange={(e) => setTarget(e.target.value)} className={`${FIELD} mt-1 w-full font-mono font-normal`} />
      </label>
      <label className="block font-medium">Reason
        <textarea required maxLength={1000} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} className={`${FIELD} mt-1 h-auto w-full py-2 font-normal`} />
      </label>
      <p className="text-xs text-muted">Policy decides whether this runs now, waits for an approver, or is refused.</p>
      {s.err && <ErrorBox msg={s.err} />}
      <div className="flex justify-end"><Button variant="primary" type="submit" disabled={s.busy}>Request action</Button></div>
    </form>
  );
}

function CloseCase({ id, done }: { id: string; done: (m: string) => void }) {
  const [outcome, setOutcome] = useState("resolved");
  const [note, setNote] = useState("");
  const s = useSubmit(done);
  return (
    <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); s.run(async () => { await post(`/api/v1/cases/${id}/close`, { outcome, note }); return "Incident closed."; }); }}>
      <fieldset className="space-y-2">
        <legend className="mb-1 font-medium">Outcome</legend>
        {[["resolved", "Resolved", "A real incident that has been dealt with"], ["false_positive", "False positive", "Nothing harmful happened"]].map(([k, l, d]) => (
          <label key={k} className="flex cursor-pointer items-start gap-3 rounded-lg border border-hairline p-3 has-checked:border-info has-checked:bg-info/10">
            <input type="radio" name="outcome" className="mt-1 accent-brand" checked={outcome === k} onChange={() => setOutcome(k)} />
            <span><span className="block font-medium">{l}</span><span className="text-muted">{d}</span></span>
          </label>
        ))}
      </fieldset>
      <label className="block font-medium">What happened
        <textarea required maxLength={4000} rows={3} value={note} onChange={(e) => setNote(e.target.value)} className={`${FIELD} mt-1 h-auto w-full py-2 font-normal`} />
      </label>
      {s.err && <ErrorBox msg={s.err} />}
      <div className="flex justify-end"><Button variant="primary" type="submit" disabled={s.busy}>Close incident</Button></div>
    </form>
  );
}

/** Everything an analyst does to a case, in one row. */
export function CaseActions({ id, host, busy, onDone, take, ticket }: {
  id: string; host: string | null; busy: boolean; onDone: (m: string) => void; take?: () => void; ticket: () => void;
}) {
  const [open, setOpen] = useState<"" | "action" | "close">("");
  const done = (m: string) => { setOpen(""); onDone(m); };
  return (
    <div className="flex flex-wrap gap-2">
      {take && <Button onClick={take} disabled={busy}>Assign to me</Button>}
      <Button onClick={ticket} disabled={busy}><Icon name="ticket" /> Create ticket</Button>
      <Button onClick={() => setOpen("action")} disabled={busy}><Icon name="bolt" /> Request action</Button>
      <Button variant="primary" onClick={() => setOpen("close")} disabled={busy}><Icon name="check" /> Close incident</Button>
      <Dialog title="Request a response action" open={open === "action"} onClose={() => setOpen("")}><RequestAction id={id} host={host} done={done} /></Dialog>
      <Dialog title="Close this incident" open={open === "close"} onClose={() => setOpen("")}><CloseCase id={id} done={done} /></Dialog>
    </div>
  );
}

export function Comments({ id, onDone }: { id: string; onDone: (m: string) => void }) {
  const [text, setText] = useState("");
  const s = useSubmit((m) => { setText(""); onDone(m); });
  return (
    <Card title="Add a note" id="note">
      <form onSubmit={(e) => { e.preventDefault(); s.run(async () => { await post(`/api/v1/cases/${id}/comments`, { text }); return "Note added."; }); }}>
        <label htmlFor="note-t" className="sr-only">Note</label>
        <textarea id="note-t" required maxLength={4000} rows={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="What you found or did…" className={`${FIELD} h-auto w-full py-2`} />
        {s.err && <div className="mt-2"><ErrorBox msg={s.err} /></div>}
        <div className="mt-2 flex justify-end"><Button type="submit" disabled={s.busy || !text.trim()}>Add note</Button></div>
      </form>
    </Card>
  );
}
