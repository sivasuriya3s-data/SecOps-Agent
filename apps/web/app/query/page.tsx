"use client";
import { useState } from "react";
import { api } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Button, Card, Empty, ErrorBox, PageHeader, TableWrap } from "@/components/ui";

type T = { query: string | null; explanation: string };
const EXAMPLES = ["show activity on host web-1", "show failed logins for alice", "find processes named mimikatz"];

function Builder() {
  const [text, setText] = useState("");
  const [t, setT] = useState<T | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [rows, setRows] = useState<Record<string, string>[] | null>(null);
  const [err, setErr] = useState("");
  async function translate(e: React.FormEvent) {
    e.preventDefault();
    setErr(""); setRows(null); setReviewed(false);
    try { setT(await api<T>("/api/v1/query/translate", { method: "POST", body: JSON.stringify({ text }) })); }
    catch (x) { setErr((x as Error).message); }
  }
  async function run() {
    setErr("");
    try { setRows((await api<{ results: Record<string, string>[] }>("/api/v1/query/run", { method: "POST", body: JSON.stringify({ query: t!.query, reviewed }) })).results); }
    catch (x) { setErr((x as Error).message); }
  }
  return (
    <div className="max-w-4xl">
      <PageHeader title="Query builder" desc="Ask in plain language. You see the exact SIEM query and confirm it before anything runs. Every run is audited." />
      <Card>
        <form onSubmit={translate}>
          <label htmlFor="nl" className="block font-medium">Describe what you want to find</label>
          <textarea id="nl" value={text} onChange={(e) => setText(e.target.value)} required rows={2} placeholder="show failed logins for alice"
            className="mt-2 w-full rounded-lg border border-hairline bg-canvas p-3 placeholder:text-faint" />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button variant="primary" type="submit"><Icon name="search" /> Translate to a query</Button>
            <span className="ml-1 text-xs text-faint">Try:</span>
            {EXAMPLES.map((x) => (
              <button key={x} type="button" onClick={() => setText(x)} className="rounded-full border border-hairline px-3 py-1 text-xs text-muted hover:bg-surface-2 hover:text-ink">{x}</button>
            ))}
          </div>
        </form>
      </Card>
      {err && <div className="mt-4"><ErrorBox msg={err} /></div>}
      {t && (t.query ? (
        <div className="mt-4"><Card title="Review before running" id="review">
          <p className="text-muted">{t.explanation}</p>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-hairline bg-canvas p-3 font-mono text-info" data-testid="query">{t.query}</pre>
          <label className="mt-4 flex items-center gap-2"><input type="checkbox" className="h-4 w-4 accent-brand" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} /> I reviewed this query and it is read-only</label>
          <Button variant="primary" disabled={!reviewed} onClick={run} className="mt-3">Run query</Button>
        </Card></div>
      ) : <div className="mt-4"><Empty title="No query found" hint={t.explanation} /></div>)}
      {rows && (rows.length === 0 ? <div className="mt-4"><Empty title="No results" hint="The query ran and matched nothing." /></div> : (
        <TableWrap label="Query results table" className="mt-4 rounded-xl border border-hairline bg-surface">
          <table className="data"><caption className="sr-only">Query results</caption>
            <thead><tr>{Object.keys(rows[0]).map((k) => <th scope="col" key={k}>{k}</th>)}</tr></thead>
            <tbody>{rows.map((r, i) => <tr key={i}>{Object.values(r).map((v, j) => <td key={j} className="font-mono">{v}</td>)}</tr>)}</tbody>
          </table>
        </TableWrap>
      ))}
    </div>
  );
}

export default function Page() { return <Shell>{() => <Builder />}</Shell>; }
