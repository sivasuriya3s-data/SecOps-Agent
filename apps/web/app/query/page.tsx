"use client";
import { useState } from "react";
import { api } from "@/lib/api";
import { Empty, ErrorBox, Shell } from "@/components/Shell";

type T = { query: string | null; explanation: string };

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
    <div className="max-w-3xl">
      <h1 className="text-2xl font-semibold">Query builder</h1>
      <form onSubmit={translate} className="mt-4">
        <label htmlFor="nl" className="block">Describe what you want to find</label>
        <textarea id="nl" value={text} onChange={(e) => setText(e.target.value)} required rows={2} placeholder="show failed logins for alice" className="mt-1 w-full rounded-md border border-hairline bg-canvas p-2" />
        <button className="mt-2 rounded-md bg-brand px-3 py-1.5 font-medium text-white hover:bg-brand-hover">Translate to a query</button>
      </form>
      {err && <div className="mt-3"><ErrorBox msg={err} /></div>}
      {t && (t.query ? (
        <section aria-labelledby="review" className="mt-6 rounded-lg border border-hairline bg-surface p-4">
          <h2 id="review" className="font-medium">Review before running</h2>
          <p className="text-muted">{t.explanation}</p>
          <pre className="mt-2 overflow-x-auto rounded bg-canvas p-3 font-mono" data-testid="query">{t.query}</pre>
          <label className="mt-3 flex items-center gap-2"><input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} /> I reviewed this query and it is read-only</label>
          <button disabled={!reviewed} onClick={run} className="mt-3 rounded-md bg-brand px-3 py-1.5 font-medium text-white hover:bg-brand-hover disabled:opacity-50">Run query</button>
        </section>
      ) : <div className="mt-6"><Empty title="No query found" hint={t.explanation} /></div>)}
      {rows && (rows.length === 0 ? <div className="mt-6"><Empty title="No results" hint="The query ran and matched nothing." /></div> :
        <table className="mt-6 w-full text-left"><caption className="sr-only">Query results</caption>
          <thead className="text-muted"><tr>{Object.keys(rows[0]).map((k) => <th scope="col" key={k} className="p-2">{k}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => <tr key={i} className="border-t border-hairline">{Object.values(r).map((v, j) => <td key={j} className="p-2 font-mono">{v}</td>)}</tr>)}</tbody></table>)}
    </div>
  );
}

export default function Page() { return <Shell>{() => <Builder />}</Shell>; }
