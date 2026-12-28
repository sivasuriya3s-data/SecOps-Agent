"use client";
import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Badge, Button, Empty, ErrorBox, Loading, PageHeader, TableWrap } from "@/components/ui";

type Row = { seq: number; actor: string; action: string; hash: string; prev_hash: string; detail: Record<string, unknown>; at: string };
type Export = { body: string; hmac_sha256: string; chain_valid: boolean; count: number };

function summary(d: Record<string, unknown>) {
  return Object.entries(d).filter(([, v]) => typeof v !== "object").slice(0, 3).map(([k, v]) => `${k}=${v}`).join(" · ");
}

function Audit() {
  const [rows, setRows] = useState<Row[] | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [exp, setExp] = useState<Export | null>(null);
  const [expErr, setExpErr] = useState("");
  useEffect(() => { api<Row[]>("/api/v1/audit").then(setRows).catch((e) => setErr(e.message)); }, []);
  // Each row must point at the hash of the row before it. The server re-verifies the full hashes on export.
  const broken = useMemo(() => (rows ?? []).filter((r, i) => i > 0 && r.prev_hash !== rows![i - 1].hash).length, [rows]);
  const shown = useMemo(() => {
    const n = q.toLowerCase();
    return (rows ?? []).filter((r) => !n || `${r.actor} ${r.action} ${JSON.stringify(r.detail)}`.toLowerCase().includes(n)).reverse();
  }, [rows, q]);

  const [more, setMore] = useState(true);
  async function older() {
    try {
      const page = await api<Row[]>(`/api/v1/audit?before=${rows![0].seq}`);
      setMore(page.length === 200); setRows([...page, ...rows!]);
    } catch (e) { setErr((e as Error).message); }
  }

  async function exportChain() {
    setExpErr("");
    try {
      const e = await api<Export>("/api/v1/audit/export");
      setExp(e);
      const url = URL.createObjectURL(new Blob([JSON.stringify(e, null, 2)], { type: "application/json" }));
      Object.assign(document.createElement("a"), { href: url, download: `audit-export-${new Date().toISOString().slice(0, 10)}.json` }).click();
      URL.revokeObjectURL(url);
    } catch (x) { setExpErr(x instanceof ApiError && x.status === 503 ? "Signed export is not configured on this server." : (x as Error).message); }
  }

  if (err) return <ErrorBox msg={err} />;
  if (!rows) return <Loading what="audit trail" />;
  return (
    <div>
      <PageHeader title="Audit trail"
        desc="Append-only record of every agent decision, policy decision and human approval. Each entry carries the hash of the one before it."
        actions={<Button onClick={exportChain}><Icon name="download" /> Export signed copy</Button>} />

      <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-hairline bg-surface p-4">
          <p className="text-muted">Entries loaded</p>
          <p className="tabular mt-1 text-2xl font-semibold">{rows.length}{rows.length % 200 === 0 && rows.length > 0 ? "+" : ""}</p>
        </div>
        <div className="rounded-xl border border-hairline bg-surface p-4">
          <p className="text-muted">Chain linkage</p>
          <p className={`mt-1 text-2xl font-semibold ${broken ? "text-danger" : "text-ok"}`}>{broken ? `${broken} broken` : "Intact"}</p>
        </div>
        <div className="rounded-xl border border-hairline bg-surface p-4">
          <p className="text-muted">Signed export</p>
          {exp ? <p className={`mt-1 font-semibold ${exp.chain_valid ? "text-ok" : "text-danger"}`}>{exp.chain_valid ? "Hashes re-verified" : "Chain invalid"} · {exp.count} entries
            <span className="block truncate font-mono text-xs font-normal text-faint" title={exp.hmac_sha256}>HMAC {exp.hmac_sha256.slice(0, 24)}…</span></p>
            : <p className="mt-1 text-muted">{expErr || "Not exported this session"}</p>}
        </div>
      </div>

      <label htmlFor="a-q" className="sr-only">Filter audit entries</label>
      <input id="a-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by actor, action or detail…"
        className="mb-3 h-9 w-full rounded-lg border border-hairline bg-surface px-3 text-sm placeholder:text-faint sm:w-80" />

      <TableWrap label="Audit entries">
        {shown.length === 0 ? <div className="p-4"><Empty title="No entries" hint="Nothing matches this filter." /></div> : (
          <table className="data">
            <caption className="sr-only">Audit entries, newest first</caption>
            <thead><tr><th scope="col">#</th><th scope="col">Time</th><th scope="col">Actor</th><th scope="col">Action</th>
              <th scope="col" className="hidden lg:table-cell">Detail</th><th scope="col">Hash</th></tr></thead>
            <tbody>{shown.map((r) => (
              <tr key={r.seq}>
                <td className="tabular text-faint">{r.seq}</td>
                <td className="whitespace-nowrap text-muted">{new Date(r.at).toLocaleString()}</td>
                <td>{r.actor}</td>
                <td><Badge tone={r.action.startsWith("policy") ? "info" : r.action.includes("approv") || r.action.includes("reject") ? "warn" : "muted"}>{r.action}</Badge></td>
                <td className="hidden max-w-md truncate font-mono text-xs text-muted lg:table-cell">{summary(r.detail)}</td>
                <td className="font-mono text-xs text-faint" title={r.hash}>{r.hash.slice(0, 12)}…</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </TableWrap>
      {rows.length >= 200 && more && <div className="mt-4 text-center"><Button onClick={older}>Load older entries</Button></div>}
    </div>
  );
}

export default function Page() { return <Shell>{() => <Audit />}</Shell>; }
