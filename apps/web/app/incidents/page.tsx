"use client";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { OPEN, type Case } from "@/lib/types";
import { Shell } from "@/components/Shell";
import { Empty, ErrorBox, TableWrap, LiveTag, Loading, PageHeader, SEV, SevBadge, StatusPill, ago, human, until, usePoll } from "@/components/ui";

const VIEWS = [
  { k: "open", label: "Open", f: OPEN },
  { k: "all", label: "All", f: () => true },
  { k: "closed", label: "Resolved", f: (c: Case) => !OPEN(c) },
] as const;
const SELECT = "h-9 rounded-lg border border-hairline bg-surface px-3 text-sm";

function Queue() {
  const [cases, setCases] = useState<Case[] | null>(null);
  const [err, setErr] = useState("");
  const [view, setView] = useState<(typeof VIEWS)[number]["k"]>("all");
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("");
  useEffect(() => { setQ(new URLSearchParams(window.location.search).get("q") ?? ""); }, []);
  const load = useCallback(() => api<Case[]>("/api/v1/cases").then(setCases).catch((e) => setErr(e.message)), []);
  const at = usePoll(load);

  const rows = useMemo(() => {
    if (!cases) return [];
    const f = VIEWS.find((v) => v.k === view)!.f;
    const needle = q.trim().toLowerCase();
    return cases.filter((c) => f(c) && (!sev || String(c.severity) === sev) && (!status || c.status === status)
      && (!needle || [c.title, c.host, c.id, c.verdict].some((x) => x?.toLowerCase().includes(needle))));
  }, [cases, view, q, sev, status]);

  if (err) return <ErrorBox msg={err} />;
  if (!cases) return <Loading what="incidents" />;
  const statuses = [...new Set(cases.map((c) => c.status))].sort();
  const count = (k: string) => cases.filter(VIEWS.find((v) => v.k === k)!.f).length;

  return (
    <div>
      <PageHeader title="Incidents" desc="Every alert the platform scored, highest severity first." actions={<LiveTag at={at} />} />

      <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div role="tablist" aria-label="Incident view" className="inline-flex rounded-lg border border-hairline bg-surface p-1">
          {VIEWS.map((v) => (
            <button key={v.k} role="tab" aria-selected={view === v.k} onClick={() => setView(v.k)}
              className={`min-h-8 rounded-md px-3 text-sm font-medium transition-colors ${view === v.k ? "bg-surface-3 text-ink" : "text-muted hover:text-ink"}`}>
              {v.label} <span className="tabular text-faint">{count(v.k)}</span>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <label className="sr-only" htmlFor="f-q">Filter incidents</label>
          <input id="f-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by title, host, verdict…"
            className={`${SELECT} w-full sm:w-64 placeholder:text-faint`} />
          <label className="sr-only" htmlFor="f-sev">Severity</label>
          <select id="f-sev" value={sev} onChange={(e) => setSev(e.target.value)} className={SELECT}>
            <option value="">All severities</option>
            {[4, 3, 2, 1].map((k) => <option key={k} value={k}>{SEV[k]}</option>)}
          </select>
          <label className="sr-only" htmlFor="f-st">Status</label>
          <select id="f-st" value={status} onChange={(e) => setStatus(e.target.value)} className={SELECT}>
            <option value="">All statuses</option>
            {statuses.map((x) => <option key={x} value={x}>{human(x)}</option>)}
          </select>
        </div>
      </div>

      <TableWrap label="Incident queue">
        {rows.length === 0 ? (
          <div className="p-4"><Empty title="No incidents match" hint="Change the view or clear the filters." /></div>
        ) : (
          <table className="data">
            <caption className="sr-only">Incident queue, highest severity first</caption>
            <thead><tr>
              <th scope="col">Severity</th><th scope="col">Incident</th><th scope="col">Status</th>
              <th scope="col">Verdict</th><th scope="col" className="hidden md:table-cell">Confidence</th>
              <th scope="col" className="hidden lg:table-cell">Opened</th><th scope="col" className="hidden lg:table-cell">SLA</th>
            </tr></thead>
            <tbody>
              {rows.map((c) => {
                const sla = until(c.sla_due);
                return (
                  <tr key={c.id}>
                    <td><SevBadge sev={c.severity} /></td>
                    <td className="min-w-56">
                      <Link className="font-medium text-ink hover:text-link hover:underline" href={`/incidents/${c.id}`}>{c.title}</Link>
                      <p className="font-mono text-xs text-faint">{c.host} · {c.id.slice(0, 8)}</p>
                    </td>
                    <td><StatusPill status={c.status} /></td>
                    <td>{c.verdict ? <StatusPill status={c.verdict} /> : <span className="text-faint">pending</span>}</td>
                    <td className="hidden capitalize md:table-cell">{c.confidence}</td>
                    <td className="hidden whitespace-nowrap text-muted lg:table-cell">{ago(c.created_at)}</td>
                    <td className={`hidden whitespace-nowrap lg:table-cell ${OPEN(c) && sla.overdue ? "font-medium text-danger" : "text-muted"}`}>
                      {OPEN(c) ? sla.text : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </TableWrap>
    </div>
  );
}

export default function Page() {
  return <Shell>{() => <Queue />}</Shell>;
}
