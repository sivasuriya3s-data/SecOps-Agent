"use client";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { OPEN, type Case, type Metrics } from "@/lib/types";
import { Shell } from "@/components/Shell";
import { Badge, Button, Empty, ErrorBox, FIELD, TableWrap, LiveTag, Loading, PageHeader, SEV, Segmented, SevBadge, StatusPill, ago, human, until, usePoll } from "@/components/ui";

const VIEWS = [{ k: "open", label: "Open" }, { k: "all", label: "All" }, { k: "closed", label: "Closed" }] as const;
const STATUSES = ["new", "triaged", "investigating", "contained", "resolved", "closed"];
const PAGE = 50;

function Queue() {
  const [cases, setCases] = useState<Case[] | null>(null);
  const [m, setM] = useState<Metrics | null>(null);
  const [err, setErr] = useState("");
  const [view, setView] = useState<(typeof VIEWS)[number]["k"]>("open");
  const [q, setQ] = useState("");
  const [needle, setNeedle] = useState("");
  const [sev, setSev] = useState("");
  const [status, setStatus] = useState("");
  const [size, setSize] = useState(PAGE);
  const latest = useRef(0);

  useEffect(() => {
    const from = new URLSearchParams(window.location.search).get("q");
    if (from) { setQ(from); setNeedle(from); setView("all"); }
  }, []);
  useEffect(() => { const t = setTimeout(() => { setNeedle(q.trim()); setSize(PAGE); }, 250); return () => clearTimeout(t); }, [q]);

  const load = useCallback(async () => {
    const mine = ++latest.current;
    const p = new URLSearchParams({ view, limit: String(size) });
    if (needle) p.set("q", needle);
    if (sev) p.set("severity", sev);
    if (status) p.set("status", status);
    try {
      const [c, mm] = await Promise.all([api<Case[]>(`/api/v1/cases?${p}`), api<Metrics>("/api/v1/metrics")]);
      if (mine === latest.current) { setCases(c); setM(mm); setErr(""); } // ignore answers to older filters
    } catch (e) { if (mine === latest.current) setErr((e as Error).message); }
  }, [view, needle, sev, status, size]);
  useEffect(() => { load(); }, [load]);
  const at = usePoll(load);

  if (err && !cases) return <ErrorBox msg={err} />;
  if (!cases || !m) return <Loading what="incidents" />;
  const count = { open: m.open, all: m.volume, closed: m.closed };
  const filtered = !!(needle || sev || status);

  return (
    <div>
      <PageHeader title="Incidents" desc="Open work first, most severe at the top." actions={<LiveTag at={at} />} />
      {err && <div className="mb-4"><ErrorBox msg={err} /></div>}

      <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <Segmented label="Incident view" value={view} onChange={(v) => { setView(v); setSize(PAGE); }}
          options={VIEWS.map((v) => [v.k, `${v.label} ${count[v.k].toLocaleString()}`] as const)} />
        <div className="flex flex-wrap gap-2">
          <label className="sr-only" htmlFor="f-q">Filter incidents</label>
          <input id="f-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Title, host, verdict, owner…" className={`${FIELD} w-full sm:w-64`} />
          <label className="sr-only" htmlFor="f-sev">Severity</label>
          <select id="f-sev" value={sev} onChange={(e) => setSev(e.target.value)} className={FIELD}>
            <option value="">All severities</option>
            {[4, 3, 2, 1].map((k) => <option key={k} value={k}>{SEV[k]}</option>)}
          </select>
          <label className="sr-only" htmlFor="f-st">Status</label>
          <select id="f-st" value={status} onChange={(e) => setStatus(e.target.value)} className={FIELD}>
            <option value="">All statuses</option>
            {STATUSES.map((x) => <option key={x} value={x}>{human(x)}</option>)}
          </select>
        </div>
      </div>

      {cases.length === 0 ? (
        <Empty title={filtered ? "No incidents match" : view === "open" ? "No open incidents" : "No incidents yet"}
          hint={filtered ? "Change or clear the filters." : m.volume ? "Everything has been dealt with." : "They appear here as soon as a connected tool sends an alert."} />
      ) : (
        <TableWrap label="Incident queue">
          <table className="data">
            <caption className="sr-only">Incident queue, open and most severe first</caption>
            <thead><tr>
              <th scope="col">Severity</th><th scope="col">Incident</th><th scope="col">Status</th>
              <th scope="col">Verdict</th><th scope="col" className="hidden md:table-cell">Owner</th>
              <th scope="col" className="hidden lg:table-cell">Opened</th><th scope="col" className="hidden lg:table-cell">Due</th>
            </tr></thead>
            <tbody>
              {cases.map((c) => {
                const sla = until(c.sla_due);
                return (
                  <tr key={c.id}>
                    <td><SevBadge sev={c.severity} /></td>
                    <td className="min-w-56 max-w-md">
                      <Link className="break-words font-medium text-ink hover:text-link hover:underline" href={`/incidents/${c.id}`}>{c.title}</Link>
                      <p className="flex flex-wrap items-center gap-2 font-mono text-xs text-faint">
                        {c.host ?? "no host"} · {c.id.slice(0, 8)}
                        {c.alert_count > 1 && <Badge tone="muted">{c.alert_count} alerts</Badge>}
                      </p>
                    </td>
                    <td><StatusPill status={c.status} /></td>
                    <td>{c.verdict ? <StatusPill status={c.verdict} /> : <span className="text-faint">pending</span>}</td>
                    <td className="hidden md:table-cell">{c.assignee ?? <span className="text-faint">Unassigned</span>}</td>
                    <td className="hidden whitespace-nowrap text-muted lg:table-cell">{ago(c.created_at)}</td>
                    <td className={`hidden whitespace-nowrap lg:table-cell ${OPEN(c) && sla.overdue ? "font-medium text-danger" : "text-muted"}`}>
                      {OPEN(c) ? sla.text : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableWrap>
      )}
      {cases.length === size && size < 200 && (
        <div className="mt-4 text-center"><Button onClick={() => setSize(Math.min(size + PAGE, 200))}>Show more</Button></div>
      )}
      {cases.length === 200 && <p className="mt-4 text-center text-muted">Showing the first 200. Use the filters to narrow the list.</p>}
    </div>
  );
}

export default function Page() {
  return <Shell>{() => <Queue />}</Shell>;
}
