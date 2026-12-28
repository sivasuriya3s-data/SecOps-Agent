"use client";
import { useEffect, useState } from "react";
import { api, download } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Bars, SeverityBar, Trend, type Day } from "@/components/charts";
import { Button, Card, Empty, ErrorBox, Loading, PageHeader, Segmented, Stats, TableWrap, duration, human } from "@/components/ui";

type T = { incidents: number; alerts: number; closed: number; false_positives: number; true_positives: number; median_close_s: number | null; on_time_pct: number | null; llm_usd: number };
type N = { name: string; n: number }[];
type Report = { days: number; now: T; before: T; daily: Day[]; severity: N; hosts: N; actions: N };
const RANGES = [["7", "7 days"], ["30", "30 days"], ["90", "90 days"]] as const;

/** Change against the period before; `good` says which direction is an improvement. */
function delta(now: number | null, before: number | null, good?: "up" | "down"): { hint: string; tone?: "ok" | "danger" } {
  if (now === null || !before) return { hint: "no earlier data" };
  const p = Math.round((100 * (now - before)) / before);
  if (!p) return { hint: "same as before" };
  const better = good && (p > 0) === (good === "up");
  return { hint: `${p > 0 ? "up" : "down"} ${Math.abs(p)}% on the period before`, tone: good ? (better ? "ok" : "danger") : undefined };
}

function Reports() {
  const [days, setDays] = useState("30");
  const [r, setR] = useState<Report | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    api<Report>(`/api/v1/reports/summary?days=${days}`).then((x) => { if (live) { setR(x); setErr(""); } }).catch((e) => live && setErr(e.message));
    return () => { live = false; };
  }, [days]);
  if (err && !r) return <ErrorBox msg={err} />;
  if (!r) return <Loading what="report" />;
  const { now: n, before: b } = r;
  const item = (label: string, value: string, d: ReturnType<typeof delta>) => ({ label, value, hint: d.hint, hintTone: d.tone });

  return (
    <div className="space-y-5">
      <PageHeader title="Reports" desc={`Incidents opened in the last ${r.days} days, compared with the ${r.days} before.`} actions={
        <div className="no-print flex flex-wrap items-center gap-2">
          <Segmented label="Period" value={days} onChange={setDays} options={RANGES} />
          <Button onClick={() => download(`/api/v1/reports/incidents.csv?days=${days}`, `incidents-${days}d.csv`).catch((e) => setErr(e.message))}><Icon name="download" /> CSV</Button>
          <Button variant="primary" onClick={() => window.print()}><Icon name="scroll" /> Print or save PDF</Button>
        </div>} />
      {err && <ErrorBox msg={err} />}
      <Stats label="Period totals" items={[
        item("Alerts received", n.alerts.toLocaleString(), delta(n.alerts, b.alerts)),
        item("Incidents opened", n.incidents.toLocaleString(), delta(n.incidents, b.incidents)),
        item("Median time to close", n.median_close_s === null ? "—" : duration(n.median_close_s), delta(n.median_close_s, b.median_close_s, "down")),
        item("Closed on time", n.on_time_pct === null ? "—" : `${n.on_time_pct}%`, delta(n.on_time_pct, b.on_time_pct, "up")),
        item("Confirmed threats", String(n.true_positives), delta(n.true_positives, b.true_positives)),
        item("AI cost", `$${n.llm_usd.toFixed(2)}`, delta(n.llm_usd, b.llm_usd)),
      ]} />
      {n.incidents === 0 ? <Empty title="No incidents in this period" hint="Choose a longer period, or connect a tool in Settings." /> : <>
        <Card title="Alerts and incidents per day" id="r-trend">
          <Trend data={r.daily} height={260} />
          <details className="no-print mt-3">
            <summary className="w-fit text-link">Show as a table</summary>
            <TableWrap label="Daily numbers" className="mt-3 max-h-72 overflow-y-auto rounded-lg border border-hairline">
              <table className="data"><caption className="sr-only">Daily numbers</caption>
                <thead><tr><th scope="col">Day</th><th scope="col">Alerts</th><th scope="col">Incidents</th><th scope="col">Closed</th></tr></thead>
                <tbody>{[...r.daily].reverse().map((d) => <tr key={d.day}><td>{d.day}</td><td>{d.alerts}</td><td>{d.incidents}</td><td>{d.closed}</td></tr>)}</tbody></table>
            </TableWrap>
          </details>
        </Card>
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <Card title="By severity" id="r-sev"><SeverityBar by={Object.fromEntries(r.severity.map((x) => [x.name, x.n]))} /></Card>
          <Card title="Busiest hosts (alerts)" id="r-hosts">{r.hosts.length ? <Bars rows={r.hosts} mono /> : <p className="text-muted">No alert named a host.</p>}</Card>
          <Card title="Response actions" id="r-act">{r.actions.length ? <Bars rows={r.actions.map((x) => ({ ...x, name: human(x.name) }))} /> : <p className="text-muted">No actions in this period.</p>}</Card>
        </div>
      </>}
    </div>
  );
}

export default function Page() { return <Shell>{() => <Reports />}</Shell>; }
