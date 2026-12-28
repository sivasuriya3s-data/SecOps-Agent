"use client";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SEV } from "./ui";

export type Day = { day: string; alerts: number; incidents: number; closed: number };
const S1 = "var(--color-series-1)", S2 = "var(--color-series-2)";
const label = (d: string) => new Date(`${d}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" });
export const TIP = { background: "var(--color-surface-2)", border: "1px solid var(--color-hairline)", borderRadius: 8, color: "var(--color-ink)", fontSize: 13 };

/** Alerts against the incidents they became: the gap between the lines is work nobody had to do. */
export function Trend({ data, height = 200 }: { data: Day[]; height?: number }) {
  const total = data.reduce((a, d) => ({ a: a.a + d.alerts, i: a.i + d.incidents }), { a: 0, i: 0 });
  return (
    <figure>
      <figcaption className="mb-2 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
        <span className="inline-flex items-center gap-2"><span aria-hidden="true" className="h-0.5 w-4 rounded bg-series-1" />Alerts received</span>
        <span className="inline-flex items-center gap-2"><span aria-hidden="true" className="h-0.5 w-4 rounded bg-series-2" />Incidents opened</span>
      </figcaption>
      <div style={{ height }} role="img" aria-label={`Last ${data.length} days: ${total.a} alerts became ${total.i} incidents`}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
            <CartesianGrid vertical={false} stroke="var(--color-hairline)" />
            <XAxis dataKey="day" tickFormatter={label} stroke="var(--color-hairline)" tick={{ fill: "var(--color-faint)", fontSize: 11 }} tickLine={false} minTickGap={36} />
            <YAxis allowDecimals={false} stroke="transparent" tick={{ fill: "var(--color-faint)", fontSize: 11 }} tickLine={false} width={48} />
            <Tooltip contentStyle={TIP} labelFormatter={(d) => label(String(d))} cursor={{ stroke: "var(--color-faint)", strokeWidth: 1 }} />
            <Area type="monotone" dataKey="alerts" name="Alerts" stroke={S1} strokeWidth={2} fill={S1} fillOpacity={0.1} isAnimationActive={false} activeDot={{ r: 4, stroke: "var(--color-surface)", strokeWidth: 2 }} />
            <Area type="monotone" dataKey="incidents" name="Incidents" stroke={S2} strokeWidth={2} fill={S2} fillOpacity={0.1} isAnimationActive={false} activeDot={{ r: 4, stroke: "var(--color-surface)", strokeWidth: 2 }} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </figure>
  );
}

const FILL = ["", "bg-info", "bg-warn", "bg-danger", "bg-crit"];

/** Severity as one whole split into parts. Counts sit in the legend, so colour is never alone. */
export function SeverityBar({ by }: { by: Record<string, number> }) {
  const rows = [4, 3, 2, 1].map((k) => ({ k, n: by[String(k)] ?? 0 }));
  const all = rows.reduce((a, r) => a + r.n, 0);
  if (!all) return null;
  return (
    <div>
      <div role="img" aria-label={rows.map((r) => `${SEV[r.k]}: ${r.n}`).join(", ")} className="flex h-2 gap-0.5 overflow-hidden rounded-full">
        {rows.filter((r) => r.n).map((r) => <span key={r.k} title={`${SEV[r.k]}: ${r.n}`} className={FILL[r.k]} style={{ width: `${(100 * r.n) / all}%` }} />)}
      </div>
      <dl className="mt-4 space-y-2.5">
        {rows.map((r) => (
          <div key={r.k} className="flex items-center gap-2.5">
            <span aria-hidden="true" className={`h-2 w-2 rounded-full ${FILL[r.k]}`} />
            <dt className="flex-1 text-muted">{SEV[r.k]}</dt>
            <dd className="tabular font-medium">{r.n}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/** Ranked horizontal bars in plain HTML: names on the left, one number at the tip. */
export function Bars({ rows, mono = false }: { rows: { name: string; n: number }[]; mono?: boolean }) {
  const max = Math.max(...rows.map((r) => r.n), 1);
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => (
        <li key={r.name} className="grid grid-cols-[minmax(5rem,9rem)_1fr_auto] items-center gap-3">
          <span className={`truncate ${mono ? "font-mono text-xs" : ""}`} title={r.name}>{r.name}</span>
          <span aria-hidden="true" className="h-2.5"><span className="block h-full rounded-r bg-series-1" style={{ width: `${Math.max((100 * r.n) / max, 1.5)}%` }} /></span>
          <span className="tabular font-medium">{r.n}</span>
        </li>
      ))}
    </ul>
  );
}
