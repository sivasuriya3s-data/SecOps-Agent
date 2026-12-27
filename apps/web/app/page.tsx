"use client";
import Link from "next/link";
import { useCallback, useState } from "react";
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, can, type Session } from "@/lib/api";
import { OPEN, type Approval, type Case, type Metrics } from "@/lib/types";
import { Shell } from "@/components/Shell";
import { Icon, type IconName } from "@/components/icons";
import { Pipeline, type Stages } from "@/components/Pipeline";
import { ActivityFeed, type Act } from "@/components/Activity";
import { Card, Empty, ErrorBox, LiveTag, Loading, SEV, SevBadge, Stat, StatusPill, ago, human, usePoll } from "@/components/ui";

const SEV_FILL = ["", "#60a5fa", "#fbbf24", "#f87171", "#fb7185"];
const TIP = { background: "#172033", border: "1px solid #243049", borderRadius: 8, color: "#e8edf5" };
const GUARDS: [IconName, string][] = [
  ["lock", "OPA checks every action"],
  ["shield", "Tier-0 never auto-contained"],
  ["undo", "Every action reversible"],
  ["scroll", "Hash-chained audit"],
];

function mttr(s: number) {
  if (!s) return "—";
  return s < 60 ? `${s.toFixed(1)} s` : s < 3600 ? `${(s / 60).toFixed(1)} min` : `${(s / 3600).toFixed(1)} h`;
}

function Overview({ s }: { s: Session }) {
  const [m, setM] = useState<(Metrics & { stages: Stages }) | null>(null);
  const [cases, setCases] = useState<Case[] | null>(null);
  const [appr, setAppr] = useState<Approval[]>([]);
  const [feed, setFeed] = useState<Act[]>([]);
  const [err, setErr] = useState("");
  const showAppr = can(s, "admin", "analyst", "approver");
  const load = useCallback(async () => {
    try {
      const [mm, cc, aa, ff] = await Promise.all([
        api<Metrics & { stages: Stages }>("/api/v1/metrics"),
        api<Case[]>("/api/v1/cases"),
        showAppr ? api<Approval[]>("/api/v1/approvals") : Promise.resolve([]),
        api<Act[]>("/api/v1/activity?limit=30"),
      ]);
      setM(mm); setCases(cc); setAppr(aa); setFeed(ff); setErr("");
    } catch (e) { setErr((e as Error).message); }
  }, [showAppr]);
  const at = usePoll(load);

  if (err && !m) return <ErrorBox msg={err} />;
  if (!m || !cases) return <Loading what="overview" />;

  const open = cases.filter(OPEN);
  const critical = open.filter((c) => c.severity >= 4).length;
  const handled = cases.length - open.length;
  const sev = [4, 3, 2, 1].map((k) => ({ name: SEV[k], k, n: m.by_severity[String(k)] ?? 0 })).filter((x) => x.n);
  const status = Object.entries(m.by_status).map(([k, n]) => ({ name: human(k), n })).sort((a, b) => b.n - a.n);
  const actions = m.actions_auto + m.actions_approved;

  return (
    <div className="space-y-4">
      <section aria-labelledby="hero-h" className="hero overflow-hidden rounded-2xl border border-hairline p-5 md:p-6">
        <div className="mb-5 flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div>
            <p className="text-xs font-semibold uppercase tracking-widest text-info">Autonomous operations</p>
            <h1 id="hero-h" className="mt-1 text-2xl font-semibold tracking-tight md:text-3xl">Security overview</h1>
            <p className="mt-2 max-w-2xl text-muted">
              Agents resolved <span className="font-semibold text-ink">{handled}</span> of {cases.length} incidents.{" "}
              <span className={m.pending_approvals ? "font-semibold text-warn" : ""}>{m.pending_approvals} action{m.pending_approvals === 1 ? "" : "s"}</span> wait for a human decision.
            </p>
          </div>
          <LiveTag at={at} />
        </div>
        <Pipeline s={m.stages} />
        <ul aria-label="Guardrails in force" className="mt-4 flex flex-wrap gap-2">
          {GUARDS.map(([i, t]) => (
            <li key={t} className="inline-flex items-center gap-1.5 rounded-full border border-ok/30 bg-ok/10 px-3 py-1 text-xs text-ok">
              <Icon name={i} className="h-3.5 w-3.5" />{t}
            </li>
          ))}
        </ul>
      </section>

      <section aria-label="Key metrics" className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
        <Stat label="Open incidents" value={String(open.length)} hint={`${critical} critical`} tone={critical ? "danger" : undefined} icon={<Icon name="shield" />} />
        <Stat label="Awaiting approval" value={String(m.pending_approvals)} hint="human decision required" tone={m.pending_approvals ? "warn" : undefined} icon={<Icon name="check" />} />
        <Stat label="Mean time to resolve" value={mttr(m.mttr_seconds)} hint={`${m.closed} closed incidents`} icon={<Icon name="clock" />} />
        <Stat label="Noise auto-closed" value={`${m.noise_removed_pct}%`} hint="false positives closed by triage" tone="ok" icon={<Icon name="bolt" />} />
        <Stat label="Containment actions" value={String(actions)} hint={`${m.actions_auto} automatic · ${m.actions_approved} approved`} icon={<Icon name="lock" />} />
        <Stat label="AI cost to date" value={`$${m.llm_cost_usd.toFixed(3)}`} hint={`${m.volume} incidents triaged`} icon={<Icon name="cpu" />} />
      </section>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Needs attention" id="att-h" className="lg:col-span-2"
          action={<Link href="/incidents" className="inline-flex items-center gap-1 text-sm text-link hover:underline">All incidents <Icon name="arrow" className="h-3.5 w-3.5" /></Link>}>
          {open.length === 0 ? <Empty title="All clear" hint="No open incidents." /> : (
            <ul className="-my-2 divide-y divide-hairline">
              {open.slice(0, 7).map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-3">
                  <span className="w-20"><SevBadge sev={c.severity} /></span>
                  <Link href={`/incidents/${c.id}`} className="min-w-0 flex-1 truncate font-medium text-ink hover:text-link hover:underline">{c.title}</Link>
                  <span className="font-mono text-xs text-muted">{c.host}</span>
                  <StatusPill status={c.status} />
                  <span className="w-16 text-right text-xs text-faint">{ago(c.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title={<span className="inline-flex items-center gap-2"><span aria-hidden="true" className="live-dot h-2 w-2 rounded-full bg-ok" />Live agent activity</span>} id="feed-h">
          <ActivityFeed items={feed} />
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Incidents by severity" id="sev-h">
          {sev.length === 0 ? <Empty title="No incidents" hint="Nothing has been scored yet." /> : (
            <div className="flex items-center gap-4">
              <div className="h-40 w-40 shrink-0" role="img" aria-label={sev.map((x) => `${x.name}: ${x.n}`).join(", ")}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={sev} dataKey="n" nameKey="name" innerRadius={44} outerRadius={70} paddingAngle={2} stroke="none" isAnimationActive={false}>
                      {sev.map((x) => <Cell key={x.k} fill={SEV_FILL[x.k]} />)}
                    </Pie>
                    <Tooltip contentStyle={TIP} itemStyle={{ color: "#e8edf5" }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <ul className="flex-1 space-y-2">
                {sev.map((x) => (
                  <li key={x.k} className="flex items-center justify-between"><SevBadge sev={x.k} /><span className="tabular font-semibold">{x.n}</span></li>
                ))}
              </ul>
            </div>
          )}
        </Card>

        <Card title="Incidents by status" id="status-h">
          <div className="h-40" role="img" aria-label={status.map((x) => `${x.name}: ${x.n}`).join(", ")}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={status} layout="vertical" margin={{ left: 8, right: 16 }}>
                <XAxis type="number" allowDecimals={false} stroke="#7c8aa3" fontSize={12} />
                <YAxis type="category" dataKey="name" width={96} stroke="#7c8aa3" fontSize={12} />
                <Tooltip contentStyle={TIP} cursor={{ fill: "#1e2a42" }} />
                <Bar dataKey="n" name="Incidents" fill="#60a5fa" radius={[0, 4, 4, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title="Approval queue" id="aq-h"
          action={showAppr ? <Link href="/approvals" className="inline-flex items-center gap-1 text-sm text-link hover:underline">Open inbox <Icon name="arrow" className="h-3.5 w-3.5" /></Link> : undefined}>
          {!showAppr ? <p className="text-muted">Your role does not review approvals.</p> :
            appr.length === 0 ? <Empty title="Nothing waiting" hint="No action needs a human decision." /> : (
              <ul className="space-y-2">
                {appr.slice(0, 4).map((a) => (
                  <li key={a.id} className="rounded-lg border border-warn/25 bg-warn/5 p-3">
                    <p className="font-medium">{human(a.type)} <span className="text-muted">on</span> <span className="font-mono">{a.target}</span></p>
                    <p className="mt-0.5 text-xs text-muted">{a.decision.reasons.map(human).join(" · ")}</p>
                  </li>
                ))}
              </ul>
            )}
        </Card>
      </div>
    </div>
  );
}

export default function Home() {
  return <Shell>{(s) => <Overview s={s} />}</Shell>;
}
