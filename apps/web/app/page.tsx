"use client";
import Link from "next/link";
import { useCallback, useState } from "react";
import { api, can, type Session } from "@/lib/api";
import type { Approval, Case, Metrics } from "@/lib/types";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Pipeline, type Stages } from "@/components/Pipeline";
import { ActivityFeed, type Act } from "@/components/Activity";
import { SeverityBar, Trend, type Day } from "@/components/charts";
import { Card, Empty, ErrorBox, LiveTag, Loading, SevBadge, Stats, StatusPill, ago, duration, human, usePoll } from "@/components/ui";

type Data = { m: Metrics & { stages: Stages }; open: Case[]; appr: Approval[]; feed: Act[]; daily: Day[] };
const ARROW = <Icon name="arrow" className="h-3.5 w-3.5" />;

function Overview({ s }: { s: Session }) {
  const [d, setD] = useState<Data | null>(null);
  const [err, setErr] = useState("");
  const reviews = can(s, "admin", "analyst", "approver");
  const load = useCallback(async () => {
    try {
      const [m, open, appr, feed, rep] = await Promise.all([
        api<Data["m"]>("/api/v1/metrics"),
        api<Case[]>("/api/v1/cases?view=open&limit=7"),
        reviews ? api<Approval[]>("/api/v1/approvals") : Promise.resolve([]),
        api<Act[]>("/api/v1/activity?limit=30"),
        api<{ daily: Day[] }>("/api/v1/reports/summary?days=14"),
      ]);
      setD({ m, open, appr, feed, daily: rep.daily }); setErr("");
    } catch (e) { setErr((e as Error).message); }
  }, [reviews]);
  const at = usePoll(load);

  if (err && !d) return <ErrorBox msg={err} />;
  if (!d) return <Loading what="overview" />;
  const { m, open, appr, feed } = d;
  const decide = can(s, "approver") && m.pending_approvals > 0;

  return (
    <div className="space-y-5">
      {err && <ErrorBox msg={`Showing the last known state. ${err}`} />}
      <section aria-labelledby="lead-h" className="lead rounded-2xl border border-hairline p-5 shadow-panel md:p-7">
        <div className="grid grid-cols-1 gap-8 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
          <div className="flex flex-col">
            <h1 id="lead-h" className="text-2xl font-semibold tracking-tight">Security overview</h1>
            <p className="mt-3 max-w-prose text-base text-muted">
              {m.volume === 0 ? <>No alerts have arrived yet. {can(s, "admin") && <Link href="/settings#keys" className="text-link underline">Connect your first tool</Link>}</> : <>
                <span className="font-semibold text-ink">{m.alerts.toLocaleString()}</span> alerts became <span className="font-semibold text-ink">{m.volume.toLocaleString()}</span> incidents, and {m.closed.toLocaleString()} are closed.
                {" "}{m.pending_approvals === 0 ? "Nothing is waiting for a decision." : <span className="font-semibold text-warn">{m.pending_approvals === 1 ? "1 action waits" : `${m.pending_approvals} actions wait`} for a decision.</span>}</>}
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link href={decide ? "/approvals" : "/incidents"} className="inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand px-4 font-medium text-white transition-colors hover:bg-brand-hover">
                {decide ? "Review approvals" : "Open the queue"} {ARROW}
              </Link>
              <LiveTag at={at} />
            </div>
          </div>
          <Trend data={d.daily} height={170} />
        </div>
        <div className="mt-7"><Pipeline s={m.stages} /></div>
      </section>

      <Stats label="Key metrics" items={[
        { label: "Open incidents", value: m.open.toLocaleString(), hint: `${m.open_critical} critical`, tone: m.open_critical ? "danger" : undefined },
        { label: "Awaiting approval", value: String(m.pending_approvals), hint: "a person decides", tone: m.pending_approvals ? "warn" : undefined },
        { label: "Average time to close", value: duration(m.mttr_seconds), hint: `${m.closed} closed` },
        { label: "Closed as noise", value: `${m.noise_removed_pct}%`, hint: "false positives" },
        { label: "Response actions", value: String(m.actions_auto + m.actions_approved), hint: `${m.actions_auto} automatic, ${m.actions_approved} approved` },
        { label: "AI cost", value: `$${m.llm_cost_usd.toFixed(2)}`, hint: "all time" },
      ]} />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card title="Needs attention" id="att-h" className="lg:col-span-2" action={<Link href="/incidents" className="inline-flex items-center gap-1 text-link hover:underline">All incidents {ARROW}</Link>}>
          {open.length === 0 ? <Empty title="All clear" hint={m.volume ? "No open incidents." : "Incidents appear here once a connected tool sends an alert."} /> : (
            <ul className="-my-2 divide-y divide-hairline">
              {open.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-3">
                  <span className="w-20"><SevBadge sev={c.severity} /></span>
                  <Link href={`/incidents/${c.id}`} className="min-w-0 basis-full break-words font-medium hover:text-link hover:underline sm:flex-1 sm:basis-0">{c.title}</Link>
                  <span className="font-mono text-xs text-muted">{c.host}</span>
                  <StatusPill status={c.status} />
                  <span className="w-16 text-right text-xs text-faint">{ago(c.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Live activity" id="feed-h"><ActivityFeed items={feed} /></Card>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Card title="Incidents by severity" id="sev-h">{m.volume ? <SeverityBar by={m.by_severity} /> : <Empty title="No incidents" hint="Nothing has been scored yet." />}</Card>
        <Card title="Approval queue" id="aq-h" className="lg:col-span-2" action={reviews && <Link href="/approvals" className="inline-flex items-center gap-1 text-link hover:underline">Open inbox {ARROW}</Link>}>
          {!reviews ? <p className="text-muted">Your role does not review approvals.</p> : appr.length === 0 ? <Empty title="Nothing waiting" hint="Actions that need a person appear here." /> : (
            <ul className="-my-2 divide-y divide-hairline">
              {appr.slice(0, 5).map((a) => (
                <li key={a.id} className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 py-3">
                  <p className="font-medium first-letter:uppercase">{human(a.type)} <span className="font-normal text-muted">on</span> <span className="font-mono">{a.target}</span></p>
                  <p className="text-xs text-muted">{a.decision.reasons.map(human).join(", ")}</p>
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
