"use client";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { api, can, type Session } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { actorName, isHuman } from "@/components/Activity";
import { CaseActions, Comments } from "@/components/CaseWork";
import { Badge, Button, Card, Empty, ErrorBox, Loading, SevBadge, StatusPill, TableWrap, human, until } from "@/components/ui";

type Action = { id: string; type: string; target: string; status: string; requester: string; requested_by: string | null; error: string | null; decision: { result?: string; reasons?: string[] } | null };
type Detail = {
  case: { id: string; title: string; severity: number; status: string; confidence: string; score: number; host: string | null; verdict: { verdict: string; confidence: number; reasons: string[]; evidence: string[]; stage: string; backend?: string } | null; sla_due: string; llm_cost_usd: number; assignee: string | null; alert_count: number };
  timeline: { at: string; actor: string; kind: string; detail: Record<string, unknown> }[];
  actions: Action[];
  evidence: { item_key: string; sha256: string; event: string; actor: string; at: string }[];
};
type Graph = { nodes: { id: string; tier: number | null; root: boolean }[]; edges: { from: string; to: string }[]; tier0_reachable: boolean };
type Story = { headline: string; summary: string; impact: string; actions_taken: string[]; next_steps: string[]; source: string };

const NODE = { background: "var(--color-surface-2)", color: "var(--color-ink)", border: "1px solid var(--color-hairline)", borderRadius: 8, fontSize: 12, padding: 8 };

const STAGES = [
  { k: "guard", label: "Injection guard", sub: "scans every attacker-controlled field" },
  { k: "rules", label: "Detection rules", sub: "deterministic, zero cost" },
  { k: "small", label: "Small model", sub: "fast first opinion" },
  { k: "large", label: "Large model", sub: "confirms; cannot close alone" },
];

/** Tiered triage: which stages ran for this alert and where the verdict was decided. */
function Reasoning({ stage, model }: { stage: string; model: boolean }) {
  const at = STAGES.findIndex((x) => x.k === stage);
  return (
    <>
    <ol aria-label="Triage stages" className="grid grid-cols-1 gap-2 sm:grid-cols-4">
      {STAGES.map((x, i) => {
        const state = i === at ? "decided" : i < at ? "ran" : "skipped";
        const style = { decided: "border-info bg-info/10", ran: "border-hairline bg-surface-2", skipped: "border-dashed border-hairline opacity-60" }[state];
        return (
          <li key={x.k} className={`rounded-lg border p-3 ${style}`}>
            <p className="flex items-center justify-between text-xs font-semibold"><span>{i + 1}. {x.label}</span></p>
            <p className="mt-1 text-xs text-muted">{x.sub}</p>
            <p className={`mt-2 text-xs font-medium ${state === "decided" ? "text-info" : state === "ran" ? "text-ok" : "text-faint"}`}>
              {state === "decided" ? "Verdict decided here" : state === "ran" ? "Ran, escalated" : "Not needed"}
            </p>
          </li>
        );
      })}
    </ol>
    {!model && <p className="mt-2 text-xs text-warn">No language model is connected, so stages 3 and 4 used detection rules.</p>}
    </>
  );
}

function Trace({ d }: { d: Detail }) {
  const nodes: Node[] = d.timeline.map((t, i) => ({
    id: String(i), position: { x: (i % 4) * 200, y: Math.floor(i / 4) * 90 },
    data: { label: `${actorName(t.actor, t.detail.by)} · ${human(t.kind)}` },
    style: { ...NODE, width: 176, borderColor: (!!t.detail.by || isHuman(t.actor)) ? "var(--color-warn)" : "var(--color-info)" },
  }));
  const edges: Edge[] = nodes.slice(1).map((n, i) => ({ id: `e${i}`, source: String(i), target: n.id, markerEnd: { type: MarkerType.ArrowClosed } }));
  return (
    <div>
      <div role="group" aria-label="Agent trace: the sequence of agent and human steps on this incident" className="h-72 rounded-lg border border-hairline bg-canvas">
        <ReactFlow id="trace-flow" nodes={nodes} edges={edges} fitView nodesDraggable={false} proOptions={{ hideAttribution: true }}>
          <Background color="var(--color-hairline)" /><Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <p className="mt-2 flex gap-4 text-xs text-muted">
        <span className="inline-flex items-center gap-1.5"><span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm border-2 border-info" /> agent or policy step</span>
        <span className="inline-flex items-center gap-1.5"><span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm border-2 border-warn" /> human step</span>
      </p>
    </div>
  );
}

function AttackGraph({ g }: { g: Graph }) {
  const root = g.nodes.find((n) => n.root)?.id;
  const depth: Record<string, number> = root ? { [root]: 0 } : {};
  for (let changed = true; changed;) {
    changed = false;
    for (const e of g.edges) if (depth[e.from] !== undefined && depth[e.to] === undefined) { depth[e.to] = depth[e.from] + 1; changed = true; }
  }
  const lane: Record<number, number> = {};
  const nodes: Node[] = g.nodes.map((n) => {
    const dx = depth[n.id] ?? 1;
    const y = (lane[dx] = (lane[dx] ?? -1) + 1);
    const t0 = n.tier === 0;
    return {
      id: n.id, position: { x: dx * 240, y: y * 80 }, sourcePosition: Position.Right, targetPosition: Position.Left,
      data: { label: `${n.id} · tier ${n.tier ?? "?"}${t0 ? " · crown jewel" : ""}` },
      style: { ...NODE, width: 180, background: t0 ? "var(--color-tier0)" : NODE.background, borderColor: n.root ? "var(--color-info)" : t0 ? "var(--color-crit)" : "var(--color-hairline)", fontWeight: n.root ? 600 : 400 },
    };
  });
  const edges: Edge[] = g.edges.map((e, i) => ({ id: `g${i}`, source: e.from, target: e.to, markerEnd: { type: MarkerType.ArrowClosed } }));
  return (
    <div>
      <div role="group" aria-label={`Blast radius graph: ${g.nodes.length - 1} assets reachable${g.tier0_reachable ? ", including a Tier 0 asset" : ""}`} className="h-64 rounded-lg border border-hairline bg-canvas">
        <ReactFlow id="attack-flow" nodes={nodes} edges={edges} fitView nodesDraggable={false} proOptions={{ hideAttribution: true }}>
          <Background color="var(--color-hairline)" /><Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <p className="mt-2 text-xs text-muted">
        {g.nodes.length - 1} downstream assets reachable from <span className="font-mono">{root}</span>.
        {g.tier0_reachable && <span className="text-crit"> A Tier-0 asset is reachable, so broad automatic actions are blocked.</span>}
      </p>
    </div>
  );
}

function Incident({ s }: { s: Session }) {
  const { id } = useParams<{ id: string }>();
  const [d, setD] = useState<Detail | null>(null);
  const [g, setG] = useState<Graph | null>(null);
  const [story, setStory] = useState<Story | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  const done = (m: string) => { setErr(""); setMsg(m); load(); };
  const load = useCallback(() => api<Detail>(`/api/v1/cases/${id}`).then(setD).catch((e) => setErr(e.message)), [id]);
  useEffect(() => {
    load();
    api<Graph>(`/api/v1/cases/${id}/graph`).then(setG).catch(() => undefined);
    api<Story>(`/api/v1/cases/${id}/narrative`).then(setStory).catch(() => undefined);
  }, [id, load]);

  async function act(label: string, path: string, done: (r: Record<string, string>) => string) {
    setBusy(label); setErr("");
    try { setMsg(done(await api<Record<string, string>>(path, { method: "POST" }))); await load(); }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(""); }
  }

  if (err && !d) return <ErrorBox msg={err} />;
  if (!d) return <Loading what="incident" />;
  const v = d.case.verdict;
  const collected = d.evidence.filter((e) => e.event === "collected");
  const verified = d.evidence.some((e) => e.event === "verified");
  const approver = can(s, "admin", "approver");
  const canApprove = can(s, "approver");
  const sla = until(d.case.sla_due);

  return (
    <div>
      <Link href="/incidents" className="mb-3 inline-flex items-center gap-1.5 text-sm text-muted hover:text-ink"><Icon name="back" className="h-3.5 w-3.5" /> Incidents</Link>
      <header className="mb-6 flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0">
          <div className="mb-2 flex flex-wrap items-center gap-2"><SevBadge sev={d.case.severity} /><StatusPill status={d.case.status} />
            <span className="font-mono text-xs text-faint">{d.case.id}</span></div>
          <h1 className="text-xl font-semibold tracking-tight">{d.case.title}</h1>
        </div>
        {can(s, "admin", "analyst") && d.case.status !== "closed" && (
          <CaseActions id={id} host={d.case.host} busy={!!busy} onDone={done}
            take={d.case.assignee === (s.name || s.user) ? undefined : () => act("take", `/api/v1/cases/${id}/assign`, (r) => `Assigned to ${r.assignee}.`)}
            ticket={() => act("ticket", `/api/v1/cases/${id}/ticket`, (r) => `Created ${r.id}`)} />
        )}
      </header>
      <p role="status" aria-live="polite" className={msg ? "mb-4 rounded-lg border border-ok/40 bg-ok/10 p-3 text-ok" : "sr-only"}>{msg}</p>
      {err && <div className="mb-4"><ErrorBox msg={err} /></div>}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="min-w-0 space-y-4 xl:col-span-2">
          <Card title="Verdict" id="verdict">
            {v ? (
              <div>
                <div className="flex flex-wrap items-center gap-3">
                  <StatusPill status={v.verdict} />
                  <span className="text-lg font-semibold">{human(v.verdict)}</span>
                  <span className="text-muted">{Math.round(v.confidence * 100)}% confidence · {v.stage === "rules" || v.backend !== "LiteLLMBackend" ? "decided by detection rules" : `decided by the ${v.stage} model`}</span>
                </div>
                <ul className="mt-3 list-disc space-y-1 pl-5 text-muted">{v.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
                <p className="mt-3 text-xs text-faint">Linked evidence: <span className="font-mono">{v.evidence.join(", ") || "none"}</span></p>
                <h3 className="mb-2 mt-5 font-medium">Agent reasoning path</h3>
                <Reasoning stage={v.stage} model={v.backend === "LiteLLMBackend"} />
              </div>
            ) : <Empty title="No verdict yet" hint="Triage has not finished." />}
          </Card>

          {story && (
            <Card title="Executive summary" id="story" action={<Badge tone="muted">from case facts</Badge>}>
              <p className="font-medium">{story.headline}</p>
              <p className="mt-2 text-muted">{story.summary}</p>
              <p className="mt-2 text-muted"><span className="text-ink">Impact:</span> {story.impact}</p>
              {story.next_steps.length > 0 && <ul className="mt-2 list-disc pl-5 text-muted">{story.next_steps.map((x) => <li key={x}>{x}</li>)}</ul>}
            </Card>
          )}

          <Card title="Response actions" id="actions">
            {d.actions.length === 0 ? <Empty title="No actions" hint="Nothing was proposed for this incident." /> : (
              <TableWrap label="Response actions table" className="-m-4">
                <table className="data">
                  <caption className="sr-only">Proposed and executed actions</caption>
                  <thead><tr><th scope="col">Action</th><th scope="col">Target</th><th scope="col">Status</th><th scope="col">Policy</th><th scope="col">Proposed by</th><th scope="col"><span className="sr-only">Decide</span></th></tr></thead>
                  <tbody>{d.actions.map((a) => (
                    <tr key={a.id}>
                      <td className="font-medium">{a.type}</td>
                      <td className="font-mono">{a.target}</td>
                      <td><StatusPill status={a.status} />{a.error && <p className="mt-1 max-w-48 text-xs text-danger">{a.error}</p>}</td>
                      <td className="text-xs text-muted">{(a.decision?.reasons ?? []).map(human).join(", ") || a.decision?.result || "—"}</td>
                      <td className="text-muted">{actorName(a.requester, a.requested_by)}</td>
                      <td className="whitespace-nowrap text-right">
                        {approver && a.status === "pending_approval" && (
                          <span className="inline-flex gap-2">
                            {canApprove && <Button variant="primary" disabled={!!busy} onClick={() => act(a.id, `/api/v1/approvals/${a.id}/approve`, (r) => r.status === "executed" ? `Approved and executed ${a.type}.` : `Not approved: ${r.reasons ?? r.status}`)}>Approve</Button>}
                            <Button variant="danger" disabled={!!busy} onClick={() => act(a.id, `/api/v1/approvals/${a.id}/reject`, () => `Rejected ${a.type}.`)}>Reject</Button>
                          </span>
                        )}
                        {approver && a.status === "executed" && (
                          <Button disabled={!!busy} onClick={() => act(a.id, `/api/v1/approvals/${a.id}/rollback`, () => `Rolled back ${a.type}.`)}><Icon name="undo" /> Roll back</Button>
                        )}
                      </td>
                    </tr>
                  ))}</tbody>
                </table>
              </TableWrap>
            )}
          </Card>

          <Card title="Attack graph" id="graph">{g ? <AttackGraph g={g} /> : <Empty title="No graph" hint="No asset data for this host." />}</Card>
          <Card title="Agent trace" id="trace"><Trace d={d} /></Card>
        </div>

        <div className="min-w-0 space-y-4">
          <Card title="Details" id="details">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2.5 text-sm">
              <dt className="text-muted">Owner</dt><dd>{d.case.assignee ?? "Unassigned"}</dd>
              <dt className="text-muted">Host</dt><dd className="font-mono">{d.case.host ?? "none"}</dd>
              <dt className="text-muted">Alerts</dt><dd className="tabular">{d.case.alert_count}</dd>
              <dt className="text-muted">Confidence</dt><dd className="capitalize">{d.case.confidence}</dd>
              <dt className="text-muted">Risk score</dt><dd className="tabular">{Number(d.case.score).toFixed(2)}</dd>
              <dt className="text-muted">SLA</dt><dd className={sla.overdue && !["closed", "false_positive"].includes(d.case.status) ? "text-danger" : ""}>{new Date(d.case.sla_due).toLocaleString()}</dd>
              <dt className="text-muted">AI cost</dt><dd className="tabular">${d.case.llm_cost_usd.toFixed(4)}</dd>
            </dl>
          </Card>

          <Card title={<span className="inline-flex items-center gap-2">Evidence {verified && <Badge tone="ok">hashes verified</Badge>}</span>} id="evidence">
            {collected.length === 0 ? <Empty title="No evidence" hint="Nothing has been collected." /> : (
              <ul className="space-y-2">
                {collected.map((e) => (
                  <li key={e.item_key} className="rounded-lg border border-hairline bg-surface-2 p-2.5">
                    <p className="font-mono text-xs">{e.item_key.split("/").slice(-2).join("/")}</p>
                    <p className="mt-1 break-all font-mono text-[11px] text-faint" title="SHA-256">{e.sha256}</p>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {can(s, "admin", "analyst") && <Comments id={id} onDone={done} />}

          <Card title="Timeline" id="timeline">
            <ol className="relative space-y-3 border-l border-hairline pl-4">
              {d.timeline.map((t, i) => (
                <li key={i} className="relative">
                  <span aria-hidden="true" className={`absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-surface ${(!!t.detail.by || isHuman(t.actor)) ? "bg-warn" : "bg-info"}`} />
                  <p className="text-sm">{human(t.kind)}{typeof t.detail.target === "string" && <span className="text-muted"> · {human(String(t.detail.type))} on <span className="font-mono">{t.detail.target}</span></span>}</p>
                  {typeof t.detail.text === "string" && <p className="my-1 whitespace-pre-wrap break-words rounded-lg bg-surface-2 p-2 text-sm">{t.detail.text}</p>}
                  {t.kind === "alert_merged" && <p className="text-sm text-muted">{String(t.detail.title)}</p>}
                  <p className="text-xs text-faint"><time dateTime={t.at}>{new Date(t.at).toLocaleTimeString()}</time> · {actorName(t.actor, t.detail.by)}</p>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      </div>
    </div>
  );
}

export default function Page() {
  return <Shell>{(s) => <Incident s={s} />}</Shell>;
}
