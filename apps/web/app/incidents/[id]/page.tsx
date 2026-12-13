"use client";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { api, can, type Session } from "@/lib/api";
import { Badge, Empty, ErrorBox, Shell } from "@/components/Shell";

type Detail = {
  case: { id: string; title: string; severity: number; status: string; confidence: string; score: number; host: string; verdict: { verdict: string; confidence: number; reasons: string[]; evidence: string[]; stage: string } | null; sla_due: string; llm_cost_usd: number };
  timeline: { at: string; actor: string; kind: string; detail: Record<string, unknown> }[];
  actions: { id: string; type: string; target: string; status: string; requester: string }[];
  evidence: { item_key: string; sha256: string; event: string; actor: string; at: string }[];
};
type Graph = { nodes: { id: string; tier: number | null; root: boolean }[]; edges: { from: string; to: string }[]; tier0_reachable: boolean };

function Trace({ d }: { d: Detail }) {
  const nodes: Node[] = d.timeline.map((t, i) => ({
    id: String(i), position: { x: i * 190, y: (i % 2) * 60 }, data: { label: `${t.actor}: ${t.kind}` },
    style: { background: "#1a1d21", color: "#f2f3f5", border: "1px solid #2a2e35", width: 170, fontSize: 12 },
  }));
  const edges: Edge[] = nodes.slice(1).map((n, i) => ({ id: `e${i}`, source: String(i), target: n.id }));
  return (
    <div role="group" aria-label="Agent trace: the sequence of agent and human steps on this incident" className="h-64 rounded-lg border border-hairline">
      <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false}><Background /><Controls showInteractive={false} /></ReactFlow>
    </div>
  );
}

function AttackGraph({ g }: { g: Graph }) {
  const nodes: Node[] = g.nodes.map((n, i) => ({
    id: n.id, position: { x: n.root ? 0 : 200, y: i * 70 }, data: { label: `${n.id} (tier ${n.tier ?? "?"})` },
    style: { background: n.tier === 0 ? "#3a1d1d" : "#1a1d21", color: "#f2f3f5", border: `1px solid ${n.root ? "#7480ea" : "#2a2e35"}`, width: 170 },
  }));
  const edges: Edge[] = g.edges.map((e, i) => ({ id: `g${i}`, source: e.from, target: e.to, animated: false }));
  return (
    <div role="group" aria-label={`Blast radius graph: ${g.nodes.length - 1} assets reachable${g.tier0_reachable ? ", including a Tier 0 asset" : ""}`} className="h-64 rounded-lg border border-hairline">
      <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false}><Background /><Controls showInteractive={false} /></ReactFlow>
    </div>
  );
}

function Incident({ s }: { s: Session }) {
  const { id } = useParams<{ id: string }>();
  const [d, setD] = useState<Detail | null>(null);
  const [g, setG] = useState<Graph | null>(null);
  const [err, setErr] = useState("");
  const [ticket, setTicket] = useState("");
  useEffect(() => {
    api<Detail>(`/api/v1/cases/${id}`).then(setD).catch((e) => setErr(e.message));
    api<Graph>(`/api/v1/cases/${id}/graph`).then(setG).catch(() => undefined);
  }, [id]);
  async function mk() {
    try { setTicket((await api<{ id: string }>(`/api/v1/cases/${id}/ticket`, { method: "POST" })).id); }
    catch (e) { setErr((e as Error).message); }
  }
  if (err) return <ErrorBox msg={err} />;
  if (!d) return <p role="status" className="text-muted">Loading incident…</p>;
  const v = d.case.verdict;
  const collected = d.evidence.filter((e) => e.event === "collected");
  const verified = d.evidence.some((e) => e.event === "verified");
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold">{d.case.title}</h1>
        <p className="mt-1 flex flex-wrap items-center gap-2 text-muted">
          <Badge tone="muted">{d.case.status.replace("_", " ")}</Badge> Confidence {d.case.confidence} · Host <span className="font-mono">{d.case.host}</span> · LLM cost ${d.case.llm_cost_usd.toFixed(4)}
        </p>
        {can(s, "admin", "analyst") && (
          <div className="mt-3 flex items-center gap-3">
            <button onClick={mk} className="rounded-md border border-hairline px-3 py-1.5 hover:bg-surface-2">Create ticket</button>
            {ticket && <span role="status" className="text-ok">Created {ticket}</span>}
          </div>
        )}
      </header>
      <section aria-labelledby="verdict"><h2 id="verdict" className="mb-2 text-lg font-medium">Verdict</h2>
        {v ? (<div className="rounded-lg border border-hairline bg-surface p-4">
          <p><strong>{v.verdict.replace("_", " ")}</strong> ({Math.round(v.confidence * 100)}% confidence, decided at the {v.stage} stage)</p>
          <ul className="mt-2 list-disc pl-5 text-muted">{v.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
          <p className="mt-2 text-muted">Evidence: <span className="font-mono">{v.evidence.join(", ")}</span></p></div>)
          : <Empty title="No verdict yet" hint="Triage has not finished." />}
      </section>
      <section aria-labelledby="graph"><h2 id="graph" className="mb-2 text-lg font-medium">Attack graph</h2>{g ? <AttackGraph g={g} /> : <Empty title="No graph" hint="No asset data for this host." />}</section>
      <section aria-labelledby="trace"><h2 id="trace" className="mb-2 text-lg font-medium">Agent trace</h2><Trace d={d} /></section>
      <section aria-labelledby="actions"><h2 id="actions" className="mb-2 text-lg font-medium">Actions</h2>
        {d.actions.length === 0 ? <Empty title="No actions" hint="Nothing was proposed for this incident." /> : (
          <table className="w-full text-left"><caption className="sr-only">Proposed and executed actions</caption>
            <thead className="text-muted"><tr><th scope="col" className="p-2">Action</th><th scope="col" className="p-2">Target</th><th scope="col" className="p-2">Status</th><th scope="col" className="p-2">Proposed by</th></tr></thead>
            <tbody>{d.actions.map((a) => <tr key={a.id} className="border-t border-hairline"><td className="p-2">{a.type}</td><td className="p-2 font-mono">{a.target}</td><td className="p-2">{a.status.replace("_", " ")}</td><td className="p-2">{a.requester}</td></tr>)}</tbody></table>)}
      </section>
      <section aria-labelledby="evidence"><h2 id="evidence" className="mb-2 text-lg font-medium">Evidence {verified && <Badge tone="ok">hashes verified</Badge>}</h2>
        {collected.length === 0 ? <Empty title="No evidence" hint="Nothing has been collected." /> : (
          <table className="w-full text-left"><caption className="sr-only">Collected evidence with SHA-256</caption>
            <thead className="text-muted"><tr><th scope="col" className="p-2">Item</th><th scope="col" className="p-2">SHA-256</th></tr></thead>
            <tbody>{collected.map((e) => <tr key={e.item_key} className="border-t border-hairline"><td className="p-2 font-mono">{e.item_key.split("/").slice(-2).join("/")}</td><td className="p-2 font-mono text-xs">{e.sha256}</td></tr>)}</tbody></table>)}
      </section>
      <section aria-labelledby="timeline"><h2 id="timeline" className="mb-2 text-lg font-medium">Timeline</h2>
        <ol className="space-y-1">{d.timeline.map((t, i) => <li key={i} className="text-muted"><time>{new Date(t.at).toLocaleTimeString()}</time> · {t.actor} · {t.kind}</li>)}</ol>
      </section>
    </div>
  );
}

export default function Page() {
  return <Shell>{(s) => <Incident s={s} />}</Shell>;
}
