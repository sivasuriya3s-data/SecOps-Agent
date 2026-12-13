"use client";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import gsap from "gsap";
import { api } from "@/lib/api";
import { Badge, Empty, ErrorBox, Shell } from "@/components/Shell";

type Case = { id: string; title: string; severity: number; status: string; confidence: string; host: string | null; sla_due: string };
type Metrics = { volume: number; mttr_seconds: number; noise_removed_pct: number; actions_auto: number; actions_approved: number; llm_cost_usd: number; by_status: Record<string, number> };
const SEV = ["", "Low", "Medium", "High", "Critical"];

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="stat rounded-lg border border-hairline bg-surface p-4">
      <p className="text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold">{value}</p>
    </div>
  );
}

function Queue() {
  const [cases, setCases] = useState<Case[] | null>(null);
  const [m, setM] = useState<Metrics | null>(null);
  const [err, setErr] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    Promise.all([api<Case[]>("/api/v1/cases"), api<Metrics>("/api/v1/metrics")])
      .then(([c, mm]) => { setCases(c); setM(mm); })
      .catch((e) => setErr(e.message));
  }, []);
  useEffect(() => {
    if (!m || !ref.current) return;
    const mm = gsap.matchMedia();
    mm.add("(prefers-reduced-motion: no-preference)", () => {
      gsap.from(ref.current!.querySelectorAll(".stat"), { opacity: 0, y: 8, stagger: 0.05, duration: 0.3 });
    });
    return () => mm.revert();
  }, [m]);
  if (err) return <ErrorBox msg={err} />;
  if (!cases || !m) return <p role="status" className="text-muted">Loading incidents…</p>;
  const chart = Object.entries(m.by_status).map(([status, n]) => ({ status, n }));
  return (
    <div ref={ref}>
      <h1 className="text-2xl font-semibold">Incidents</h1>
      <section aria-label="Live metrics" className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Volume" value={String(m.volume)} />
        <Stat label="MTTR" value={`${m.mttr_seconds.toFixed(1)} s`} />
        <Stat label="Noise removed" value={`${m.noise_removed_pct}%`} />
        <Stat label="Auto / approved actions" value={`${m.actions_auto} / ${m.actions_approved}`} />
        <Stat label="LLM cost" value={`$${m.llm_cost_usd.toFixed(3)}`} />
      </section>
      <section aria-label="Incidents by status" className="mt-6 h-40 rounded-lg border border-hairline bg-surface p-3">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chart}>
            <XAxis dataKey="status" stroke="#a7adb8" /><YAxis allowDecimals={false} stroke="#a7adb8" />
            <Tooltip contentStyle={{ background: "#1a1d21", border: "1px solid #2a2e35" }} />
            <Bar dataKey="n" fill="#7480ea" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </section>
      <div className="mt-6 overflow-x-auto">
        {cases.length === 0 ? (
          <Empty title="No incidents yet" hint="When an alert is scored, it appears here." />
        ) : (
          <table className="w-full text-left">
            <caption className="sr-only">Incident queue, highest severity first</caption>
            <thead className="text-muted"><tr>
              <th scope="col" className="p-2">Severity</th><th scope="col" className="p-2">Incident</th>
              <th scope="col" className="p-2">Status</th><th scope="col" className="p-2">Confidence</th>
              <th scope="col" className="p-2">Host</th><th scope="col" className="p-2">SLA due</th>
            </tr></thead>
            <tbody>
              {cases.map((c) => (
                <tr key={c.id} className="border-t border-hairline">
                  <td className="p-2"><Badge tone={c.severity >= 4 ? "danger" : c.severity === 3 ? "warn" : "muted"}>{SEV[c.severity]}</Badge></td>
                  <td className="p-2"><Link className="text-link underline" href={`/incidents/${c.id}`}>{c.title}</Link></td>
                  <td className="p-2">{c.status.replace("_", " ")}</td>
                  <td className="p-2">{c.confidence}</td>
                  <td className="p-2 font-mono">{c.host}</td>
                  <td className="p-2">{new Date(c.sla_due).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

export default function Home() {
  return <Shell>{() => <Queue />}</Shell>;
}
