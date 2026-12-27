"use client";
import { Icon, type IconName } from "./icons";

export type Stages = { ingested: number; triaged: number; investigated: number; policy_checked: number; contained: number; audited: number };

const STEPS: { k: keyof Stages; label: string; sub: string; icon: IconName }[] = [
  { k: "ingested", label: "Ingest", sub: "alerts normalised to OCSF", icon: "bolt" },
  { k: "triaged", label: "Triage", sub: "rules, then models", icon: "cpu" },
  { k: "investigated", label: "Investigate", sub: "graph + evidence", icon: "search" },
  { k: "policy_checked", label: "Policy gate", sub: "OPA decision", icon: "lock" },
  { k: "contained", label: "Contain", sub: "executed, reversible", icon: "shield" },
  { k: "audited", label: "Audit", sub: "hash-chained record", icon: "scroll" },
];

/** The governed pipeline with real counts at each stage. Flowing dots are decorative motion only. */
export function Pipeline({ s }: { s: Stages }) {
  return (
    <ol aria-label="Governed response pipeline" className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6 xl:gap-0">
      {STEPS.map((st, i) => (
        <li key={st.k} className="relative xl:px-2">
          <div className="group h-full rounded-xl border border-white/10 bg-canvas/60 p-3 backdrop-blur transition-colors duration-200 hover:border-info/50">
            <div className="flex items-center gap-2">
              <span aria-hidden="true" className="grid h-7 w-7 place-items-center rounded-lg bg-info/15 text-info"><Icon name={st.icon} className="h-3.5 w-3.5" /></span>
              <span className="text-xs font-semibold uppercase tracking-wide text-muted">{st.label}</span>
            </div>
            <p className="tabular mt-2 text-2xl font-semibold">{s[st.k]}</p>
            <p className="text-xs text-faint">{st.sub}</p>
          </div>
          {i < STEPS.length - 1 && (
            <span aria-hidden="true" className="flow absolute right-[-9px] top-1/2 z-10 hidden h-px w-[18px] -translate-y-1/2 overflow-visible bg-info/40 xl:block">
              <span className="flow-dot" />
            </span>
          )}
        </li>
      ))}
    </ol>
  );
}
