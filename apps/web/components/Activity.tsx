"use client";
import Link from "next/link";
import { ago, human } from "./ui";

export type Act = { at: string; actor: string; kind: string; case_id: string; title: string; severity: number };

// Agent and service actors the platform writes to the timeline; anyone else is a person.
export const isHuman = (actor: string) =>
  !/agent|policy|opa|system|orchestrator|triage|investigat|forensic|containment|executor|narrat|hunt|worker|seed/i.test(actor);
const who = (a: string) => (/policy|opa/i.test(a) ? "policy" : isHuman(a) ? "human" : "agent");
const TONE = { agent: "bg-info/15 text-info", policy: "bg-ok/15 text-ok", human: "bg-warn/15 text-warn" };

/** Newest-first feed of what agents, the policy engine and people did. */
export function ActivityFeed({ items }: { items: Act[] }) {
  if (!items.length) return <p className="text-muted">No activity yet.</p>;
  return (
    <ol aria-label="Recent agent and human activity" className="-my-1 max-h-[22rem] space-y-1 overflow-y-auto pr-1">
      {items.map((a, i) => {
        const w = who(a.actor);
        return (
          <li key={`${a.at}-${i}`} className="flex gap-3 rounded-lg px-2 py-2 transition-colors hover:bg-surface-2">
            <span className={`mt-0.5 h-fit shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${TONE[w]}`}>{w}</span>
            <div className="min-w-0 flex-1">
              <p className="text-sm"><span className="font-medium">{/^[0-9a-f-]{36}$/.test(a.actor) ? `user ${a.actor.slice(0, 8)}` : a.actor}</span> <span className="text-muted">{human(a.kind)}</span></p>
              <Link href={`/incidents/${a.case_id}`} className="block truncate text-xs text-link hover:underline">{a.title}</Link>
            </div>
            <time dateTime={a.at} className="shrink-0 text-xs text-faint">{ago(a.at)}</time>
          </li>
        );
      })}
    </ol>
  );
}
