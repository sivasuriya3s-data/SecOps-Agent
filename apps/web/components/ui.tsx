"use client";
import { useEffect, useRef, useState } from "react";

export const SEV = ["", "Low", "Medium", "High", "Critical"];
const SEV_TONE = ["", "text-info", "text-warn", "text-danger", "text-crit"];
const SEV_DOT = ["", "bg-info", "bg-warn", "bg-danger", "bg-crit"];

type Tone = "danger" | "warn" | "ok" | "info" | "muted" | "crit";
const TONE: Record<Tone, string> = {
  danger: "text-danger border-danger/40 bg-danger/10",
  crit: "text-crit border-crit/40 bg-crit/10",
  warn: "text-warn border-warn/40 bg-warn/10",
  ok: "text-ok border-ok/40 bg-ok/10",
  info: "text-info border-info/40 bg-info/10",
  muted: "text-muted border-hairline bg-surface-2",
};

export const human = (s: string) => s.replace(/_/g, " ");

const STATUS_TONE: Record<string, Tone> = {
  new: "info", triaged: "info", investigating: "warn", containing: "warn", contained: "ok",
  awaiting_approval: "warn", closed: "ok", false_positive: "muted",
  executed: "ok", pending_approval: "warn", denied: "danger", rejected: "danger",
  rolled_back: "muted", failed: "danger", proposed: "info",
  true_positive: "danger", suspicious: "warn",
};

export function Badge({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium ${TONE[tone]}`}>
      {children}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  return <Badge tone={STATUS_TONE[status] ?? "muted"}>{human(status)}</Badge>;
}

export function SevBadge({ sev }: { sev: number }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold ${SEV_TONE[sev] ?? "text-muted"}`}>
      <span aria-hidden="true" className={`h-2 w-2 rounded-full ${SEV_DOT[sev] ?? "bg-muted"}`} />
      {SEV[sev] ?? "Unknown"}
    </span>
  );
}

export function Card({ title, action, children, className = "", id }: {
  title?: React.ReactNode; action?: React.ReactNode; children: React.ReactNode; className?: string; id?: string;
}) {
  return (
    <section aria-labelledby={title && id ? id : undefined} className={`rounded-xl border border-hairline bg-surface shadow-panel ${className}`}>
      {title && (
        <header className="flex items-center justify-between gap-3 border-b border-hairline px-4 py-3">
          <h2 id={id} className="text-sm font-semibold">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

type Item = { label: string; value: string; hint?: string; tone?: "danger" | "warn"; hintTone?: "ok" | "danger" };

/** One strip of figures, divided by hairlines. Colour appears only when a number needs action. */
export function Stats({ label, items }: { label: string; items: Item[] }) {
  return (
    <section aria-label={label} className="overflow-hidden rounded-xl border border-hairline bg-hairline shadow-panel">
      <dl className="grid grid-cols-2 gap-px sm:grid-cols-3 xl:grid-flow-col xl:auto-cols-fr xl:grid-cols-none">
        {items.map((x) => (
          <div key={x.label} className="bg-surface px-4 py-3.5">
            <dt className="text-muted">{x.label}</dt>
            <dd className={`mt-1 text-2xl font-semibold tracking-tight ${x.tone === "danger" ? "text-danger" : x.tone === "warn" ? "text-warn" : ""}`}>{x.value}</dd>
            {x.hint && <dd className={`mt-0.5 text-xs ${x.hintTone === "ok" ? "text-ok" : x.hintTone === "danger" ? "text-danger" : "text-faint"}`}>{x.hint}</dd>}
          </div>
        ))}
        {items.length % 2 === 1 && <div aria-hidden="true" className="bg-surface sm:hidden" />}
        {items.length % 3 > 0 && <div aria-hidden="true" className={`hidden bg-surface sm:block xl:hidden ${items.length % 3 === 1 ? "col-span-2" : ""}`} />}
      </dl>
    </section>
  );
}

export function Segmented<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: readonly (readonly [T, string])[] }) {
  return (
    <div role="group" aria-label={label} className="inline-flex rounded-lg border border-hairline bg-surface p-0.5">
      {options.map(([k, l]) => (
        <button key={k} aria-pressed={value === k} onClick={() => onChange(k)}
          className={`min-h-8 rounded-md px-3 font-medium transition-colors ${value === k ? "bg-surface-3 text-ink" : "text-muted hover:text-ink"}`}>{l}</button>
      ))}
    </div>
  );
}

export function duration(s: number): string {
  if (!s) return "—";
  return s < 60 ? `${s.toFixed(s < 10 ? 1 : 0)} s` : s < 3600 ? `${(s / 60).toFixed(1)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`;
}

export function PageHeader({ title, desc, actions }: { title: string; desc?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {desc && <p className="mt-1 text-muted">{desc}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const BTN = {
  primary: "bg-brand text-white hover:bg-brand-hover border-transparent",
  secondary: "bg-surface-2 text-ink hover:bg-surface-3 border-hairline",
  danger: "bg-transparent text-danger hover:bg-danger/10 border-danger/50",
};

export function Button({ variant = "secondary", className = "", ...p }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof BTN }) {
  return (
    <button {...p}
      className={`inline-flex min-h-9 items-center justify-center gap-2 rounded-lg border px-3 py-1.5 text-sm font-medium transition-colors duration-150 disabled:opacity-50 ${BTN[variant]} ${className}`} />
  );
}

/** Horizontally scrollable table container that keyboard users can focus and scroll. */
export function TableWrap({ label, children, className = "rounded-xl border border-hairline bg-surface" }: { label: string; children: React.ReactNode; className?: string }) {
  return <div role="region" aria-label={label} tabIndex={0} className={`relative overflow-x-auto ${className}`}>{children}</div>;
}

export const FIELD = "h-9 rounded-lg border border-hairline bg-canvas px-3 text-sm text-ink placeholder:text-faint";

export function Empty({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="rounded-xl border border-dashed border-hairline p-8 text-center">
      <p className="font-medium">{title}</p>
      <p className="mt-1 text-muted">{hint}</p>
    </div>
  );
}

export function ErrorBox({ msg }: { msg: string }) {
  return <p role="alert" className="rounded-lg border border-danger/50 bg-danger/10 p-3 text-danger">{msg}</p>;
}

export function Loading({ what }: { what: string }) {
  return (
    <div role="status" className="space-y-3">
      <span className="sr-only">Loading {what}…</span>
      {[0, 1, 2].map((i) => <div key={i} aria-hidden="true" className="h-16 animate-pulse rounded-xl bg-surface" />)}
    </div>
  );
}

export function ago(iso: string): string {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function until(iso: string): { text: string; overdue: boolean } {
  const s = (new Date(iso).getTime() - Date.now()) / 1000;
  const a = Math.abs(s);
  const t = a < 3600 ? `${Math.round(a / 60)}m` : a < 86400 ? `${Math.round(a / 3600)}h` : `${Math.round(a / 86400)}d`;
  return { text: s < 0 ? `${t} overdue` : `in ${t}`, overdue: s < 0 };
}

/** Load now, then every `ms` while the tab is visible. Returns the time of the last successful load. */
export function usePoll(load: () => Promise<unknown>, ms = 15000): Date | null {
  const [at, setAt] = useState<Date | null>(null);
  const ref = useRef(load);
  ref.current = load;
  useEffect(() => {
    let live = true;
    const tick = () => { if (!document.hidden) ref.current().then(() => live && setAt(new Date())).catch(() => undefined); };
    tick();
    const t = setInterval(tick, ms);
    return () => { live = false; clearInterval(t); };
  }, [ms]);
  return at;
}

export function LiveTag({ at }: { at: Date | null }) {
  return (
    <span className="inline-flex items-center gap-2 rounded-full border border-hairline bg-surface px-3 py-1 text-xs text-muted">
      <span aria-hidden="true" className="live-dot h-2 w-2 rounded-full bg-ok" />
      Live{at ? ` · updated ${at.toLocaleTimeString()}` : ""}
    </span>
  );
}
