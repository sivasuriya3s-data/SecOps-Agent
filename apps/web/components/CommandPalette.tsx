"use client";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { Case } from "@/lib/types";
import { Icon, type IconName } from "./icons";
import { SevBadge } from "./ui";

type Entry = { label: string; hint: string; href: string; icon: IconName; sev?: number };

/** Ctrl/Cmd+K: jump to a page or an incident by typing. */
export function CommandPalette({ pages, open, setOpen }: { pages: Entry[]; open: boolean; setOpen: (v: boolean) => void }) {
  const router = useRouter();
  const [q, setQ] = useState("");
  const [cases, setCases] = useState<Case[]>([]);
  const [i, setI] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setOpen(true); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setOpen]);
  useEffect(() => {
    if (!open) return;
    setQ(""); setI(0);
    api<Case[]>("/api/v1/cases").then(setCases).catch(() => undefined);
    setTimeout(() => input.current?.focus(), 0);
  }, [open]);

  const results = useMemo(() => {
    const n = q.trim().toLowerCase();
    const all: Entry[] = [
      ...pages,
      ...cases.map((c) => ({ label: c.title, hint: `${c.host ?? ""} · ${c.status.replace(/_/g, " ")}`, href: `/incidents/${c.id}`, icon: "shield" as IconName, sev: c.severity })),
    ];
    return (n ? all.filter((e) => `${e.label} ${e.hint}`.toLowerCase().includes(n)) : all).slice(0, 9);
  }, [q, cases, pages]);

  if (!open) return null;
  const go = (e?: Entry) => { if (!e) return; setOpen(false); router.push(e.href); };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") setOpen(false);
    else if (e.key === "ArrowDown") { e.preventDefault(); setI((x) => Math.min(x + 1, results.length - 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setI((x) => Math.max(x - 1, 0)); }
    else if (e.key === "Enter") { e.preventDefault(); go(results[i]); }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center p-4 pt-[12vh]" role="dialog" aria-modal="true" aria-label="Jump to">
      <button aria-label="Close" tabIndex={-1} className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setOpen(false)} />
      <div className="relative w-full max-w-xl overflow-hidden rounded-2xl border border-hairline bg-surface shadow-2xl shadow-black/60" onKeyDown={onKey}>
        <div className="flex items-center gap-3 border-b border-hairline px-4">
          <span className="text-faint"><Icon name="search" /></span>
          <label htmlFor="cmdk" className="sr-only">Jump to a page or incident</label>
          <input id="cmdk" ref={input} value={q} onChange={(e) => { setQ(e.target.value); setI(0); }}
            role="combobox" aria-expanded="true" aria-controls="cmdk-list" aria-activedescendant={results[i] ? `cmdk-${i}` : undefined}
            placeholder="Jump to a page or incident…" className="h-14 flex-1 bg-transparent text-base outline-none placeholder:text-faint focus-visible:outline-none" />
          <kbd className="rounded border border-hairline px-1.5 py-0.5 text-[10px] text-faint">Esc</kbd>
        </div>
        <ul id="cmdk-list" role="listbox" aria-label="Results" className="max-h-96 overflow-y-auto p-2">
          {results.length === 0 && <li className="p-4 text-center text-muted">No matches</li>}
          {results.map((e, n) => (
            <li key={e.href} id={`cmdk-${n}`} role="option" aria-selected={n === i} onMouseEnter={() => setI(n)} onClick={() => go(e)}
              className={`flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 ${n === i ? "bg-surface-3" : ""}`}>
              <span className="text-muted"><Icon name={e.icon} /></span>
              <span className="min-w-0 flex-1"><span className="block truncate">{e.label}</span><span className="block truncate text-xs text-faint">{e.hint}</span></span>
              {e.sev ? <SevBadge sev={e.sev} /> : <Icon name="arrow" className="h-3.5 w-3.5 text-faint" />}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
