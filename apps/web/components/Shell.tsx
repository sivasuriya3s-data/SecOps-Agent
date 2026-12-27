"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, can, getSession, logout, type Session } from "@/lib/api";
import { Icon, type IconName } from "./icons";
import { CommandPalette } from "./CommandPalette";

const ALL = ["admin", "analyst", "approver", "auditor", "read-only"];
type Item = { href: string; label: string; icon: IconName; roles: string[]; count?: "approvals" };
const NAV: { group: string; items: Item[] }[] = [
  { group: "Operate", items: [
    { href: "/", label: "Overview", icon: "grid", roles: ALL },
    { href: "/incidents", label: "Incidents", icon: "shield", roles: ALL },
    { href: "/approvals", label: "Approvals", icon: "check", roles: ["admin", "analyst", "approver"], count: "approvals" },
  ] },
  { group: "Investigate", items: [
    { href: "/query", label: "Query builder", icon: "search", roles: ["admin", "analyst"] },
  ] },
  { group: "Govern", items: [
    { href: "/audit", label: "Audit trail", icon: "scroll", roles: ["admin", "auditor"] },
    { href: "/integrations", label: "Integrations", icon: "plug", roles: ALL },
  ] },
];

export function useSession(): Session | null {
  const router = useRouter();
  const [s, setS] = useState<Session | null>(null);
  useEffect(() => {
    const cur = getSession();
    if (!cur) router.replace("/login");
    else setS(cur);
  }, [router]);
  return s;
}

function Nav({ s, path, pending, onNavigate }: { s: Session; path: string; pending: number; onNavigate?: () => void }) {
  return (
    <>
      {NAV.map((g) => {
        const items = g.items.filter((n) => can(s, ...n.roles));
        if (!items.length) return null;
        return (
          <div key={g.group} className="mb-5">
            <p className="mb-1 px-3 text-[11px] font-semibold uppercase tracking-wider text-faint">{g.group}</p>
            <ul className="space-y-0.5">
              {items.map((n) => {
                const active = n.href === "/" ? path === "/" : path.startsWith(n.href);
                return (
                  <li key={n.href}>
                    <Link href={n.href} onClick={onNavigate} aria-current={active ? "page" : undefined}
                      className={`flex min-h-9 items-center gap-3 rounded-lg px-3 py-2 transition-colors duration-150 ${active ? "bg-surface-3 text-ink" : "text-muted hover:bg-surface-2 hover:text-ink"}`}>
                      <Icon name={n.icon} />
                      <span className="flex-1">{n.label}</span>
                      {n.count && pending > 0 && (
                        <span className="tabular rounded-full bg-warn/15 px-2 text-xs font-semibold text-warn">
                          {pending}<span className="sr-only"> pending</span>
                        </span>
                      )}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </>
  );
}

function Brand() {
  return (
    <div className="flex items-center gap-2.5">
      <span aria-hidden="true" className="grid h-8 w-8 place-items-center rounded-lg bg-brand text-white"><Icon name="shield" /></span>
      <div className="leading-tight">
        <p className="font-semibold">SecOps Workbench</p>
        <p className="text-xs text-faint">Governed autonomous response</p>
      </div>
    </div>
  );
}

export function Shell({ children }: { children: (s: Session) => React.ReactNode }) {
  const s = useSession();
  const path = usePathname();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(0);
  const [q, setQ] = useState("");
  const [cmdk, setCmdk] = useState(false);
  useEffect(() => {
    if (s) api<{ pending_approvals: number }>("/api/v1/metrics").then((m) => setPending(m.pending_approvals)).catch(() => undefined);
  }, [s, path]);
  if (!s) return <p role="status" className="p-8 text-muted">Loading…</p>;
  const signOut = () => { logout(); router.replace("/login"); };
  const search = (e: React.FormEvent) => { e.preventDefault(); router.push(`/incidents?q=${encodeURIComponent(q)}`); };

  return (
    <div className="flex min-h-screen">
      <a href="#main" className="skip">Skip to content</a>
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-hairline bg-surface md:flex">
        <div className="border-b border-hairline px-4 py-4"><Brand /></div>
        <nav aria-label="Main" className="flex-1 overflow-y-auto px-3 py-4"><Nav s={s} path={path} pending={pending} /></nav>
        <div className="border-t border-hairline p-4">
          <p className="truncate font-medium">{s.user}</p>
          <p className="truncate text-xs text-faint">{s.roles.join(" · ")}</p>
          <button onClick={signOut} className="mt-3 inline-flex items-center gap-2 text-sm text-muted hover:text-ink">
            <Icon name="logout" /> Sign out
          </button>
        </div>
      </aside>

      {open && (
        <div className="fixed inset-0 z-40 md:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <button aria-label="Close navigation" className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <div className="absolute inset-y-0 left-0 flex w-72 flex-col border-r border-hairline bg-surface">
            <div className="flex items-center justify-between border-b border-hairline p-4">
              <Brand />
              <button aria-label="Close navigation" onClick={() => setOpen(false)} className="grid h-10 w-10 place-items-center rounded-lg hover:bg-surface-2"><Icon name="x" /></button>
            </div>
            <nav aria-label="Main" className="flex-1 overflow-y-auto px-3 py-4"><Nav s={s} path={path} pending={pending} onNavigate={() => setOpen(false)} /></nav>
            <div className="border-t border-hairline p-4">
              <p className="font-medium">{s.user}</p>
              <button onClick={signOut} className="mt-2 inline-flex items-center gap-2 text-muted hover:text-ink"><Icon name="logout" /> Sign out</button>
            </div>
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-hairline bg-canvas/90 px-4 backdrop-blur md:px-8">
          <button aria-label="Open navigation" onClick={() => setOpen(true)} className="grid h-10 w-10 place-items-center rounded-lg hover:bg-surface-2 md:hidden"><Icon name="menu" /></button>
          <form role="search" onSubmit={search} className="relative min-w-0 flex-1 md:max-w-md">
            <label htmlFor="global-search" className="sr-only">Search incidents</label>
            <span className="pointer-events-none absolute inset-y-0 left-3 flex items-center text-faint"><Icon name="search" /></span>
            <input id="global-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search incidents, hosts, users…"
              className="h-9 w-full rounded-lg border border-hairline bg-surface pl-9 pr-3 text-sm placeholder:text-faint" />
          </form>
          <button onClick={() => setCmdk(true)} className="hidden h-9 items-center gap-2 rounded-lg border border-hairline bg-surface px-3 text-sm text-muted hover:text-ink lg:inline-flex">
            Jump to… <kbd className="rounded border border-hairline px-1.5 text-[10px] text-faint">Ctrl K</kbd>
          </button>
          <div className="ml-auto hidden items-center gap-3 sm:flex">
            <span className="rounded-full border border-warn/40 bg-warn/10 px-2.5 py-0.5 text-xs font-medium text-warn">Demo tenant · synthetic data</span>
          </div>
        </header>
        <main id="main" className="min-w-0 flex-1 px-4 py-6 md:px-8">{children(s)}</main>
        <CommandPalette open={cmdk} setOpen={setCmdk}
          pages={NAV.flatMap((g) => g.items).filter((n) => can(s, ...n.roles)).map((n) => ({ label: n.label, hint: "Page", href: n.href, icon: n.icon }))} />
      </div>
    </div>
  );
}
