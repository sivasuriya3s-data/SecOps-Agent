"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { can, getSession, logout, type Session } from "@/lib/api";

const NAV = [
  { href: "/", label: "Incidents", roles: ["admin", "analyst", "approver", "auditor", "read-only"] },
  { href: "/approvals", label: "Approvals", roles: ["admin", "analyst", "approver"] },
  { href: "/query", label: "Query builder", roles: ["admin", "analyst"] },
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

export function Shell({ children }: { children: (s: Session) => React.ReactNode }) {
  const s = useSession();
  const path = usePathname();
  const router = useRouter();
  if (!s) return <p role="status" className="p-8 text-muted">Loading…</p>;
  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <a href="#main" className="skip">Skip to content</a>
      <nav aria-label="Main" className="w-full shrink-0 border-b border-hairline bg-surface p-4 md:w-56 md:border-b-0 md:border-r">
        <p className="mb-6 text-base font-semibold">SecOps Workbench</p>
        <ul className="space-y-1">
          {NAV.filter((n) => can(s, ...n.roles)).map((n) => (
            <li key={n.href}>
              <Link href={n.href} aria-current={path === n.href ? "page" : undefined}
                className={`block rounded-md px-3 py-2 ${path === n.href ? "bg-surface-2 text-ink" : "text-muted hover:text-ink"}`}>
                {n.label}
              </Link>
            </li>
          ))}
        </ul>
        <div className="mt-8 border-t border-hairline pt-4 text-muted">
          <p>{s.user}</p>
          <p className="text-xs">{s.roles.join(", ")}</p>
          <button className="mt-2 underline" onClick={() => { logout(); router.replace("/login"); }}>Sign out</button>
        </div>
      </nav>
      <main id="main" className="min-w-0 flex-1 p-4 md:p-8">{children(s)}</main>
    </div>
  );
}

export function Badge({ tone, children }: { tone: "danger" | "warn" | "ok" | "muted"; children: React.ReactNode }) {
  const c = { danger: "text-danger", warn: "text-warn", ok: "text-ok", muted: "text-muted" }[tone];
  return <span className={`rounded border border-hairline px-2 py-0.5 text-xs ${c}`}>{children}</span>;
}

export function Empty({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="rounded-lg border border-dashed border-hairline p-10 text-center">
      <p className="font-medium">{title}</p>
      <p className="mt-1 text-muted">{hint}</p>
    </div>
  );
}

export function ErrorBox({ msg }: { msg: string }) {
  return <p role="alert" className="rounded-md border border-danger/50 bg-surface p-3 text-danger">{msg}</p>;
}
