"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { api, can } from "@/lib/api";
import { Shell } from "@/components/Shell";
import { Icon } from "@/components/icons";
import { Badge, ErrorBox, Loading, PageHeader } from "@/components/ui";

type I = { name: string; vendor: string; mode: "real" | "mock" | "down" | "off" };
const MODE = {
  real: { tone: "ok" as const, label: "Connected", hint: "Live system" },
  mock: { tone: "warn" as const, label: "Stand-in", hint: "Synthetic data, not a live system" },
  down: { tone: "danger" as const, label: "Failing", hint: "The last connection test failed" },
  off: { tone: "muted" as const, label: "Not connected", hint: "Actions that need it are recorded as failed" },
};

function Integrations({ admin }: { admin: boolean }) {
  const [items, setItems] = useState<I[] | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api<I[]>("/api/v1/integrations").then(setItems).catch((e) => setErr(e.message)); }, []);
  if (err) return <ErrorBox msg={err} />;
  if (!items) return <Loading what="integrations" />;
  const real = items.filter((i) => i.mode === "real").length;
  return (
    <div>
      <PageHeader title="Integrations"
        desc={`What this deployment is connected to. ${real} of ${items.length} are live.`} />
      {admin && <p className="-mt-3 mb-5"><Link href="/settings#connectors" className="text-link underline">Manage connectors</Link></p>}
      <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {items.map((i) => {
          const m = MODE[i.mode];
          return (
            <li key={i.name} className="rounded-xl border border-hairline bg-surface p-4">
              <div className="flex items-start justify-between gap-2">
                <span aria-hidden="true" className="grid h-9 w-9 place-items-center rounded-lg bg-surface-3 text-info"><Icon name="plug" /></span>
                <Badge tone={m.tone}>{m.label}</Badge>
              </div>
              <h2 className="mt-3 font-semibold">{i.name}</h2>
              <p className="text-muted">{i.vendor}</p>
              <p className="mt-2 text-xs text-faint">{i.name === "Language model" && i.mode === "off" ? "Triage uses rules; anything unclear goes to a person" : m.hint}</p>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export default function Page() { return <Shell>{(s) => <Integrations admin={can(s, "admin")} />}</Shell>; }
