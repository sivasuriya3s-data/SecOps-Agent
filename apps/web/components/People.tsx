"use client";
import { useState } from "react";
import { Button, FIELD } from "./ui";

export type NewPerson = { username: string; email: string; first_name: string; last_name: string; roles: string[] };
export const NOBODY: NewPerson = { username: "", email: "", first_name: "", last_name: "", roles: [] };
export const ROLES: [string, string, string][] = [
  ["admin", "Administrator", "Settings, people and connectors"],
  ["analyst", "Analyst", "Works incidents and requests actions"],
  ["approver", "Approver", "Approves or rejects response actions"],
  ["auditor", "Auditor", "Reads everything, including the audit trail"],
  ["read-only", "Viewer", "Reads incidents and reports"],
];

export function RolePicker({ value, onChange }: { value: string[]; onChange: (r: string[]) => void }) {
  return (
    <fieldset>
      <legend className="mb-1.5 font-medium">Roles</legend>
      <div className="divide-y divide-hairline rounded-lg border border-hairline">
        {ROLES.map(([k, l, d]) => (
          <label key={k} className="flex cursor-pointer items-start gap-3 px-3 py-2.5 has-checked:bg-info/10">
            <input type="checkbox" className="mt-1 h-4 w-4 accent-brand" checked={value.includes(k)}
              onChange={(e) => onChange(e.target.checked ? [...value, k] : value.filter((x) => x !== k))} />
            <span><span className="block font-medium">{l}</span><span className="text-muted">{d}</span></span>
          </label>
        ))}
      </div>
      {value.includes("analyst") && value.includes("approver") && <p className="mt-1.5 text-xs text-muted">They still cannot approve an action they requested themselves.</p>}
    </fieldset>
  );
}

export function PersonFields({ p, set }: { p: NewPerson; set: (p: NewPerson) => void }) {
  const f = (k: keyof NewPerson, label: string, extra: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <label className="block font-medium">{label}
      <input required maxLength={100} autoComplete="off" value={p[k] as string} onChange={(e) => set({ ...p, [k]: e.target.value })} className={`${FIELD} mt-1 w-full font-normal`} {...extra} />
    </label>
  );
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      {f("first_name", "First name")}{f("last_name", "Last name")}
      {f("username", "User name", { pattern: "[A-Za-z0-9._\\-]{2,60}", title: "2 to 60 letters, digits, dots, dashes or underscores" })}
      {f("email", "Email", { type: "email", maxLength: 254 })}
    </div>
  );
}

/** A temporary password, shown once. */
export function OneTime({ who, pw, onClose }: { who: string; pw: string; onClose: () => void }) {
  const [copied, setCopied] = useState("");
  return (
    <div role="status" className="mb-5 rounded-xl border border-ok/40 bg-ok/10 p-4">
      <p className="font-medium">Temporary password for {who}</p>
      <p className="mt-0.5 text-muted">Give it to them privately. It is not shown again. At first sign-in they choose their own password and set up an authenticator app.</p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <code data-testid="temp-password" className="break-all rounded-lg border border-hairline bg-canvas px-3 py-2 font-mono">{pw}</code>
        <Button onClick={() => navigator.clipboard.writeText(pw).then(() => setCopied("Copied"), () => setCopied("Select and copy it"))}>{copied || "Copy"}</Button>
        <Button onClick={onClose}>Done</Button>
      </div>
    </div>
  );
}
