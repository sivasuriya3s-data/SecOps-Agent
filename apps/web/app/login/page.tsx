"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { login } from "@/lib/api";
import { ErrorBox } from "@/components/Shell";

export default function Login() {
  const router = useRouter();
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setBusy(true);
    setErr("");
    try {
      await login(String(f.get("username")), String(f.get("password")));
      router.replace("/");
    } catch (x) {
      setErr((x as Error).message);
      setBusy(false);
    }
  }
  return (
    <main className="mx-auto mt-24 max-w-sm rounded-lg border border-hairline bg-surface p-6">
      <h1 className="text-xl font-semibold">Sign in to SecOps Workbench</h1>
      <form onSubmit={submit} className="mt-6 space-y-4">
        <label className="block">Username
          <input name="username" autoComplete="username" required className="mt-1 w-full rounded-md border border-hairline bg-canvas p-2" />
        </label>
        <label className="block">Password
          <input name="password" type="password" autoComplete="current-password" required className="mt-1 w-full rounded-md border border-hairline bg-canvas p-2" />
        </label>
        {err && <ErrorBox msg={err} />}
        <button disabled={busy} className="w-full rounded-md bg-brand px-3 py-2 font-medium text-white hover:bg-brand-hover disabled:opacity-60">
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
