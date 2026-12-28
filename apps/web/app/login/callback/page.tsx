"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { finishLogin } from "@/lib/api";
import { ErrorBox } from "@/components/ui";

export default function Callback() {
  const router = useRouter();
  const [err, setErr] = useState("");
  const ran = useRef(false); // the code works once, and React runs effects twice in development
  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    finishLogin().then(() => router.replace("/")).catch((e) => setErr((e as Error).message));
  }, [router]);
  return (
    <main className="grid min-h-screen place-items-center p-6">
      {err ? (
        <div className="max-w-sm space-y-4 text-center">
          <h1 className="text-xl font-semibold">Sign-in did not finish</h1>
          <ErrorBox msg={err} />
          <Link href="/login" className="text-link underline">Back to sign in</Link>
        </div>
      ) : <p role="status" className="text-muted">Signing you in…</p>}
    </main>
  );
}
