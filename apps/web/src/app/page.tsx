"use client";

import { useState } from "react";

interface Verdict {
  verdict: "Allow" | "Warn" | "Block";
  risk_score: number;
  title: string;
  summary: string;
  recommended_action: string | null;
  command: string;
  package: string;
  version: string;
  evidence: { evidence_type: string; source: string; detail: string }[];
  error?: string;
}

const EXAMPLES = [
  { label: "lodash@4.17.21", hint: "the classic" },
  { label: "flatmap-stream@0.1.1", hint: "the famous malicious one" },
  { label: "express", hint: "latest" },
];

const VERDICT_STYLE: Record<string, { ring: string; text: string; bg: string; label: string }> = {
  Allow: { ring: "ring-emerald-500/30", text: "text-emerald-400", bg: "bg-emerald-500/10", label: "ALLOW" },
  Warn: { ring: "ring-amber-500/30", text: "text-amber-400", bg: "bg-amber-500/10", label: "WARN" },
  Block: { ring: "ring-red-500/30", text: "text-red-400", bg: "bg-red-500/10", label: "BLOCK" },
};

export default function Home() {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<Verdict | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function check(pkg?: string) {
    const target = (pkg ?? input).trim();
    if (!target) return;
    if (pkg) setInput(pkg);
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch(`/api/check?package=${encodeURIComponent(target)}`);
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? `check failed (${res.status})`);
      } else {
        setResult(data);
      }
    } catch {
      setError("network error — try again");
    } finally {
      setLoading(false);
    }
  }

  const style = result ? VERDICT_STYLE[result.verdict] : null;

  return (
    <div className="bg-stone-950 text-stone-100">
      {/* hero */}
      <section className="mx-auto max-w-5xl px-6 pt-20 pb-16 sm:pt-28">
        <p className="font-mono text-xs tracking-[0.3em] uppercase text-stone-500">
          real-time cloud intelligence
        </p>
        <h1 className="mt-4 text-4xl sm:text-6xl font-semibold tracking-tight text-balance">
          Your agent is about to install something.
          <span className="text-stone-500"> Should it?</span>
        </h1>
        <p className="mt-6 max-w-2xl text-lg text-stone-400 leading-relaxed">
          Kairo intercepts package installs before execution and validates them
          against live risk data — OSV advisories, the npm registry, publish
          age, lifecycle scripts, license, provenance. This is the live engine.
          Type any npm package and watch it decide.
        </p>

        {/* live check */}
        <div className="mt-10">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              check();
            }}
            className="flex flex-col sm:flex-row gap-3"
          >
            <div className="relative flex-1">
              <span className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 font-mono text-sm text-stone-500">
                npm install
              </span>
              <input
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="lodash@4.17.21"
                spellCheck={false}
                className="w-full rounded-xl border border-stone-800 bg-stone-900 py-3.5 pl-28 pr-4 font-mono text-sm text-stone-100 placeholder:text-stone-600 focus:border-stone-600 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="rounded-xl bg-stone-100 px-6 py-3.5 text-sm font-semibold text-stone-950 transition-colors hover:bg-white disabled:opacity-50"
            >
              {loading ? "checking…" : "check"}
            </button>
          </form>
          <div className="mt-3 flex flex-wrap gap-2">
            {EXAMPLES.map((ex) => (
              <button
                key={ex.label}
                onClick={() => check(ex.label)}
                className="rounded-full border border-stone-800 px-3 py-1 font-mono text-xs text-stone-400 transition-colors hover:border-stone-600 hover:text-stone-200"
                title={ex.hint}
              >
                {ex.label}
              </button>
            ))}
          </div>
        </div>

        {/* verdict */}
        {error && (
          <div className="mt-6 rounded-xl border border-red-500/30 bg-red-500/10 px-5 py-4 text-sm text-red-300">
            {error}
          </div>
        )}
        {result && style && (
          <div className={`mt-6 rounded-2xl ring-1 ${style.ring} ${style.bg} p-6`}>
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <div className="flex items-baseline gap-4">
                <span className={`font-mono text-2xl font-bold tracking-tight ${style.text}`}>
                  {style.label}
                </span>
                <span className="font-mono text-sm text-stone-400">
                  risk {result.risk_score}
                </span>
              </div>
              <span className="font-mono text-xs text-stone-500">
                {result.command}
              </span>
            </div>
            <h2 className="mt-3 text-lg font-semibold text-stone-100">{result.title}</h2>
            <p className="mt-1 text-sm leading-relaxed text-stone-300">{result.summary}</p>
            {result.recommended_action && (
              <p className="mt-3 text-sm text-stone-400">
                <span className="font-medium text-stone-200">recommended:</span>{" "}
                {result.recommended_action}
              </p>
            )}
            {result.evidence.length > 0 && (
              <div className="mt-4 border-t border-stone-800 pt-3">
                <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-stone-500">
                  evidence
                </p>
                <ul className="mt-2 space-y-1">
                  {result.evidence.map((ev, i) => (
                    <li key={i} className="font-mono text-xs text-stone-400">
                      <span className="text-stone-500">[{ev.source}]</span> {ev.detail}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </section>

      {/* how it decides */}
      <section className="border-t border-stone-900">
        <div className="mx-auto max-w-5xl px-6 py-16">
          <h2 className="text-2xl font-semibold tracking-tight">Six rules, no mercy</h2>
          <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {[
              ["blocklist", "Known-malicious packages — flatmap-stream and friends — never get through. Ever."],
              ["publish age", "A package published four minutes ago has had no audit at all. Under five minutes: blocked. Under thirty: warned."],
              ["lifecycle scripts", "postinstall code runs the moment you install. Kairo flags every lifecycle script before it executes."],
              ["OSV advisories", "Live queries against the Open Source Vulnerabilities database. Critical and high severity: blocked on sight."],
              ["provenance", "Critical-infrastructure packages without npm provenance attestation get flagged for manual verification."],
              ["license", "Proprietary, missing, or copyleft licenses surface before they end up in your dependency tree."],
            ].map(([title, body]) => (
              <div key={title} className="rounded-xl border border-stone-800/80 bg-stone-900/40 p-5">
                <p className="font-mono text-xs uppercase tracking-[0.2em] text-stone-500">{title}</p>
                <p className="mt-2 text-sm leading-relaxed text-stone-300">{body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* use it */}
      <section className="border-t border-stone-900">
        <div className="mx-auto max-w-5xl px-6 py-16">
          <h2 className="text-2xl font-semibold tracking-tight">Use it from anywhere</h2>
          <div className="mt-6 rounded-xl border border-stone-800 bg-stone-900/60 p-5 font-mono text-sm leading-loose">
            <p className="text-stone-500"># the same engine this page uses</p>
            <p>
              <span className="text-stone-500">$</span>{" "}
              <span className="text-stone-200">curl "https://kairo-app.vercel.app/api/check?package=lodash@4.17.21"</span>
            </p>
          </div>
          <p className="mt-4 text-sm text-stone-400">
            The Rust engine, CLI, MCP server, and GitHub Action live in{" "}
            <a
              href="https://github.com/GC-WORK11/kairo"
              className="text-stone-200 underline decoration-stone-600 underline-offset-4 hover:decoration-stone-300"
            >
              the kairo repository
            </a>
            . The hooks intercept installs inside your agent&apos;s shell before they run —
            this page is the same decision logic, one port away, reading the same live data.
          </p>
        </div>
      </section>

      <footer className="border-t border-stone-900">
        <div className="mx-auto max-w-5xl px-6 py-8 flex flex-wrap items-center justify-between gap-3">
          <p className="font-mono text-xs text-stone-600">kairo — real-time cloud intelligence for ai coding agents</p>
          <a href="https://github.com/GC-WORK11/kairo" className="font-mono text-xs text-stone-500 hover:text-stone-300">
            github.com/GC-WORK11/kairo
          </a>
        </div>
      </footer>
    </div>
  );
}
