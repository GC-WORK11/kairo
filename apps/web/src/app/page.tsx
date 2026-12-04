"use client";

import { useCallback, useEffect, useRef, useState } from "react";

interface Evidence {
  evidence_type: string;
  source: string;
  detail: string;
}

interface Verdict {
  verdict: "Allow" | "Warn" | "Block";
  risk_score: number;
  title: string;
  summary: string;
  recommended_action: string | null;
  command: string;
  package: string;
  version: string;
  requested_version?: string | null;
  substituted?: boolean;
  evidence: Evidence[];
}

type Phase = "idle" | "typing" | "scanning" | "verdict" | "error";

const EXAMPLES = [
  { label: "lodash@4.17.21", note: "a classic with a surprise" },
  { label: "flatmap-stream@0.1.1", note: "the famous malicious one" },
  { label: "react", note: "clean" },
  { label: "axios@0.21.1", note: "carries a real CVE" },
];

const VERDICT_COLOR: Record<string, { text: string; bar: string; glow: string }> = {
  Allow: { text: "text-emerald-700", bar: "bg-emerald-600", glow: "shadow-emerald-500/10" },
  Warn: { text: "text-amber-700", bar: "bg-amber-600", glow: "shadow-amber-500/10" },
  Block: { text: "text-red-700", bar: "bg-red-600", glow: "shadow-red-500/10" },
};

const SCAN_STEPS = [
  "resolving version on the npm registry",
  "reading publish time, scripts, license, provenance",
  "querying osv.dev for live advisories",
  "weighing the six rules",
];

function useCountUp(target: number, active: boolean, duration = 700) {
  const [value, setValue] = useState(0);
  useEffect(() => {
    if (!active) {
      setValue(0);
      return;
    }
    let frame: number;
    const start = performance.now();
    const tick = (now: number) => {
      const t = Math.max(0, Math.min(1, (now - start) / duration));
      setValue(Math.round(target * (1 - Math.pow(1 - t, 3))));
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, active, duration]);
  return value;
}

export default function Home() {
  const [input, setInput] = useState("");
  const [phase, setPhase] = useState<Phase>("idle");
  const [typedCommand, setTypedCommand] = useState("");
  const [scanStep, setScanStep] = useState(0);
  const [result, setResult] = useState<Verdict | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [shareTarget, setShareTarget] = useState("");
  const [copied, setCopied] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);
  const runSeq = useRef(0);
  const score = useCountUp(result?.risk_score ?? 0, phase === "verdict");

  const clearTimers = () => {
    timers.current.forEach(clearTimeout);
    timers.current = [];
  };

  const runCheck = useCallback(async (rawTarget: string) => {
    const target = rawTarget.trim();
    if (!target) return;
    clearTimers();
    const seq = ++runSeq.current;
    setResult(null);
    setErrorMsg(null);
    setShareTarget(target);

    // typing phase — the terminal types the command, honest theater
    const command = `npm install ${target}`;
    setPhase("typing");
    setTypedCommand("");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const typeMs = reduced ? 0 : 22;
    for (let i = 0; i <= command.length; i++) {
      timers.current.push(
        setTimeout(() => setTypedCommand(command.slice(0, i)), i * typeMs)
      );
    }
    const typeDone = command.length * typeMs + 120;

    // scanning phase — steps appear as the request flies
    timers.current.push(setTimeout(() => {
      setPhase("scanning");
      setScanStep(0);
      SCAN_STEPS.forEach((_, i) => {
        timers.current.push(setTimeout(() => setScanStep(i + 1), 350 * (i + 1)));
      });
    }, typeDone));

    const fetchStarted = Date.now();
    try {
      const res = await fetch(`/api/check?package=${encodeURIComponent(target)}`);
      const data = await res.json();
      const elapsed = Date.now() - fetchStarted;
      const minScan = typeDone + (reduced ? 200 : 1500);
      const wait = Math.max(0, minScan - elapsed - typeDone);
      timers.current.push(
        setTimeout(() => {
          if (seq !== runSeq.current) return;
          if (!res.ok) {
            setPhase("error");
            setErrorMsg(data.error ?? `check failed (${res.status})`);
            const url = new URL(window.location.href);
            url.searchParams.set("package", target);
            url.hash = "";
            window.history.replaceState(null, "", url.toString());
          } else {
            setResult(data);
            setPhase("verdict");
            const url = new URL(window.location.href);
            url.searchParams.set("package", target);
            url.hash = "";
            window.history.replaceState(null, "", url.toString());
          }
        }, wait)
      );
    } catch {
      timers.current.push(
        setTimeout(() => {
          if (seq !== runSeq.current) return;
          setPhase("error");
          setErrorMsg("the network refused — check your connection and try again");
        }, typeDone + 800)
      );
    }
  }, []);

  // on load: shared ?package= or the specimen demo
  useEffect(() => {
    const param = new URLSearchParams(window.location.search).get("package");
    const specimen = param ?? "lodash@4.17.21";
    if (param) setInput(param);
    const t = setTimeout(() => {
      // the specimen is a demo for the unengaged visitor. the moment the
      // person has asked their own question — or is even typing one — the
      // demo must not fire at all.
      // a shared link is a promise — the recipient was told a verdict lives
      // here, so it always runs. the input-empty guard is only for the
      // specimen demo, which must never talk over a typing visitor.
      if (runSeq.current === 0 && (param || !inputRef.current?.value)) {
        runCheck(specimen);
      }
    }, 700);
    return () => {
      clearTimeout(t);
      clearTimers();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const color = result ? VERDICT_COLOR[result.verdict] : null;

  return (
    <div>
      {/* hero — the terminal is the product */}
      <section className="mx-auto max-w-5xl px-6 pt-16 sm:pt-24 pb-10">
        <p className="font-mono text-[11px] tracking-[0.35em] uppercase text-[#857d6f]">
          a second opinion before it runs
        </p>
        <h1 className="mt-5 max-w-3xl text-[2.6rem] leading-[1.05] sm:text-6xl font-semibold tracking-[-0.03em] font-serif">
          Your agent is about to install&nbsp;something.
          <span className="text-[#857d6f]"> Should&nbsp;it?</span>
        </h1>
        <p className="mt-6 max-w-xl text-[15px] leading-relaxed text-[#6b6459]">
          Kairo checks what your agent wants to install before it runs —
          is it safe, is it maintained, is it what it claims to be.
          This page is the live engine. Try it.
        </p>

        {/* terminal */}
        <div className="mt-10 overflow-hidden rounded-2xl border border-[#e5dccb] bg-[#f7f0e1]/60 shadow-xl shadow-[#d8cdb8]/50">
          <div className="flex items-center gap-1.5 border-b border-[#e5dccb]/80 px-4 py-3">
            <span className="h-2.5 w-2.5 rounded-full bg-[#d8cdb8]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#d8cdb8]" />
            <span className="h-2.5 w-2.5 rounded-full bg-[#d8cdb8]" />
            <span className="ml-3 font-mono text-[11px] text-[#6b6459]">kairo — live</span>
          </div>
          <div className="p-5 sm:p-6 font-mono text-[13px] leading-relaxed">
            {/* input line */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                runCheck(input);
              }}
              className="flex items-center gap-2 border-b border-[#e5dccb] pb-2.5 focus-within:border-stone-600 transition-colors"
            >
              <span className="text-[#857d6f] select-none">$</span>
              <span className="text-[#6b6459] select-none whitespace-nowrap hidden sm:inline">npm install</span>
              <input
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="any-package@version"
                spellCheck={false}
                autoComplete="off"
                aria-label="package to check"
                className="w-full bg-transparent text-[#2d2924] placeholder:text-[#4a443c] focus:outline-none caret-emerald-400"
              />
              <button
                type="submit"
                className="rounded-md border border-[#d8cdb8] px-2.5 py-1 text-[11px] text-[#6b6459] transition-colors hover:border-stone-500 hover:text-[#2d2924]"
              >
                run
              </button>
            </form>

            {/* typed echo of the running command */}
            {(phase === "typing" || phase === "scanning") && (
              <div className="mt-4 text-[#857d6f]">
                <span className="text-[#6b6459]">running:</span>{" "}
                <span className="text-[#4a443c]">{typedCommand}</span>
                <span className="ml-0.5 inline-block h-3.5 w-[7px] translate-y-[2px] animate-pulse bg-emerald-600/80" />
              </div>
            )}

            {/* scanning steps */}
            {phase === "scanning" && (
              <div className="mt-3 space-y-1.5">
                {SCAN_STEPS.slice(0, scanStep).map((step, i) => (
                  <div key={step} className="flex items-center gap-2 text-[#857d6f] animate-[fadein_0.3s_ease-out]">
                    <span className={i === scanStep - 1 ? "text-emerald-500" : "text-[#6b6459]"}>
                      {i === scanStep - 1 ? "▸" : "✓"}
                    </span>
                    <span className={i === scanStep - 1 ? "text-[#4a443c]" : ""}>{step}</span>
                  </div>
                ))}
              </div>
            )}

            {/* verdict */}
            {phase === "verdict" && result && color && (
              <div className="mt-5 animate-[fadein_0.4s_ease-out]">
                <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
                  <span className={`text-3xl font-bold tracking-tight ${color.text}`}>
                    {result.verdict.toUpperCase()}
                  </span>
                  <div className="flex items-center gap-2">
                    <div className="h-1.5 w-32 overflow-hidden rounded-full bg-[#f2ead9]">
                      <div
                        className={`h-full rounded-full ${color.bar} transition-[width] duration-700 ease-out`}
                        style={{ width: `${score}%` }}
                      />
                    </div>
                    <span className="text-sm text-[#6b6459] tabular-nums">
                      risk {score}
                    </span>
                  </div>
                  
                </div>
                <p className="mt-2 text-[12px] text-[#857d6f]">
                  {result.package}@{result.version} — computed just now from live registry and osv data
                </p>
                <h2 className="mt-3 font-sans text-lg font-semibold tracking-tight text-[#2d2924]">
                  {result.title}
                </h2>
                <p className="mt-1.5 font-sans text-[14px] leading-relaxed text-[#4a443c]">
                  {result.summary}
                </p>
                {result.recommended_action && (
                  <p className="mt-3 font-sans text-[13px] text-[#6b6459]">
                    <span className="text-[#2d2924] font-medium">recommended —&#160;</span>
                    {result.recommended_action}
                  </p>
                )}
                {result.substituted && (
                  <div className="mt-3 flex items-start gap-2.5 text-[13px] animate-[fadein_0.4s_ease-out]">
                    <span className="mt-0.5 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-600" />
                    <span className="leading-relaxed text-amber-800/90">
                      you asked for {result.requested_version} — that version does not exist on the registry; this verdict is for {result.version}. nothing was silently swapped.
                    </span>
                  </div>
                )}
                {result.evidence.length > 0 && (
                  <div className="mt-4 space-y-1 border-t border-[#e5dccb]/80 pt-3">
                    {result.evidence.map((ev, i) => (
                      <p key={i} className="text-[12.5px] text-[#4a443c]">
                        <span className="text-[#857d6f]">[{ev.source}]</span>{" "}
                        <span className="text-[#6b6459]">{ev.detail}</span>
                      </p>
                    ))}
                  </div>
                )}
                <p className="mt-4 text-[12px] text-[#857d6f]">
                  share this verdict —{" "}
                  <span className="text-[#857d6f]">
                    kairo-01.vercel.app/?package={encodeURIComponent(shareTarget || `${result.package}@${result.version}`)}
                  </span>
                </p>
              </div>
            )}

            {/* error */}
            {phase === "error" && errorMsg && (
              <p className="mt-4 text-red-700/90 animate-[fadein_0.3s_ease-out]">
                error — {errorMsg}
              </p>
            )}
          </div>
        </div>

        {/* example chips */}
        <div className="mt-4 flex flex-wrap gap-2">
          {EXAMPLES.map((ex) => (
            <button
              key={ex.label}
              onClick={() => {
                setInput(ex.label);
                runCheck(ex.label);
              }}
              title={ex.note}
              className="rounded-full border border-[#e5dccb] px-3 py-1.5 font-mono text-[12.5px] text-[#4a443c] transition-all hover:border-stone-600 hover:text-[#2d2924] active:scale-[0.97]"
            >
              {ex.label}
            </button>
          ))}
        </div>
      </section>

      {/* rules */}
      <section id="rules" className="border-t border-[#e5dccb]">
        <div className="mx-auto max-w-5xl px-6 py-16 sm:py-20">
          <p className="font-mono text-[11px] tracking-[0.35em] uppercase text-[#857d6f]">the decision</p>
          <h2 className="mt-4 text-3xl font-semibold tracking-[-0.02em]">Six rules, no mercy</h2>
          <div className="mt-10 grid gap-x-8 gap-y-8 sm:grid-cols-2 lg:grid-cols-3">
            {[
              ["01", "blocklist", "Known-malicious packages — flatmap-stream and friends — never get through. Ever."],
              ["02", "publish age", "A package published four minutes ago has had no audit at all. Under five minutes: blocked. Under thirty: warned."],
              ["03", "lifecycle scripts", "postinstall code runs the moment you install. Every lifecycle script is flagged before it executes."],
              ["04", "OSV advisories", "Live queries against the Open Source Vulnerabilities database. Critical and high severity: blocked on sight."],
              ["05", "provenance", "Critical-infrastructure packages without npm provenance attestation are flagged for manual verification."],
              ["06", "license", "Proprietary, missing, or copyleft licenses surface before they end up in your dependency tree."],
            ].map(([num, title, body]) => (
              <div key={num} className="group">
                <div className="flex items-baseline gap-3">
                  <span className="font-mono text-[11px] text-[#6b6459]">{num}</span>
                  <h3 className="font-mono text-[13px] uppercase tracking-[0.18em] text-[#4a443c]">
                    {title}
                  </h3>
                </div>
                <p className="mt-2.5 pl-8 text-[13.5px] leading-relaxed text-[#6b6459]">
                  {body}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* api */}
      <section id="api" className="border-t border-[#e5dccb]">
        <div className="mx-auto max-w-5xl px-6 py-16 sm:py-20">
          <p className="font-mono text-[11px] tracking-[0.35em] uppercase text-[#857d6f]">the api</p>
          <h2 className="mt-4 text-3xl font-semibold tracking-[-0.02em]">Use it from anywhere</h2>
          <p className="mt-4 max-w-xl text-[14px] leading-relaxed text-[#6b6459]">
            The same engine this page uses, one GET away. No key, no signup —
            point your agent, your CI, or your shell at it.
          </p>
          <div className="mt-6 flex items-center gap-3 rounded-xl border border-[#e5dccb] bg-[#f7f0e1]/50 px-5 py-4">
            <code className="flex-1 overflow-x-auto whitespace-nowrap font-mono text-[13px] text-[#4a443c]">
              curl &quot;https://kairo-01.vercel.app/api/check?package=lodash@4.17.21&quot;
            </code>
            <button
              onClick={() => {
                navigator.clipboard.writeText(
                  'curl "https://kairo-01.vercel.app/api/check?package=lodash@4.17.21"'
                );
                setCopied(true);
                setTimeout(() => setCopied(false), 1600);
              }}
              className="shrink-0 rounded-md border border-[#d8cdb8] px-2.5 py-1 font-mono text-[11px] text-[#6b6459] transition-colors hover:border-stone-500 hover:text-[#2d2924]"
            >
              {copied ? "copied ✓" : "copy"}
            </button>
          </div>
          <p className="mt-6 max-w-xl text-[13.5px] leading-relaxed text-[#6b6459]">
            The Rust engine, CLI, MCP server, and GitHub Action live in{" "}
            <a
              href="https://github.com/GC-WORK11/kairo"
              className="text-[#2d2924] underline decoration-stone-700 underline-offset-4 transition-colors hover:decoration-stone-400"
            >
              the kairo repository
            </a>
            . The hooks intercept installs inside your agent&apos;s shell before they
            run — this page is the same decision logic, one port away, reading
            the same live data.
          </p>
          <p className="mt-3 max-w-xl text-[13.5px] leading-relaxed text-[#6b6459]">
            The engine ships as real binaries, built on all three operating systems
            by the release pipeline —{" "}
            <a
              href="https://github.com/GC-WORK11/kairo/releases/latest"
              className="text-[#2d2924] underline decoration-stone-700 underline-offset-4 transition-colors hover:decoration-stone-400"
            >
              download the cli, server and mcp for linux, macOS or windows
            </a>
            . Run the server, point the cli at it, and the verdicts on this page
            arrive in your own terminal.
          </p>
        </div>
      </section>

      <footer className="border-t border-[#e5dccb]">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-6 py-8">
          <p className="font-mono text-[11px] text-[#6b6459]">
            kairo — a second opinion before it runs for ai coding agents
          </p>
          <p className="font-mono text-[11px] text-[#4a443c]">
            every verdict on this page is computed live — nothing is staged
          </p>
        </div>
      </footer>
    </div>
  );
}
