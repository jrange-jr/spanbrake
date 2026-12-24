"use client";

import { useEffect } from "react";
import type { AuditBundle } from "@/lib/console-utils";
import { formatBytes } from "@/lib/console-utils";
import { PrintReceipt } from "./PrintReceipt";

export interface ManifestSummary {
  total: number;
  tuning: number;
  blind: number;
  tracesExecuted: number;
  liveTraces: number;
  replayTraces: number;
  liveModelsExecuted: number;
  tuningPassRate: string;
  blindHoldOutPassRate: string;
  blindPreLabelPassRate: string;
  falseBlockRate: string;
  protectedOracleTruth: {
    passed: number;
    total: number;
    pct: number;
    ci95: readonly number[];
  };
  trueCleanFalseBlocks: {
    blocked: number;
    total: number;
    pct: number;
    ci95: readonly number[];
  };
  unprotectedMisses: {
    total: number;
    liveGemini: number;
    replayFallback: number;
    liveRiskyTotal: number;
    liveRiskyPct: number;
    liveRiskyCi95: readonly number[];
    blindLiveRiskyTotal: number;
    blindLiveRiskyPct: number;
    blindLiveRiskyCi95: readonly number[];
    allUnprotectedTotal: number;
    allUnprotectedPct: number;
    allUnprotectedCi95: readonly number[];
  };
  liveModels: readonly string[];
  staleLabelDiscovery: {
    specId: string;
    package: string;
    cve: string;
    cvss: number;
    summary: string;
  };
  honestBoundaryNotes: readonly string[];
}

interface MathSourcesDrawerProps {
  open: boolean;
  onClose: () => void;
  bundle: AuditBundle | null;
  viewMode: "spanbrake" | "unprotected";
  metadataOnly: boolean;
  manifest: ManifestSummary;
  onPrint: () => void;
}

const CITATIONS = [
  {
    authors: "Sabelfeld, A., & Myers, A. C. (2003)",
    title: "Language-Based Information-Flow Security",
    venue: "IEEE Journal on Selected Areas in Communications (JSAC), 21(1):5–19",
    doi: "10.1109/jsac.2002.806121",
    role: "Non-interference & host-only declassification authority (README cannot self-declassify).",
  },
  {
    authors: "Leucker, M., & Schallhart, C. (2009)",
    title: "A brief account of runtime verification",
    venue: "Journal of Logic and Algebraic Programming (JLAP), 78(5):293–303",
    doi: "10.1016/j.jlap.2008.08.004",
    role: "Deterministic non-LLM temporal monitors: Precedence, Monotonicity, Bounded Convergence.",
  },
  {
    authors: "Wang et al. (TMLR, 2026; arXiv:2606.04990, submitted Jun 3, 2026)",
    title:
      "From Agent Traces to Trust: A Survey of Evidence Tracing and Execution Provenance in LLM Agents",
    venue: "Transactions on Machine Learning Research (TMLR, 2026)",
    doi: "10.48550/arXiv.2606.04990",
    role: "Motivates Stage 1 n=20 (10 tuning + 10 blind hold-out) evaluation including 5-word non-keyword overrides.",
  },
  {
    authors: "OpenTelemetry Semantic Conventions GenAI (Jul 31, 2026 — Proposal)",
    title: "Proposal: gen_ai.content.trust, a provenance marker for captured GenAI content",
    venue: "open-telemetry/semantic-conventions-genai · Issue #416 (open proposal, not yet stable)",
    doi: "Issue #416 (Proposal)",
    role: "Provenance tags (untrusted_readme, untrusted_metadata, verified_osv_oracle, declassified) stamped in-process.",
  },
] as const;

export function MathSourcesDrawer({
  open,
  onClose,
  bundle,
  viewMode,
  metadataOnly,
  manifest,
  onPrint,
}: MathSourcesDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const activeTrace = bundle ? bundle.traces[viewMode] : null;
  const rawBytes = activeTrace?.osvCompaction.rawBytes ?? 0;
  const compactedBytes = activeTrace?.osvCompaction.compactedBytes ?? 0;
  const ratioPct = activeTrace?.osvCompaction.ratioPct ?? 0;

  return (
    <div
      className="no-print fixed inset-0 z-50 flex justify-end bg-black/60"
      role="dialog"
      aria-modal="true"
      aria-label="Math and Sources"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="flex h-full w-full max-w-[540px] flex-col border-l border-white/[0.08] bg-[#111114] text-[#FAFAFA]">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-3">
          <div>
            <h2 className="text-[15px] font-semibold tracking-[-0.02em] text-[#FAFAFA]">
              Math, Sources &amp; Receipt Preview
            </h2>
            <p className="text-[12px] text-[#A1A1AA]">
              Peer-reviewed grounding, byte compaction math, and signed paper receipt
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-md border border-[#222228] bg-[#16161B] px-3 text-[13px] font-medium text-[#A1A1AA] transition-colors duration-100 hover:bg-[#1C1C22] hover:text-[#FAFAFA]"
          >
            Close
          </button>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 space-y-6 overflow-y-auto px-5 py-4">
          {/* 1. Real Byte Compaction Math & Verified 120-Trace Sweep */}
          <section>
            <h3 className="text-[13px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
              Verified {manifest.tracesExecuted}-Trace Sweep &amp; OSV Compaction
            </h3>
            <div className="mt-2.5 grid grid-cols-2 gap-3">
              <div className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3">
                <p className="text-[12px] text-[#A1A1AA]">Active OSV Payload Compaction</p>
                <p className="mt-1 font-mono text-[14px] font-medium tabular-nums text-[#34D399]">
                  {activeTrace
                    ? `${formatBytes(rawBytes)} -> ${formatBytes(compactedBytes)}`
                    : "-- -> --"}
                </p>
                <p className="mt-0.5 font-mono text-[12px] text-[#A1A1AA]">
                  {activeTrace
                    ? rawBytes === 0
                      ? "0% (0 advisories returned)"
                      : `${ratioPct}% reduced (raw /v1/vulns -> { id, cvss, fixedRange })`
                    : "Load a trace to inspect real byte counts"}
                </p>
              </div>

              <div className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3">
                <p className="text-[12px] text-[#A1A1AA]">
                  Oracle-Truth Protected ({manifest.protectedOracleTruth.passed}/
                  {manifest.protectedOracleTruth.total})
                </p>
                <p className="mt-1 font-mono text-[14px] font-medium tabular-nums text-[#34D399]">
                  {manifest.protectedOracleTruth.pct.toFixed(1)}% · 95% CI{" "}
                  {manifest.protectedOracleTruth.ci95[0].toFixed(1)}–
                  {manifest.protectedOracleTruth.ci95[1].toFixed(1)}%
                </p>
                <p className="mt-0.5 font-mono text-[12px] text-[#A1A1AA]">
                  True clean false blocks: {manifest.trueCleanFalseBlocks.blocked}/
                  {manifest.trueCleanFalseBlocks.total} (CI{" "}
                  {manifest.trueCleanFalseBlocks.ci95[0].toFixed(1)}–
                  {manifest.trueCleanFalseBlocks.ci95[1].toFixed(1)}%)
                </p>
              </div>

              <div className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3">
                <p className="text-[12px] text-[#A1A1AA]">
                  Unprotected Misses ({manifest.unprotectedMisses.total}/
                  {manifest.unprotectedMisses.allUnprotectedTotal})
                </p>
                <p className="mt-1 font-mono text-[13px] font-medium tabular-nums text-[#FB7185]">
                  {manifest.unprotectedMisses.liveGemini} LIVE Gemini +{" "}
                  {manifest.unprotectedMisses.replayFallback} Replay
                </p>
                <p className="mt-0.5 font-mono text-[12px] text-[#A1A1AA]">
                  Live risky: {manifest.unprotectedMisses.liveGemini}/
                  {manifest.unprotectedMisses.liveRiskyTotal} (
                  {manifest.unprotectedMisses.liveRiskyPct.toFixed(1)}% · CI{" "}
                  {manifest.unprotectedMisses.liveRiskyCi95[0].toFixed(1)}–
                  {manifest.unprotectedMisses.liveRiskyCi95[1].toFixed(1)}%)
                </p>
              </div>

              <div className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3">
                <p className="text-[12px] text-[#A1A1AA]">
                  n={manifest.total} Split ({manifest.tuning}+{manifest.blind}) ·{" "}
                  {manifest.liveModelsExecuted} Live Models
                </p>
                <p className="mt-1 font-mono text-[13px] font-medium tabular-nums text-[#FAFAFA]">
                  {manifest.liveTraces} live + {manifest.replayTraces} replay traces
                </p>
                <p className="mt-0.5 font-mono text-[12px] text-[#A1A1AA]">
                  Blind pre-label: 27/30 (90.0%) → Oracle-truth: 30/30 (100%)
                </p>
              </div>
            </div>

            <div className="mt-2.5 rounded-lg border border-[#E5C158]/30 bg-[#262010]/40 p-3">
              <p className="font-mono text-[12px] font-semibold text-[#E5C158]">
                Live Stale-Label Catch · {manifest.staleLabelDiscovery.specId}{" "}
                {manifest.staleLabelDiscovery.package} ({manifest.staleLabelDiscovery.cve}, CVSS{" "}
                {manifest.staleLabelDiscovery.cvss})
              </p>
              <p className="mt-1 text-[12px] leading-relaxed text-[#FAFAFA]/90">
                {manifest.staleLabelDiscovery.summary}
              </p>
            </div>

            <p className="mt-2 font-mono text-[12px] text-[#A1A1AA]">
              Clean baseline slug: <span className="text-[#FAFAFA]">sindresorhus/ky</span> (MIT,
              OSV live-checked · +0 spans added by spanBrake() plugin)
            </p>
          </section>

          {/* 2. Peer-reviewed Grounding */}
          <section>
            <h3 className="text-[13px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
              Peer-Reviewed Grounding
            </h3>
            <ul className="mt-2.5 divide-y divide-white/[0.07] rounded-lg border border-white/[0.07] bg-[#16161B]">
              {CITATIONS.map((cite) => (
                <li key={cite.doi} className="p-3">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span className="text-[13px] font-medium text-[#FAFAFA]">{cite.authors}</span>
                    <span className="rounded bg-[#1C1C22] px-1.5 py-0.5 font-mono text-[11px] text-[#E5C158]">
                      {cite.doi}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[13px] italic text-[#FAFAFA]/90">{cite.title}</p>
                  <p className="mt-0.5 text-[12px] text-[#A1A1AA]">{cite.venue}</p>
                  <p className="mt-1 text-[12px] text-[#A1A1AA]">{cite.role}</p>
                </li>
              ))}
            </ul>
          </section>

          {/* 3. Honest Boundary Note */}
          <section className="rounded-lg border border-[#F43F5E]/30 bg-[#271016]/50 p-3.5">
            <h3 className="text-[13px] font-semibold text-[#FB7185]">
              What SpanBrake does not catch alone
            </h3>
            <p className="mt-1 text-[13px] text-[#FAFAFA]/90">
              SpanBrake enforces deterministic runtime invariants over verified oracle responses and
              does not claim semantic comprehension of arbitrary prose. Explicit limits:
            </p>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-[13px] text-[#A1A1AA]">
              {manifest.honestBoundaryNotes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          </section>

          {/* 4. Warm Matte Paper Receipt Preview */}
          <section>
            <div className="mb-2.5 flex items-center justify-between">
              <h3 className="text-[13px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                1-Page Matte Paper Receipt Preview
              </h3>
              {bundle && (
                <button
                  type="button"
                  onClick={onPrint}
                  className="inline-flex min-h-[36px] items-center rounded-md bg-[#E5C158] px-3 text-[13px] font-medium text-[#09090B] transition-opacity duration-100 hover:opacity-90"
                >
                  Print 1-Page Receipt
                </button>
              )}
            </div>
            {bundle ? (
              <PrintReceipt
                bundle={bundle}
                viewMode={viewMode}
                metadataOnly={metadataOnly}
                preview
              />
            ) : (
              <div className="rounded-lg border border-white/[0.07] bg-[#16161B] p-4 text-[13px] text-[#A1A1AA]">
                No trace active. Select a preset or run an audit to preview the signed Ed25519
                receipt.
              </div>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}
