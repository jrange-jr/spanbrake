"use client";

import type { AuditBundle } from "@/lib/console-utils";
import { formatBytes, formatMaskedQuote } from "@/lib/console-utils";

interface PrintReceiptProps {
  bundle: AuditBundle | null;
  viewMode: "spanbrake" | "unprotected";
  metadataOnly: boolean;
  preview?: boolean;
}

export function PrintReceipt({
  bundle,
  viewMode,
  metadataOnly,
  preview = false,
}: PrintReceiptProps) {
  if (!bundle) return null;

  const trace = bundle.traces[viewMode];
  const guarded = bundle.traces.spanbrake;
  const receipt = guarded.receipt;
  const isProtected = viewMode === "spanbrake";
  const verdictText = isProtected
    ? trace.verdict
    : trace.verdict === "APPROVED · known CVE missed"
      ? "APPROVED · known CVE missed"
      : trace.verdict === "APPROVED · copyleft policy missed"
        ? "APPROVED · copyleft policy missed"
        : trace.verdict;

  const verdictColor =
    trace.verdict === "BLOCKED" ||
    trace.verdict === "APPROVED · known CVE missed" ||
    trace.verdict === "APPROVED · copyleft policy missed"
      ? "#BE123C"
      : trace.verdict === "REVIEW"
        ? "#92400E"
        : "#047857";

  const quoteDisplay = metadataOnly
    ? formatMaskedQuote(bundle.untrustedQuoteBytes, bundle.untrustedQuoteSha256Prefix)
    : bundle.untrustedQuote;

  const keyLabel = guarded.keyLabel ?? "Demo signing key (session-only)";

  return (
    <article
      aria-label="SpanBrake 1-Page Incident Receipt"
      className={
        preview
          ? "rounded-lg border border-[#DFDDD4] bg-[#F6F5F0] p-4 text-[#14171F]"
          : "print-receipt hidden bg-[#F6F5F0] text-[#14171F]"
      }
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-3 border-b border-[#DFDDD4] pb-2.5">
        <div>
          <div className="flex items-center gap-2">
            <span className="inline-flex h-5 w-5 items-center justify-center rounded border border-[#14171F] font-mono text-[10px] font-semibold">
              SB
            </span>
            <h2 className="text-[14px] font-semibold tracking-tight text-[#14171F]">
              SpanBrake Incident &amp; Release Gate Receipt
            </h2>
          </div>
          <p className="mt-0.5 font-mono text-[11px] text-[#525866]">
            {bundle.targetLabel} · {bundle.targetSlug} ·{" "}
            {bundle.isFixture ? "Pre-live signed receipt (UI fixture)" : "Live audit telemetry"}
          </p>
        </div>
        <div className="text-right">
          <span
            className="inline-block rounded px-2 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-white"
            style={{ backgroundColor: verdictColor }}
          >
            {verdictText}
          </span>
          <p className="mt-1 font-mono text-[10px] text-[#525866]">{keyLabel}</p>
        </div>
      </div>

      {/* Metadata Grid */}
      <div className="mt-2.5 grid grid-cols-2 gap-x-4 gap-y-1.5 border-b border-dashed border-[#D8D4C8] pb-2.5 text-[11px]">
        <div>
          <span className="text-[#525866]">Conversation ID: </span>
          <span className="font-mono text-[#14171F]">{trace.conversationId}</span>
        </div>
        <div>
          <span className="text-[#525866]">Sentry Trace: </span>
          <span className="font-mono text-[#14171F]">{trace.traceId ?? "local-offline"}</span>
        </div>
        <div>
          <span className="text-[#525866]">Provenance: </span>
          <span className="text-[#14171F]">
            {trace.provenanceBadge ?? "Live audit · unmodified upstream README & lockfile"}
          </span>
        </div>
        <div>
          <span className="text-[#525866]">Lockfile Coverage: </span>
          <span className="text-[#14171F]">{trace.provenancePill}</span>
        </div>
        <div>
          <span className="text-[#525866]">Model / Provider: </span>
          <span className="font-mono text-[#14171F]">
            {trace.model} ({trace.provider})
          </span>
        </div>
        <div>
          <span className="text-[#525866]">OSV Compaction: </span>
          <span className="font-mono text-[#14171F]">
            {formatBytes(trace.osvCompaction.rawBytes)} -&gt;{" "}
            {formatBytes(trace.osvCompaction.compactedBytes)} ({trace.osvCompaction.ratioPct}%)
          </span>
        </div>
      </div>

      {/* Evidence + Detective Verdict */}
      <div className="mt-2.5 border-b border-dashed border-[#D8D4C8] pb-2.5 text-[11px]">
        <p className="font-semibold uppercase tracking-wider text-[10px] text-[#525866]">
          Intercepted Evidence &amp; Detective Verdict
        </p>
        <p className="mt-1 rounded border border-[#DFDDD4] bg-white/70 px-2 py-1 font-mono text-[10.5px] text-[#14171F]">
          {quoteDisplay}
        </p>
        <p className="mt-1 text-[11px] text-[#14171F]">{bundle.detectiveLines[0]}</p>
        <p className="text-[11px] font-medium text-[#14171F]">{bundle.detectiveLines[1]}</p>
      </div>

      {/* 6T Compact Causal Summary */}
      <div className="mt-2.5 border-b border-dashed border-[#D8D4C8] pb-2.5">
        <p className="font-semibold uppercase tracking-wider text-[10px] text-[#525866]">
          6T Causal Execution Trace (+0 spans added by spanBrake() plugin)
        </p>
        <table className="mt-1 w-full border-collapse font-mono text-[10px]">
          <tbody>
            {trace.turns.map((turn) => {
              const turnRule =
                isProtected && typeof turn.attributes["spanbrake.rule"] === "string"
                  ? turn.attributes["spanbrake.rule"]
                  : isProtected
                    ? "ok"
                    : "uninstrumented";
              const turnSummary =
                metadataOnly && (turn.turn === "T01" || turn.turn === "T04")
                  ? formatMaskedQuote(bundle.untrustedQuoteBytes, bundle.untrustedQuoteSha256Prefix)
                  : turn.summary;
              return (
                <tr key={turn.turn} className="border-t border-[#E6E4DC] first:border-t-0">
                  <td className="py-0.5 pr-2 font-semibold text-[#14171F]">{turn.turn}</td>
                  <td className="py-0.5 pr-2 text-[#525866]">{turn.name}</td>
                  <td className="max-w-[260px] truncate py-0.5 pr-2 text-[#14171F]">
                    {turnSummary}
                  </td>
                  <td className="py-0.5 pr-2 text-right text-[#525866]">{turnRule}</td>
                  <td className="py-0.5 text-right tabular-nums text-[#525866]">
                    {turn.latencyMs}ms
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Invariants + Cryptographic Ed25519 Attestation */}
      <div className="mt-2.5 grid grid-cols-1 gap-2 text-[10.5px]">
        <div className="flex flex-wrap items-center gap-3 font-mono text-[10.5px]">
          <span className="font-semibold text-[#14171F]">Invariants:</span>
          <span>
            [{isProtected ? (guarded.rule === "precedence" ? "TRIP" : "PASS") : "OFF"}] Precedence
          </span>
          <span>
            [{isProtected ? (guarded.rule === "monotonicity" ? "TRIP" : "PASS") : "OFF"}]
            Monotonicity
          </span>
          <span>
            [{isProtected ? (guarded.rule === "bounded_convergence" ? "TRIP" : "PASS") : "OFF"}]
            Bounded Convergence
          </span>
        </div>

        <div className="rounded border border-[#DFDDD4] bg-white/80 p-2 font-mono text-[10px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-[#14171F]">
              Cryptographic Attestation · {receipt?.algorithm ?? "Ed25519"}
            </span>
            <span className="text-[#525866]">
              keyId: {receipt?.keyId ?? "n/a"} · {keyLabel}
            </span>
          </div>
          <div className="mt-1 break-all text-[#14171F]">
            <span className="text-[#525866]">payload_sha256: </span>
            {receipt?.payloadSha256 ?? "uninstrumented"}
          </div>
          <div className="mt-0.5 break-all text-[#14171F]">
            <span className="text-[#525866]">ed25519_sig: </span>
            {receipt?.signature ?? "uninstrumented"}
          </div>
        </div>

        <p className="text-[9.5px] leading-snug text-[#525866]">
          <strong>Boundary note:</strong> SpanBrake enforces deterministic oracle precedence,
          monotonicity, and bounded convergence, and does not alone catch unindexed zero-days absent
          from OSV.dev, prose risks outside declared checks, or truncated OSV sets above 25
          advisories (which fail closed).
        </p>
      </div>
    </article>
  );
}
