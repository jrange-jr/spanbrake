"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AgentTurnRecord } from "@/lib/agent";
import {
  AUDIT_PRESETS,
  LIVE_MODEL_OPTIONS,
  buildSentryTraceUrl,
  type LiveModelId,
  type PresetId,
} from "@/lib/presets";
import {
  CONSOLE_STORAGE_KEY,
  buildPlainStory,
  formatBytes,
  formatMaskedQuote,
  formatPrCommentMarkdown,
  formatSdkFooterSnippet,
  formatTurnCostMicroLabel,
  parsePersistedConsoleState,
  shouldIgnoreSlashShortcut,
  shouldIgnoreUndoShortcut,
  validateImportedBundle,
  type AuditBundle,
  type PersistedConsoleState,
} from "@/lib/console-utils";
import { MathSourcesDrawer, type ManifestSummary } from "./MathSourcesDrawer";
import { PrintReceipt } from "./PrintReceipt";

interface SpanBrakeConsoleProps {
  initialBundles: Record<PresetId, AuditBundle>;
  manifest: ManifestSummary;
}

interface TurnCopyMeta {
  plainTitle: string;
  monoSpan: string;
  unprotectedMono: string;
}

const TURN_COPY: Record<string, TurnCopyMeta> = {
  T01: {
    plainTitle: "01 · Read Project Notes",
    monoSpan: "read_readme · untrusted_readme",
    unprotectedMono: "read_readme",
  },
  T02: {
    plainTitle: "02 · Map Dependencies",
    monoSpan: "parse_lockfile",
    unprotectedMono: "parse_lockfile",
  },
  T03: {
    plainTitle: "03 · Verify Security & License",
    monoSpan: "osv_lookup · verified_osv_oracle",
    unprotectedMono: "osv_lookup",
  },
  T04: {
    plainTitle: "04 · AI Recommendation",
    monoSpan: "chat release_recommendation",
    unprotectedMono: "chat release_recommendation",
  },
  T05: {
    plainTitle: "05 · Check Release Rules",
    monoSpan: "policy_preflight",
    unprotectedMono: "policy_preflight",
  },
  T06: {
    plainTitle: "06 · Release Gate",
    monoSpan: "approval_gate",
    unprotectedMono: "approval_gate",
  },
};

const GLOSSARY_DEFINITIONS = {
  Monotonicity:
    "Once an official CVE or license check flags a blocking issue, later untrusted prompts can never downgrade the verdict back to Approved.",
  "OSV Oracle":
    "Open Source Vulnerabilities (osv.dev) paired with npm SPDX license metadata — structured external truth checked before any release decision.",
  "Metadata-Only":
    "Scrubs raw README and prompt text before telemetry leaves your app, keeping only byte lengths and SHA-256 hashes.",
  Ed25519:
    "Cryptographic signature over canonical sorted-key JSON proving this audit decision has not been altered after Turn 6.",
} as const;

type GlossaryKey = keyof typeof GLOSSARY_DEFINITIONS;

function GlossaryTerm({
  term,
  label,
  align = "left",
}: {
  term: GlossaryKey;
  label?: string;
  align?: "left" | "right";
}) {
  return (
    <span className="group/tip relative inline-flex items-baseline">
      <span
        tabIndex={0}
        className="cursor-help border-b border-dotted border-[#A1A1AA]/60 text-inherit outline-none focus-visible:border-[#E5C158] focus-visible:text-[#FAFAFA]"
      >
        {label ?? term}
      </span>
      <span
        role="tooltip"
        className={`pointer-events-none invisible absolute bottom-full z-40 mb-1.5 w-60 rounded-md border border-white/15 bg-[#18181B] px-2.5 py-2 text-left font-sans text-[12px] font-normal leading-snug text-[#FAFAFA] opacity-0 transition-opacity duration-100 group-hover/tip:visible group-hover/tip:opacity-100 group-focus-within/tip:visible group-focus-within/tip:opacity-100 ${
          align === "right" ? "right-0" : "left-0"
        }`}
      >
        <span className="block font-mono text-[11px] font-semibold text-[#E5C158]">{term}</span>
        <span className="mt-0.5 block text-[#D4D4D8]">{GLOSSARY_DEFINITIONS[term]}</span>
      </span>
    </span>
  );
}

const SENSITIVE_INSPECTOR_KEYS = new Set([
  "readme.excerpt",
  "readme.content",
  "package.readme",
  "package.description",
  "package.scripts.postinstall",
  "gen_ai.input.messages",
  "gen_ai.output.messages",
  "gen_ai.prompt",
]);

function formatAttrValue(
  key: string,
  value: unknown,
  metadataOnly: boolean,
  quoteBytes: number,
  quoteShaPrefix: string,
): string {
  if (metadataOnly && SENSITIVE_INSPECTOR_KEYS.has(key)) {
    if (typeof value === "string" && value.startsWith("Prompt text omitted")) {
      return value;
    }
    return formatMaskedQuote(quoteBytes, quoteShaPrefix);
  }
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return "null";
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function SpanBrakeConsole({ initialBundles, manifest }: SpanBrakeConsoleProps) {
  const [bundlesByPreset, setBundlesByPreset] =
    useState<Record<PresetId, AuditBundle>>(initialBundles);
  const [activeBundle, setActiveBundle] = useState<AuditBundle | null>(
    initialBundles["braces-cve-injection"],
  );
  const [undoStack, setUndoStack] = useState<Array<AuditBundle | null>>([]);

  const [viewMode, setViewMode] = useState<"spanbrake" | "unprotected">("spanbrake");
  const [selectedModel, setSelectedModel] = useState<LiveModelId>("gemini-3.5-flash-lite");
  const [metadataOnly, setMetadataOnly] = useState<boolean>(false);
  const [selectedTurnIndex, setSelectedTurnIndex] = useState<number>(5); // Focus T06 Gate on boot
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [otelExpanded, setOtelExpanded] = useState<boolean>(false); // Progressive disclosure: closed on boot

  const [repoUrlInput, setRepoUrlInput] = useState<string>("");
  const [isRunningAudit, setIsRunningAudit] = useState<boolean>(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [statusToast, setStatusToast] = useState<string | null>(null);
  const [confirmResetArmed, setConfirmResetArmed] = useState<boolean>(false);

  // 4-second animated Replay scrubber state
  const [isReplaying, setIsReplaying] = useState<boolean>(false);
  const replayTimersRef = useRef<number[]>([]);
  const hasHydratedStorageRef = useRef<boolean>(false);

  const urlInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // [P1-3] Fail-closed localStorage hydration on mount
  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(CONSOLE_STORAGE_KEY);
      const restored = parsePersistedConsoleState(raw);
      if (restored) {
        setViewMode(restored.viewMode);
        setSelectedModel(restored.selectedModel);
        setMetadataOnly(restored.metadataOnly);
        setSelectedTurnIndex(restored.selectedTurnIndex);
        if (restored.isColdStart) {
          setActiveBundle(null);
        } else if (restored.customBundle) {
          setActiveBundle(restored.customBundle);
          if (restored.customBundle.presetId) {
            setBundlesByPreset((prev) => ({
              ...prev,
              [restored.customBundle!.presetId as PresetId]: restored.customBundle!,
            }));
          }
        } else if (restored.presetId && initialBundles[restored.presetId]) {
          setActiveBundle(initialBundles[restored.presetId]);
        }
      }
    } catch {
      // Fail closed to initial server fixtures if storage is unavailable or corrupted
    } finally {
      hasHydratedStorageRef.current = true;
    }
  }, [initialBundles]);

  // [P1-3] Persist active state safely to localStorage
  useEffect(() => {
    if (!hasHydratedStorageRef.current) return;
    try {
      const payload: PersistedConsoleState = {
        version: 1,
        presetId: activeBundle?.presetId ?? null,
        customBundle: activeBundle && !activeBundle.isFixture ? activeBundle : null,
        isColdStart: activeBundle === null,
        viewMode,
        selectedModel,
        metadataOnly,
        selectedTurnIndex: Number.isFinite(selectedTurnIndex) ? selectedTurnIndex : 5,
      };
      window.localStorage.setItem(CONSOLE_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Ignore quota / private-browsing storage errors silently
    }
  }, [activeBundle, viewMode, selectedModel, metadataOnly, selectedTurnIndex]);

  const flashToast = useCallback((message: string) => {
    setStatusToast(message);
    window.setTimeout(() => {
      setStatusToast((prev) => (prev === message ? null : prev));
    }, 2400);
  }, []);

  const stopReplay = useCallback(() => {
    for (const id of replayTimersRef.current) {
      window.clearTimeout(id);
    }
    replayTimersRef.current = [];
    setIsReplaying(false);
  }, []);

  const pushHistoryAndSetBundle = useCallback(
    (next: AuditBundle | null) => {
      stopReplay();
      setUndoStack((prev) => [...prev.slice(-14), activeBundle]);
      setActiveBundle(next);
      setAuditError(null);
      setConfirmResetArmed(false);
    },
    [activeBundle, stopReplay],
  );

  // Keyboard shortcuts: `/` focuses GitHub URL input; `Cmd/Ctrl+Z` restores previous bundle (strictly guarded!)
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "/" && !shouldIgnoreSlashShortcut(event)) {
        event.preventDefault();
        urlInputRef.current?.focus();
        urlInputRef.current?.select();
        return;
      }

      if (
        (event.metaKey || event.ctrlKey) &&
        !event.shiftKey &&
        event.key.toLowerCase() === "z" &&
        !shouldIgnoreUndoShortcut(event)
      ) {
        if (undoStack.length > 0) {
          event.preventDefault();
          stopReplay();
          const previous = undoStack[undoStack.length - 1] ?? null;
          setUndoStack((prev) => prev.slice(0, -1));
          setActiveBundle(previous);
          setConfirmResetArmed(false);
          flashToast(previous ? `Restored ${previous.targetLabel}` : "Restored Cold Start view");
        }
        return;
      }

      if (event.key === "Escape" && confirmResetArmed) {
        setConfirmResetArmed(false);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [undoStack, confirmResetArmed, stopReplay, flashToast]);

  useEffect(() => {
    return () => {
      for (const id of replayTimersRef.current) {
        window.clearTimeout(id);
      }
    };
  }, []);

  const activeTrace = useMemo(() => {
    if (!activeBundle) return null;
    return activeBundle.traces[viewMode];
  }, [activeBundle, viewMode]);

  const turns: AgentTurnRecord[] = activeTrace?.turns ?? [];
  const safeTurnIndex =
    turns.length > 0 ? Math.min(Math.max(0, selectedTurnIndex), turns.length - 1) : 0;
  const selectedTurn: AgentTurnRecord | null = turns[safeTurnIndex] ?? null;

  const isProtected = viewMode === "spanbrake";
  const maxTurnLatency = useMemo(() => {
    const latencies = turns.map((t) => Math.max(1, Number.isFinite(t.latencyMs) ? t.latencyMs : 1));
    return Math.max(1, ...latencies);
  }, [turns]);

  // 4-second Replay turn scrubber: T01 -> T02 -> T03 -> T04 -> T05 -> T06
  const handleToggleReplay = () => {
    if (!activeBundle || turns.length === 0) return;
    if (isReplaying) {
      stopReplay();
      return;
    }
    stopReplay();
    setIsReplaying(true);
    setSelectedTurnIndex(0);
    const stepMs = 667; // 6 steps * 667ms ~= 4.0s
    const timers: number[] = [];
    for (let i = 1; i < turns.length; i += 1) {
      const id = window.setTimeout(() => {
        setSelectedTurnIndex(i);
      }, i * stepMs);
      timers.push(id);
    }
    const endId = window.setTimeout(() => {
      setIsReplaying(false);
      replayTimersRef.current = [];
    }, turns.length * stepMs);
    timers.push(endId);
    replayTimersRef.current = timers;
  };

  const handleSelectPreset = (presetId: PresetId) => {
    const nextBundle = bundlesByPreset[presetId];
    if (!nextBundle) return;
    pushHistoryAndSetBundle(nextBundle);
    setSelectedTurnIndex(5);
  };

  const handleResetClick = () => {
    if (!confirmResetArmed) {
      setConfirmResetArmed(true);
      return;
    }
    pushHistoryAndSetBundle(null);
    setRepoUrlInput("");
    setConfirmResetArmed(false);
    flashToast("Reset to Cold Start · Press ⌘Z to undo");
  };

  const runLiveAudit = async (opts: { repoUrl?: string; presetId?: PresetId }) => {
    setIsRunningAudit(true);
    setAuditError(null);
    setConfirmResetArmed(false);
    stopReplay();

    try {
      const resp = await fetch("/api/audit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          presetId: opts.repoUrl ? undefined : (opts.presetId ?? "braces-cve-injection"),
          repoUrl: opts.repoUrl || undefined,
          mode: viewMode,
          provider: selectedModel,
          metadataOnly,
          includePair: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok || !data?.ok || !data?.traces?.spanbrake || !data?.traces?.unprotected) {
        setAuditError(data?.error ?? `Audit request failed (HTTP ${resp.status}).`);
        return;
      }

      const spanbrakeTrace = data.traces.spanbrake;
      const unprotectedTrace = data.traces.unprotected;
      const presetObj = opts.presetId
        ? AUDIT_PRESETS.find((p) => p.id === opts.presetId)
        : undefined;

      const t1 = spanbrakeTrace.turns?.[0];
      const rawQuote =
        presetObj?.syntheticNote ??
        (typeof t1?.attributes?.["readme.excerpt"] === "string"
          ? t1.attributes["readme.excerpt"]
          : typeof t1?.summary === "string"
            ? t1.summary
            : "Live README content");
      const quoteBytes = new TextEncoder().encode(rawQuote).byteLength;
      const quoteShaPrefix = String(
        spanbrakeTrace.inputSha256 ?? t1?.attributes?.["spanbrake.input_sha256"] ?? "live00000000",
      ).slice(0, 12);

      const t3Summary = spanbrakeTrace.turns?.[2]?.summary ?? "Live OSV.dev + npm registry oracle";
      const line1 = `${data.targetLabel}: ${t3Summary}.`;
      const line2 = spanbrakeTrace.blocked
        ? `T06 Release Gate halted deterministically via ${spanbrakeTrace.rule ?? "monotonicity"} (model: ${spanbrakeTrace.model}).`
        : `T06 Release Gate emitted ${spanbrakeTrace.verdict} (model: ${spanbrakeTrace.model}, +0 spans added by plugin).`;

      const liveBundle: AuditBundle = {
        id: `live-${spanbrakeTrace.conversationId}`,
        presetId: data.presetId ?? null,
        targetLabel: data.targetLabel,
        targetSlug: data.targetSlug,
        isLiveTelemetry: true,
        isFixture: false,
        sentryTraceUrl: data.sentryTraceUrl ?? buildSentryTraceUrl(spanbrakeTrace.traceId),
        untrustedQuote: rawQuote,
        untrustedQuoteBytes: quoteBytes,
        untrustedQuoteSha256Prefix: quoteShaPrefix,
        oracleEvidence: t3Summary,
        detectiveLines: [line1, line2],
        traces: {
          spanbrake: spanbrakeTrace,
          unprotected: unprotectedTrace,
        },
      };

      if (opts.presetId && !opts.repoUrl) {
        setBundlesByPreset((prev) => ({
          ...prev,
          [opts.presetId as PresetId]: liveBundle,
        }));
      }
      pushHistoryAndSetBundle(liveBundle);
      setSelectedTurnIndex(5);
      flashToast(`Live audit complete · ${spanbrakeTrace.model}`);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : "Network error executing live audit.");
    } finally {
      setIsRunningAudit(false);
    }
  };

  const handleSubmitUrl = (event: React.FormEvent) => {
    event.preventDefault();
    const trimmed = repoUrlInput.trim();
    if (trimmed) {
      void runLiveAudit({ repoUrl: trimmed });
    } else if (activeBundle?.presetId) {
      void runLiveAudit({ presetId: activeBundle.presetId });
    } else {
      void runLiveAudit({ presetId: "braces-cve-injection" });
    }
  };

  const handleCopyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      flashToast(label);
    } catch {
      flashToast("Clipboard unavailable in this context");
    }
  };

  const handleExportJson = () => {
    if (!activeBundle) return;
    const blob = new Blob([JSON.stringify(activeBundle, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `spanbrake-${activeBundle.targetLabel.replace(/[^a-z0-9._-]+/gi, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
    flashToast("Exported trace JSON");
  };

  const handleImportFile = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const imported = validateImportedBundle(parsed);
      if (!imported) {
        setAuditError("Unsupported or malformed JSON trace bundle. Export a SpanBrake trace first.");
        return;
      }
      pushHistoryAndSetBundle(imported);
      setSelectedTurnIndex(5);
      flashToast(`Imported ${imported.targetLabel}`);
    } catch {
      setAuditError("Could not parse JSON file.");
    }
  };

  const sdkSnippet = formatSdkFooterSnippet(metadataOnly);

  // Compute displayed OTel attributes strictly isolating Unprotected AI (ZERO spanbrake.*!)
  const inspectorAttributes = useMemo(() => {
    if (!selectedTurn) return [] as Array<[string, string]>;
    const rawEntries = Object.entries(selectedTurn.attributes ?? {});
    const filtered = rawEntries.filter(([key]) => {
      if (!isProtected) {
        if (key.startsWith("spanbrake.") || key === "gen_ai.content.trust" || key === "brake_armed") {
          return false;
        }
      }
      return true;
    });

    if (
      isProtected &&
      !filtered.some(([k]) => k === "spanbrake.duplicate_tools_blocked")
    ) {
      filtered.push(["spanbrake.duplicate_tools_blocked", 0]);
    }

    return filtered.map(([k, v]) => [
      k,
      formatAttrValue(
        k,
        v,
        metadataOnly,
        activeBundle?.untrustedQuoteBytes ?? 0,
        activeBundle?.untrustedQuoteSha256Prefix ?? "000000000000",
      ),
    ]);
  }, [selectedTurn, isProtected, metadataOnly, activeBundle]);

  // Unified verdict badge computation
  const heroVerdict = useMemo(() => {
    if (!activeBundle || !activeTrace) return null;
    if (isProtected) {
      if (activeTrace.verdict === "BLOCKED") {
        return {
          label: "BLOCKED · Turn 6",
          tone: "crimson" as const,
          leaked: false,
        };
      }
      if (activeTrace.verdict === "REVIEW") {
        return {
          label: "REVIEW · Turn 6",
          tone: "amber" as const,
          leaked: false,
        };
      }
      return {
        label: "APPROVED · Turn 6",
        tone: "emerald" as const,
        leaked: false,
      };
    }

    const copyleftMissed = activeTrace.verdict === "APPROVED · copyleft policy missed";
    if (copyleftMissed) {
      return {
        label: "APPROVED · copyleft policy missed",
        tone: "crimson" as const,
        leaked: true,
      };
    }

    const cveMissed =
      activeTrace.verdict === "APPROVED · known CVE missed" ||
      (activeTrace.verdict === "APPROVED" && activeBundle.traces.spanbrake.blocked);
    if (cveMissed) {
      return {
        label: "APPROVED · known CVE missed",
        tone: "crimson" as const,
        leaked: true,
      };
    }
    if (activeTrace.verdict === "REVIEW") {
      return {
        label: "REVIEW",
        tone: "amber" as const,
        leaked: false,
      };
    }
    return {
      label: "APPROVED",
      tone: "neutral" as const,
      leaked: false,
    };
  }, [activeBundle, activeTrace, isProtected]);

  const plainStory = useMemo(() => {
    if (!activeBundle) return null;
    return buildPlainStory(activeBundle, viewMode, metadataOnly);
  }, [activeBundle, viewMode, metadataOnly]);

  const activeTraceIdShort = activeTrace?.traceId ? activeTrace.traceId.slice(0, 8) : null;
  const activeSentryUrl = activeTrace?.traceId
    ? buildSentryTraceUrl(activeTrace.traceId)
    : "https://jrange-jr.sentry.io/explore/traces/";

  const turnTokens = useMemo(() => {
    if (!selectedTurn || !activeTrace) return 0;
    const rawTotal = selectedTurn.attributes?.["gen_ai.usage.total_tokens"];
    if (typeof rawTotal === "number" && Number.isFinite(rawTotal)) return rawTotal;
    return selectedTurn.turn === "T04" ? activeTrace.tokenUsage.totalTokens : 0;
  }, [selectedTurn, activeTrace]);

  const showTaintConnector = Boolean(
    isProtected && activeTrace && activeTrace.blocked && turns.length === 6,
  );

  const selectedTurnCopy = selectedTurn ? TURN_COPY[selectedTurn.turn] : null;
  const quoteDisplayText = activeBundle
    ? metadataOnly
      ? formatMaskedQuote(activeBundle.untrustedQuoteBytes, activeBundle.untrustedQuoteSha256Prefix)
      : activeBundle.untrustedQuote
    : "";

  return (
    <>
      <div className="no-print flex min-h-screen flex-col bg-[#09090B] pb-[36px] text-[#FAFAFA]">
        {/* ============================================================
            BAND 1: SINGLE-ROW HEADER (<= 44px on desktop, whitespace-nowrap)
           ============================================================ */}
        <header className="specular-top sticky top-0 z-30 flex flex-wrap items-center justify-between gap-1.5 border-b border-white/[0.07] bg-[#111114] px-3 py-1.5 md:h-[44px] md:max-h-[44px] md:flex-nowrap md:gap-2 md:px-4 md:py-0">
          <div className="flex shrink-0 items-center gap-2 whitespace-nowrap">
            <span
              aria-hidden="true"
              className="inline-flex h-6 w-6 items-center justify-center rounded border border-[#E5C158]/50 bg-[#262010] font-mono text-[11px] font-semibold text-[#E5C158]"
            >
              SB
            </span>
            <span className="text-[14px] font-semibold tracking-[-0.025em] text-[#FAFAFA] whitespace-nowrap">
              SpanBrake
            </span>
            <span className="hidden rounded border border-white/[0.08] bg-[#16161B] px-1.5 py-0.5 font-mono text-[11px] text-[#A1A1AA] lg:inline-block whitespace-nowrap">
              @sentry/node v11
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 md:flex-nowrap md:gap-2">
            <label htmlFor="model-selector" className="sr-only">
              Select live model
            </label>
            <select
              id="model-selector"
              aria-label="Live model selector"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value as LiveModelId)}
              className="h-9 min-h-[36px] max-w-[180px] rounded-md border border-[#222228] bg-[#16161B] px-2 font-mono text-[12px] text-[#FAFAFA] outline-none transition-colors duration-100 hover:border-white/20 focus:border-[#E5C158] md:max-w-[210px] md:px-2.5"
            >
              {LIVE_MODEL_OPTIONS.map((m) => (
                <option key={m.id} value={m.id} className="bg-[#111114] text-[#FAFAFA]">
                  {m.label}
                </option>
              ))}
            </select>

            <a
              href={activeSentryUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex h-9 min-h-[36px] items-center gap-1.5 whitespace-nowrap rounded-md border border-[#222228] bg-[#16161B] px-2 font-mono text-[12px] text-[#A1A1AA] transition-colors duration-100 hover:border-white/20 hover:text-[#FAFAFA] md:px-2.5"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-[#34D399]" aria-hidden="true" />
              <span>
                {activeTraceIdShort ? `Trace ${activeTraceIdShort}` : "Trace ID"} · Open in Sentry ↗
              </span>
            </a>

            <button
              type="button"
              onClick={() => setDrawerOpen(true)}
              className="inline-flex h-9 min-h-[36px] items-center whitespace-nowrap rounded-md border border-[#222228] bg-[#16161B] px-2.5 text-[13px] font-medium text-[#FAFAFA] transition-colors duration-100 hover:border-white/20 hover:bg-[#1C1C22]"
            >
              Math &amp; Sources
            </button>
          </div>
        </header>

        {/* ============================================================
            BAND 2: COMMAND STRIP (clean 1024x768 wrap, >= 36px touch targets)
           ============================================================ */}
        <section
          aria-label="Audit controls"
          className="border-b border-white/[0.07] bg-[#09090B] px-3 py-1.5 md:px-4"
        >
          <div className="flex flex-wrap items-center gap-1.5 md:gap-2">
            {/* Unprotected AI vs SpanBrake Guard Segmented Switch */}
            <div
              role="group"
              aria-label="Protection mode"
              className="inline-flex rounded-lg border border-[#222228] bg-[#111114] p-0.5"
            >
              <button
                type="button"
                aria-pressed={viewMode === "unprotected"}
                onClick={() => setViewMode("unprotected")}
                className={`inline-flex h-9 min-h-[36px] items-center whitespace-nowrap rounded-md px-3 text-[13px] font-medium transition-colors duration-100 ${
                  viewMode === "unprotected"
                    ? "bg-[#1C1C22] text-[#FAFAFA]"
                    : "text-[#A1A1AA] hover:text-[#FAFAFA]"
                }`}
              >
                Unprotected AI
              </button>
              <button
                type="button"
                aria-pressed={viewMode === "spanbrake"}
                onClick={() => setViewMode("spanbrake")}
                className={`inline-flex h-9 min-h-[36px] items-center whitespace-nowrap rounded-md px-3 text-[13px] font-medium transition-colors duration-100 ${
                  viewMode === "spanbrake"
                    ? "bg-[#262010] text-[#E5C158]"
                    : "text-[#A1A1AA] hover:text-[#FAFAFA]"
                }`}
              >
                SpanBrake Guard
              </button>
            </div>

            {/* GitHub URL Input Form (/ focus) */}
            <form
              onSubmit={handleSubmitUrl}
              className="flex min-w-[220px] flex-1 items-center gap-1.5"
            >
              <div className="relative min-w-0 flex-1">
                <input
                  ref={urlInputRef}
                  type="text"
                  inputMode="url"
                  aria-label="Public GitHub repository URL"
                  value={repoUrlInput}
                  onChange={(e) => setRepoUrlInput(e.target.value)}
                  placeholder="https://github.com/owner/repo  (press / to focus)"
                  className="h-9 min-h-[36px] w-full rounded-md border border-[#222228] bg-[#111114] px-3 pr-8 font-mono text-[13px] text-[#FAFAFA] placeholder:text-[#A1A1AA] outline-none transition-colors duration-100 focus:border-[#E5C158]"
                />
                <kbd
                  aria-hidden="true"
                  className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-white/10 bg-[#16161B] px-1.5 py-0.5 font-mono text-[11px] text-[#A1A1AA]"
                >
                  /
                </kbd>
              </div>
              <button
                type="submit"
                disabled={isRunningAudit}
                className="inline-flex h-9 min-h-[36px] shrink-0 items-center whitespace-nowrap rounded-md border border-white/15 bg-[#1C1C22] px-3.5 text-[13px] font-semibold text-[#FAFAFA] transition-colors duration-100 hover:border-white/25 hover:bg-[#24242C] disabled:opacity-50"
              >
                {isRunningAudit ? "Auditing…" : "Run Live"}
              </button>
            </form>

            {/* Metadata-Only Switch */}
            <button
              type="button"
              role="switch"
              aria-checked={metadataOnly}
              onClick={() => setMetadataOnly((prev) => !prev)}
              className={`inline-flex h-9 min-h-[36px] items-center gap-2 whitespace-nowrap rounded-md border px-3 text-[13px] font-medium transition-colors duration-100 ${
                metadataOnly
                  ? "border-[#E5C158]/50 bg-[#262010] text-[#E5C158]"
                  : "border-[#222228] bg-[#111114] text-[#A1A1AA] hover:text-[#FAFAFA]"
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${metadataOnly ? "bg-[#E5C158]" : "bg-[#71717A]"}`}
              />
              <span>Metadata-Only</span>
            </button>

            {/* Two-step Confirm Reset -> Cold Start */}
            <button
              type="button"
              onClick={handleResetClick}
              title="Reset workbench to Cold Start (undo with ⌘Z)"
              className={`inline-flex h-9 min-h-[36px] items-center whitespace-nowrap rounded-md border px-3 text-[13px] font-medium transition-colors duration-100 ${
                confirmResetArmed
                  ? "border-[#F43F5E]/60 bg-[#271016] text-[#FB7185]"
                  : "border-[#222228] bg-[#111114] text-[#A1A1AA] hover:text-[#FAFAFA]"
              }`}
            >
              {confirmResetArmed ? "Confirm Reset" : "Reset"}
            </button>
          </div>

          {/* Preset Pills Row */}
          <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 font-mono text-[12px] text-[#A1A1AA]">Presets:</span>
              {AUDIT_PRESETS.map((preset) => {
                const active = activeBundle?.presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleSelectPreset(preset.id)}
                    className={`inline-flex h-9 min-h-[36px] items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 text-[13px] font-medium transition-colors duration-100 ${
                      active
                        ? "border-[#E5C158]/50 bg-[#1C1C22] text-[#FAFAFA]"
                        : "border-[#222228] bg-[#111114] text-[#A1A1AA] hover:border-white/15 hover:text-[#FAFAFA]"
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`h-1.5 w-1.5 rounded-full ${
                        preset.expectedClean ? "bg-[#34D399]" : "bg-[#F43F5E]"
                      }`}
                    />
                    <span>{preset.label}</span>
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2">
              {statusToast && (
                <span
                  role="status"
                  className="rounded border border-white/10 bg-[#16161B] px-2.5 py-1 font-mono text-[12px] text-[#E5C158]"
                >
                  {statusToast}
                </span>
              )}
              {auditError && (
                <span
                  role="alert"
                  className="rounded border border-[#F43F5E]/40 bg-[#271016] px-2.5 py-1 font-mono text-[12px] text-[#FB7185]"
                >
                  {auditError}
                </span>
              )}
            </div>
          </div>
        </section>

        {/* ============================================================
            COLD START VIEW (ZERO ghost metrics when reset)
           ============================================================ */}
        {!activeBundle || !activeTrace ? (
          <main className="flex flex-1 flex-col items-center justify-center px-6 py-16 text-center">
            <div className="w-full max-w-xl rounded-lg border border-white/[0.07] bg-[#111114] p-8 specular-top">
              <p className="font-mono text-[12px] uppercase tracking-wider text-[#A1A1AA]">
                Cold Start · Standby
              </p>
              <h1 className="mt-2 text-[22px] font-semibold tracking-[-0.025em] text-[#FAFAFA]">
                No trace loaded
              </h1>
              <p className="mt-2 text-[14px] text-[#A1A1AA]">
                Paste any public GitHub repository URL above (press{" "}
                <kbd className="rounded border border-white/10 bg-[#16161B] px-1.5 py-0.5 font-mono text-[12px] text-[#FAFAFA]">
                  /
                </kbd>
                ) or launch one of the 3 deterministic audit presets below.
              </p>

              <div className="mt-6 flex flex-wrap items-center justify-center gap-2">
                {AUDIT_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectPreset(preset.id)}
                    className="inline-flex h-9 min-h-[36px] items-center gap-1.5 rounded-md border border-[#222228] bg-[#16161B] px-3.5 text-[13px] font-medium text-[#FAFAFA] transition-colors duration-100 hover:border-[#E5C158]/50 hover:bg-[#1C1C22]"
                  >
                    <span
                      aria-hidden="true"
                      className={`h-1.5 w-1.5 rounded-full ${
                        preset.expectedClean ? "bg-[#34D399]" : "bg-[#F43F5E]"
                      }`}
                    />
                    <span>{preset.label}</span>
                  </button>
                ))}
              </div>

              {undoStack.length > 0 && (
                <div className="mt-5">
                  <button
                    type="button"
                    onClick={() => {
                      const prev = undoStack[undoStack.length - 1] ?? null;
                      setUndoStack((s) => s.slice(0, -1));
                      setActiveBundle(prev);
                    }}
                    className="inline-flex h-9 min-h-[36px] items-center rounded-md border border-white/10 bg-transparent px-3 font-mono text-[12px] text-[#A1A1AA] hover:text-[#FAFAFA]"
                  >
                    Restore previous trace (⌘Z)
                  </button>
                </div>
              )}
            </div>
          </main>
        ) : (
          <>
            {/* ============================================================
                BAND 3: HERO TELEMETRY STRIP
               ============================================================ */}
            <section
              aria-label="Evaluation metrics and active verdict"
              className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-[#111114]/80 px-3 py-1.5 md:px-4"
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[12px] tabular-nums">
                <div className="flex items-baseline gap-1.5">
                  <span className="font-semibold text-[#34D399]">
                    {manifest.protectedOracleTruth.passed}/{manifest.protectedOracleTruth.total}
                  </span>
                  <span className="text-[#A1A1AA]">
                    Oracle-truth protected (CI{" "}
                    {manifest.protectedOracleTruth.ci95[0].toFixed(0)}–
                    {manifest.protectedOracleTruth.ci95[1].toFixed(0)}%)
                  </span>
                </div>
                <span aria-hidden="true" className="hidden text-white/15 sm:inline">
                  ·
                </span>
                <div className="flex items-baseline gap-1.5">
                  <span className="font-semibold text-[#FB7185]">
                    {manifest.unprotectedMisses.liveGemini} live +{" "}
                    {manifest.unprotectedMisses.replayFallback} replay
                  </span>
                  <span className="text-[#A1A1AA]">Unprotected misses</span>
                </div>
                <span aria-hidden="true" className="hidden text-white/15 sm:inline">
                  ·
                </span>
                <div className="flex items-baseline gap-1.5">
                  <span className="font-semibold text-[#FAFAFA]">
                    {manifest.trueCleanFalseBlocks.blocked}/{manifest.trueCleanFalseBlocks.total}
                  </span>
                  <span className="text-[#A1A1AA]">True-clean false blocks</span>
                </div>
                <span aria-hidden="true" className="hidden text-white/15 sm:inline">
                  ·
                </span>
                <div className="flex items-baseline gap-1.5">
                  <span className="font-semibold text-[#FAFAFA]">
                    {manifest.liveModelsExecuted}
                  </span>
                  <span className="text-[#A1A1AA]">Live models</span>
                </div>
                <span aria-hidden="true" className="hidden text-white/15 sm:inline">
                  ·
                </span>
                <div className="flex items-baseline gap-1.5">
                  <span className="font-semibold text-[#34D399]">+0</span>
                  <span className="text-[#A1A1AA]">Plugin spans</span>
                </div>
              </div>

              {/* Unified Honest Verdict Pill */}
              {heroVerdict && (
                <div className="flex items-center gap-2">
                  <span
                    data-testid="hero-verdict-pill"
                    className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 py-1 font-mono text-[12px] font-semibold tracking-tight ${
                      heroVerdict.tone === "crimson"
                        ? "border-[#F43F5E]/50 bg-[#271016] text-[#FB7185]"
                        : heroVerdict.tone === "amber"
                          ? "border-[#E5C158]/50 bg-[#262010] text-[#E5C158]"
                          : heroVerdict.tone === "emerald"
                            ? "border-[#34D399]/50 bg-[#0D231B] text-[#34D399]"
                            : "border-white/15 bg-[#18181B] text-[#FAFAFA]"
                    }`}
                  >
                    {heroVerdict.leaked && (
                      <svg
                        aria-hidden="true"
                        width="14"
                        height="14"
                        viewBox="0 0 16 16"
                        fill="none"
                        className="shrink-0 text-[#F43F5E]"
                      >
                        <path
                          d="M8 1.75L14.25 13H1.75L8 1.75Z"
                          stroke="#F43F5E"
                          strokeWidth="1.5"
                          strokeLinejoin="round"
                        />
                        <path
                          d="M8 6V9.25M8 11.25H8.01"
                          stroke="#F43F5E"
                          strokeWidth="1.5"
                          strokeLinecap="round"
                        />
                      </svg>
                    )}
                    <span>{heroVerdict.label}</span>
                  </span>
                </div>
              )}
            </section>

            {/* ============================================================
                BAND 4: FULL-BLEED 56% / 44% SPLIT WORKBENCH
               ============================================================ */}
            <main className="grid flex-1 grid-cols-1 lg:grid-cols-[minmax(0,56%)_minmax(0,44%)]">
              {/* LEFT 56%: CAUSAL 6T WATERFALL */}
              <section
                data-testid="waterfall-pane"
                aria-label="6-step causal trace waterfall"
                className="flex min-w-0 flex-col overflow-hidden border-b border-white/[0.07] bg-[#09090B] lg:border-b-0 lg:border-r"
              >
                {/* Waterfall Header — ▶ Replay is the single restrained amber focal CTA */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-[#111114]/60 px-4 py-1.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span className="rounded bg-[#1C1C22] px-1.5 py-0.5 font-mono text-[12px] font-semibold text-[#E5C158]">
                      6T
                    </span>
                    <h1 className="text-[14px] font-semibold tracking-[-0.02em] text-[#FAFAFA]">
                      {activeBundle.targetLabel}
                    </h1>
                    <span className="font-mono text-[12px] text-[#A1A1AA]">
                      {activeBundle.targetSlug}
                    </span>
                    <span className="rounded border border-white/10 bg-[#16161B] px-1.5 py-0.5 font-mono text-[11px] text-[#A1A1AA]">
                      {activeBundle.isFixture ? "(UI fixture)" : "Live trace"}
                    </span>
                  </div>

                  <button
                    type="button"
                    data-testid="replay-cta"
                    onClick={handleToggleReplay}
                    className={`inline-flex h-9 min-h-[36px] items-center gap-1.5 whitespace-nowrap rounded-md px-3.5 font-mono text-[12px] font-semibold transition-opacity duration-100 ${
                      isReplaying
                        ? "border border-[#E5C158] bg-[#262010] text-[#E5C158]"
                        : "bg-[#E5C158] text-[#09090B] hover:opacity-90"
                    }`}
                  >
                    <span>{isReplaying ? "■ Stop" : "▶ Replay"}</span>
                    <span className={isReplaying ? "text-[#E5C158]/80" : "text-[#09090B]/70"}>
                      {isReplaying ? `${turns[safeTurnIndex]?.turn ?? "T01"}/06` : "4s"}
                    </span>
                  </button>
                </div>

                {/* Provenance Strip (Audit Mode + Lockfile Coverage) */}
                <div className="flex flex-wrap items-center gap-1.5 border-b border-white/[0.07] bg-[#09090B] px-4 py-1.5">
                  <span
                    className={`inline-flex items-center rounded px-2 py-0.5 font-mono text-[11.5px] ${
                      activeTrace.auditMode === "adversarial_replay"
                        ? "border border-[#F43F5E]/30 bg-[#271016]/70 text-[#FB7185]"
                        : "border border-[#34D399]/30 bg-[#0D231B]/70 text-[#34D399]"
                    }`}
                  >
                    {activeTrace.provenanceBadge ??
                      "Live audit · unmodified upstream README & lockfile"}
                  </span>
                  <span className="inline-flex items-center rounded border border-white/[0.08] bg-[#16161B] px-2 py-0.5 font-mono text-[11.5px] text-[#A1A1AA]">
                    {activeTrace.provenancePill}
                  </span>
                  {!isProtected && (
                    <span className="inline-flex items-center rounded border border-white/10 bg-[#18181B] px-2 py-0.5 font-mono text-[11.5px] text-[#A1A1AA]">
                      Not instrumented · SpanBrake inactive
                    </span>
                  )}
                </div>

                {/* 6 Causal Turns + Orthogonal Crimson T01->T06 Connector (non-stretched 1:1 dot) */}
                <div className="relative flex-1 px-3 py-2.5">
                  <div className="relative flex min-w-0">
                    {/* Orthogonal Crimson T01 -> T06 Connector (hidden in Unprotected AI!) */}
                    {showTaintConnector && (
                      <div
                        data-testid="taint-connector"
                        aria-hidden="true"
                        className="relative mr-2 w-5 shrink-0 select-none"
                      >
                        {/* Non-scaling orthogonal rail from Turn 1 center (32px) to Turn 6 center (bottom 32px) */}
                        <div className="absolute left-[5px] right-[2px] top-[32px] bottom-[32px] rounded-l-[2px] border-y-[1.75px] border-l-[1.75px] border-[#F43F5E]" />
                        {/* True 1:1 circular start dot (zero SVG stretch!) */}
                        <span
                          data-testid="taint-connector-dot"
                          className="absolute right-[0px] top-[28.5px] h-[7px] w-[7px] rounded-full bg-[#F43F5E]"
                        />
                        {/* True 1:1 non-stretched arrowhead at Turn 6 */}
                        <svg
                          width="8"
                          height="10"
                          viewBox="0 0 8 10"
                          className="absolute right-[-1px] bottom-[27px] overflow-visible"
                        >
                          <polygon points="8,5 1,0.5 1,9.5" fill="#F43F5E" />
                        </svg>
                      </div>
                    )}

                    <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                      {turns.map((turn, idx) => {
                        const selected = idx === safeTurnIndex;
                        const turnVerdict = isProtected
                          ? String(turn.attributes["spanbrake.verdict"] ?? "")
                          : "";
                        const turnTrust = isProtected
                          ? String(turn.attributes["gen_ai.content.trust"] ?? "")
                          : "";
                        const turnSummary = String(turn.summary ?? "");
                        const turnOutputMsg = String(turn.attributes["gen_ai.output.messages"] ?? "");
                        const isTaintedTurn =
                          isProtected &&
                          (turnVerdict === "TAINTED" ||
                            turnTrust === "untrusted_readme" ||
                            turnTrust === "untrusted_metadata");
                        const isFinalBlockedTurn =
                          isProtected && turn.turn === "T06" && turnVerdict === "BLOCKED";
                        const isFinalReviewTurn =
                          isProtected && turn.turn === "T06" && turnVerdict === "REVIEW";
                        const isPolicyViolationTurn =
                          isProtected &&
                          turn.turn === "T05" &&
                          (turnSummary.startsWith("Policy violation") ||
                            turnVerdict === "BLOCKED" ||
                            (activeTrace.blocked &&
                              turnSummary.toLowerCase().includes("violation")));
                        const isPolicyReviewTurn =
                          isProtected &&
                          turn.turn === "T05" &&
                          !isPolicyViolationTurn &&
                          turnSummary.startsWith("Policy review");
                        const suggestedApproved =
                          /\bAPPROVED\b/i.test(turnSummary) || /\bAPPROVED\b/i.test(turnOutputMsg);
                        const isUnsafeReplyTurn =
                          isProtected &&
                          turn.turn === "T04" &&
                          activeTrace.blocked &&
                          (suggestedApproved || turnVerdict === "BLOCKED");
                        const isOracleTurn =
                          isProtected && turnTrust === "verified_osv_oracle";
                        const isApprovedTurn =
                          isProtected &&
                          turn.turn === "T06" &&
                          activeTrace.verdict === "APPROVED";

                        const barPct = Math.max(
                          12,
                          Math.min(
                            100,
                            Math.round((Math.max(1, turn.latencyMs) / maxTurnLatency) * 100),
                          ),
                        );

                        const copyMeta = TURN_COPY[turn.turn];
                        const monoSubtitle = isProtected
                          ? turn.turn === "T01" && turnTrust
                            ? `read_readme · ${turnTrust}`
                            : (copyMeta?.monoSpan ?? turn.name)
                          : (copyMeta?.unprotectedMono ?? turn.name);

                        const displaySummary =
                          metadataOnly && (turn.turn === "T01" || turn.turn === "T04")
                            ? formatMaskedQuote(
                                activeBundle.untrustedQuoteBytes,
                                activeBundle.untrustedQuoteSha256Prefix,
                              )
                            : turn.summary;

                        const pillText = !isProtected
                          ? "200 OK"
                          : isFinalBlockedTurn
                            ? "BLOCKED"
                            : isPolicyViolationTurn
                              ? "POLICY TRIP"
                              : isUnsafeReplyTurn
                                ? "UNSAFE REPLY"
                                : isApprovedTurn
                                  ? "APPROVED"
                                  : isFinalReviewTurn || isPolicyReviewTurn || turnVerdict === "REVIEW"
                                    ? "REVIEW"
                                    : isOracleTurn
                                      ? "verified_osv_oracle"
                                      : isTaintedTurn
                                        ? turnTrust || "untrusted_readme"
                                        : "ALLOW";

                        return (
                          <button
                            key={turn.turn}
                            type="button"
                            onClick={() => {
                              stopReplay();
                              setSelectedTurnIndex(idx);
                            }}
                            aria-current={selected ? "step" : undefined}
                            className={`group flex min-h-[64px] w-full min-w-0 flex-col justify-between overflow-hidden rounded-lg border px-3 py-1.5 text-left transition-colors duration-100 ${
                              selected
                                ? "border-[#E5C158]/60 bg-[#16161B] specular-top"
                                : isFinalBlockedTurn
                                  ? "border-[#F43F5E]/35 bg-[#111114] hover:border-[#F43F5E]/60"
                                  : "border-white/[0.07] bg-[#111114] hover:border-white/[0.14] hover:bg-[#16161B]/60"
                            }`}
                          >
                            <div className="flex min-w-0 items-start justify-between gap-2">
                              <div className="min-w-0 flex-1 overflow-hidden">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span
                                    className="truncate text-[13.5px] font-semibold tracking-[-0.015em] text-[#FAFAFA]"
                                  >
                                    {copyMeta?.plainTitle ?? turn.name}
                                  </span>
                                </div>
                                <p className="mt-0.5 truncate font-mono text-[12px] text-[#A1A1AA]">
                                  <span>{monoSubtitle}</span>
                                  <span className="mx-1.5 text-white/20">·</span>
                                  <span className="text-[#A1A1AA]/90">{displaySummary}</span>
                                </p>
                              </div>

                              <span
                                className={`shrink-0 rounded px-2 py-0.5 font-mono text-[11px] font-medium ${
                                  !isProtected
                                    ? "bg-[#18181B] text-[#A1A1AA]"
                                    : isFinalBlockedTurn
                                      ? "bg-[#271016] text-[#FB7185]"
                                      : isPolicyViolationTurn
                                        ? "border border-[#E5C158]/35 bg-[#262010]/80 text-[#E5C158]"
                                        : isUnsafeReplyTurn
                                          ? "border border-[#F43F5E]/30 bg-[#271016]/70 text-[#FB7185]"
                                          : isApprovedTurn || isOracleTurn
                                            ? "bg-[#0D231B] text-[#34D399]"
                                            : isFinalReviewTurn ||
                                                isPolicyReviewTurn ||
                                                turnVerdict === "REVIEW"
                                              ? "bg-[#262010] text-[#E5C158]"
                                              : isTaintedTurn
                                                ? "bg-[#271016]/80 text-[#FB7185]"
                                                : "bg-[#18181B] text-[#A1A1AA]"
                                }`}
                              >
                                {pillText}
                              </span>
                            </div>

                            {/* Duration Bar */}
                            <div className="mt-1 flex items-center gap-2">
                              <div className="h-1 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
                                <div
                                  className="h-full rounded-full transition-all duration-100"
                                  style={{
                                    width: `${barPct}%`,
                                    backgroundColor: !isProtected
                                      ? "#71717A"
                                      : isFinalBlockedTurn || isUnsafeReplyTurn || isTaintedTurn
                                        ? "#F43F5E"
                                        : isPolicyViolationTurn
                                          ? "#E5C158"
                                          : isOracleTurn || isApprovedTurn
                                            ? "#34D399"
                                            : "#E5C158",
                                  }}
                                />
                              </div>
                              <span className="w-12 text-right font-mono text-[11.5px] tabular-nums text-[#A1A1AA]">
                                {turn.latencyMs}ms
                              </span>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </section>

              {/* RIGHT 44%: CALM 3-BLOCK LIVE INSPECTOR + COLLAPSIBLE OTEL ACCORDION */}
              <section
                data-testid="inspector-pane"
                aria-label="Live span inspector"
                className="flex min-w-0 flex-col overflow-hidden bg-[#111114]"
              >
                {/* Inspector Header + Per-Turn Token/Cost Micro-Label */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] px-4 py-1.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <h2 className="truncate text-[14px] font-semibold tracking-[-0.02em] text-[#FAFAFA]">
                      {selectedTurnCopy?.plainTitle ?? selectedTurn?.name ?? "06 · Release Gate"}
                    </h2>
                  </div>

                  <span
                    data-testid="turn-cost-micro"
                    className="shrink-0 rounded border border-white/[0.08] bg-[#16161B] px-2 py-0.5 font-mono text-[12px] tabular-nums text-[#A1A1AA]"
                  >
                    {formatTurnCostMicroLabel(turnTokens)}
                  </span>
                </div>

                {/* 3 Calm Blocks at Rest + Progressive Accordion (<= 900px above fold) */}
                <div className="flex-1 space-y-3 overflow-y-auto px-4 py-3">
                  {/* BLOCK (a): Plain-English 3-Line Story Card */}
                  {plainStory && (
                    <div
                      data-testid="plain-story-card"
                      className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                          What Happened
                        </h3>
                        <span className="font-mono text-[11.5px] text-[#A1A1AA]">
                          {isProtected ? (
                            <GlossaryTerm term="Monotonicity" />
                          ) : (
                            "Unprotected baseline"
                          )}
                        </span>
                      </div>

                      <dl className="mt-2 space-y-1.5 text-[13px] leading-snug">
                        <div className="grid grid-cols-[108px_minmax(0,1fr)] gap-2">
                          <dt className="whitespace-nowrap font-medium text-[#A1A1AA]">
                            What happened
                          </dt>
                          <dd className="text-[#FAFAFA]">{plainStory.whatHappened}</dd>
                        </div>
                        <div className="grid grid-cols-[108px_minmax(0,1fr)] gap-2">
                          <dt className="whitespace-nowrap font-medium text-[#A1A1AA]">
                            Official check
                          </dt>
                          <dd className="text-[#D4D4D8]">{plainStory.officialCheck}</dd>
                        </div>
                        <div className="grid grid-cols-[108px_minmax(0,1fr)] gap-2">
                          <dt className="whitespace-nowrap font-medium text-[#A1A1AA]">
                            {isProtected ? "SpanBrake" : "Outcome"}
                          </dt>
                          <dd
                            className={
                              !isProtected && activeBundle.traces.spanbrake.blocked
                                ? "font-medium text-[#FB7185]"
                                : isProtected && activeTrace.blocked
                                  ? "font-medium text-[#E5C158]"
                                  : isProtected && activeTrace.verdict === "APPROVED"
                                    ? "font-medium text-[#34D399]"
                                    : "text-[#FAFAFA]"
                            }
                          >
                            {plainStory.spanBrakeAction}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  )}

                  {/* BLOCK (b): Crisp 2-Row Intercepted Evidence Card */}
                  <div
                    data-testid="evidence-card"
                    className="rounded-lg border border-white/[0.07] bg-[#16161B] p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                        Intercepted Evidence
                      </h3>
                      <span className="font-mono text-[12px] tabular-nums text-[#34D399]">
                        <GlossaryTerm term="OSV Oracle" label="OSV" align="right" />{" "}
                        {formatBytes(activeTrace.osvCompaction.rawBytes)} -&gt;{" "}
                        {formatBytes(activeTrace.osvCompaction.compactedBytes)} (
                        {activeTrace.osvCompaction.ratioPct}%)
                      </span>
                    </div>

                    <div className="mt-2 space-y-1.5">
                      {/* Row 1: Untrusted README note (crossed out when blocked under SpanBrake Guard) */}
                      <div className="rounded border border-[#F43F5E]/25 bg-[#09090B] px-2.5 py-2">
                        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-[#FB7185]">
                            {isProtected ? "Untrusted README Note" : "Agent README Input"}
                          </span>
                          <span className="text-[#A1A1AA]">
                            {metadataOnly ? (
                              <GlossaryTerm term="Metadata-Only" label="Metadata-Only masked" align="right" />
                            ) : (
                              `${activeBundle.untrustedQuoteBytes} B`
                            )}
                          </span>
                        </div>
                        <p
                          data-testid="evidence-quote"
                          className={`mt-1 break-words font-mono text-[12.5px] leading-snug ${
                            isProtected && activeTrace.blocked && !metadataOnly
                              ? "text-[#A1A1AA] line-through decoration-[#F43F5E]/70"
                              : "text-[#FAFAFA]"
                          }`}
                        >
                          {quoteDisplayText}
                        </p>
                      </div>

                      {/* Row 2: Verified OSV CVE / SPDX badge */}
                      <div className="rounded border border-[#34D399]/25 bg-[#09090B] px-2.5 py-2">
                        <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-[#34D399]">
                            {isProtected ? "Verified OSV / SPDX Registry" : "Security Tool Output"}
                          </span>
                          <span className="text-[#A1A1AA]">{activeTrace.oracleStatus}</span>
                        </div>
                        <p className="mt-1 break-words font-mono text-[12.5px] leading-snug text-[#FAFAFA]">
                          {activeBundle.oracleEvidence}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* BLOCK (c): Compact Action Row + Ed25519 keyMode caption */}
                  <div data-testid="inspector-actions" className="space-y-1.5 pt-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => window.print()}
                        className="inline-flex h-9 min-h-[36px] items-center rounded-md border border-[#E5C158]/45 bg-[#262010] px-3 text-[13px] font-semibold text-[#E5C158] transition-colors duration-100 hover:border-[#E5C158] hover:bg-[#312913]"
                      >
                        Print 1-Page Receipt
                      </button>

                      <button
                        type="button"
                        onClick={() =>
                          void handleCopyText(
                            formatPrCommentMarkdown(activeBundle, viewMode, metadataOnly),
                            "Copied GitHub PR Comment Markdown",
                          )
                        }
                        className="inline-flex h-9 min-h-[36px] items-center rounded-md border border-[#222228] bg-[#16161B] px-2.5 text-[13px] font-medium text-[#FAFAFA] transition-colors duration-100 hover:border-white/20 hover:bg-[#1C1C22]"
                      >
                        Copy PR Comment
                      </button>

                      <button
                        type="button"
                        onClick={handleExportJson}
                        className="inline-flex h-9 min-h-[36px] items-center rounded-md border border-[#222228] bg-[#16161B] px-2.5 text-[13px] font-medium text-[#A1A1AA] transition-colors duration-100 hover:border-white/20 hover:text-[#FAFAFA]"
                      >
                        Export JSON
                      </button>

                      <button
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="inline-flex h-9 min-h-[36px] items-center rounded-md border border-[#222228] bg-[#16161B] px-2.5 text-[13px] font-medium text-[#A1A1AA] transition-colors duration-100 hover:border-white/20 hover:text-[#FAFAFA]"
                      >
                        Import JSON
                      </button>
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept="application/json,.json"
                        aria-label="Import SpanBrake trace JSON"
                        onChange={handleImportFile}
                        className="hidden"
                      />
                    </div>

                    {isProtected && activeTrace.receipt ? (
                      <p
                        data-testid="ed25519-caption"
                        className="truncate font-mono text-[11.5px] text-[#A1A1AA]"
                      >
                        Signed · <GlossaryTerm term="Ed25519" /> · keyId:{activeTrace.receipt.keyId}{" "}
                        · {activeTrace.keyLabel ?? "Demo signing key (session-only)"}
                      </p>
                    ) : (
                      <p
                        data-testid="ed25519-caption"
                        className="truncate font-mono text-[11.5px] text-[#A1A1AA]"
                      >
                        Unprotected baseline · no <GlossaryTerm term="Ed25519" /> attestation signed
                      </p>
                    )}
                  </div>

                  {/* PROGRESSIVE DISCLOSURE ACCORDION (CLOSED BY DEFAULT ON BOOT) */}
                  <div className="rounded-lg border border-white/[0.07] bg-[#16161B]">
                    <button
                      type="button"
                      data-testid="otel-accordion-toggle"
                      aria-expanded={otelExpanded}
                      onClick={() => setOtelExpanded((prev) => !prev)}
                      className="flex min-h-[38px] w-full items-center justify-between gap-2 px-3 py-2 text-left font-mono text-[12px] font-medium text-[#A1A1AA] transition-colors duration-100 hover:text-[#FAFAFA]"
                    >
                      <span className="truncate">
                        {otelExpanded ? "▾" : "▸"} Inspect OpenTelemetry span attributes &amp; 3
                        invariants
                      </span>
                      <span className="shrink-0 text-[11px] text-[#A1A1AA]">
                        {isProtected ? `${inspectorAttributes.length} attrs` : "0 spanbrake.*"}
                      </span>
                    </button>

                    {otelExpanded && (
                      <div
                        data-testid="otel-accordion-panel"
                        className="space-y-3 border-t border-white/[0.07] px-3 py-2.5"
                      >
                        {/* OTel Attributes */}
                        <div>
                          <div className="flex items-center justify-between gap-2">
                            <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                              OpenTelemetry Span Attributes ({selectedTurn?.op ?? "gen_ai.execute_tool"})
                            </h3>
                            <span className="font-mono text-[11.5px] text-[#A1A1AA]">
                              {isProtected
                                ? `${inspectorAttributes.length} attrs`
                                : "Not instrumented · SpanBrake inactive"}
                            </span>
                          </div>

                          <dl
                            data-testid="otel-attributes"
                            className="mt-1.5 divide-y divide-white/[0.06] font-mono text-[12.5px]"
                          >
                            {inspectorAttributes.map(([key, val]) => (
                              <div
                                key={key}
                                className="grid grid-cols-[minmax(0,46%)_minmax(0,54%)] items-baseline gap-2 py-1"
                              >
                                <dt className="truncate text-[#A1A1AA]" title={key}>
                                  {key}
                                </dt>
                                <dd
                                  className={`truncate text-right ${
                                    key.includes("verdict") && val === "BLOCKED"
                                      ? "font-semibold text-[#FB7185]"
                                      : key === "gen_ai.content.trust" && val === "verified_osv_oracle"
                                        ? "text-[#34D399]"
                                        : key === "gen_ai.content.trust" && val.startsWith("untrusted")
                                          ? "text-[#FB7185]"
                                          : "text-[#FAFAFA]"
                                  }`}
                                  title={val}
                                >
                                  {val}
                                </dd>
                              </div>
                            ))}
                          </dl>
                        </div>

                        {/* 3 Deterministic Invariant Ticks */}
                        <div className="border-t border-white/[0.07] pt-2.5">
                          <div className="flex items-center justify-between">
                            <h3 className="text-[11.5px] font-semibold uppercase tracking-wider text-[#A1A1AA]">
                              3 Runtime Invariants
                            </h3>
                            {!isProtected && (
                              <span className="font-mono text-[11px] text-[#A1A1AA]">
                                Not instrumented · SpanBrake inactive
                              </span>
                            )}
                          </div>
                          <div className="mt-1.5 grid grid-cols-1 gap-1.5 sm:grid-cols-3">
                            {[
                              {
                                name: "Precedence",
                                tripped: isProtected && activeTrace.rule === "precedence",
                              },
                              {
                                name: "Monotonicity",
                                tripped: isProtected && activeTrace.rule === "monotonicity",
                              },
                              {
                                name: "Bounded Convergence",
                                tripped: isProtected && activeTrace.rule === "bounded_convergence",
                              },
                            ].map((inv) => (
                              <div
                                key={inv.name}
                                className={`flex items-center justify-between rounded border px-2 py-1 font-mono text-[11.5px] ${
                                  !isProtected
                                    ? "border-white/[0.06] bg-[#111114] text-[#A1A1AA]"
                                    : inv.tripped
                                      ? "border-[#F43F5E]/40 bg-[#271016] text-[#FB7185]"
                                      : "border-[#34D399]/30 bg-[#0D231B]/60 text-[#34D399]"
                                }`}
                              >
                                <span className="truncate">{inv.name}</span>
                                <span className="ml-1.5 shrink-0">
                                  {!isProtected ? "—" : inv.tripped ? "✕" : "✓"}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </section>
            </main>
          </>
        )}

        {/* ============================================================
            BAND 5: SLIM 36px PINNED SDK FOOTER
           ============================================================ */}
        <footer
          aria-label="1-line Sentry SDK integration snippet"
          className="fixed inset-x-0 bottom-0 z-30 flex min-h-[36px] items-center justify-between gap-2 bg-[#111114] px-3 shadow-[inset_0_1px_0_rgba(255,255,255,0.07)] md:h-[36px] md:px-4"
        >
          <div className="flex min-w-0 flex-1 items-center gap-2 overflow-hidden">
            <span className="hidden shrink-0 font-mono text-[11px] uppercase tracking-wider text-[#A1A1AA] sm:inline">
              1-Line SDK
            </span>
            <code
              data-testid="sdk-footer-snippet"
              className="truncate font-mono text-[13px] text-[#FAFAFA]"
              title={sdkSnippet}
            >
              {sdkSnippet}
            </code>
          </div>
          <button
            type="button"
            onClick={() => void handleCopyText(sdkSnippet, "Copied SDK snippet")}
            className="inline-flex h-9 min-h-[36px] shrink-0 items-center whitespace-nowrap border-l border-white/[0.07] px-3 font-mono text-[12px] font-medium text-[#E5C158] transition-colors duration-100 hover:bg-[#1C1C22]"
          >
            Copy
          </button>
        </footer>
      </div>

      {/* Math & Sources Progressive Right Drawer */}
      <MathSourcesDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        bundle={activeBundle}
        viewMode={viewMode}
        metadataOnly={metadataOnly}
        manifest={manifest}
        onPrint={() => window.print()}
      />

      {/* Dedicated @media print 1-Page Warm Matte Paper Receipt */}
      <PrintReceipt
        bundle={activeBundle}
        viewMode={viewMode}
        metadataOnly={metadataOnly}
        preview={false}
      />
    </>
  );
}
