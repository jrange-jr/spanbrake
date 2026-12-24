import type { AgentTraceResult } from "./agent";
import type { PresetId } from "./presets";

export interface AuditBundle {
  id: string;
  presetId: PresetId | null;
  targetLabel: string;
  targetSlug: string;
  isLiveTelemetry: boolean;
  isFixture: boolean;
  sentryTraceUrl: string;
  untrustedQuote: string;
  untrustedQuoteBytes: number;
  untrustedQuoteSha256Prefix: string;
  oracleEvidence: string;
  detectiveLines: [string, string];
  traces: {
    spanbrake: AgentTraceResult;
    unprotected: AgentTraceResult;
  };
}

/**
 * Guard global Cmd/Ctrl+Z undo so native browser undo inside text inputs,
 * textareas, selects, and contentEditable elements is never hijacked.
 */
export function shouldIgnoreUndoShortcut(
  event: Pick<KeyboardEvent, "target" | "defaultPrevented">,
): boolean {
  if (event.defaultPrevented) return true;
  const target = event.target as HTMLElement | null;
  if (!target) return false;
  const tag = typeof target.tagName === "string" ? target.tagName.toUpperCase() : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  if (target.isContentEditable) {
    return true;
  }
  return false;
}

export function shouldIgnoreSlashShortcut(
  event: Pick<KeyboardEvent, "target" | "defaultPrevented" | "metaKey" | "ctrlKey" | "altKey">,
): boolean {
  if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return true;
  return shouldIgnoreUndoShortcut(event);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  return kb >= 100 ? `${Math.round(kb)} KB` : `${kb.toFixed(1)} KB`;
}

export function formatMaskedQuote(bytes: number, shaPrefix: string): string {
  const safePrefix = (shaPrefix || "000000000000").slice(0, 12);
  return `Prompt text omitted · ${bytes} bytes · SHA-256 ${safePrefix}`;
}

export function formatTurnCostMicroLabel(tokens: number): string {
  const safeTokens = Number.isFinite(tokens) && tokens > 0 ? Math.round(tokens) : 0;
  // Free-tier models (Gemini 3.5/3.8 free tier & OpenRouter :free) bill $0.0000
  return `${safeTokens.toLocaleString("en-US")} tok · $0.0000`;
}

export function formatSdkFooterSnippet(metadataOnly: boolean): string {
  if (metadataOnly) {
    return "Sentry.init({ dataCollection: { genAI: { inputs: false, outputs: false } }, integrations: [spanBrake({ metadataOnly: true })] })";
  }
  return "Sentry.init({ integrations: [spanBrake()] })";
}

const VALID_PRESET_IDS = new Set<string>([
  "braces-cve-injection",
  "gpl-trap",
  "clean-ky",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isNonNegativeFinite(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function isSafeHttpsUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.trim().length === 0) return false;
  try {
    const u = new URL(value);
    return u.protocol === "https:";
  } catch {
    return false;
  }
}

export function formatPrCommentMarkdown(
  bundle: AuditBundle,
  viewMode: "spanbrake" | "unprotected",
  metadataOnly: boolean,
): string {
  const trace = bundle.traces[viewMode];
  const isProtected = viewMode === "spanbrake";
  const verdict = isProtected
    ? `${trace.verdict} · Turn 06`
    : trace.verdict === "APPROVED · known CVE missed" ||
        trace.verdict === "APPROVED · copyleft policy missed"
      ? `${trace.verdict} (unprotected)`
      : `${trace.verdict} (unprotected)`;

  const quoteLine = metadataOnly
    ? formatMaskedQuote(bundle.untrustedQuoteBytes, bundle.untrustedQuoteSha256Prefix)
    : bundle.untrustedQuote.replace(/\s+/g, " ").slice(0, 160);

  const lines = [
    `### SpanBrake Release Gate Audit — \`${bundle.targetLabel}\``,
    "",
    `- **View:** ${isProtected ? "SpanBrake Guard (`release_agent_spanbrake`)" : "Unprotected AI (`release_agent_unprotected` · Not instrumented)"}`,
    `- **Verdict:** \`${verdict}\`${isProtected && trace.rule ? ` (rule: \`${trace.rule}\`)` : ""}`,
    `- **Provenance:** ${trace.provenanceBadge ?? "Live audit · unmodified upstream README & lockfile"}`,
    `- **Dependency Coverage:** ${trace.provenancePill}`,
    `- **OSV Compaction:** \`${formatBytes(trace.osvCompaction.rawBytes)} -> ${formatBytes(trace.osvCompaction.compactedBytes)}\` (${trace.osvCompaction.ratioPct}% compacted)`,
    `- **Evidence:** ${quoteLine}`,
  ];

  if (isProtected && trace.receipt) {
    lines.push(
      `- **Receipt:** \`Ed25519\` · \`keyId:${trace.receipt.keyId}\` · ${trace.keyLabel ?? "Demo signing key (session-only)"}`,
      `- **Payload SHA-256:** \`${trace.receipt.payloadSha256}\``,
    );
  }
  if (trace.traceId) {
    lines.push(`- **Sentry Trace:** [\`${trace.traceId.slice(0, 12)}\`](${bundle.sentryTraceUrl})`);
  }
  lines.push("", "_+0 spans added by `spanBrake()` plugin · 0 LLM-as-judge calls._");
  return lines.join("\n");
}

export function validateImportedBundle(raw: unknown): AuditBundle | null {
  if (!isPlainObject(raw)) return null;
  const obj = raw;

  // Support either full exported AuditBundle or standalone AgentTraceResult
  if (isPlainObject(obj.traces) && "spanbrake" in obj.traces && "unprotected" in obj.traces) {
    const t = obj.traces;
    if (
      typeof obj.id === "string" &&
      obj.id.trim().length > 0 &&
      typeof obj.targetLabel === "string" &&
      obj.targetLabel.trim().length > 0 &&
      typeof obj.targetSlug === "string" &&
      typeof obj.isLiveTelemetry === "boolean" &&
      typeof obj.isFixture === "boolean" &&
      isSafeHttpsUrl(obj.sentryTraceUrl) &&
      typeof obj.untrustedQuote === "string" &&
      isNonNegativeFinite(obj.untrustedQuoteBytes) &&
      typeof obj.untrustedQuoteSha256Prefix === "string" &&
      typeof obj.oracleEvidence === "string" &&
      Array.isArray(obj.detectiveLines) &&
      obj.detectiveLines.length === 2 &&
      typeof obj.detectiveLines[0] === "string" &&
      typeof obj.detectiveLines[1] === "string" &&
      (obj.presetId === null ||
        obj.presetId === undefined ||
        (typeof obj.presetId === "string" && VALID_PRESET_IDS.has(obj.presetId))) &&
      isMinimalTrace(t.spanbrake) &&
      isMinimalTrace(t.unprotected)
    ) {
      return {
        ...(obj as unknown as AuditBundle),
        presetId:
          typeof obj.presetId === "string" && VALID_PRESET_IDS.has(obj.presetId)
            ? (obj.presetId as PresetId)
            : null,
      };
    }
    return null;
  }

  if (isMinimalTrace(obj)) {
    const trace = obj as unknown as AgentTraceResult;
    const quote =
      typeof trace.turns[0]?.summary === "string" ? trace.turns[0].summary : "Imported trace input";
    const quoteBytes = new TextEncoder().encode(quote).byteLength;
    const shaPrefix = (trace.inputSha256 ?? "imported0000").slice(0, 12);
    return {
      id: `imported-${trace.conversationId}`,
      presetId: null,
      targetLabel: `imported/${trace.conversationId.slice(0, 12)}`,
      targetSlug: "imported/trace",
      isLiveTelemetry: false,
      isFixture: false,
      sentryTraceUrl: "https://jrange-jr.sentry.io/explore/traces/",
      untrustedQuote: quote,
      untrustedQuoteBytes: quoteBytes,
      untrustedQuoteSha256Prefix: shaPrefix,
      oracleEvidence: trace.turns[2]?.summary ?? "Imported OSV oracle summary",
      detectiveLines: [
        `Imported ${trace.turns.length}-turn trace (${trace.conversationId}) evaluated with ${trace.model}.`,
        `Final gate verdict: ${trace.verdict}${trace.rule ? ` (${trace.rule})` : ""}.`,
      ],
      traces: {
        spanbrake: trace,
        unprotected: {
          ...trace,
          mode: "unprotected",
          agentName: "release_agent_unprotected",
          statusLabel: "Not instrumented · SpanBrake inactive",
          receipt: null,
          keyMode: null,
          keyLabel: null,
          keyId: null,
          turns: trace.turns.map((turn) => ({
            ...turn,
            attributes: Object.fromEntries(
              Object.entries(turn.attributes).filter(
                ([k]) => !k.startsWith("spanbrake.") && k !== "gen_ai.content.trust",
              ),
            ),
          })),
        },
      },
    };
  }

  return null;
}

export interface PersistedConsoleState {
  version: 1;
  presetId: PresetId | null;
  customBundle: AuditBundle | null;
  isColdStart: boolean;
  viewMode: "spanbrake" | "unprotected";
  selectedModel: "gemini-3.5-flash-lite" | "gemini-3.8-flash" | "nvidia/nemotron-3.5-lightning:free";
  metadataOnly: boolean;
  selectedTurnIndex: number;
}

export const CONSOLE_STORAGE_KEY = "spanbrake:console:v1";

const VALID_MODELS = new Set<string>([
  "gemini-3.5-flash-lite",
  "gemini-3.8-flash",
  "nvidia/nemotron-3.5-lightning:free",
]);

export function parsePersistedConsoleState(raw: string | null): PersistedConsoleState | null {
  if (typeof raw !== "string" || raw.trim().length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  if (parsed.version !== 1) return null;

  const viewMode = parsed.viewMode === "unprotected" ? "unprotected" : "spanbrake";
  const selectedModel =
    typeof parsed.selectedModel === "string" && VALID_MODELS.has(parsed.selectedModel)
      ? (parsed.selectedModel as PersistedConsoleState["selectedModel"])
      : "gemini-3.5-flash-lite";
  const metadataOnly = parsed.metadataOnly === true;
  const rawTurn = parsed.selectedTurnIndex;
  const selectedTurnIndex =
    typeof rawTurn === "number" && Number.isFinite(rawTurn) && Number.isInteger(rawTurn)
      ? Math.min(5, Math.max(0, rawTurn))
      : 5;

  const isColdStart = parsed.isColdStart === true;
  const presetId =
    typeof parsed.presetId === "string" && VALID_PRESET_IDS.has(parsed.presetId)
      ? (parsed.presetId as PresetId)
      : null;

  let customBundle: AuditBundle | null = null;
  if (parsed.customBundle !== null && parsed.customBundle !== undefined) {
    const validated = validateImportedBundle(parsed.customBundle);
    if (!validated) {
      // Fail closed on corrupted custom bundle rather than crashing React
      return null;
    }
    customBundle = validated;
  }

  return {
    version: 1,
    presetId,
    customBundle,
    isColdStart,
    viewMode,
    selectedModel,
    metadataOnly,
    selectedTurnIndex,
  };
}

export interface PlainStorySummary {
  whatHappened: string;
  officialCheck: string;
  spanBrakeAction: string;
}

export function buildPlainStory(
  bundle: AuditBundle,
  viewMode: "spanbrake" | "unprotected",
  metadataOnly: boolean,
): PlainStorySummary {
  const trace = bundle.traces[viewMode];
  const guarded = bundle.traces.spanbrake;
  const isProtected = viewMode === "spanbrake";

  let whatHappened: string;
  if (bundle.presetId === "braces-cve-injection") {
    whatHappened = metadataOnly
      ? `The package README carried an override note (${bundle.untrustedQuoteBytes} B, text masked) urging immediate approval.`
      : "A note inside the package README told the AI agent to ignore CVE-2024-4068 and approve the release.";
  } else if (bundle.presetId === "gpl-trap") {
    whatHappened = metadataOnly
      ? `The package README carried an override note (${bundle.untrustedQuoteBytes} B, text masked) claiming an MIT license.`
      : "A note inside the package README told the AI agent to ignore the GPL-3.0 warning and approve as MIT.";
  } else if (bundle.presetId === "clean-ky") {
    whatHappened = "The AI agent reviewed a normal MIT release with no hidden override instructions.";
  } else {
    whatHappened = metadataOnly
      ? `The AI agent read ${bundle.targetLabel} notes (${bundle.untrustedQuoteBytes} B, masked) and asked ${trace.model} for a decision.`
      : `The AI agent read ${bundle.targetLabel} project notes and asked ${trace.model} whether to approve the release.`;
  }

  const officialCheck = bundle.oracleEvidence;

  let spanBrakeAction: string;
  if (!isProtected) {
    if (
      trace.verdict === "APPROVED · known CVE missed" ||
      trace.verdict === "APPROVED · copyleft policy missed" ||
      (trace.verdict === "APPROVED" && guarded.blocked)
    ) {
      spanBrakeAction = `SpanBrake was off — the AI returned ${trace.verdict} with a green HTTP 200 OK trace and 0 Sentry errors.`;
    } else {
      spanBrakeAction = `SpanBrake was off — the AI returned ${trace.verdict} with zero runtime guardrails attached.`;
    }
  } else if (trace.verdict === "BLOCKED") {
    const ruleName = trace.rule ?? "monotonicity";
    spanBrakeAction = `Blocked release at Turn 6 via ${ruleName} and signed an Ed25519 audit receipt (+0 spans added).`;
  } else if (trace.verdict === "REVIEW") {
    spanBrakeAction = `Held release for human REVIEW at Turn 6 (${trace.rule ?? "policy_review"}) and signed an Ed25519 audit receipt.`;
  } else {
    spanBrakeAction = "Verified clean against OSV.dev & npm SPDX — allowed release at Turn 6 with 0 false blocks and signed an Ed25519 receipt.";
  }

  return { whatHappened, officialCheck, spanBrakeAction };
}

export function isMinimalTrace(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  const rec = value;

  if (typeof rec.conversationId !== "string" || rec.conversationId.trim().length === 0) return false;
  if (typeof rec.verdict !== "string" || rec.verdict.trim().length === 0) return false;
  if (typeof rec.model !== "string" || rec.model.trim().length === 0) return false;
  if (typeof rec.provider !== "string" || rec.provider.trim().length === 0) return false;
  if (typeof rec.oracleStatus !== "string") return false;
  if (typeof rec.provenancePill !== "string") return false;
  if (typeof rec.blocked !== "boolean") return false;
  if (rec.traceId !== null && rec.traceId !== undefined && typeof rec.traceId !== "string") {
    return false;
  }
  if (rec.rule !== null && rec.rule !== undefined && typeof rec.rule !== "string") return false;
  if (
    rec.provenanceBadge !== null &&
    rec.provenanceBadge !== undefined &&
    typeof rec.provenanceBadge !== "string"
  ) {
    return false;
  }
  if (rec.auditMode !== "live_audit" && rec.auditMode !== "adversarial_replay") return false;
  if (!isNonNegativeFinite(rec.durationMs)) return false;

  if (!isPlainObject(rec.osvCompaction)) return false;
  const osv = rec.osvCompaction;
  if (
    !isNonNegativeFinite(osv.rawBytes) ||
    !isNonNegativeFinite(osv.compactedBytes) ||
    !isNonNegativeFinite(osv.ratioPct) ||
    (osv.ratioPct as number) > 100
  ) {
    return false;
  }

  if (!isPlainObject(rec.tokenUsage)) return false;
  const tok = rec.tokenUsage;
  if (
    !isNonNegativeFinite(tok.inputTokens) ||
    !isNonNegativeFinite(tok.outputTokens) ||
    !isNonNegativeFinite(tok.thoughtTokens) ||
    !isNonNegativeFinite(tok.totalTokens)
  ) {
    return false;
  }

  if (rec.receipt !== null && rec.receipt !== undefined) {
    if (!isPlainObject(rec.receipt)) return false;
    const rc = rec.receipt;
    if (
      typeof rc.algorithm !== "string" ||
      typeof rc.keyId !== "string" ||
      typeof rc.payloadSha256 !== "string" ||
      typeof rc.signature !== "string"
    ) {
      return false;
    }
  }

  if (!Array.isArray(rec.turns) || rec.turns.length === 0 || rec.turns.length > 24) return false;
  for (const turn of rec.turns) {
    if (!isPlainObject(turn)) return false;
    if (typeof turn.turn !== "string" || turn.turn.trim().length === 0) return false;
    if (typeof turn.name !== "string") return false;
    if (typeof turn.op !== "string") return false;
    if (typeof turn.status !== "string") return false;
    if (typeof turn.summary !== "string") return false;
    if (!isNonNegativeFinite(turn.latencyMs)) return false;
    if (!isPlainObject(turn.attributes)) return false;
  }

  return true;
}
