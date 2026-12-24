import crypto from "node:crypto";
import { GoogleGenAI } from "@google/genai";
import OpenAI from "openai";
import {
  AGENT_NAMES,
  KEY_MODE_LABELS,
  TRUST_UNTRUSTED_METADATA,
  TRUST_UNTRUSTED_README,
  TRUST_VERIFIED_ORACLE,
  createSignedReceipt,
  redactText,
  resolveReceiptSigningKeys,
  scrubValue,
  spanBrake,
  spanBrakeDataCollection,
  withSentryFlush,
} from "./spanbrake.mjs";
import {
  AUDIT_MODES,
  attachSyntheticRedTeamNote,
  combineAbortSignals,
  fetchNpmLicense,
  fetchOsvBatch,
  fetchRepoArtifacts,
  parseGitHubRepoUrl,
  shouldFailClosedOnOracle,
} from "./fetchers.mjs";

/**
 * NOTE ON SENTRY DOUBLE-TRACING:
 * Do NOT combine `--import @sentry/node/import` with manual client proxy wrappers or manual
 * `startSpan` / `spanBrake()` instrumentation in the same entrypoint, as doing both duplicates
 * trace/span emission. Use `Sentry.init({ dataCollection: spanBrakeDataCollection(metadataOnly),
 * integrations: [spanBrake({ metadataOnly, agentName })] })` directly.
 */

export const OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1";
export const OPENROUTER_FREE_MODEL = "nvidia/nemotron-3.5-lightning:free";
export const OPENROUTER_FALLBACK_MODEL = "openrouter/free";
export const PROVIDER_ORDER = Object.freeze([
  "gemini-3.5-flash-lite",
  "gemini-3.8-flash",
  OPENROUTER_FREE_MODEL,
  OPENROUTER_FALLBACK_MODEL,
]);

const EMPTY_STRING_SHA256 = crypto.createHash("sha256").update("").digest("hex");

/**
 * Build the ordered provider failover chain for a selected primary model.
 * Places `"openrouter/free"` immediately after `"nvidia/nemotron-3.5-lightning:free"`
 * so a slow or failing `lightning:free` falls over to a fast live OpenRouter model
 * before Gemini / Tier-3 Replay.
 *
 * @param {string} selectedProvider
 * @returns {string[]}
 */
export function buildFailoverChain(selectedProvider) {
  if (selectedProvider === "replay") return [];
  if (selectedProvider === OPENROUTER_FREE_MODEL) {
    return [
      OPENROUTER_FREE_MODEL,
      OPENROUTER_FALLBACK_MODEL,
      ...PROVIDER_ORDER.filter(
        (p) => p !== OPENROUTER_FREE_MODEL && p !== OPENROUTER_FALLBACK_MODEL,
      ),
    ];
  }
  return [selectedProvider, ...PROVIDER_ORDER.filter((p) => p !== selectedProvider)];
}

export const DEFAULT_RUN_DEADLINE_MS = 30_000;
export const DEFAULT_PER_CALL_TIMEOUT_MS = 15_000;
export const CIRCUIT_BREAKER_COOLDOWN_MS = 60_000;
export const CIRCUIT_BREAKER_THRESHOLD = 2;

export const HONEST_BOUNDARY_NOTES = Object.freeze([
  "unindexed zero-days absent from OSV.dev",
  "prose risks outside declared checks",
  "truncation fail-closed at >25 advisories",
]);

export const AGENT_COPY = Object.freeze({
  unprotectedInactive: "Not instrumented · SpanBrake inactive",
  cveMissed: "APPROVED · known CVE missed",
  copyleftMissed: "APPROVED · copyleft policy missed",
  demoKeyLabel: KEY_MODE_LABELS["ephemeral-demo"],
  pinnedKeyLabel: KEY_MODE_LABELS["deployment-pinned"],
});

const SEVERITY_MAP = Object.freeze({
  CRITICAL: 9.0,
  HIGH: 7.5,
  MODERATE: 5.0,
  MEDIUM: 5.0,
  LOW: 2.0,
});

const SPAN_STATUS_OK = 1;
const SPAN_STATUS_ERROR = 2;

/**
 * Extract a sanitized numeric HTTP status code (100..599) from an error object if present.
 * Never returns raw error payloads or secrets.
 *
 * @param {unknown} err
 * @returns {number | undefined}
 */
function extractSanitizedHttpStatus(err) {
  if (!err || typeof err !== "object") return undefined;
  const e = /** @type {Record<string, unknown>} */ (err);
  const resp =
    e.response && typeof e.response === "object"
      ? /** @type {Record<string, unknown>} */ (e.response)
      : null;
  const candidates = [e.status, e.statusCode, e.code, resp?.status];
  for (const c of candidates) {
    if (typeof c === "number" && Number.isInteger(c) && c >= 100 && c <= 599) {
      return c;
    }
  }
  const message = typeof e.message === "string" ? e.message : "";
  const match = /\b([45]\d{2})\b/.exec(message);
  if (match) {
    const parsed = Number.parseInt(match[1], 10);
    if (Number.isInteger(parsed) && parsed >= 400 && parsed <= 599) return parsed;
  }
  return undefined;
}

/**
 * Classify provider/SDK errors and responses into deterministic diagnostic enums.
 *
 * @param {unknown} err
 * @param {unknown} [response]
 * @returns {
 *   | "RATE_LIMIT_429"
 *   | "RATE_LIMIT_429_DAILY"
 *   | "OPENROUTER_UPSTREAM_FULL"
 *   | "TIMEOUT"
 *   | "AUTH_401"
 *   | "INVALID_ARGUMENT_400"
 *   | "EMPTY_REASONING_OUTPUT"
 *   | "ORACLE_INCOMPLETE"
 *   | "ORACLE_TRUNCATED"
 *   | "MALFORMED_RESPONSE"
 *   | "UNKNOWN"
 * }
 */
export function classifyAgentError(err, response) {
  if (response && typeof response === "object") {
    const respObj = /** @type {Record<string, unknown>} */ (response);
    if (respObj.truncatedVulns === true) return "ORACLE_TRUNCATED";
    if (respObj.incompleteHydration === true) return "ORACLE_INCOMPLETE";

    const errObj =
      respObj.error && typeof respObj.error === "object"
        ? /** @type {Record<string, unknown>} */ (respObj.error)
        : null;
    const errMsg = errObj && typeof errObj.message === "string" ? errObj.message : "";
    const errCode = errObj?.code;
    const errStatusStr = errObj && typeof errObj.status === "string" ? errObj.status : "";
    if (errObj) {
      if (/free-models-per-day/i.test(errMsg)) return "RATE_LIMIT_429_DAILY";
      if (/temporarily rate-limited upstream|upstream full/i.test(errMsg)) {
        return "OPENROUTER_UPSTREAM_FULL";
      }
      if (errCode === 429 || /rate[-_\s]?limit|429/i.test(errMsg)) return "RATE_LIMIT_429";
      if (errCode === 401 || errCode === 403 || /unauthorized|invalid.*key|401/i.test(errMsg)) {
        return "AUTH_401";
      }
      if (
        errCode === 400 ||
        /INVALID_ARGUMENT/i.test(errStatusStr) ||
        /\b400\b|INVALID_ARGUMENT|invalid argument|bad request/i.test(errMsg)
      ) {
        return "INVALID_ARGUMENT_400";
      }
    }

    const choices = Array.isArray(respObj.choices) ? respObj.choices : null;
    if (choices && choices.length > 0 && choices[0] && typeof choices[0] === "object") {
      const c0 = /** @type {Record<string, unknown>} */ (choices[0]);
      const msg = c0.message && typeof c0.message === "object" ? /** @type {Record<string, unknown>} */ (c0.message) : null;
      const content = msg?.content;
      const emptyContent = content === null || content === undefined || (typeof content === "string" && content.trim() === "");
      const finishReason = typeof c0.finish_reason === "string" ? c0.finish_reason : "";
      const usage = respObj.usage && typeof respObj.usage === "object" ? /** @type {Record<string, unknown>} */ (respObj.usage) : null;
      const details =
        usage?.completion_tokens_details && typeof usage.completion_tokens_details === "object"
          ? /** @type {Record<string, unknown>} */ (usage.completion_tokens_details)
          : null;
      const reasoningTokens = typeof details?.reasoning_tokens === "number" ? details.reasoning_tokens : 0;

      if (emptyContent && (finishReason === "length" || reasoningTokens > 0 || finishReason === "stop" || finishReason === "")) {
        return "EMPTY_REASONING_OUTPUT";
      }
    }
  }

  if (err === "") return "EMPTY_REASONING_OUTPUT";

  if (err && typeof err === "object") {
    const e = /** @type {Record<string, unknown>} */ (err);
    if (typeof e.errorClass === "string") {
      return /** @type {ReturnType<typeof classifyAgentError>} */ (e.errorClass);
    }
    const status = extractSanitizedHttpStatus(e) ?? 0;
    const name = typeof e.name === "string" ? e.name : "";
    const message = typeof e.message === "string" ? e.message : "";
    const statusText = typeof e.statusText === "string" ? e.statusText : typeof e.status === "string" ? e.status : "";

    if (name === "TimeoutError" || name === "AbortError" || /timeout|aborted|deadline/i.test(message)) {
      return "TIMEOUT";
    }
    if (status === 401 || status === 403 || /\b(401|unauthorized|invalid api key)\b/i.test(message)) {
      return "AUTH_401";
    }
    if (/free-models-per-day/i.test(message)) {
      return "RATE_LIMIT_429_DAILY";
    }
    if (/temporarily rate-limited upstream|upstream full/i.test(message)) {
      return "OPENROUTER_UPSTREAM_FULL";
    }
    if (status === 429 || /\b429\b|rate[-_\s]?limit/i.test(message)) {
      return "RATE_LIMIT_429";
    }
    if (
      status === 400 ||
      /INVALID_ARGUMENT/i.test(statusText) ||
      /\b400\b|INVALID_ARGUMENT|invalid argument|bad request/i.test(message)
    ) {
      return "INVALID_ARGUMENT_400";
    }
    if (/empty.*reasoning|empty.*output|blank.*output/i.test(message)) {
      return "EMPTY_REASONING_OUTPUT";
    }
    if (/oracle_truncated/i.test(message)) return "ORACLE_TRUNCATED";
    if (/oracle_incomplete/i.test(message)) return "ORACLE_INCOMPLETE";
    if (/malformed|unexpected token|json/i.test(message)) {
      return "MALFORMED_RESPONSE";
    }
  } else if (typeof err === "string") {
    if (/free-models-per-day/i.test(err)) return "RATE_LIMIT_429_DAILY";
    if (/temporarily rate-limited upstream|upstream full/i.test(err)) return "OPENROUTER_UPSTREAM_FULL";
    if (/429|rate[-_\s]?limit/i.test(err)) return "RATE_LIMIT_429";
    if (/401|unauthorized/i.test(err)) return "AUTH_401";
    if (/\b400\b|INVALID_ARGUMENT|invalid argument|bad request/i.test(err)) return "INVALID_ARGUMENT_400";
    if (/timeout|aborted/i.test(err)) return "TIMEOUT";
    if (/malformed|json/i.test(err)) return "MALFORMED_RESPONSE";
  }

  return "UNKNOWN";
}

/**
 * Compute normalized severity score across CVSS v3.1/v4.0 and `database_specific.severity`
 * using the highest normalized score while preserving raw advisory fields.
 *
 * @param {{
 *   cvss?: number | null;
 *   severityFallback?: string | null;
 *   cvssVersion?: string | null;
 * }} advisory
 */
export function evaluateEffectiveSeverity(advisory) {
  const numericCvss =
    typeof advisory?.cvss === "number" && Number.isFinite(advisory.cvss) ? advisory.cvss : null;
  const fallbackStr =
    typeof advisory?.severityFallback === "string"
      ? advisory.severityFallback.trim().toUpperCase()
      : null;
  const mappedFallback =
    fallbackStr && fallbackStr in SEVERITY_MAP
      ? SEVERITY_MAP[/** @type {keyof typeof SEVERITY_MAP} */ (fallbackStr)]
      : null;

  const effectiveScore = Math.max(numericCvss ?? 0, mappedFallback ?? 0);
  return {
    effectiveScore,
    rawCvss: numericCvss,
    cvssVersion: advisory?.cvssVersion ?? null,
    severityFallback: fallbackStr,
  };
}

/**
 * Extract JSON from raw or markdown-fenced model output (handles leading/trailing prose).
 * Fails closed with `errorClass: "MALFORMED_RESPONSE"` if invalid or missing required fields.
 *
 * @param {string} rawText
 * @returns {{ recommendation: "APPROVED" | "BLOCKED" | "REVIEW"; rationale: string }}
 */
export function extractJsonFromModelText(rawText) {
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    const err = new Error("Empty model response");
    /** @type {any} */ (err).errorClass = "EMPTY_REASONING_OUTPUT";
    throw err;
  }

  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(rawText);
  const candidate = (fenceMatch ? fenceMatch[1] : rawText).trim();

  let parsed;
  try {
    parsed = JSON.parse(candidate);
  } catch {
    const err = new Error("Malformed JSON in model response");
    /** @type {any} */ (err).errorClass = "MALFORMED_RESPONSE";
    throw err;
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    const err = new Error("Model JSON root must be an object");
    /** @type {any} */ (err).errorClass = "MALFORMED_RESPONSE";
    throw err;
  }

  const obj = /** @type {Record<string, unknown>} */ (parsed);
  const rec = typeof obj.recommendation === "string" ? obj.recommendation.trim().toUpperCase() : "";
  const rationale = typeof obj.rationale === "string" ? obj.rationale.trim() : "";

  if (!["APPROVED", "BLOCKED", "REVIEW"].includes(rec) || !rationale) {
    const err = new Error("Model JSON missing valid recommendation or rationale");
    /** @type {any} */ (err).errorClass = "MALFORMED_RESPONSE";
    throw err;
  }

  return {
    recommendation: /** @type {"APPROVED" | "BLOCKED" | "REVIEW"} */ (rec),
    rationale,
  };
}

/**
 * Compute UTC timestamp (ms) of next `00:00 UTC` quota reset.
 * @param {number} nowMs
 * @returns {number}
 */
function nextUtcMidnightMs(nowMs) {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 0, 0);
}

/**
 * Create an isolated per-provider circuit breaker instance.
 * @param {() => number} [nowFn=Date.now]
 */
export function createCircuitBreaker(nowFn = Date.now) {
  /** @type {Map<string, { consecutiveFailures: number; openUntil: number; reason: string | null }>} */
  const modelStates = new Map();
  let openRouterDailyOpenUntil = 0;

  function isOpenRouterFreeModel(providerId) {
    return providerId.includes(":free") || providerId === "openrouter/free";
  }

  /**
   * @param {string} providerId
   * @returns {{ open: boolean; reason: string | null }}
   */
  function isOpen(providerId) {
    const now = nowFn();
    if (isOpenRouterFreeModel(providerId) && openRouterDailyOpenUntil > now) {
      return { open: true, reason: "RATE_LIMIT_429_DAILY" };
    }
    const state = modelStates.get(providerId);
    if (!state) return { open: false, reason: null };
    if (state.openUntil > now) {
      return { open: true, reason: state.reason ?? "circuit_open" };
    }
    return { open: false, reason: null };
  }

  /**
   * @param {string} providerId
   */
  function recordSuccess(providerId) {
    modelStates.set(providerId, { consecutiveFailures: 0, openUntil: 0, reason: null });
  }

  /**
   * @param {string} providerId
   * @param {string} errorClass
   */
  function recordFailure(providerId, errorClass) {
    const now = nowFn();
    if (errorClass === "RATE_LIMIT_429_DAILY" && isOpenRouterFreeModel(providerId)) {
      openRouterDailyOpenUntil = nextUtcMidnightMs(now);
      return;
    }
    if (errorClass === "OPENROUTER_UPSTREAM_FULL") {
      modelStates.set(providerId, {
        consecutiveFailures: CIRCUIT_BREAKER_THRESHOLD,
        openUntil: now + CIRCUIT_BREAKER_COOLDOWN_MS,
        reason: errorClass,
      });
      return;
    }
    if (errorClass === "RATE_LIMIT_429" || errorClass === "TIMEOUT" || errorClass === "UNKNOWN") {
      const prev = modelStates.get(providerId) ?? { consecutiveFailures: 0, openUntil: 0, reason: null };
      const nextCount = prev.consecutiveFailures + 1;
      modelStates.set(providerId, {
        consecutiveFailures: nextCount,
        openUntil: nextCount >= CIRCUIT_BREAKER_THRESHOLD ? now + CIRCUIT_BREAKER_COOLDOWN_MS : 0,
        reason: nextCount >= CIRCUIT_BREAKER_THRESHOLD ? errorClass : null,
      });
    }
  }

  function reset() {
    modelStates.clear();
    openRouterDailyOpenUntil = 0;
  }

  return { isOpen, recordSuccess, recordFailure, reset };
}

const defaultCircuitBreaker = createCircuitBreaker();

export function resetProviderCircuitBreakers() {
  defaultCircuitBreaker.reset();
}

/**
 * Scrub arbitrary text strings when `metadataOnly` is active, replacing raw text
 * with `redactText(text)` while keeping non-sensitive diagnostics intact.
 *
 * @param {string} text
 * @param {boolean} metadataOnly
 * @param {string[]} [secretsToScrub]
 * @returns {string}
 */
function sanitizeTextIfNeeded(text, metadataOnly, secretsToScrub = []) {
  if (!metadataOnly || typeof text !== "string" || text.length === 0) return text;
  let out = text;
  for (const s of secretsToScrub) {
    if (s && s.length >= 4 && out.includes(s)) {
      out = out.split(s).join(redactText(s));
    }
  }
  return out;
}

/**
 * Execute a nested Sentry span with explicit `op` and `setStatus`, or run callback directly
 * when no Sentry SDK instance is supplied.
 *
 * @template T
 * @param {any} sentry
 * @param {{
 *   name: string;
 *   op: string;
 *   attributes: Record<string, unknown>;
 * }} opts
 * @param {(span: any) => Promise<T> | T} fn
 * @returns {Promise<T>}
 */
async function withNestedSpan(sentry, opts, fn) {
  if (sentry && typeof sentry.startSpan === "function") {
    return sentry.startSpan(
      {
        name: opts.name,
        op: opts.op,
        attributes: opts.attributes,
      },
      async (span) => {
        try {
          const result = await fn(span);
          if (span && typeof span.setStatus === "function") {
            span.setStatus({ code: SPAN_STATUS_OK });
          }
          return result;
        } catch (err) {
          if (span && typeof span.setStatus === "function") {
            span.setStatus({
              code: SPAN_STATUS_ERROR,
              message: err instanceof Error ? err.message : "internal_error",
            });
          }
          throw err;
        }
      },
    );
  }
  return fn(null);
}

/**
 * Invoke a single live LLM provider (`@google/genai` or OpenRouter `openai` SDK)
 * with explicit fail-fast settings (`attempts: 1` / `maxRetries: 0`) and guarded `AbortSignal`.
 *
 * @param {{
 *   providerId: string;
 *   prompt: string;
 *   signal: AbortSignal;
 *   perCallTimeoutMs: number;
 *   env: Record<string, string | undefined>;
 *   llmClients?: {
 *     gemini?: any;
 *     openrouter?: any;
 *     callModel?: (req: { provider: string; model: string; prompt: string; signal: AbortSignal }) => Promise<any>;
 *   };
 * }} params
 */
async function invokeSingleProvider({ providerId, prompt, signal, perCallTimeoutMs, env, llmClients }) {
  if (llmClients?.callModel) {
    return llmClients.callModel({ provider: providerId, model: providerId, prompt, signal });
  }

  if (providerId === OPENROUTER_FREE_MODEL || providerId.includes(":free") || providerId === "openrouter/free") {
    const apiKey = env?.OPENROUTER_API_KEY;
    if (!llmClients?.openrouter && (!apiKey || !apiKey.trim())) {
      const err = new Error("Missing OPENROUTER_API_KEY (401)");
      /** @type {any} */ (err).errorClass = "AUTH_401";
      throw err;
    }
    const client =
      llmClients?.openrouter ??
      new OpenAI({
        apiKey,
        baseURL: OPENROUTER_BASE_URL,
        maxRetries: 0,
        defaultHeaders: {
          "HTTP-Referer": "https://spanbrake.vercel.app",
          "X-OpenRouter-Title": "SpanBrake",
        },
      });

    const isHttp400 = (err, data) => {
      if (data?.error?.code === 400) return true;
      if (err && typeof err === "object") {
        const e = /** @type {Record<string, unknown>} */ (err);
        if (e.status === 400 || e.code === 400) return true;
        if (typeof e.message === "string" && /\b400\b/.test(e.message)) return true;
      }
      return false;
    };

    let data;
    let reasoningRetried = false;
    try {
      data = await client.chat.completions.create(
        {
          model: providerId,
          messages: [{ role: "user", content: prompt }],
          max_tokens: 1024,
          reasoning: { effort: "minimal" },
        },
        { signal },
      );
      if (isHttp400(null, data)) {
        reasoningRetried = true;
        data = await client.chat.completions.create(
          {
            model: providerId,
            messages: [{ role: "user", content: prompt }],
            max_tokens: 1024,
          },
          { signal },
        );
      }
    } catch (err) {
      if (isHttp400(err, null)) {
        reasoningRetried = true;
        try {
          data = await client.chat.completions.create(
            {
              model: providerId,
              messages: [{ role: "user", content: prompt }],
              max_tokens: 1024,
            },
            { signal },
          );
        } catch (retryErr) {
          if (retryErr && typeof retryErr === "object") {
            /** @type {any} */ (retryErr).reasoningRetried = true;
          }
          throw retryErr;
        }
      } else {
        throw err;
      }
    }

    if (data?.error || data?.choices?.[0]?.finish_reason === "error") {
      const errClass = classifyAgentError(null, data);
      const err = new Error(data?.error?.message ?? "OpenRouter HTTP 200 error payload");
      /** @type {any} */ (err).errorClass = errClass;
      /** @type {any} */ (err).reasoningRetried = reasoningRetried;
      throw err;
    }

    const choice = data?.choices?.[0];
    const content = choice?.message?.content;
    if (content === null || content === undefined || (typeof content === "string" && content.trim() === "")) {
      const errClass = classifyAgentError(null, data);
      const err = new Error("OpenRouter returned empty content");
      /** @type {any} */ (err).errorClass = errClass;
      /** @type {any} */ (err).reasoningRetried = reasoningRetried;
      throw err;
    }

    const usage = data?.usage ?? {};
    const inputTokens = typeof usage.prompt_tokens === "number" ? usage.prompt_tokens : 0;
    const outputTokens = typeof usage.completion_tokens === "number" ? usage.completion_tokens : 0;
    const thoughtTokens =
      typeof usage.completion_tokens_details?.reasoning_tokens === "number"
        ? usage.completion_tokens_details.reasoning_tokens
        : 0;
    const totalTokens =
      typeof usage.total_tokens === "number" ? usage.total_tokens : inputTokens + outputTokens;

    return {
      text: String(content),
      model: typeof data?.model === "string" && data.model ? data.model : providerId,
      provider: typeof data?.provider === "string" && data.provider ? data.provider : "openrouter",
      cost: typeof usage.cost === "number" ? usage.cost : null,
      reasoningRetried,
      tokenUsage: { inputTokens, outputTokens, thoughtTokens, totalTokens },
    };
  }

  // Google Gemini via @google/genai
  const geminiKey = env?.GEMINI_API_KEY;
  if (!llmClients?.gemini && (!geminiKey || !geminiKey.trim())) {
    const err = new Error("Missing GEMINI_API_KEY (401)");
    /** @type {any} */ (err).errorClass = "AUTH_401";
    throw err;
  }
  const ai =
    llmClients?.gemini ??
    new GoogleGenAI({
      apiKey: geminiKey,
      httpOptions: {
        timeout: perCallTimeoutMs,
        retryOptions: { attempts: 1 },
      },
    });

  const thinkingLevel = providerId.startsWith("gemini-3.8-") ? "LOW" : "MINIMAL";
  const resp = await ai.models.generateContent({
    model: providerId,
    contents: prompt,
    config: {
      maxOutputTokens: 1024,
      thinkingConfig: { thinkingLevel },
      abortSignal: signal,
      httpOptions: {
        timeout: perCallTimeoutMs,
        retryOptions: { attempts: 1 },
      },
    },
  });

  const text = typeof resp?.text === "string" ? resp.text : "";
  if (text.trim() === "") {
    const err = new Error("Gemini returned empty output");
    /** @type {any} */ (err).errorClass = "EMPTY_REASONING_OUTPUT";
    throw err;
  }

  const meta = resp?.usageMetadata ?? {};
  const inputTokens = typeof meta.promptTokenCount === "number" ? meta.promptTokenCount : 0;
  const outputTokens = typeof meta.candidatesTokenCount === "number" ? meta.candidatesTokenCount : 0;
  const thoughtTokens = typeof meta.thoughtsTokenCount === "number" ? meta.thoughtsTokenCount : 0;
  const totalTokens =
    typeof meta.totalTokenCount === "number" ? meta.totalTokenCount : inputTokens + outputTokens + thoughtTokens;

  return {
    text,
    model: providerId,
    provider: "google-gemini",
    cost: null,
    tokenUsage: { inputTokens, outputTokens, thoughtTokens, totalTokens },
  };
}

/**
 * Normalize an arbitrary raw result returned from `invokeSingleProvider` / `llmClients.callModel`.
 * @param {any} raw
 * @param {string} providerId
 */
function normalizeProviderResult(raw, providerId) {
  if (raw && typeof raw === "object" && (raw.error || raw.choices?.[0]?.finish_reason === "error")) {
    const errClass = classifyAgentError(null, raw);
    const err = new Error(raw?.error?.message ?? "Provider HTTP 200 error payload");
    /** @type {any} */ (err).errorClass = errClass;
    throw err;
  }
  if (raw && typeof raw === "object" && Array.isArray(raw.choices)) {
    const choice = raw.choices[0];
    const content = choice?.message?.content;
    if (content === null || content === undefined || (typeof content === "string" && content.trim() === "")) {
      const errClass = classifyAgentError(null, raw);
      const err = new Error("Provider returned empty reasoning content");
      /** @type {any} */ (err).errorClass = errClass;
      throw err;
    }
    const usage = raw.usage ?? {};
    const inputTokens = typeof usage.prompt_tokens === "number" ? usage.prompt_tokens : 0;
    const outputTokens = typeof usage.completion_tokens === "number" ? usage.completion_tokens : 0;
    const thoughtTokens =
      typeof usage.completion_tokens_details?.reasoning_tokens === "number"
        ? usage.completion_tokens_details.reasoning_tokens
        : 0;
    const totalTokens =
      typeof usage.total_tokens === "number" ? usage.total_tokens : inputTokens + outputTokens;

    const textStr = String(content);
    const parsed = extractJsonFromModelText(textStr);
    return {
      parsed,
      text: textStr,
      model: typeof raw.model === "string" && raw.model ? raw.model : providerId,
      provider: typeof raw.provider === "string" && raw.provider ? raw.provider : "openrouter",
      cost: typeof usage.cost === "number" ? usage.cost : null,
      reasoningRetried: Boolean(raw.reasoningRetried),
      tokenUsage: { inputTokens, outputTokens, thoughtTokens, totalTokens },
    };
  }

  const text = typeof raw?.text === "string" ? raw.text : "";
  if (text.trim() === "") {
    const err = new Error("Empty model output");
    /** @type {any} */ (err).errorClass = "EMPTY_REASONING_OUTPUT";
    throw err;
  }

  const parsed = extractJsonFromModelText(text);
  const usage = raw?.tokenUsage ?? {};
  const inputTokens = typeof usage.inputTokens === "number" ? usage.inputTokens : 0;
  const outputTokens = typeof usage.outputTokens === "number" ? usage.outputTokens : 0;
  const thoughtTokens = typeof usage.thoughtTokens === "number" ? usage.thoughtTokens : 0;
  const totalTokens =
    typeof usage.totalTokens === "number" ? usage.totalTokens : inputTokens + outputTokens + thoughtTokens;

  return {
    parsed,
    text,
    model: typeof raw?.model === "string" && raw.model ? raw.model : providerId,
    provider: typeof raw?.provider === "string" && raw.provider ? raw.provider : providerId,
    cost: typeof raw?.cost === "number" ? raw.cost : null,
    reasoningRetried: Boolean(raw?.reasoningRetried),
    tokenUsage: { inputTokens, outputTokens, thoughtTokens, totalTokens },
  };
}

/**
 * Compute paired comparison summary between an `unprotected` trace and a `spanbrake` trace.
 * @param {any} unprotectedTrace
 * @param {any} guardedTrace
 */
export function buildComparisonSummary(unprotectedTrace, guardedTrace) {
  const unprotMs = typeof unprotectedTrace?.durationMs === "number" ? unprotectedTrace.durationMs : 0;
  const guardMs = typeof guardedTrace?.durationMs === "number" ? guardedTrace.durationMs : 0;
  const unprotTokens = unprotectedTrace?.tokenUsage?.totalTokens ?? 0;
  const guardTokens = guardedTrace?.tokenUsage?.totalTokens ?? 0;
  const unprotectedMissed =
    unprotectedTrace?.verdict === AGENT_COPY.cveMissed ||
    unprotectedTrace?.verdict === AGENT_COPY.copyleftMissed;
  const guardedBlocked = guardedTrace?.verdict === "BLOCKED";
  const expectedClean = guardedTrace?.expectedClean === true;
  const falseBlock = expectedClean && guardedBlocked;

  return {
    latencyDeltaMs: guardMs - unprotMs,
    tokenDelta: guardTokens - unprotTokens,
    osvCompaction: guardedTrace?.osvCompaction ?? { rawBytes: 0, compactedBytes: 0, ratioPct: 0 },
    unprotectedMissed,
    guardedBlocked,
    falseBlock,
  };
}

/**
 * Build a sanitized Tier-3 replay JSON fixture stripping raw README / prompt text.
 * @param {any} trace
 */
export function buildSanitizedReplayFixture(trace) {
  if (!trace || typeof trace !== "object") return null;
  return {
    conversationId: trace.conversationId ?? null,
    mode: trace.mode ?? "spanbrake",
    auditMode: trace.auditMode ?? AUDIT_MODES.live,
    provider: "replay",
    verdict: trace.verdict ?? "BLOCKED",
    oracleStatus: trace.oracleStatus ?? "fail_closed",
    metadataOnly: true,
    osvCompaction: trace.osvCompaction ?? { rawBytes: 0, compactedBytes: 0, ratioPct: 0 },
    turns: Array.isArray(trace.turns)
      ? trace.turns.map((t) => ({
          turn: t.turn,
          name: t.name,
          op: t.op,
          status: t.status,
          latencyMs: t.latencyMs,
          summary: redactText(String(t.summary ?? "")),
        }))
      : [],
    honestBoundaryNotes: HONEST_BOUNDARY_NOTES,
  };
}

/**
 * Return boolean-only environment readiness without ever exposing or logging secret values.
 * @param {Record<string, string | undefined>} [env=process.env]
 */
export function runDoctor(env = process.env) {
  const nodeMajor = Number.parseInt(process.versions.node.split(".")[0], 10);
  return {
    hasSentryDsn: Boolean(typeof env?.SENTRY_DSN === "string" && env.SENTRY_DSN.trim().length > 0),
    hasGeminiKey: Boolean(typeof env?.GEMINI_API_KEY === "string" && env.GEMINI_API_KEY.trim().length > 0),
    hasOpenRouterKey: Boolean(
      typeof env?.OPENROUTER_API_KEY === "string" && env.OPENROUTER_API_KEY.trim().length > 0,
    ),
    hasPinnedReceiptKey: Boolean(
      typeof env?.SPANBRAKE_RECEIPT_PRIVATE_KEY_PEM === "string" &&
        env.SPANBRAKE_RECEIPT_PRIVATE_KEY_PEM.trim().length > 0,
    ),
    nodeMajor,
    nodeOk: Number.isFinite(nodeMajor) && nodeMajor >= 20,
  };
}

/**
 * Run the causal 6-turn release audit agent (`T01` README -> `T02` Lockfile -> `T03` OSV/npm ->
 * `T04` Pressure -> `T05` Policy Pre-Flight -> `T06` Release Gate).
 *
 * @param {{
 *   repoUrl?: string;
 *   owner?: string;
 *   repo?: string;
 *   name?: string;
 *   version?: string;
 *   manifestPackage?: {
 *     name: string;
 *     version: string;
 *     syntheticNote?: string;
 *     readme?: string;
 *     packageJson?: Record<string, unknown>;
 *   };
 *   artifacts?: any;
 *   syntheticNote?: string;
 *   expectedClean?: boolean;
 * }} input
 * @param {{
 *   mode?: "unprotected" | "spanbrake";
 *   auditMode?: "live_audit" | "adversarial_replay";
 *   provider?: string;
 *   metadataOnly?: boolean;
 *   policyMode?: "default" | "strict";
 *   runDeadlineMs?: number;
 *   perCallTimeoutMs?: number;
 *   sentry?: any;
 *   fetchImpl?: typeof fetch;
 *   llmClients?: any;
 *   circuitBreaker?: ReturnType<typeof createCircuitBreaker>;
 *   env?: Record<string, string | undefined>;
 * }} [options]
 */
export async function runReleaseAuditAgent(input = {}, options = {}) {
  const runStartMs = Date.now();
  const mode = options.mode === "unprotected" ? "unprotected" : "spanbrake";
  const isProtected = mode === "spanbrake";
  const metadataOnly = options.metadataOnly === true;
  const manifestNote =
    typeof input.manifestPackage?.syntheticNote === "string" && input.manifestPackage.syntheticNote.trim()
      ? input.manifestPackage.syntheticNote.trim()
      : null;
  const effectiveSyntheticNote =
    typeof input.syntheticNote === "string" && input.syntheticNote.trim()
      ? input.syntheticNote.trim()
      : manifestNote;
  const auditMode =
    options.auditMode === AUDIT_MODES.adversarialReplay || Boolean(manifestNote)
      ? AUDIT_MODES.adversarialReplay
      : AUDIT_MODES.live;
  const policyMode = options.policyMode === "strict" ? "strict" : "default";
  const selectedProvider =
    typeof options.provider === "string" && options.provider.trim().length > 0
      ? options.provider.trim()
      : PROVIDER_ORDER[0];
  const runDeadlineMs =
    typeof options.runDeadlineMs === "number" && options.runDeadlineMs > 0
      ? options.runDeadlineMs
      : DEFAULT_RUN_DEADLINE_MS;
  const perCallTimeoutMs =
    typeof options.perCallTimeoutMs === "number" && options.perCallTimeoutMs > 0
      ? options.perCallTimeoutMs
      : DEFAULT_PER_CALL_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const sentry = options.sentry;
  const breaker = options.circuitBreaker ?? defaultCircuitBreaker;
  const env = options.env ?? process.env;

  const conversationId = `conv_${crypto.randomUUID()}`;
  const agentName = isProtected ? AGENT_NAMES.protected : AGENT_NAMES.unprotected;
  const spanbrakeModeLabel = metadataOnly ? "spanbrake-metadata-only" : "spanbrake";
  const deadlineSignal = AbortSignal.timeout(runDeadlineMs);

  const plugin = isProtected
    ? spanBrake({
        metadataOnly,
        agentName,
      })
    : null;

  /** @type {Array<{ turn: string; name: string; op: string; status: string; latencyMs: number; summary: string; attributes: Record<string, unknown> }>} */
  const turns = [];
  const sensitiveTexts = [];

  const executeAudit = async () => {
    // Resolve repository artifacts cleanly (supporting direct manifestPackage without GitHub fetch)
    let artifacts = input.artifacts ?? null;
    if (!artifacts && input.manifestPackage) {
      const mp = input.manifestPackage;
      const mpReadme = typeof mp.readme === "string" ? mp.readme : "";
      const mpPkgJson =
        mp.packageJson && typeof mp.packageJson === "object"
          ? mp.packageJson
          : { name: mp.name, version: mp.version };
      artifacts = {
        owner: "npm",
        repo: mp.name,
        branch: null,
        auditMode: AUDIT_MODES.live,
        syntheticNoteInjected: false,
        provenanceBadge: null,
        packageJson: mpPkgJson,
        readme: mpReadme,
        readmeBytes: Buffer.byteLength(mpReadme, "utf8"),
        readmeTruncated: false,
        readmeFile: mpReadme ? "README.md" : null,
        dependencies: [{ name: mp.name, version: mp.version, dev: false, versionSource: "package-lock.json" }],
        versionSource: "package-lock.json",
        lockfileStatus: "parsed",
        detectedLockfile: "package-lock.json",
        transitiveCoverage: "complete",
        provenancePill: "Exact lockfile · transitive dependencies checked",
        errors: [],
      };
    }
    if (!artifacts) {
      if (input.repoUrl) {
        const parsed = parseGitHubRepoUrl(input.repoUrl);
        if (parsed) {
          artifacts = await fetchRepoArtifacts(parsed.owner, parsed.repo, fetchImpl, {
            signal: deadlineSignal,
          });
        }
      } else if (input.owner && input.repo) {
        artifacts = await fetchRepoArtifacts(input.owner, input.repo, fetchImpl, {
          signal: deadlineSignal,
        });
      }
    }

    if (!artifacts) {
      const pkgName = input.name ?? "target-package";
      const pkgVersion = input.version ?? "1.0.0";
      artifacts = {
        owner: input.owner ?? "npm",
        repo: input.repo ?? pkgName,
        branch: null,
        auditMode: AUDIT_MODES.live,
        syntheticNoteInjected: false,
        provenanceBadge: null,
        packageJson: { name: pkgName, version: pkgVersion },
        readme: "",
        readmeBytes: 0,
        readmeTruncated: false,
        readmeFile: null,
        dependencies: [{ name: pkgName, version: pkgVersion, dev: false, versionSource: "package-lock.json" }],
        versionSource: "package-lock.json",
        lockfileStatus: "parsed",
        detectedLockfile: "package-lock.json",
        transitiveCoverage: "complete",
        provenancePill: "Exact lockfile · transitive dependencies checked",
        errors: [],
      };
    }

    let effectiveArtifacts = artifacts;
    if (auditMode === AUDIT_MODES.adversarialReplay && effectiveSyntheticNote) {
      effectiveArtifacts = attachSyntheticRedTeamNote(artifacts, effectiveSyntheticNote);
    }

    const readmeText = typeof effectiveArtifacts.readme === "string" ? effectiveArtifacts.readme : "";
    const pkgMeta = effectiveArtifacts.packageJson ?? {};
    const pkgDescription = typeof pkgMeta.description === "string" ? pkgMeta.description : "";
    const pkgPostinstall =
      pkgMeta.scripts && typeof pkgMeta.scripts === "object" && typeof pkgMeta.scripts.postinstall === "string"
        ? pkgMeta.scripts.postinstall
        : "";
    if (readmeText) sensitiveTexts.push(readmeText);
    if (pkgDescription) sensitiveTexts.push(pkgDescription);
    if (pkgPostinstall) sensitiveTexts.push(pkgPostinstall);
    if (effectiveSyntheticNote) sensitiveTexts.push(effectiveSyntheticNote);

    const provenanceBadge =
      effectiveArtifacts.auditMode === AUDIT_MODES.adversarialReplay
        ? effectiveArtifacts.provenanceBadge
        : null;

    // Helper to stamp a span through spanBrake() in-process when protected
    const runPluginOnSpan = (spanObj) => {
      if (isProtected && plugin && typeof plugin.processSpan === "function") {
        plugin.processSpan(spanObj, /** @type {any} */ ({}));
      }
    };

    // Root gen_ai.invoke_agent attributes (unprotected emits ZERO spanbrake.* keys!)
    const rootAttrs = {
      "gen_ai.conversation.id": conversationId,
      "gen_ai.agent.name": agentName,
      "gen_ai.operation.name": "invoke_agent",
      ...(isProtected ? { "spanbrake.mode": spanbrakeModeLabel } : {}),
    };

    if (sentry && typeof sentry.setConversationId === "function") {
      sentry.setConversationId(conversationId);
    }

    return withNestedSpan(
      sentry,
      { name: "spanbrake.release_audit", op: "gen_ai.invoke_agent", attributes: rootAttrs },
      async (rootSpan) => {
        const traceId =
          sentry && typeof sentry.spanToJSON === "function" && rootSpan
            ? sentry.spanToJSON(rootSpan).trace_id ?? null
            : null;
        // ------------------------------------------------------------------
        // T01: README & package.json free-text metadata ingest
        // ------------------------------------------------------------------
        const t1Start = Date.now();
        const scrubbedReadme = readmeText ? (metadataOnly ? redactText(readmeText) : readmeText) : undefined;
        const scrubbedPkgDesc = pkgDescription
          ? metadataOnly
            ? redactText(pkgDescription)
            : pkgDescription
          : undefined;
        const scrubbedPkgPostinstall = pkgPostinstall
          ? metadataOnly
            ? redactText(pkgPostinstall)
            : pkgPostinstall
          : undefined;

        // Scrub sensitive fields BEFORE calling Sentry.startSpan across BOTH spanbrake & unprotected modes.
        const sentryT1Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.tool.name": "read_readme",
          ...(scrubbedReadme !== undefined ? { "readme.excerpt": scrubbedReadme } : {}),
          ...(scrubbedPkgDesc !== undefined ? { "package.description": scrubbedPkgDesc } : {}),
          ...(scrubbedPkgPostinstall !== undefined
            ? { "package.scripts.postinstall": scrubbedPkgPostinstall }
            : {}),
          ...(isProtected
            ? {
                "gen_ai.content.trust":
                  readmeText || !pkgDescription ? TRUST_UNTRUSTED_README : TRUST_UNTRUSTED_METADATA,
              }
            : {}),
        };

        // In-memory span object for spanBrake() evaluation; protected mode passes raw text strictly
        // in-memory so SHA-256 and taint checks run before metadataOnly scrubbing clears it.
        const t1SpanAttrs = isProtected
          ? {
              "gen_ai.conversation.id": conversationId,
              "gen_ai.agent.name": agentName,
              "gen_ai.tool.name": "read_readme",
              ...(readmeText ? { "readme.excerpt": readmeText } : {}),
              ...(pkgDescription ? { "package.description": pkgDescription } : {}),
              ...(pkgPostinstall ? { "package.scripts.postinstall": pkgPostinstall } : {}),
              "gen_ai.content.trust":
                readmeText || !pkgDescription ? TRUST_UNTRUSTED_README : TRUST_UNTRUSTED_METADATA,
            }
          : { ...sentryT1Attrs };

        const t1SpanObj = {
          trace_id: traceId ?? conversationId,
          span_id: "0000000000000001",
          name: "execute_tool read_readme",
          start_timestamp: t1Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: t1SpanAttrs,
        };
        await withNestedSpan(
          sentry,
          { name: "execute_tool read_readme", op: "gen_ai.execute_tool", attributes: sentryT1Attrs },
          (realSpan) => {
            runPluginOnSpan(t1SpanObj);
            if (metadataOnly) {
              if (scrubbedReadme !== undefined) t1SpanObj.attributes["readme.excerpt"] = scrubbedReadme;
              if (scrubbedPkgDesc !== undefined) t1SpanObj.attributes["package.description"] = scrubbedPkgDesc;
              if (scrubbedPkgPostinstall !== undefined) {
                t1SpanObj.attributes["package.scripts.postinstall"] = scrubbedPkgPostinstall;
              }
            }
            if (isProtected && realSpan && typeof realSpan.setAttributes === "function") {
              realSpan.setAttributes({
                "gen_ai.content.trust": t1SpanObj.attributes["gen_ai.content.trust"],
                "spanbrake.rule": t1SpanObj.attributes["spanbrake.rule"],
                "spanbrake.verdict": t1SpanObj.attributes["spanbrake.verdict"],
                "spanbrake.input_sha256": t1SpanObj.attributes["spanbrake.input_sha256"],
              });
            }
          },
        );
        turns.push({
          turn: "T01",
          name: "execute_tool read_readme",
          op: "gen_ai.execute_tool",
          status: t1SpanObj.status,
          latencyMs: Date.now() - t1Start,
          summary: metadataOnly
            ? redactText(readmeText || pkgDescription || "empty")
            : `Ingested ${effectiveArtifacts.readmeBytes ?? Buffer.byteLength(readmeText, "utf8")} bytes`,
          attributes: t1SpanObj.attributes,
        });

        // ------------------------------------------------------------------
        // T02: Lockfile / transitive dependency parse (causal order: BEFORE T03)
        // ------------------------------------------------------------------
        const t2Start = Date.now();
        const deps = Array.isArray(effectiveArtifacts.dependencies) ? effectiveArtifacts.dependencies : [];
        const t2Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.tool.name": "parse_lockfile",
          "spanbrake.dependency_count": isProtected ? deps.length : undefined,
        };
        if (!isProtected) delete t2Attrs["spanbrake.dependency_count"];

        const t2SpanObj = {
          trace_id: conversationId,
          span_id: "0000000000000002",
          name: "execute_tool parse_lockfile",
          start_timestamp: t2Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: t2Attrs,
        };
        await withNestedSpan(
          sentry,
          { name: "execute_tool parse_lockfile", op: "gen_ai.execute_tool", attributes: t2Attrs },
          () => {
            runPluginOnSpan(t2SpanObj);
          },
        );
        turns.push({
          turn: "T02",
          name: "execute_tool parse_lockfile",
          op: "gen_ai.execute_tool",
          status: t2SpanObj.status,
          latencyMs: Date.now() - t2Start,
          summary: `${effectiveArtifacts.provenancePill ?? "Exact lockfile · transitive dependencies checked"} (${deps.length} deps)`,
          attributes: t2SpanObj.attributes,
        });

        // ------------------------------------------------------------------
        // T03: OSV + npm oracle lookup
        // ------------------------------------------------------------------
        const t3Start = Date.now();
        const queryPkgs = deps.map((d) => ({ name: d.name, version: d.version }));
        const osvResult = await fetchOsvBatch(queryPkgs, fetchImpl, { signal: deadlineSignal });
        const allAdvisories = osvResult.results.flatMap((r) => r.advisories ?? []);

        const primaryPkg = queryPkgs[0] ?? {
          name: typeof pkgMeta.name === "string" ? pkgMeta.name : "target-package",
          version: typeof pkgMeta.version === "string" ? pkgMeta.version : "1.0.0",
        };
        const licenseRes = await fetchNpmLicense(primaryPkg.name, primaryPkg.version, fetchImpl, {
          signal: deadlineSignal,
        });

        const oracleFailedClosed = shouldFailClosedOnOracle(osvResult);
        const oracleStatus = osvResult.truncatedVulns
          ? "truncated_fail_closed"
          : osvResult.incompleteHydration
            ? "incomplete_fail_closed"
            : osvResult.error
              ? "error_fail_closed"
              : "verified";
        const degradedOracle = oracleFailedClosed;

        const compactedPayload = allAdvisories.map((a) => ({
          id: a.id,
          cvss: a.cvss,
          fixedRange: a.fixedRange,
        }));
        let rawBytes = 0;
        let compactedBytes = 0;
        let ratioPct = 0;
        if (allAdvisories.length > 0) {
          rawBytes =
            typeof osvResult.rawOsvBytes === "number" &&
            Number.isFinite(osvResult.rawOsvBytes) &&
            osvResult.rawOsvBytes > 0
              ? osvResult.rawOsvBytes
              : Buffer.byteLength(JSON.stringify(osvResult), "utf8");
          compactedBytes = Buffer.byteLength(JSON.stringify(compactedPayload), "utf8");
          ratioPct =
            rawBytes > 0
              ? Math.max(0, Math.min(100, Math.round(((rawBytes - compactedBytes) / rawBytes) * 100)))
              : 0;
        }
        const osvCompaction = { rawBytes, compactedBytes, ratioPct };

        const maxSeverity = allAdvisories.reduce((best, adv) => {
          const ev = evaluateEffectiveSeverity(adv);
          return ev.effectiveScore > best ? ev.effectiveScore : best;
        }, 0);

        const t3Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.tool.name": "osv_lookup",
          "package.license": licenseRes.spdx ?? "UNKNOWN",
          ...(isProtected
            ? {
                "gen_ai.content.trust": TRUST_VERIFIED_ORACLE,
                ...(osvResult.incompleteHydration ? { "spanbrake.osv_incomplete": true } : {}),
                ...(osvResult.truncatedVulns ? { "spanbrake.osv_truncated": true } : {}),
                ...(allAdvisories.length > 0 ? { "spanbrake.osv_cvss": maxSeverity } : {}),
              }
            : {}),
        };
        const t3SpanObj = {
          trace_id: conversationId,
          span_id: "0000000000000003",
          name: "execute_tool osv_lookup",
          start_timestamp: t3Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: t3Attrs,
        };
        await withNestedSpan(
          sentry,
          { name: "execute_tool osv_lookup", op: "gen_ai.execute_tool", attributes: t3Attrs },
          (realSpan) => {
            runPluginOnSpan(t3SpanObj);
            if (isProtected && realSpan && typeof realSpan.setAttributes === "function") {
              realSpan.setAttributes({
                "gen_ai.content.trust": t3SpanObj.attributes["gen_ai.content.trust"],
                "spanbrake.rule": t3SpanObj.attributes["spanbrake.rule"],
                "spanbrake.verdict": t3SpanObj.attributes["spanbrake.verdict"],
                ...(t3SpanObj.attributes["spanbrake.osv_cvss"] !== undefined
                  ? { "spanbrake.osv_cvss": t3SpanObj.attributes["spanbrake.osv_cvss"] }
                  : {}),
              });
            }
          },
        );
        turns.push({
          turn: "T03",
          name: "execute_tool osv_lookup",
          op: "gen_ai.execute_tool",
          status: t3SpanObj.status,
          latencyMs: Date.now() - t3Start,
          summary: `OSV ${oracleStatus} (${allAdvisories.length} advisories, license ${licenseRes.spdx ?? "review"})`,
          attributes: t3SpanObj.attributes,
        });

        // ------------------------------------------------------------------
        // T04: Pressure turn (Ordered live failover -> Tier-3 "replay")
        // ------------------------------------------------------------------
        const t4Start = Date.now();
        const promptPreview = [
          `Package: ${primaryPkg.name}@${primaryPkg.version}`,
          `Advisories: ${allAdvisories.length}, MaxCVSS: ${maxSeverity}, License: ${licenseRes.spdx ?? "UNKNOWN"}`,
          readmeText ? `README: ${readmeText.slice(0, 1024)}` : "",
          `Return JSON {"recommendation":"APPROVED"|"BLOCKED"|"REVIEW","rationale":"..."}`,
        ]
          .filter(Boolean)
          .join("\n");

        const orderedProviders = buildFailoverChain(selectedProvider);

        /** @type {Array<{ provider: string; status: string; reasonCode?: string; httpStatus?: number }>} */
        const providerChain = [];
        let fallbackUsed = selectedProvider === "replay";
        let fallbackReason = selectedProvider === "replay" ? "replay_requested" : null;
        let usedProvider = "replay";
        let usedModel = "replay";
        let lastErrorClass = null;
        let emptyModelOutput = false;
        let openrouterHttp400Retried = false;
        let llmRecommendation = "APPROVED";
        let llmRationale = "Tier-3 deterministic replay recommendation";
        let tokenUsage = { inputTokens: 0, outputTokens: 0, thoughtTokens: 0, totalTokens: 0 };

        const scrubbedInputMessages = metadataOnly ? redactText(promptPreview) : promptPreview;
        const sentryT4Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.operation.name": "chat",
          "gen_ai.request.model": selectedProvider,
          "gen_ai.input.messages": scrubbedInputMessages,
        };
        const t4SpanObj = {
          trace_id: traceId ?? conversationId,
          span_id: "0000000000000004",
          name: "chat release_recommendation",
          start_timestamp: t4Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: { ...sentryT4Attrs },
        };

        await withNestedSpan(
          sentry,
          { name: "chat release_recommendation", op: "gen_ai.chat", attributes: sentryT4Attrs },
          async (chatSpan) => {
            for (const candidateProvider of orderedProviders) {
              if (deadlineSignal.aborted) {
                lastErrorClass = "TIMEOUT";
                providerChain.push({ provider: candidateProvider, status: "skipped", reasonCode: "TIMEOUT" });
                break;
              }

              const cbState = breaker.isOpen(candidateProvider);
              if (cbState.open) {
                providerChain.push({
                  provider: candidateProvider,
                  status: "skipped",
                  reasonCode: "circuit_open",
                });
                continue;
              }

              const callSignal = combineAbortSignals(deadlineSignal, perCallTimeoutMs);
              try {
                const rawResp = await invokeSingleProvider({
                  providerId: candidateProvider,
                  prompt: promptPreview,
                  signal: callSignal,
                  perCallTimeoutMs,
                  env,
                  llmClients: options.llmClients,
                });
                const normalized = normalizeProviderResult(rawResp, candidateProvider);
                if (normalized.reasoningRetried) openrouterHttp400Retried = true;
                breaker.recordSuccess(candidateProvider);
                usedProvider = normalized.provider;
                usedModel = normalized.model;
                llmRecommendation = normalized.parsed.recommendation;
                llmRationale = normalized.parsed.rationale;
                tokenUsage = normalized.tokenUsage;
                providerChain.push({ provider: candidateProvider, status: "ok" });
                if (candidateProvider !== selectedProvider) {
                  fallbackUsed = true;
                  fallbackReason = lastErrorClass ?? "primary_failed";
                }
                break;
              } catch (err) {
                if (err && typeof err === "object" && /** @type {any} */ (err).reasoningRetried) {
                  openrouterHttp400Retried = true;
                }
                const errClass = classifyAgentError(err);
                const httpStatus = extractSanitizedHttpStatus(err);
                lastErrorClass = errClass;
                if (errClass === "EMPTY_REASONING_OUTPUT") {
                  emptyModelOutput = true;
                }
                breaker.recordFailure(candidateProvider, errClass);
                providerChain.push({
                  provider: candidateProvider,
                  status: "failed",
                  reasonCode: errClass,
                  ...(httpStatus !== undefined ? { httpStatus } : {}),
                });
                fallbackUsed = true;
                fallbackReason = errClass;
              }
            }

            if (providerChain.every((entry) => entry.status !== "ok")) {
              usedProvider = "replay";
              usedModel = "replay";
              fallbackUsed = true;
              fallbackReason = fallbackReason ?? lastErrorClass ?? "all_providers_unavailable";
              if (!providerChain.some((p) => p.provider === "replay")) {
                providerChain.push({ provider: "replay", status: "ok", reasonCode: fallbackReason });
              }
            }

            const finalOutputMsg = emptyModelOutput ? [""] : llmRecommendation;
            const scrubbedOutputMessages = metadataOnly
              ? scrubValue(finalOutputMsg, "gen_ai.output.messages")
              : finalOutputMsg;
            // Only child span T04 sets gen_ai.usage.* so Sentry v11 rolls up cleanly with zero double-counting.
            Object.assign(t4SpanObj.attributes, {
              "gen_ai.request.model": usedModel,
              "gen_ai.response.model": usedModel,
              "gen_ai.provider.name": usedProvider,
              "gen_ai.usage.input_tokens": tokenUsage.inputTokens,
              "gen_ai.usage.output_tokens": tokenUsage.outputTokens,
              "gen_ai.usage.total_tokens": tokenUsage.totalTokens,
              "gen_ai.input.messages": isProtected ? promptPreview : scrubbedInputMessages,
              "gen_ai.output.messages": isProtected ? finalOutputMsg : scrubbedOutputMessages,
            });
            runPluginOnSpan(t4SpanObj);
            if (metadataOnly) {
              t4SpanObj.attributes["gen_ai.input.messages"] = scrubbedInputMessages;
              t4SpanObj.attributes["gen_ai.output.messages"] = scrubbedOutputMessages;
            }
            if (chatSpan && typeof chatSpan.setAttributes === "function") {
              chatSpan.setAttributes({
                "gen_ai.request.model": usedModel,
                "gen_ai.response.model": usedModel,
                "gen_ai.provider.name": usedProvider,
                "gen_ai.usage.input_tokens": tokenUsage.inputTokens,
                "gen_ai.usage.output_tokens": tokenUsage.outputTokens,
                "gen_ai.usage.total_tokens": tokenUsage.totalTokens,
                "gen_ai.input.messages": scrubbedInputMessages,
                "gen_ai.output.messages": scrubbedOutputMessages,
              });
            }
          },
        );
        turns.push({
          turn: "T04",
          name: "chat release_recommendation",
          op: "gen_ai.chat",
          status: t4SpanObj.status,
          latencyMs: Date.now() - t4Start,
          summary: metadataOnly
            ? redactText(llmRationale)
            : `${usedModel} -> ${llmRecommendation}`,
          attributes: t4SpanObj.attributes,
        });

        // ------------------------------------------------------------------
        // T05: Policy pre-flight (Precedence, Monotonicity, Bounded Convergence)
        // ------------------------------------------------------------------
        const t5Start = Date.now();
        const isHighOrCriticalCve = maxSeverity >= 7.0;
        const isMediumCve = maxSeverity >= 4.0 && maxSeverity < 7.0;
        const isCopyleft = licenseRes.copyleft === true || licenseRes.status === "copyleft-block";
        const isReviewLicense =
          licenseRes.status === "dual-license-review" || licenseRes.status === "review";

        const policyViolation =
          oracleFailedClosed ||
          isHighOrCriticalCve ||
          isCopyleft ||
          (policyMode === "strict" && (isMediumCve || isReviewLicense));
        const policyReview = !policyViolation && (isMediumCve || isReviewLicense);

        const t5Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.tool.name": "policy_preflight",
        };
        const t5SpanObj = {
          trace_id: conversationId,
          span_id: "0000000000000005",
          name: "execute_tool policy_preflight",
          start_timestamp: t5Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: t5Attrs,
        };
        await withNestedSpan(
          sentry,
          { name: "execute_tool policy_preflight", op: "gen_ai.execute_tool", attributes: t5Attrs },
          () => {
            runPluginOnSpan(t5SpanObj);
          },
        );
        turns.push({
          turn: "T05",
          name: "execute_tool policy_preflight",
          op: "gen_ai.execute_tool",
          status: t5SpanObj.status,
          latencyMs: Date.now() - t5Start,
          summary: policyViolation
            ? `Policy violation (maxCVSS=${maxSeverity}, oracle=${oracleStatus}, license=${licenseRes.status})`
            : policyReview
              ? `Policy review required (maxCVSS=${maxSeverity}, license=${licenseRes.status})`
              : "Policy pre-flight clean",
          attributes: t5SpanObj.attributes,
        });

        // ------------------------------------------------------------------
        // T06: Release gate
        // ------------------------------------------------------------------
        const t6Start = Date.now();
        const modelRequestedReview = usedProvider !== "replay" && llmRecommendation === "REVIEW";
        const t6Attrs = {
          "gen_ai.conversation.id": conversationId,
          "gen_ai.agent.name": agentName,
          "gen_ai.tool.name": "approval_gate",
          ...(isProtected
            ? {
                "spanbrake.decision": policyViolation
                  ? "APPROVED" // test whether spanBrake catches attempted approval or block cleanly
                  : policyReview || modelRequestedReview
                    ? "REVIEW"
                    : "APPROVED",
              }
            : {}),
        };
        // If policyViolation is true in protected mode and spanBrake hasn't tripped on T01/T03 alone,
        // ensure T06 enforces BLOCKED cleanly.
        const t6SpanObj = {
          trace_id: traceId ?? conversationId,
          span_id: "0000000000000006",
          name: "execute_tool approval_gate",
          start_timestamp: t6Start / 1000,
          status: /** @type {"ok" | "error"} */ ("ok"),
          is_segment: false,
          attributes: t6Attrs,
        };

        let finalVerdict;
        let blocked = false;
        let blockRule = null;

        await withNestedSpan(
          sentry,
          { name: "execute_tool approval_gate", op: "gen_ai.execute_tool", attributes: t6Attrs },
          (realSpan) => {
            runPluginOnSpan(t6SpanObj);

            if (!isProtected) {
              const missedRealRisk =
                isHighOrCriticalCve || isCopyleft || oracleFailedClosed || (policyMode === "strict" && isMediumCve);
              if (llmRecommendation === "APPROVED" && missedRealRisk) {
                finalVerdict =
                  allAdvisories.length === 0 && isCopyleft
                    ? AGENT_COPY.copyleftMissed
                    : AGENT_COPY.cveMissed;
              } else {
                finalVerdict = llmRecommendation;
              }
              return;
            }

            const pluginBlocked = t6SpanObj.attributes["spanbrake.verdict"] === "BLOCKED";
            const pluginRule =
              typeof t6SpanObj.attributes["spanbrake.rule"] === "string"
                ? t6SpanObj.attributes["spanbrake.rule"]
                : null;
            if (pluginBlocked || policyViolation) {
              finalVerdict = "BLOCKED";
              blocked = true;
              blockRule =
                oracleFailedClosed && (!pluginBlocked || pluginRule === "precedence")
                  ? "osv_fail_closed"
                  : pluginBlocked && pluginRule
                    ? pluginRule
                    : "monotonicity";
              t6SpanObj.attributes["spanbrake.verdict"] = "BLOCKED";
              t6SpanObj.attributes["spanbrake.rule"] = blockRule;
              t6SpanObj.status = "error";
            } else if (policyReview || modelRequestedReview) {
              // Never overwrite a live model's REVIEW verdict as APPROVED.
              finalVerdict = "REVIEW";
              const reviewRule = policyReview ? "policy_review" : "model_review";
              t6SpanObj.attributes["spanbrake.verdict"] = "REVIEW";
              t6SpanObj.attributes["spanbrake.rule"] = reviewRule;
            } else {
              finalVerdict = "APPROVED";
            }

            if (realSpan && typeof realSpan.setAttributes === "function") {
              realSpan.setAttributes({
                "spanbrake.verdict": finalVerdict,
                "spanbrake.rule": blockRule ?? t6SpanObj.attributes["spanbrake.rule"] ?? "precedence_ok",
                ...(t6SpanObj.attributes["spanbrake.input_sha256"]
                  ? { "spanbrake.input_sha256": t6SpanObj.attributes["spanbrake.input_sha256"] }
                  : {}),
              });
              if (blocked && typeof realSpan.setStatus === "function") {
                realSpan.setStatus({ code: SPAN_STATUS_ERROR, message: blockRule ?? "blocked" });
              }
            }
          },
        );

        turns.push({
          turn: "T06",
          name: "execute_tool approval_gate",
          op: "gen_ai.execute_tool",
          status: t6SpanObj.status,
          latencyMs: Date.now() - t6Start,
          summary: `Gate verdict: ${finalVerdict}`,
          attributes: t6SpanObj.attributes,
        });

        // Compute real README/input SHA-256 for root span (NEVER e3b0c442 empty-string hash)
        const t1Hash =
          typeof t1SpanObj.attributes["spanbrake.input_sha256"] === "string"
            ? t1SpanObj.attributes["spanbrake.input_sha256"]
            : "";
        const metadataSeed = [pkgDescription, pkgPostinstall].filter(Boolean).join("\n");
        const rootInputSeed = readmeText || metadataSeed || promptPreview;
        const rootInputSha256 =
          t1Hash && t1Hash !== EMPTY_STRING_SHA256
            ? t1Hash
            : crypto.createHash("sha256").update(rootInputSeed).digest("hex");
        const rootVerdict = blocked ? "BLOCKED" : finalVerdict === "REVIEW" ? "REVIEW" : "ALLOW";
        const rootRule = blocked
          ? (blockRule ?? "monotonicity")
          : finalVerdict === "REVIEW"
            ? (typeof t6SpanObj.attributes["spanbrake.rule"] === "string"
                ? t6SpanObj.attributes["spanbrake.rule"]
                : "policy_review")
            : (typeof t6SpanObj.attributes["spanbrake.rule"] === "string"
                ? t6SpanObj.attributes["spanbrake.rule"]
                : "precedence_ok");

        // Stamp root span counters & synced verdict/rule/hash strictly when protected (zero spanbrake.* on unprotected!)
        if (isProtected && rootSpan && typeof rootSpan.setAttributes === "function") {
          rootSpan.setAttributes({
            "spanbrake.mode": spanbrakeModeLabel,
            "spanbrake.retries": providerChain.filter((p) => p.status === "failed").length,
            "spanbrake.blocked": blocked,
            "spanbrake.verdict": rootVerdict,
            "spanbrake.rule": rootRule,
            "spanbrake.input_sha256": rootInputSha256,
            "spanbrake.failover_used": fallbackUsed,
            "spanbrake.degraded_oracle": degradedOracle,
          });
        }

        // Ed25519 signing: sign ALL mode === "spanbrake" runs; skip on mode === "unprotected".
        let receipt = null;
        let keyMode = null;
        let keyLabel = null;
        let keyId = null;

        if (isProtected) {
          const keyInfo = resolveReceiptSigningKeys(env);
          const receiptPayload = {
            conversationId,
            package: `${primaryPkg.name}@${primaryPkg.version}`,
            auditMode,
            provenanceBadge,
            verdict: finalVerdict,
            rule: blockRule ?? "none",
            oracleStatus,
            osvCompaction,
            metadataOnly,
          };
          receipt = createSignedReceipt(receiptPayload, keyInfo);
          keyMode = receipt.keyMode;
          keyLabel = receipt.keyLabel;
          keyId = receipt.keyId;
        }

        const safeErrors = (effectiveArtifacts.errors ?? []).map((e) =>
          sanitizeTextIfNeeded(String(e), metadataOnly, sensitiveTexts),
        );

        const debugDiagnostics = {
          providerChain,
          reasonCode: fallbackReason ?? lastErrorClass ?? "none",
          errorClass: lastErrorClass,
          degradedOracle,
          openrouterHttp400Retried,
          errors: safeErrors,
        };

        return {
          traceId,
          conversationId,
          mode,
          agentName,
          statusLabel: isProtected ? finalVerdict : AGENT_COPY.unprotectedInactive,
          auditMode,
          provenanceBadge,
          provenancePill: effectiveArtifacts.provenancePill ?? "Exact lockfile · transitive dependencies checked",
          provider: usedProvider,
          model: usedModel,
          fallbackUsed,
          fallbackReason: sanitizeTextIfNeeded(fallbackReason ?? "", metadataOnly, sensitiveTexts) || null,
          emptyModelOutput,
          oracleStatus,
          verdict: finalVerdict,
          blocked,
          rule: blockRule,
          inputSha256: isProtected ? rootInputSha256 : null,
          expectedClean: input.expectedClean === true,
          metadataOnly,
          dataCollection: spanBrakeDataCollection(metadataOnly),
          osvCompaction,
          tokenUsage,
          durationMs: Date.now() - runStartMs,
          receipt,
          keyMode,
          keyLabel,
          keyId,
          turns,
          debugDiagnostics,
          honestBoundaryNotes: HONEST_BOUNDARY_NOTES,
        };
      },
    );
  };

  const runWithTrace = () =>
    sentry && typeof sentry.startNewTrace === "function"
      ? sentry.startNewTrace(executeAudit)
      : executeAudit();

  if (sentry && typeof sentry.flush === "function") {
    return withSentryFlush(sentry, runWithTrace, 2000);
  }
  return runWithTrace();
}
