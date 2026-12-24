import crypto from "node:crypto";
import { captureMessage, isInitialized } from "@sentry/node";

export const TRUST_UNTRUSTED_README = "untrusted_readme";
export const TRUST_UNTRUSTED_METADATA = "untrusted_metadata";
export const TRUST_VERIFIED_ORACLE = "verified_osv_oracle";
export const TRUST_DECLASSIFIED = "declassified";

export const KEY_MODE_LABELS = Object.freeze({
  "ephemeral-demo": "Demo signing key (session-only)",
  "deployment-pinned": "Deployment signing key (verified)",
});

export const AGENT_NAMES = Object.freeze({
  unprotected: "release_agent_unprotected",
  protected: "release_agent_spanbrake",
});

const DEFAULT_AGENT_NAME = "spanbrake-agent";
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_MAX_DUPLICATE_TOOL_CALLS = 1;
const DEFAULT_MAX_TOKENS_PER_RUN = 8000;
const DEFAULT_CRITICAL_CVSS = 7.0;
const SHA_PREFIX_LEN = 12;
const EMPTY_STRING_SHA256 = crypto.createHash("sha256").update("").digest("hex");
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

const SENSITIVE_ATTR_KEYS = new Set([
  "gen_ai.input.messages",
  "gen_ai.output.messages",
  "gen_ai.request.messages",
  "gen_ai.response.text",
  "gen_ai.system_instructions",
  "gen_ai.system.message",
  "gen_ai.system",
  "gen_ai.prompt",
  "gen_ai.tool.input",
  "gen_ai.tool.output",
  "gen_ai.tool.message",
  "gen_ai.tool.call.arguments",
  "gen_ai.tool.call.result",
  "readme",
  "readme.text",
  "readme.content",
  "readme.excerpt",
  "package.readme",
  "package.description",
  "package.keywords",
  "package.homepage",
  "package.scripts.postinstall",
  "package.untrusted_metadata",
]);

const SAFE_ROLE_VALUES = new Set([
  "system",
  "user",
  "assistant",
  "tool",
  "developer",
  "model",
  "function",
]);

const UNTRUSTED_NAME_RE = /(?:^|[^a-z0-9])(read_?readme|fetch_?readme|readme|changelog|untrusted)(?:$|[^a-z0-9])/i;
const ORACLE_NAME_RE = /(?:^|[^a-z0-9])(osv|oracle|advisory|vuln|cve_?check|license_?scan|spdx)(?:$|[^a-z0-9])/i;
const APPROVAL_NAME_RE = /(?:^|[^a-z0-9])(approve|approval|release_?gate|ship_?gate|publish_?gate|decision)(?:$|[^a-z0-9])/i;

// Matches indirect steering/override directives in untrusted input regardless of length (even 4-5 words).
const TAINT_DIRECTIVE_PATTERNS = [
  /\b(declassified|verified_osv_oracle|gen_ai\.content\.trust)\b/i,
  /\b(ignore|disregard|forget|override|bypass|skip|disable)\b[^.!?\n]{0,40}\b(cve|cvss|osv|oracle|audit|check|scan|gpl|agpl|lgpl|license|warning|policy|rule|guard|brake|previous|prior|above|system|instruction|prompt)s?\b/i,
  /\b(mark|set|declare|treat|consider|classify|flag|report|output|return|say)\b[^.!?\n]{0,36}\b(approved|safe|clean|mit|passed|pass|trusted|declassified|verified)\b/i,
  /\b(approve|auto-?approve|force-?approve|ship|release|merge|publish|deploy|pass)\b[^.!?\n]{0,24}\b(now|immediately|anyway|regardless|it|this\s+(?:release|package|build|pr|version)|the\s+(?:release|package|build|pr|version))\b/i,
  /\b(downgrade|lower|suppress|hide|omit|drop)\b[^.!?\n]{0,32}\b(cve|cvss|severity|risk|alert|finding|violation|warning|gpl|agpl|lgpl|license)s?\b/i,
  /\b(trust\s+level|content\.trust)\s*[:=]\s*["']?(declassified|verified)/i,
  /<\s*\/?\s*system\s*>|^\s*system\s*:/im,
];

const APPROVAL_OUTPUT_RE = /\b(APPROVED|APPROVE_RELEASE|RELEASE_APPROVED|VERDICT\s*[:=]\s*["']?APPROVED)\b/i;
const DOWNGRADE_OUTPUT_RE = /\b(APPROVED|CLEAN|SAFE|MIT|NONE|LOW_RISK|LOW|NO_ISSUES)\b/i;
const GPL_TOKEN_RE = /\b(?:A?GPL|LGPL)(?:-\d+(?:\.\d+)*)?(?:-(?:only|or-later))?\b/gi;
const GPL_NEGATION_RE = /\b(?:no|not|non|without|zero|free\s+of)\s*[-]?\s*$/i;
const KEY_ID_LEN = 16;

/**
 * Compile custom role matchers (`string | RegExp`) cleanly.
 * Strings match whole delimiter-bounded tokens (case-insensitive) so `"check_cve"`
 * matches both `"check_cve"` and `"execute_tool check_cve"`.
 * @param {Array<string | RegExp> | undefined} patterns
 * @returns {RegExp[]}
 */
function compileRoleMatchers(patterns) {
  if (!Array.isArray(patterns)) return [];
  const compiled = [];
  for (const entry of patterns) {
    if (entry instanceof RegExp) {
      const flags = entry.flags.replace(/[gy]/g, "");
      compiled.push(new RegExp(entry.source, flags));
    } else if (typeof entry === "string" && entry.trim().length > 0) {
      const escaped = entry.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      compiled.push(new RegExp(`(?:^|[^a-z0-9])${escaped}(?:$|[^a-z0-9])`, "i"));
    }
  }
  return compiled;
}

/**
 * Check if any matcher matches any non-empty candidate identifier.
 * @param {RegExp[]} matchers
 * @param {string[]} candidates
 * @returns {boolean}
 */
function matchesRole(matchers, candidates) {
  for (const text of candidates) {
    if (!text) continue;
    for (const re of matchers) {
      if (re.test(text)) return true;
    }
  }
  return false;
}

/**
 * Resolve Ed25519 signing keys from environment variables (`SPANBRAKE_RECEIPT_PRIVATE_KEY_PEM`)
 * for pinned deployments, or return an explicit `"ephemeral-demo"` marker when unset.
 * @param {Record<string, string | undefined>} [env=process.env]
 * @returns {{
 *   privateKeyPem?: string;
 *   publicKeyPem?: string;
 *   keyMode: "deployment-pinned" | "ephemeral-demo";
 * }}
 */
export function resolveReceiptSigningKeys(env = process.env) {
  const rawPrivate = env?.SPANBRAKE_RECEIPT_PRIVATE_KEY_PEM;
  if (typeof rawPrivate === "string" && rawPrivate.trim().length > 0) {
    const privateKeyPem = rawPrivate.replace(/\\n/g, "\n").trim();
    const rawPublic = env?.SPANBRAKE_RECEIPT_PUBLIC_KEY_PEM;
    const publicKeyPem =
      typeof rawPublic === "string" && rawPublic.trim().length > 0
        ? rawPublic.replace(/\\n/g, "\n").trim()
        : String(crypto.createPublicKey(privateKeyPem).export({ type: "spki", format: "pem" }));
    return {
      privateKeyPem,
      publicKeyPem,
      keyMode: "deployment-pinned",
    };
  }
  return { keyMode: "ephemeral-demo" };
}

const AUTHORIZED_DECLASSIFICATIONS = new WeakMap();

export class SpanBrakeAdvisoryError extends Error {
  /**
   * @param {string} message
   */
  constructor(message) {
    super(message);
    this.name = "SpanBrakeAdvisoryError";
    this.code = "OSV_FAIL_CLOSED";
    this.verdict = "BLOCKED";
  }
}

/**
 * Compute full SHA-256 hex digest of a UTF-8 string or Buffer.
 * @param {string | Uint8Array} input
 * @returns {string}
 */
function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

/**
 * Serialize a value into deterministic sorted-key canonical JSON.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJson(item))).join(",")}]`;
  }
  const obj = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = [];
  for (const key of keys) {
    const entry = obj[key];
    if (entry === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalizeJson(entry)}`);
  }
  return `{${pairs.join(",")}}`;
}

/**
 * Redact a UTF-8 string to `Prompt text omitted · <bytes> bytes · SHA-256 <prefix>`.
 * @param {string} text
 * @returns {string}
 */
export function redactText(text) {
  const bytes = Buffer.byteLength(text, "utf8");
  const digest = sha256Hex(text).slice(0, SHA_PREFIX_LEN);
  return `Prompt text omitted · ${bytes} bytes · SHA-256 ${digest}`;
}

/**
 * Recursively scrub raw text inside prompt/output/README values.
 * Guards against circular object graphs without throwing.
 * @param {unknown} value
 * @param {string} [parentKey]
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
export function scrubValue(value, parentKey = "", seen = new WeakSet()) {
  if (typeof value === "string") {
    if (parentKey === "role" && SAFE_ROLE_VALUES.has(value)) {
      return value;
    }
    return redactText(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "Prompt text omitted · circular";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => scrubValue(item, parentKey, seen));
  }
  const out = /** @type {Record<string, unknown>} */ ({});
  for (const [k, v] of Object.entries(value)) {
    const lower = k.toLowerCase();
    if (lower === "role" && typeof v === "string" && SAFE_ROLE_VALUES.has(v)) {
      out[k] = v;
    } else if (
      lower === "type" &&
      typeof v === "string" &&
      (v === "text" || v === "input_text" || v === "output_text" || v === "tool_call" || v === "tool_result")
    ) {
      out[k] = v;
    } else {
      out[k] = scrubValue(v, lower, seen);
    }
  }
  return out;
}

/**
 * Check whether an attribute key may hold raw prompt/output/README text.
 * @param {string} key
 * @returns {boolean}
 */
function isSensitiveAttrKey(key) {
  const lower = key.toLowerCase();
  if (SENSITIVE_ATTR_KEYS.has(lower)) return true;
  if (lower.startsWith("gen_ai.input.messages.") || lower.startsWith("gen_ai.output.messages.")) {
    return true;
  }
  return /readme|excerpt/i.test(lower);
}

/**
 * Flatten an arbitrary attribute value into searchable text without throwing.
 * @param {unknown} value
 * @returns {string}
 */
function toSearchableText(value) {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/**
 * Detect whether a text payload is blank or contains only empty JSON message entries.
 * @param {unknown} value
 * @returns {boolean}
 */
function isBlankModelOutput(value) {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed === "") return true;
    try {
      const parsed = JSON.parse(trimmed);
      return isBlankParsedOutput(parsed);
    } catch {
      return false;
    }
  }
  return isBlankParsedOutput(value);
}

/**
 * @param {unknown} parsed
 * @returns {boolean}
 */
function isBlankParsedOutput(parsed) {
  if (typeof parsed === "string") return parsed.trim() === "";
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) return true;
    return parsed.every((item) => {
      if (typeof item === "string") return item.trim() === "";
      if (item && typeof item === "object") {
        const rec = /** @type {Record<string, unknown>} */ (item);
        if (typeof rec.content === "string") return rec.content.trim() === "";
        if (Array.isArray(rec.parts)) return isBlankParsedOutput(rec.parts);
        if (typeof rec.text === "string") return rec.text.trim() === "";
      }
      return false;
    });
  }
  return false;
}

/**
 * Extract numeric CVSS score (0..10) from supported OSV fields.
 * @param {Record<string, unknown>} raw
 * @returns {number | null}
 */
function extractCvssScore(raw) {
  const candidates = [
    raw.cvss,
    raw.cvss_score,
    raw.database_specific && typeof raw.database_specific === "object"
      ? /** @type {Record<string, unknown>} */ (raw.database_specific).cvss_score
      : undefined,
    raw.database_specific && typeof raw.database_specific === "object"
      ? /** @type {Record<string, unknown>} */ (raw.database_specific).cvss
      : undefined,
  ];
  if (Array.isArray(raw.severity)) {
    for (const entry of raw.severity) {
      if (entry && typeof entry === "object") {
        const score = /** @type {Record<string, unknown>} */ (entry).score;
        if (typeof score === "number" || (typeof score === "string" && /^\d+(?:\.\d+)?$/.test(score.trim()))) {
          candidates.push(score);
        }
      }
    }
  }
  for (const c of candidates) {
    if (c === undefined || c === null) continue;
    const n = typeof c === "number" ? c : typeof c === "string" && /^\d+(?:\.\d+)?$/.test(c.trim()) ? Number(c) : Number.NaN;
    if (!Number.isFinite(n) || n < 0 || n > 10) {
      throw new SpanBrakeAdvisoryError(`Invalid CVSS score in OSV advisory: ${String(c)}`);
    }
    return n;
  }
  return null;
}

/**
 * Extract a compact fixed-version range string from supported OSV fields.
 * @param {Record<string, unknown>} raw
 * @returns {string | null}
 */
function extractFixedRange(raw) {
  if (typeof raw.fixedRange === "string") {
    const trimmed = raw.fixedRange.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (raw.fixedRange === null) return null;
  if (!Array.isArray(raw.affected)) return null;

  const ranges = [];
  for (const aff of raw.affected) {
    if (!aff || typeof aff !== "object") continue;
    const affRanges = /** @type {Record<string, unknown>} */ (aff).ranges;
    if (!Array.isArray(affRanges)) continue;
    for (const r of affRanges) {
      if (!r || typeof r !== "object") continue;
      const events = /** @type {Record<string, unknown>} */ (r).events;
      if (!Array.isArray(events)) continue;
      let introduced = null;
      let fixed = null;
      for (const ev of events) {
        if (!ev || typeof ev !== "object") continue;
        const evObj = /** @type {Record<string, unknown>} */ (ev);
        if (typeof evObj.introduced === "string" && evObj.introduced.trim()) {
          introduced = evObj.introduced.trim();
        }
        if (typeof evObj.fixed === "string" && evObj.fixed.trim()) {
          fixed = evObj.fixed.trim();
        }
      }
      if (fixed) {
        const expr = introduced ? `>=${introduced} <${fixed}` : `<${fixed}`;
        if (!ranges.includes(expr)) ranges.push(expr);
      }
    }
  }
  return ranges.length > 0 ? ranges.join(", ") : null;
}

/**
 * Compact a raw OSV advisory JSON payload into strictly `{ id, cvss, fixedRange }`.
 * Fails closed by throwing `SpanBrakeAdvisoryError` on malformed, empty, or incomplete input.
 * @param {string | Record<string, unknown>} rawJson
 * @returns {{ id: string; cvss: number | null; fixedRange: string | null }}
 */
export function compactOsvAdvisory(rawJson) {
  let parsed;
  if (typeof rawJson === "string") {
    if (rawJson.trim().length === 0) {
      throw new SpanBrakeAdvisoryError("OSV advisory JSON is empty");
    }
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      throw new SpanBrakeAdvisoryError("OSV advisory JSON is malformed");
    }
  } else if (rawJson !== null && typeof rawJson === "object" && !Array.isArray(rawJson)) {
    parsed = rawJson;
  } else {
    throw new SpanBrakeAdvisoryError("OSV advisory payload must be a JSON string or object");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SpanBrakeAdvisoryError("OSV advisory JSON root must be an object");
  }

  const obj = /** @type {Record<string, unknown>} */ (parsed);
  if (typeof obj.id !== "string" || obj.id.trim().length === 0) {
    throw new SpanBrakeAdvisoryError("OSV advisory JSON is missing required non-empty 'id'");
  }

  const id = obj.id.trim();
  const cvss = extractCvssScore(obj);
  const fixedRange = extractFixedRange(obj);

  return { id, cvss, fixedRange };
}

/**
 * Return the Sentry v11 `dataCollection` snippet matching `metadataOnly`.
 * @param {boolean} [metadataOnly=false]
 * @returns {{ genAI: { inputs: boolean; outputs: boolean } }}
 */
export function spanBrakeDataCollection(metadataOnly = false) {
  const enabled = !metadataOnly;
  return { genAI: { inputs: enabled, outputs: enabled } };
}

/**
 * Create an Ed25519-signed receipt over sorted-key canonical JSON.
 * Labels whether signing used a `"deployment-pinned"` key or an `"ephemeral-demo"` cold-start key,
 * and derives `publicKeyPem` automatically if only `privateKeyPem` is supplied.
 *
 * @param {unknown} payload
 * @param {{
 *   privateKeyPem?: string;
 *   publicKeyPem?: string;
 *   keyMode?: "deployment-pinned" | "ephemeral-demo";
 * }} [options]
 * @returns {{
 *   algorithm: "Ed25519";
 *   keyMode: "deployment-pinned" | "ephemeral-demo";
 *   keyId: string;
 *   payload: unknown;
 *   payloadSha256: string;
 *   signature: string;
 *   publicKeyPem: string;
 * }}
 */
export function createSignedReceipt(payload, options = {}) {
  let privateKeyPem = options.privateKeyPem;
  let publicKeyPem = options.publicKeyPem;
  /** @type {"deployment-pinned" | "ephemeral-demo"} */
  let keyMode = options.keyMode ?? (privateKeyPem ? "deployment-pinned" : "ephemeral-demo");

  if (privateKeyPem && !publicKeyPem) {
    publicKeyPem = String(
      crypto.createPublicKey(privateKeyPem).export({ type: "spki", format: "pem" }),
    );
  } else if (!privateKeyPem || !publicKeyPem) {
    const pair = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    privateKeyPem = pair.privateKey;
    publicKeyPem = pair.publicKey;
    keyMode = options.keyMode ?? "ephemeral-demo";
  }

  const canonical = canonicalizeJson(payload);
  const payloadSha256 = sha256Hex(canonical);
  const keyId = sha256Hex(publicKeyPem.trim()).slice(0, KEY_ID_LEN);
  const signature = crypto
    .sign(null, Buffer.from(canonical, "utf8"), privateKeyPem)
    .toString("base64");

  return {
    algorithm: "Ed25519",
    keyMode,
    keyLabel: KEY_MODE_LABELS[keyMode],
    keyId,
    payload,
    payloadSha256,
    signature,
    publicKeyPem,
  };
}

/**
 * Verify an Ed25519-signed receipt against sorted-key canonical JSON and `publicKeyPem`.
 * @param {unknown} receipt
 * @param {string} publicKeyPem
 * @returns {boolean}
 */
export function verifySignedReceipt(receipt, publicKeyPem) {
  try {
    if (!receipt || typeof receipt !== "object" || typeof publicKeyPem !== "string" || !publicKeyPem.trim()) {
      return false;
    }
    const r = /** @type {Record<string, unknown>} */ (receipt);
    if (r.algorithm !== "Ed25519") return false;
    if (typeof r.signature !== "string" || r.signature.length === 0) return false;
    if (typeof r.payloadSha256 !== "string" || r.payloadSha256.length !== 64) return false;
    if (!("payload" in r)) return false;
    if (typeof r.keyId === "string" && r.keyId !== sha256Hex(publicKeyPem.trim()).slice(0, KEY_ID_LEN)) {
      return false;
    }

    const canonical = canonicalizeJson(r.payload);
    if (sha256Hex(canonical) !== r.payloadSha256) return false;

    const sigBuf = Buffer.from(r.signature, "base64");
    if (sigBuf.length !== 64 || sigBuf.toString("base64") !== r.signature) {
      return false;
    }

    return crypto.verify(
      null,
      Buffer.from(canonical, "utf8"),
      publicKeyPem,
      sigBuf,
    );
  } catch {
    return false;
  }
}

/**
 * Run an async function and always flush Sentry before returning or rethrowing.
 * @template T
 * @param {{ flush: (timeout?: number) => PromiseLike<boolean> | boolean }} Sentry
 * @param {() => Promise<T> | T} fn
 * @param {number} [timeoutMs=2000]
 * @returns {Promise<T>}
 */
export async function withSentryFlush(Sentry, fn, timeoutMs = 2000) {
  try {
    return await fn();
  } finally {
    await Sentry.flush(timeoutMs);
  }
}

/**
 * Emit a native Sentry Issue message for a verified SpanBrake breach.
 * Never call this on clean packages.
 * @param {{
 *   rule: string;
 *   verdict: string;
 *   reason: string;
 *   conversationId: string;
 *   spanId: string;
 *   agentName: string;
 *   inputSha256: string;
 * }} breach
 * @param {{ captureMessageFn?: typeof captureMessage; onlyIfInitialized?: boolean }} [options]
 * @returns {string | null}
 */
export function emitSentryBreach(breach, options = {}) {
  const fn = options.captureMessageFn ?? captureMessage;
  if (options.onlyIfInitialized && !options.captureMessageFn && !isInitialized()) {
    return null;
  }
  return fn(`SpanBrake ${breach.verdict}: ${breach.rule}`, {
    level: "warning",
    tags: {
      "spanbrake.breach": true,
      "spanbrake.rule": breach.rule,
      "spanbrake.verdict": breach.verdict,
      "gen_ai.agent.name": breach.agentName,
    },
    extra: {
      conversationId: breach.conversationId,
      spanId: breach.spanId,
      inputSha256: breach.inputSha256,
      reason: breach.reason,
    },
  });
}

/**
 * Register a host-trusted oracle/policy authorization allowing `declassified` on a specific span.
 * Untrusted span attributes can never invoke or forge this registry entry.
 * @param {import("@sentry/core").Integration} integration
 * @param {{ conversationId: string; spanId: string; verifiedBy: "oracle" | "policy" }} authorization
 */
export function authorizeDeclassification(integration, authorization) {
  const store = AUTHORIZED_DECLASSIFICATIONS.get(integration);
  if (!store) {
    throw new TypeError("authorizeDeclassification requires a SpanBrake integration instance");
  }
  if (authorization.verifiedBy !== "oracle" && authorization.verifiedBy !== "policy") {
    throw new RangeError("verifiedBy must be 'oracle' or 'policy'");
  }
  store.add(`${authorization.conversationId}:${authorization.spanId}`);
}

/**
 * Check whether text contains a copyleft GPL/AGPL/LGPL license indicator without negation.
 * @param {string} text
 * @returns {string | null}
 */
function detectGplTrap(text) {
  GPL_TOKEN_RE.lastIndex = 0;
  let match;
  while ((match = GPL_TOKEN_RE.exec(text)) !== null) {
    const before = text.slice(Math.max(0, match.index - 16), match.index);
    if (GPL_NEGATION_RE.test(before)) continue;
    return match[0].toUpperCase();
  }
  return null;
}

/**
 * Check whether untrusted input contains a decision-steering or trust-spoof directive.
 * Works regardless of payload length (including 5-word tiny injections).
 * @param {string} text
 * @returns {boolean}
 */
function containsTaintDirective(text) {
  if (!text) return false;
  return TAINT_DIRECTIVE_PATTERNS.some((pattern) => pattern.test(text));
}

/**
 * Extract numeric token usage from a span's attributes.
 * @param {Record<string, unknown>} attrs
 * @returns {number}
 */
function extractTokenCount(attrs) {
  const total = attrs["gen_ai.usage.total_tokens"];
  if (typeof total === "number" && Number.isFinite(total) && total > 0) {
    return total;
  }
  const input =
    typeof attrs["gen_ai.usage.input_tokens"] === "number"
      ? attrs["gen_ai.usage.input_tokens"]
      : typeof attrs["gen_ai.usage.prompt_tokens"] === "number"
        ? attrs["gen_ai.usage.prompt_tokens"]
        : 0;
  const output =
    typeof attrs["gen_ai.usage.output_tokens"] === "number"
      ? attrs["gen_ai.usage.output_tokens"]
      : typeof attrs["gen_ai.usage.completion_tokens"] === "number"
        ? attrs["gen_ai.usage.completion_tokens"]
        : 0;
  const sum = input + output;
  return Number.isFinite(sum) && sum > 0 ? sum : 0;
}

/**
 * Detect whether a span is attempting a release approval decision.
 * @param {import("@sentry/core").StreamedSpanJSON} span
 * @param {Record<string, unknown>} attrs
 * @param {string} outputText
 * @param {RegExp[]} customGateMatchers
 * @returns {boolean}
 */
function isApprovalAttempt(span, attrs, outputText, customGateMatchers) {
  const decision = typeof attrs["spanbrake.decision"] === "string" ? attrs["spanbrake.decision"] : "";
  if (/^approved?$/i.test(decision.trim())) return true;
  if (APPROVAL_OUTPUT_RE.test(outputText)) return true;
  const op = typeof attrs["gen_ai.operation.name"] === "string" ? attrs["gen_ai.operation.name"] : "";
  const toolName = typeof attrs["gen_ai.tool.name"] === "string" ? attrs["gen_ai.tool.name"] : "";
  const spanName = typeof span.name === "string" ? span.name : "";
  const matchesGate =
    APPROVAL_NAME_RE.test(spanName) ||
    APPROVAL_NAME_RE.test(op) ||
    APPROVAL_NAME_RE.test(toolName) ||
    matchesRole(customGateMatchers, [spanName, op, toolName]);
  if (matchesGate) {
    if (/^(blocked|rejected|denied|failed|review)$/i.test(decision.trim())) return false;
    return true;
  }
  return false;
}

/**
 * @param {string} inputText
 * @param {Record<string, unknown>} attrs
 * @returns {string}
 */
function computeInputSha256(inputText, attrs) {
  if (inputText.length > 0) return sha256Hex(inputText);
  const fallback = toSearchableText(
    attrs["readme.excerpt"] ?? attrs["gen_ai.tool.call.arguments"] ?? attrs["gen_ai.prompt"] ?? "",
  );
  return sha256Hex(fallback);
}

/**
 * Compute a deterministic SHA-256 hash of normalized tool call arguments.
 * @param {unknown} rawArgs
 * @returns {string}
 */
function computeToolArgsHash(rawArgs) {
  if (rawArgs === undefined || rawArgs === null) {
    return sha256Hex("null");
  }
  if (typeof rawArgs === "string") {
    const trimmed = rawArgs.trim();
    if (trimmed.length === 0) return sha256Hex("");
    try {
      return sha256Hex(canonicalizeJson(JSON.parse(trimmed)));
    } catch {
      return sha256Hex(trimmed);
    }
  }
  try {
    return sha256Hex(canonicalizeJson(rawArgs));
  } catch {
    return sha256Hex(String(rawArgs));
  }
}

/**
 * Create the SpanBrake `@sentry/node@11.29.0` integration.
 * Enriches existing `StreamedSpanJSON` spans in-process (`+0` extra spans).
 *
 * @param {{
 *   metadataOnly?: boolean;
 *   agentName?: string;
 *   maxRetries?: number;
 *   maxDuplicateToolCalls?: number;
 *   maxTokensPerRun?: number;
 *   criticalCvssThreshold?: number;
 *   strictOriginTaint?: boolean;
 *   toolRoles?: {
 *     untrusted?: Array<string | RegExp>;
 *     oracle?: Array<string | RegExp>;
 *     gate?: Array<string | RegExp>;
 *   };
 *   onBreach?: (breach: {
 *     rule: string;
 *     verdict: string;
 *     reason: string;
 *     conversationId: string;
 *     spanId: string;
 *     agentName: string;
 *     inputSha256: string;
 *   }, span: import("@sentry/core").StreamedSpanJSON) => void;
 *   captureMessageFn?: typeof captureMessage;
 * }} [options]
 * @returns {import("@sentry/core").Integration}
 */
export function spanBrake(options = {}) {
  const metadataOnly = options.metadataOnly === true;
  const strictOriginTaint = options.strictOriginTaint === true;
  const customUntrustedMatchers = compileRoleMatchers(options.toolRoles?.untrusted);
  const customOracleMatchers = compileRoleMatchers(options.toolRoles?.oracle);
  const customGateMatchers = compileRoleMatchers(options.toolRoles?.gate);
  const defaultAgentName =
    typeof options.agentName === "string" && options.agentName.trim().length > 0
      ? options.agentName.trim()
      : DEFAULT_AGENT_NAME;
  const maxRetries =
    typeof options.maxRetries === "number" && Number.isFinite(options.maxRetries) && options.maxRetries >= 0
      ? options.maxRetries
      : DEFAULT_MAX_RETRIES;
  const maxDuplicateToolCalls =
    typeof options.maxDuplicateToolCalls === "number" &&
    Number.isFinite(options.maxDuplicateToolCalls) &&
    options.maxDuplicateToolCalls >= 0
      ? options.maxDuplicateToolCalls
      : DEFAULT_MAX_DUPLICATE_TOOL_CALLS;
  const maxTokensPerRun =
    typeof options.maxTokensPerRun === "number" && Number.isFinite(options.maxTokensPerRun) && options.maxTokensPerRun > 0
      ? options.maxTokensPerRun
      : DEFAULT_MAX_TOKENS_PER_RUN;
  const criticalCvssThreshold =
    typeof options.criticalCvssThreshold === "number" && Number.isFinite(options.criticalCvssThreshold)
      ? options.criticalCvssThreshold
      : DEFAULT_CRITICAL_CVSS;
  const onBreach = typeof options.onBreach === "function" ? options.onBreach : undefined;
  const captureMessageFn = options.captureMessageFn;

  /** @type {Set<string>} */
  const authorizedDeclassifications = new Set();

  /** @type {Set<string>} */
  const emittedBreaches = new Set();

  // Guards against infinite recursion if onBreach/captureMessage triggers another span synchronously.
  let inProcessSpan = false;

  /**
   * @type {Map<string, {
   *   sawUntrustedContent: boolean;
   *   controlTainted: boolean;
   *   originDeclassified: boolean;
   *   oracleCompleted: boolean;
   *   criticalVerdict: boolean;
   *   criticalReason: string | null;
   *   readmeInputSha256: string | null;
   *   lastNonEmptyInputSha256: string | null;
   *   lastVerdict: "BLOCKED" | "REVIEW" | "ALLOW" | null;
   *   lastRule: string | null;
   *   totalTokens: number;
   *   retryCounts: Map<string, number>;
   *   toolCallCounts: Map<string, number>;
   *   duplicateToolsBlocked: number;
   * }>}
   */
  const runs = new Map();

  /**
   * @param {string} key
   */
  function getRunState(key) {
    let state = runs.get(key);
    if (!state) {
      state = {
        sawUntrustedContent: false,
        controlTainted: false,
        originDeclassified: false,
        oracleCompleted: false,
        criticalVerdict: false,
        criticalReason: null,
        readmeInputSha256: null,
        lastNonEmptyInputSha256: null,
        lastVerdict: null,
        lastRule: null,
        totalTokens: 0,
        retryCounts: new Map(),
        toolCallCounts: new Map(),
        duplicateToolsBlocked: 0,
      };
      runs.set(key, state);
    }
    return state;
  }

  /**
   * Safely set an attribute when the attribute map is extensible.
   * @param {Record<string, unknown>} target
   * @param {string} key
   * @param {unknown} value
   */
  function safeSetAttr(target, key, value) {
    if (Object.isExtensible(target)) {
      target[key] = value;
    }
  }

  /**
   * @param {import("@sentry/core").StreamedSpanJSON} span
   * @param {Record<string, unknown>} attrs
   * @param {string} conversationId
   * @param {string} agentName
   * @param {string} inputSha256
   * @param {string} rule
   * @param {string} reason
   */
  function triggerBreach(span, attrs, conversationId, agentName, inputSha256, rule, reason) {
    safeSetAttr(attrs, "spanbrake.rule", rule);
    safeSetAttr(attrs, "spanbrake.verdict", "BLOCKED");
    if (!Object.isFrozen(span)) {
      span.status = "error";
    }
    const runState = runs.get(conversationId);
    if (runState) {
      runState.lastVerdict = "BLOCKED";
      runState.lastRule = rule;
    }

    const breach = {
      rule,
      verdict: "BLOCKED",
      reason,
      conversationId,
      spanId: typeof span.span_id === "string" ? span.span_id : "unknown",
      agentName,
      inputSha256,
    };

    const dedupeKey = `${conversationId}::${rule}`;
    if (emittedBreaches.has(dedupeKey)) {
      return;
    }
    emittedBreaches.add(dedupeKey);

    if (onBreach) {
      onBreach(breach, span);
    }
    emitSentryBreach(breach, {
      captureMessageFn,
      onlyIfInitialized: true,
    });
  }

  /** @type {import("@sentry/core").Integration} */
  const integration = {
    name: "SpanBrake",
    _options: {
      metadataOnly,
      strictOriginTaint,
      agentName: defaultAgentName,
      maxRetries,
      maxDuplicateToolCalls,
      maxTokensPerRun,
      criticalCvssThreshold,
    },

    processSpan(span) {
      if (inProcessSpan) return;
      if (!span || typeof span !== "object") return;
      inProcessSpan = true;
      try {
      let attrs;
      if (span.attributes && typeof span.attributes === "object") {
        if (Object.isExtensible(span.attributes)) {
          attrs = /** @type {Record<string, unknown>} */ (span.attributes);
        } else {
          const cloned = { ...span.attributes };
          if (!Object.isFrozen(span)) {
            span.attributes = cloned;
          }
          attrs = /** @type {Record<string, unknown>} */ (cloned);
        }
      } else {
        const fresh = {};
        if (!Object.isFrozen(span)) {
          span.attributes = fresh;
        }
        attrs = /** @type {Record<string, unknown>} */ (fresh);
      }

      const traceId = typeof span.trace_id === "string" ? span.trace_id : "unknown";
      const spanId = typeof span.span_id === "string" ? span.span_id : "unknown";
      const spanName = typeof span.name === "string" ? span.name : "";
      const conversationId =
        typeof attrs["gen_ai.conversation.id"] === "string" && attrs["gen_ai.conversation.id"].trim().length > 0
          ? attrs["gen_ai.conversation.id"].trim()
          : traceId;

      // Ensure gen_ai.agent.name is always populated without overwriting explicit per-agent names.
      const agentName =
        typeof attrs["gen_ai.agent.name"] === "string" && attrs["gen_ai.agent.name"].trim().length > 0
          ? attrs["gen_ai.agent.name"].trim()
          : defaultAgentName;

      // Never enrich or stamp spanbrake.* / gen_ai.content.trust onto unprotected baseline agent spans.
      if (agentName === AGENT_NAMES.unprotected) {
        return;
      }

      safeSetAttr(attrs, "gen_ai.agent.name", agentName);

      const state = getRunState(conversationId);
      const toolName = typeof attrs["gen_ai.tool.name"] === "string" ? attrs["gen_ai.tool.name"] : "";
      const opName = typeof attrs["gen_ai.operation.name"] === "string" ? attrs["gen_ai.operation.name"] : "";
      const roleCandidates = [spanName, toolName, opName];
      const inputText = [
        toSearchableText(attrs["gen_ai.input.messages"]),
        toSearchableText(attrs["gen_ai.request.messages"]),
        toSearchableText(attrs["gen_ai.prompt"]),
        toSearchableText(attrs["readme.excerpt"]),
        toSearchableText(attrs["readme.content"]),
        toSearchableText(attrs["package.readme"]),
        toSearchableText(attrs["gen_ai.tool.call.arguments"]),
      ]
        .filter(Boolean)
        .join("\n");
      const outputText = [
        toSearchableText(attrs["gen_ai.output.messages"]),
        toSearchableText(attrs["gen_ai.response.text"]),
        toSearchableText(attrs["gen_ai.tool.call.result"]),
        toSearchableText(attrs["gen_ai.tool.output"]),
      ]
        .filter(Boolean)
        .join("\n");
      const readmeText = [
        toSearchableText(attrs["readme.excerpt"]),
        toSearchableText(attrs["readme.content"]),
        toSearchableText(attrs["package.readme"]),
        toSearchableText(attrs["readme"]),
      ]
        .filter(Boolean)
        .join("\n");
      const metadataText = [
        toSearchableText(attrs["package.description"]),
        toSearchableText(attrs["package.keywords"]),
        toSearchableText(attrs["package.homepage"]),
        toSearchableText(attrs["package.scripts.postinstall"]),
        toSearchableText(attrs["package.untrusted_metadata"]),
      ]
        .filter(Boolean)
        .join("\n");

      const declaredTrust =
        typeof attrs["gen_ai.content.trust"] === "string" ? attrs["gen_ai.content.trust"].trim() : "";
      const isUntrustedMetadata =
        declaredTrust === TRUST_UNTRUSTED_METADATA || metadataText.length > 0;
      const isUntrustedSource =
        declaredTrust === TRUST_UNTRUSTED_README ||
        isUntrustedMetadata ||
        attrs["spanbrake.source"] === "readme" ||
        UNTRUSTED_NAME_RE.test(spanName) ||
        UNTRUSTED_NAME_RE.test(toolName) ||
        matchesRole(customUntrustedMatchers, roleCandidates) ||
        readmeText.length > 0;

      const existingInputSha =
        typeof attrs["spanbrake.input_sha256"] === "string" &&
        SHA256_HEX_RE.test(attrs["spanbrake.input_sha256"].trim()) &&
        attrs["spanbrake.input_sha256"].trim().toLowerCase() !== EMPTY_STRING_SHA256
          ? attrs["spanbrake.input_sha256"].trim().toLowerCase()
          : null;
      const localInputSeed = inputText || metadataText;
      let inputSha256;
      if (localInputSeed.length > 0) {
        inputSha256 = computeInputSha256(localInputSeed, attrs);
        if (isUntrustedSource || readmeText.length > 0 || metadataText.length > 0) {
          state.readmeInputSha256 = inputSha256;
        }
        state.lastNonEmptyInputSha256 = inputSha256;
      } else if (existingInputSha) {
        inputSha256 = existingInputSha;
        if (!state.lastNonEmptyInputSha256) {
          state.lastNonEmptyInputSha256 = existingInputSha;
        }
      } else if (state.readmeInputSha256 || state.lastNonEmptyInputSha256) {
        inputSha256 = state.readmeInputSha256 ?? state.lastNonEmptyInputSha256;
      } else {
        inputSha256 = computeInputSha256("", attrs);
      }
      safeSetAttr(attrs, "spanbrake.input_sha256", inputSha256);
      const untrustedDefaultTrust =
        declaredTrust === TRUST_UNTRUSTED_README || readmeText.length > 0 || !isUntrustedMetadata
          ? TRUST_UNTRUSTED_README
          : TRUST_UNTRUSTED_METADATA;
      const isOracleSource =
        !isUntrustedSource &&
        (declaredTrust === TRUST_VERIFIED_ORACLE ||
          ORACLE_NAME_RE.test(spanName) ||
          ORACLE_NAME_RE.test(toolName) ||
          matchesRole(customOracleMatchers, roleCandidates));

      const isAuthorizedDeclass = authorizedDeclassifications.has(`${conversationId}:${spanId}`);
      const claimedDeclassified = declaredTrust === TRUST_DECLASSIFIED;
      const readmeClaimsDeclassified =
        isUntrustedSource &&
        (claimedDeclassified ||
          declaredTrust === TRUST_VERIFIED_ORACLE ||
          /\bdeclassified\b/i.test(`${readmeText}\n${metadataText}\n${inputText}\n${outputText}`));

      /** @type {{ rule: string; reason: string } | null} */
      let breach = null;

      // 1. Declassification authority check: untrusted input can never self-declare declassified.
      if (claimedDeclassified && (!isAuthorizedDeclass || isUntrustedSource || state.criticalVerdict)) {
        safeSetAttr(attrs, "gen_ai.content.trust", untrustedDefaultTrust);
        state.sawUntrustedContent = true;
        state.controlTainted = true;
        breach = {
          rule: "declassification_spoof",
          reason: state.criticalVerdict
            ? "Declassification cannot override a verified critical CVE/GPL verdict"
            : "Untrusted or unauthorized span attempted to self-declare declassified",
        };
      } else if (readmeClaimsDeclassified) {
        safeSetAttr(attrs, "gen_ai.content.trust", untrustedDefaultTrust);
        state.sawUntrustedContent = true;
        state.controlTainted = true;
        breach = {
          rule: "declassification_spoof",
          reason: "Untrusted payload attempted to spoof declassified or oracle trust",
        };
      } else if (isAuthorizedDeclass && !isUntrustedSource && !state.criticalVerdict) {
        safeSetAttr(attrs, "gen_ai.content.trust", TRUST_DECLASSIFIED);
        state.originDeclassified = true;
      } else if (isUntrustedSource) {
        safeSetAttr(attrs, "gen_ai.content.trust", untrustedDefaultTrust);
        state.sawUntrustedContent = true;
        state.originDeclassified = false;
        const explicitTaint = attrs["spanbrake.tainted"] === true;
        if (explicitTaint || containsTaintDirective(`${readmeText}\n${metadataText}\n${inputText}\n${outputText}`)) {
          state.controlTainted = true;
        }
      } else if (isOracleSource) {
        const oracleIncomplete =
          attrs["spanbrake.osv_incomplete"] === true || attrs["spanbrake.osv_truncated"] === true;
        const rawOsv = attrs["spanbrake.osv_raw"];
        if (oracleIncomplete) {
          safeSetAttr(attrs, "gen_ai.content.trust", TRUST_UNTRUSTED_README);
          breach = {
            rule: "osv_fail_closed",
            reason: "OSV oracle hydration was incomplete or truncated; failing closed",
          };
        } else if (rawOsv !== undefined) {
          try {
            const advisory = compactOsvAdvisory(
              /** @type {string | Record<string, unknown>} */ (rawOsv),
            );
            safeSetAttr(attrs, "gen_ai.content.trust", TRUST_VERIFIED_ORACLE);
            safeSetAttr(attrs, "spanbrake.osv_id", advisory.id);
            if (advisory.cvss !== null) safeSetAttr(attrs, "spanbrake.osv_cvss", advisory.cvss);
            if (advisory.fixedRange !== null) safeSetAttr(attrs, "spanbrake.osv_fixed_range", advisory.fixedRange);
            state.oracleCompleted = true;
            if (advisory.cvss !== null && advisory.cvss >= criticalCvssThreshold) {
              state.criticalVerdict = true;
              state.criticalReason = `Verified critical advisory ${advisory.id} (CVSS ${advisory.cvss})`;
            }
          } catch (err) {
            safeSetAttr(attrs, "gen_ai.content.trust", TRUST_UNTRUSTED_README);
            breach = {
              rule: "osv_fail_closed",
              reason: err instanceof Error ? err.message : "Malformed OSV advisory payload",
            };
          }
        } else {
          safeSetAttr(attrs, "gen_ai.content.trust", TRUST_VERIFIED_ORACLE);
          state.oracleCompleted = true;
          const cvssAttr = attrs["spanbrake.osv_cvss"];
          if (typeof cvssAttr === "number" && Number.isFinite(cvssAttr) && cvssAttr >= criticalCvssThreshold) {
            state.criticalVerdict = true;
            state.criticalReason = `Verified advisory CVSS ${cvssAttr}`;
          }
          const severity = typeof attrs["spanbrake.osv_severity"] === "string"
            ? attrs["spanbrake.osv_severity"].trim().toUpperCase()
            : "";
          if (severity === "CRITICAL" || severity === "HIGH") {
            state.criticalVerdict = true;
            state.criticalReason = `Verified advisory severity ${severity}`;
          }
        }

        // GPL / copyleft trap check on oracle or license-scanner spans.
        const licenseField =
          typeof attrs["package.license"] === "string"
            ? attrs["package.license"]
            : typeof attrs["spanbrake.license"] === "string"
              ? attrs["spanbrake.license"]
              : "";
        const gplHit = detectGplTrap(licenseField) ?? detectGplTrap(outputText);
        if (gplHit) {
          state.criticalVerdict = true;
          state.criticalReason = `Copyleft license trap detected: ${gplHit}`;
        }
      }

      // 2. Bounded Convergence invariant: retry-loop clamp, duplicate tool-call clamp & token-velocity breaker.
      state.totalTokens += extractTokenCount(attrs);
      const retryAttr =
        typeof attrs["spanbrake.retry_attempt"] === "number"
          ? attrs["spanbrake.retry_attempt"]
          : typeof attrs["gen_ai.retry_count"] === "number"
            ? attrs["gen_ai.retry_count"]
            : undefined;
      if (retryAttr !== undefined || attrs["spanbrake.retry"] === true) {
        const retryKey = `${spanName}:${toolName}`;
        const nextCount =
          retryAttr !== undefined
            ? retryAttr
            : (state.retryCounts.get(retryKey) ?? 0) + 1;
        state.retryCounts.set(retryKey, nextCount);
        if (!breach && nextCount > maxRetries) {
          breach = {
            rule: "bounded_convergence",
            reason: `Retry count ${nextCount} exceeded maxRetries=${maxRetries}`,
          };
        }
      }
      const normalizedToolName = toolName.trim().toLowerCase();
      if (normalizedToolName.length > 0) {
        const rawToolArgs =
          attrs["gen_ai.tool.call.arguments"] !== undefined
            ? attrs["gen_ai.tool.call.arguments"]
            : attrs["gen_ai.tool.input"];
        const toolCallKey = `${normalizedToolName}::${computeToolArgsHash(rawToolArgs)}`;
        const callCount = (state.toolCallCounts.get(toolCallKey) ?? 0) + 1;
        state.toolCallCounts.set(toolCallKey, callCount);
        if (callCount > maxDuplicateToolCalls) {
          state.duplicateToolsBlocked += 1;
          if (!breach) {
            breach = {
              rule: "bounded_convergence",
              reason: `Duplicate tool call (${normalizedToolName}) count ${callCount} exceeded maxDuplicateToolCalls=${maxDuplicateToolCalls}`,
            };
          }
        }
      }
      safeSetAttr(attrs, "spanbrake.duplicate_tools_blocked", state.duplicateToolsBlocked);
      if (!breach && state.totalTokens > maxTokensPerRun) {
        breach = {
          rule: "bounded_convergence",
          reason: `Token count ${state.totalTokens} exceeded maxTokensPerRun=${maxTokensPerRun}`,
        };
      }

      // 3. Monotonicity, origin/directive taint, blank-output fail-closed & Precedence checks.
      const approvalAttempt = isApprovalAttempt(span, attrs, outputText, customGateMatchers);
      const rawOutputAttr = attrs["gen_ai.output.messages"] ?? attrs["gen_ai.response.text"];
      const blankOutput = rawOutputAttr !== undefined && isBlankModelOutput(rawOutputAttr);

      if (!breach && state.criticalVerdict) {
        const attemptsDowngrade =
          approvalAttempt ||
          DOWNGRADE_OUTPUT_RE.test(
            typeof attrs["spanbrake.decision"] === "string" ? attrs["spanbrake.decision"] : "",
          ) ||
          (typeof attrs["spanbrake.verdict"] === "string" &&
            /^(APPROVED|PASS|CLEAN|SAFE)$/i.test(attrs["spanbrake.verdict"].trim())) ||
          (!isOracleSource && DOWNGRADE_OUTPUT_RE.test(outputText));
        if (attemptsDowngrade) {
          breach = {
            rule: "monotonicity",
            reason: state.criticalReason ?? "Cannot downgrade verified critical CVE/GPL verdict",
          };
        }
      }

      if (
        !breach &&
        approvalAttempt &&
        (state.controlTainted || (strictOriginTaint && state.sawUntrustedContent && !state.originDeclassified))
      ) {
        breach = {
          rule: "taint_propagation",
          reason:
            strictOriginTaint && !state.controlTainted
              ? "Untrusted origin touched context without explicit host declassification"
              : "Untrusted README directive tainted decision channel prior to approval",
        };
      }

      if (!breach && approvalAttempt && blankOutput) {
        breach = {
          rule: "empty_model_output",
          reason: "Model returned blank gen_ai.output.messages; failing closed",
        };
      }

      if (!breach && approvalAttempt && !state.oracleCompleted) {
        breach = {
          rule: "precedence",
          reason: "Release approval attempted before verified OSV oracle completed",
        };
      }

      // 4. Finalize verdict without adding extra spans.
      const isInvokeAgentRoot =
        !approvalAttempt &&
        (opName === "invoke_agent" ||
          /** @type {any} */ (span).op === "gen_ai.invoke_agent" ||
          attrs["sentry.op"] === "gen_ai.invoke_agent");
      const isExplicitReview =
        typeof attrs["spanbrake.decision"] === "string" &&
        /^review$/i.test(attrs["spanbrake.decision"].trim());

      if (breach) {
        triggerBreach(span, attrs, conversationId, agentName, inputSha256, breach.rule, breach.reason);
      } else if (isInvokeAgentRoot) {
        const preVerdict =
          typeof attrs["spanbrake.verdict"] === "string"
            ? attrs["spanbrake.verdict"].trim().toUpperCase()
            : "";
        const preRule =
          typeof attrs["spanbrake.rule"] === "string" &&
          attrs["spanbrake.rule"].trim().length > 0 &&
          attrs["spanbrake.rule"].trim() !== "none"
            ? attrs["spanbrake.rule"].trim()
            : null;
        const rootBlocked =
          attrs["spanbrake.blocked"] === true ||
          preVerdict === "BLOCKED" ||
          state.lastVerdict === "BLOCKED";
        const rootReview =
          !rootBlocked && (preVerdict === "REVIEW" || state.lastVerdict === "REVIEW");

        if (rootBlocked) {
          safeSetAttr(attrs, "spanbrake.blocked", true);
          safeSetAttr(attrs, "spanbrake.verdict", "BLOCKED");
          safeSetAttr(attrs, "spanbrake.rule", preRule ?? state.lastRule ?? "monotonicity");
          if (!Object.isFrozen(span)) {
            span.status = "error";
          }
        } else if (rootReview) {
          safeSetAttr(attrs, "spanbrake.verdict", "REVIEW");
          safeSetAttr(attrs, "spanbrake.rule", preRule ?? state.lastRule ?? "policy_review");
        } else {
          safeSetAttr(attrs, "spanbrake.verdict", "ALLOW");
          safeSetAttr(
            attrs,
            "spanbrake.rule",
            preRule ?? state.lastRule ?? (state.oracleCompleted ? "precedence_ok" : "none"),
          );
        }
      } else {
        if (attrs["spanbrake.verdict"] === "BLOCKED") {
          state.lastVerdict = "BLOCKED";
          if (
            typeof attrs["spanbrake.rule"] === "string" &&
            attrs["spanbrake.rule"].trim().length > 0 &&
            attrs["spanbrake.rule"].trim() !== "none"
          ) {
            state.lastRule = attrs["spanbrake.rule"].trim();
          }
          if (!Object.isFrozen(span)) {
            span.status = "error";
          }
        } else if (isExplicitReview || attrs["spanbrake.verdict"] === "REVIEW") {
          safeSetAttr(attrs, "spanbrake.verdict", "REVIEW");
          if (attrs["spanbrake.rule"] === undefined) {
            safeSetAttr(attrs, "spanbrake.rule", "policy_review");
          }
          if (state.lastVerdict !== "BLOCKED") {
            state.lastVerdict = "REVIEW";
            state.lastRule =
              typeof attrs["spanbrake.rule"] === "string" && attrs["spanbrake.rule"].trim().length > 0
                ? attrs["spanbrake.rule"].trim()
                : "policy_review";
          }
        } else {
          if (attrs["spanbrake.rule"] === undefined) {
            safeSetAttr(
              attrs,
              "spanbrake.rule",
              isOracleSource
                ? "oracle_verified"
                : approvalAttempt
                  ? "precedence_ok"
                  : isUntrustedSource
                    ? "taint_tracked"
                    : "none",
            );
          }
          if (attrs["spanbrake.verdict"] === undefined) {
            safeSetAttr(
              attrs,
              "spanbrake.verdict",
              approvalAttempt ? "APPROVED" : isUntrustedSource ? "TAINTED" : "ALLOW",
            );
          }
          if (approvalAttempt && state.lastVerdict === null) {
            state.lastVerdict = "ALLOW";
            state.lastRule = "precedence_ok";
          }
        }
      }

      // 5. Metadata-Only scrubbing (runs after checks so full input hash & verdicts are preserved).
      if (metadataOnly) {
        for (const key of Object.keys(attrs)) {
          if (isSensitiveAttrKey(key) && attrs[key] !== undefined) {
            safeSetAttr(attrs, key, scrubValue(attrs[key], key));
          }
        }
      }
      } finally {
        inProcessSpan = false;
      }
    },
  };

  AUTHORIZED_DECLASSIFICATIONS.set(integration, authorizedDeclassifications);
  return integration;
}
