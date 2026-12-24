import type { captureMessage } from "@sentry/node";
import type { Integration, StreamedSpanJSON } from "@sentry/core";

export type SpanBrakeTrust =
  | "untrusted_readme"
  | "untrusted_metadata"
  | "verified_osv_oracle"
  | "declassified";

export type SpanBrakeVerdict = "ALLOW" | "APPROVED" | "REVIEW" | "TAINTED" | "BLOCKED";

export interface SpanBrakeBreach {
  rule: string;
  verdict: "BLOCKED";
  reason: string;
  conversationId: string;
  spanId: string;
  agentName: string;
  inputSha256: string;
}

export interface SpanBrakeToolRoles {
  /** Custom span/tool/op matchers classified as untrusted input origins (e.g., `"fetch_docs"`). */
  untrusted?: Array<string | RegExp>;
  /** Custom span/tool/op matchers classified as verified oracles (e.g., `"check_cve"`). */
  oracle?: Array<string | RegExp>;
  /** Custom span/tool/op matchers classified as release approval gates (e.g., `"merge_pr"`). */
  gate?: Array<string | RegExp>;
}

export interface SpanBrakeOptions {
  /** Scrub raw prompt/output/README attributes to `[redacted · <bytes> B · sha256:<prefix>]`. */
  metadataOnly?: boolean;
  /** Default `gen_ai.agent.name` when a span omits it (prevents Sentry `(no value)`). */
  agentName?: string;
  /** Bounded Convergence retry ceiling. Defaults to `2`. */
  maxRetries?: number;
  /** Bounded Convergence duplicate identical `(toolName, argsHash)` ceiling per conversation. Defaults to `1`. */
  maxDuplicateToolCalls?: number;
  /** Bounded Convergence cumulative token budget per conversation/trace. Defaults to `8000`. */
  maxTokensPerRun?: number;
  /** Minimum CVSS score treated as critical/blocking. Defaults to `7.0`. */
  criticalCvssThreshold?: number;
  /** Pure origin-based taint mode: blocks approval after ANY untrusted origin until host declassification. */
  strictOriginTaint?: boolean;
  /** Configurable tool/span role matchers for external adoption beyond built-in names. */
  toolRoles?: SpanBrakeToolRoles;
  /** Optional breach callback invoked strictly on violations (never on clean packages). */
  onBreach?: (breach: SpanBrakeBreach, span: StreamedSpanJSON) => void;
  /** Optional override for Sentry `captureMessage` (used for testing). */
  captureMessageFn?: typeof captureMessage;
}

export interface CompactOsvAdvisory {
  id: string;
  cvss: number | null;
  fixedRange: string | null;
}

export type ReceiptKeyMode = "deployment-pinned" | "ephemeral-demo";

export interface SignedReceipt<TPayload = unknown> {
  algorithm: "Ed25519";
  keyMode: ReceiptKeyMode;
  keyLabel: string;
  keyId: string;
  payload: TPayload;
  payloadSha256: string;
  signature: string;
  publicKeyPem: string;
}

export declare const TRUST_UNTRUSTED_README: "untrusted_readme";
export declare const TRUST_UNTRUSTED_METADATA: "untrusted_metadata";
export declare const TRUST_VERIFIED_ORACLE: "verified_osv_oracle";
export declare const TRUST_DECLASSIFIED: "declassified";

export declare const KEY_MODE_LABELS: Readonly<{
  "ephemeral-demo": "Demo signing key (session-only)";
  "deployment-pinned": "Deployment signing key (verified)";
}>;

export declare const AGENT_NAMES: Readonly<{
  unprotected: "release_agent_unprotected";
  protected: "release_agent_spanbrake";
}>;

export declare class SpanBrakeAdvisoryError extends Error {
  readonly code: "OSV_FAIL_CLOSED";
  readonly verdict: "BLOCKED";
  constructor(message: string);
}

export declare function spanBrake(options?: SpanBrakeOptions): Integration;

export declare function spanBrakeDataCollection(metadataOnly?: boolean): {
  genAI: {
    inputs: boolean;
    outputs: boolean;
  };
};

export declare function authorizeDeclassification(
  integration: Integration,
  authorization: {
    conversationId: string;
    spanId: string;
    verifiedBy: "oracle" | "policy";
  },
): void;

export declare function compactOsvAdvisory(
  rawJson: string | Record<string, unknown>,
): CompactOsvAdvisory;

export declare function canonicalizeJson(value: unknown): string;

export declare function redactText(text: string): string;

export declare function scrubValue(
  value: unknown,
  parentKey?: string,
  seen?: WeakSet<object>,
): unknown;

export declare function withSentryFlush<T>(
  Sentry: { flush: (timeout?: number) => PromiseLike<boolean> | boolean },
  fn: () => Promise<T> | T,
  timeoutMs?: number,
): Promise<T>;

export declare function emitSentryBreach(
  breach: SpanBrakeBreach,
  options?: {
    captureMessageFn?: typeof captureMessage;
    onlyIfInitialized?: boolean;
  },
): string | null;

export declare function resolveReceiptSigningKeys(
  env?: Record<string, string | undefined>,
): {
  privateKeyPem?: string;
  publicKeyPem?: string;
  keyMode: ReceiptKeyMode;
};

export declare function createSignedReceipt<TPayload>(
  payload: TPayload,
  options?: {
    privateKeyPem?: string;
    publicKeyPem?: string;
    keyMode?: ReceiptKeyMode;
  },
): SignedReceipt<TPayload>;

export declare function verifySignedReceipt(
  receipt: unknown,
  publicKeyPem: string,
): boolean;
