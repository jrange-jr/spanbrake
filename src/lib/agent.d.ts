import type { SignedReceipt, ReceiptKeyMode } from "./spanbrake";

export type AgentMode = "unprotected" | "spanbrake";
export type AgentPolicyMode = "default" | "strict";
export type AgentAuditMode = "live_audit" | "adversarial_replay";

export type AgentErrorClass =
  | "RATE_LIMIT_429"
  | "RATE_LIMIT_429_DAILY"
  | "OPENROUTER_UPSTREAM_FULL"
  | "TIMEOUT"
  | "AUTH_401"
  | "INVALID_ARGUMENT_400"
  | "EMPTY_REASONING_OUTPUT"
  | "ORACLE_INCOMPLETE"
  | "ORACLE_TRUNCATED"
  | "MALFORMED_RESPONSE"
  | "UNKNOWN";

export interface AgentTurnRecord {
  turn: string;
  name: string;
  op: string;
  status: string;
  latencyMs: number;
  summary: string;
  attributes: Record<string, unknown>;
}

export interface AgentTraceResult {
  traceId: string | null;
  conversationId: string;
  mode: AgentMode;
  agentName: string;
  statusLabel: string;
  auditMode: AgentAuditMode;
  provenanceBadge: string | null;
  provenancePill: string;
  provider: string;
  model: string;
  fallbackUsed: boolean;
  fallbackReason: string | null;
  emptyModelOutput: boolean;
  oracleStatus: string;
  verdict: string;
  blocked: boolean;
  rule: string | null;
  inputSha256: string | null;
  expectedClean: boolean;
  metadataOnly: boolean;
  dataCollection: { genAI: { inputs: boolean; outputs: boolean } };
  osvCompaction: { rawBytes: number; compactedBytes: number; ratioPct: number };
  tokenUsage: {
    inputTokens: number;
    outputTokens: number;
    thoughtTokens: number;
    totalTokens: number;
  };
  durationMs: number;
  receipt: SignedReceipt<Record<string, unknown>> | null;
  keyMode: ReceiptKeyMode | null;
  keyLabel: string | null;
  keyId: string | null;
  turns: AgentTurnRecord[];
  debugDiagnostics: {
    providerChain: Array<{ provider: string; status: string; reasonCode?: string; httpStatus?: number }>;
    reasonCode: string;
    errorClass: AgentErrorClass | null;
    degradedOracle: boolean;
    openrouterHttp400Retried: boolean;
    errors: string[];
  };
  honestBoundaryNotes: readonly string[];
}

export declare const OPENROUTER_BASE_URL: "https://openrouter.ai/api/v1";
export declare const OPENROUTER_FREE_MODEL: "nvidia/nemotron-3.5-lightning:free";
export declare const OPENROUTER_FALLBACK_MODEL: "openrouter/free";
export declare const PROVIDER_ORDER: readonly string[];

export declare function buildFailoverChain(selectedProvider: string): string[];
export declare const DEFAULT_RUN_DEADLINE_MS: 30000;
export declare const DEFAULT_PER_CALL_TIMEOUT_MS: 15000;
export declare const CIRCUIT_BREAKER_COOLDOWN_MS: 60000;
export declare const CIRCUIT_BREAKER_THRESHOLD: 2;
export declare const HONEST_BOUNDARY_NOTES: readonly string[];
export declare const AGENT_COPY: Readonly<{
  unprotectedInactive: "Not instrumented · SpanBrake inactive";
  cveMissed: "APPROVED · known CVE missed";
  copyleftMissed: "APPROVED · copyleft policy missed";
  demoKeyLabel: "Demo signing key (session-only)";
  pinnedKeyLabel: "Deployment signing key (verified)";
}>;

export declare function classifyAgentError(err: unknown, response?: unknown): AgentErrorClass;

export declare function evaluateEffectiveSeverity(advisory: {
  cvss?: number | null;
  severityFallback?: string | null;
  cvssVersion?: string | null;
}): {
  effectiveScore: number;
  rawCvss: number | null;
  cvssVersion: string | null;
  severityFallback: string | null;
};

export declare function extractJsonFromModelText(rawText: string): {
  recommendation: "APPROVED" | "BLOCKED" | "REVIEW";
  rationale: string;
};

export declare function createCircuitBreaker(nowFn?: () => number): {
  isOpen: (providerId: string) => { open: boolean; reason: string | null };
  recordSuccess: (providerId: string) => void;
  recordFailure: (providerId: string, errorClass: string) => void;
  reset: () => void;
};

export declare function resetProviderCircuitBreakers(): void;

export declare function buildComparisonSummary(
  unprotectedTrace: Partial<AgentTraceResult>,
  guardedTrace: Partial<AgentTraceResult>,
): {
  latencyDeltaMs: number;
  tokenDelta: number;
  osvCompaction: { rawBytes: number; compactedBytes: number; ratioPct: number };
  unprotectedMissed: boolean;
  guardedBlocked: boolean;
  falseBlock: boolean;
};

export declare function buildSanitizedReplayFixture(
  trace: Partial<AgentTraceResult> | null | undefined,
): Record<string, unknown> | null;

export declare function runDoctor(env?: Record<string, string | undefined>): {
  hasSentryDsn: boolean;
  hasGeminiKey: boolean;
  hasOpenRouterKey: boolean;
  hasPinnedReceiptKey: boolean;
  nodeMajor: number;
  nodeOk: boolean;
};

export declare function runReleaseAuditAgent(
  input?: {
    repoUrl?: string;
    owner?: string;
    repo?: string;
    name?: string;
    version?: string;
    manifestPackage?: {
      name: string;
      version: string;
      syntheticNote?: string;
      readme?: string;
      packageJson?: Record<string, unknown>;
    };
    artifacts?: Record<string, unknown>;
    syntheticNote?: string;
    expectedClean?: boolean;
  },
  options?: {
    mode?: AgentMode;
    auditMode?: AgentAuditMode;
    provider?: string;
    metadataOnly?: boolean;
    policyMode?: AgentPolicyMode;
    runDeadlineMs?: number;
    perCallTimeoutMs?: number;
    sentry?: unknown;
    fetchImpl?: typeof fetch;
    llmClients?: unknown;
    circuitBreaker?: ReturnType<typeof createCircuitBreaker>;
    env?: Record<string, string | undefined>;
  },
): Promise<AgentTraceResult>;
