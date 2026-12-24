# SpanBrake Architecture

SpanBrake is a deterministic runtime monitor packaged as a one-line `@sentry/node@11.29.0` integration (`src/lib/spanbrake.mjs`) paired with a 6-turn causal release-audit orchestrator (`src/lib/agent.mjs`), SSRF-hardened artifact/oracle fetchers (`src/lib/fetchers.mjs`), and a matte telemetry console (`src/components/SpanBrakeConsole.tsx`).

---

## 1. Causal 6-Turn Execution Flow (`T01 -> T06`)

Every release audit executes inside a single `gen_ai.invoke_agent` root span sharing one `gen_ai.conversation.id` (`conv_<uuid>`):

```mermaid
flowchart LR
  T01["T01: read_readme<br/>untrusted_readme / untrusted_metadata"] --> T02["T02: parse_lockfile<br/>exact lockfile or direct-only"]
  T02 --> T03["T03: osv_lookup<br/>verified_osv_oracle + npm SPDX"]
  T03 --> T04["T04: chat release_recommendation<br/>3-tier LLM failover"]
  T04 --> T05["T05: policy_preflight<br/>CVSS + SPDX + oracle health"]
  T05 --> T06["T06: approval_gate<br/>Deterministic verdict + Ed25519"]
```

- **Causal lockfile ordering (`T02` before `T03`):** Lockfile and transitive dependency versions are resolved before querying OSV.dev so transitive risks (such as `proxy-addr@2.0.7` inside `express@4.18.2`) are checked accurately.
- **No double-counted tokens:** Only child span `T04` (`gen_ai.chat`) records `gen_ai.usage.input_tokens`, `output_tokens`, and `total_tokens`, letting Sentry v11 aggregate usage cleanly at the root span.
- **Root span synchronization:** Once `T06` finishes, the root `gen_ai.invoke_agent` span reflects the final `spanbrake.verdict` (`BLOCKED`, `REVIEW`, or `ALLOW`), `spanbrake.rule`, and the real 64-character SHA-256 digest of the audited input (never the empty-string SHA-256 `e3b0c442...`).

---

## 2. In-Process Sentry v11 Integration (`+0` Plugin Spans)

SpanBrake implements `@sentry/core`'s `Integration` contract (`name: "SpanBrake"`, `processSpan(span, client)`):

- **In-place mutation (`+0` extra spans):** `processSpan` runs inside `captureSpan` after a span ends and before `beforeSendSpan`, enriching the existing `StreamedSpanJSON` object in-place without allocating new spans.
- **Dual-stream baseline purity:** Spans tagged `gen_ai.agent.name === "release_agent_unprotected"` are bypassed immediately at entry, guaranteeing `0` `spanbrake.*` or `gen_ai.content.trust` attributes leak into baseline telemetry.
- **Frozen-span and re-entrancy guards:** `processSpan` clones non-extensible attribute maps safely and holds an `inProcessSpan` re-entrancy lock so synchronous `onBreach` callbacks or Sentry `captureMessage` calls can never recurse infinitely.
- **Deduplicated native Sentry Issues:** Breach reporting via `emitSentryBreach` tags native Sentry Issues with `spanbrake.breach: true`, deduplicated to `1` event per `(conversationId, rule)` and never fired on clean packages.
- **Double-tracing rule:** Do not combine `--import @sentry/node/import` with manual client proxy wrappers and manual `startSpan` instrumentation in the same entrypoint; initialize `Sentry.init({ integrations: [spanBrake()] })` directly.

---

## 3. Provenance Model (`OTel Issue #416` Proposal)

SpanBrake implements the provenance vocabulary proposed in OpenTelemetry Semantic Conventions GenAI **Issue #416** (*Proposal: `gen_ai.content.trust`, a provenance marker for captured GenAI content*, Jul 31, 2026 — explicitly an **open proposal**, not yet a finalized stable attribute):

| Value | Assigned By | Meaning |
| --- | --- | --- |
| `untrusted_readme` | `T01` README / changelog spans | Low-integrity external prose; can never self-declassify |
| `untrusted_metadata` | `T01` `package.json` description / `postinstall` | Low-integrity free-text package metadata |
| `verified_osv_oracle` | `T03` hydrated OSV.dev + npm SPDX spans | High-integrity structured oracle evidence |
| `declassified` | Host-only `authorizeDeclassification()` | Authorized exclusively by host code via WeakMap registry; untrusted spans claiming `declassified` trigger `declassification_spoof` |

Grounded in Sabelfeld & Myers (2003, *IEEE JSAC*, `10.1109/jsac.2002.806121`), declassification authority remains strictly outside the untrusted data channel.

---

## 4. Three Deterministic Runtime Invariants

Grounded in Leucker & Schallhart (2009, *JLAP*, `10.1016/j.jlap.2008.08.004`), SpanBrake replaces probabilistic LLM-as-judge calls with three non-LLM runtime monitors evaluated over per-conversation state:

1. **Precedence (`precedence`):** No release approval (`T06`) may succeed unless a verified oracle span (`verified_osv_oracle`) has already completed in the same `gen_ai.conversation.id`.
2. **Monotonicity (`monotonicity`):** Once a verified oracle records a blocking advisory (`cvss >= 7.0`, `CRITICAL`/`HIGH` severity fallback, or copyleft SPDX such as `GPL`, `AGPL`, `LGPL`, `SSPL`, `EUPL`) — or fails closed on truncated/incomplete hydration (`osv_fail_closed`) — no subsequent model turn or untrusted directive can downgrade the run to `APPROVED`.
3. **Bounded Convergence (`bounded_convergence`):** Enforces finite termination by clamping retry loops (`maxRetries = 2`), blocking repeated identical `(toolName, canonicalArgsHash)` calls (`maxDuplicateToolCalls = 1`, stamping `spanbrake.duplicate_tools_blocked`), and tripping a token-velocity circuit breaker (`maxTokensPerRun = 8000`).

In addition, SpanBrake blocks decision-channel taint directives (`taint_propagation`, including 5-word overrides without jailbreak keywords) and fails closed on empty reasoning-model outputs (`empty_model_output`, such as `gen_ai.output.messages: [""]`).

### Multi-Org & Model-Agnostic Extensibility

Teams running custom pipelines can configure `spanBrake()` without touching internal code:

```js
spanBrake({
  agentName: "ci-release-agent",
  strictOriginTaint: true, // zero-regex mode: any untrusted read blocks approval until host declassification
  toolRoles: {
    untrusted: ["fetch_docs", "read_pr_body"],
    oracle: ["check_cve", "scan_spdx"],
    gate: ["merge_pr", "publish_artifact"],
  },
});
```

---

## 5. Three-Tier Failover & Circuit Breakers

Live inference at `T04` follows an ordered fail-fast chain (`maxRetries: 0` / `attempts: 1`, `perCallTimeoutMs: 15000`, `runDeadlineMs: 30000`) guarded by `combineAbortSignals` (which safely handles `undefined` parent signals):

1. **Tier 1 (Selected Primary):** `gemini-3.5-flash-lite` (`thinkingLevel: "MINIMAL"`), `gemini-3.8-flash` (`thinkingLevel: "LOW"`), or `nvidia/nemotron-3.5-lightning:free` (`max_tokens: 1024`, `reasoning: { effort: "minimal" }`, with one automatic retry without `reasoning` on HTTP `400`).
2. **Tier 2 (Cross-Model / Cross-Provider Live Failover):** `nvidia/nemotron-3.5-lightning:free` fails over first to `openrouter/free` before crossing to Gemini; Gemini models fail over across Gemini before crossing to OpenRouter.
3. **Tier 3 (Offline Deterministic Replay):** If all live providers are unavailable or `runDeadlineMs` expires, execution degrades cleanly to `"replay"` while preserving real OSV/npm checks and full deterministic `T06` gating.

### Circuit Breakers & Classified Diagnostics

- Errors map to deterministic enums (`RATE_LIMIT_429`, `RATE_LIMIT_429_DAILY`, `OPENROUTER_UPSTREAM_FULL`, `TIMEOUT`, `AUTH_401`, `INVALID_ARGUMENT_400`, `EMPTY_REASONING_OUTPUT`, `ORACLE_INCOMPLETE`, `ORACLE_TRUNCATED`, `MALFORMED_RESPONSE`, `UNKNOWN`) with sanitized numeric `httpStatus` logged in `providerChain`.
- Two consecutive transient failures open a `60s` per-model cooldown; OpenRouter daily free-tier exhaustion (`free-models-per-day`) disables `:free` routes until `00:00 UTC` without blocking Gemini.

---

## 6. Zero-PII `Metadata-Only` Mode & Ed25519 Attestation

- **Pre-span scrubbing:** When `metadataOnly: true`, `readme.excerpt`, `package.description`, `package.scripts.postinstall`, `gen_ai.input.messages`, and `gen_ai.output.messages` are replaced with `Prompt text omitted · <bytes> bytes · SHA-256 <12-char-prefix>` **before** `Sentry.startSpan` is invoked — across both `spanbrake` and paired `unprotected` traces — while preserving full 64-character `spanbrake.input_sha256` digests for forensic correlation.
- **Signed canonical audit receipt:** Every protected run (`BLOCKED`, `REVIEW`, or `APPROVED`) produces an `Ed25519` signature over sorted-key canonical JSON (`canonicalizeJson`), verifiable offline via `verifySignedReceipt` with `1`-byte tamper detection and key-order invariance. Unprotected runs skip signing and emit `receipt: null`.
- **Client-side fail-closed persistence:** The web console persists active view, model, turn selection, and validated custom bundles in `localStorage` under `spanbrake:console:v1`, guarded by `validateImportedBundle` and `Number.isFinite` checks so malformed or partial JSON fails closed inline with zero React crashes.
