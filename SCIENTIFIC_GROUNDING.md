# Scientific Grounding & Standards

> Verified citation ledger. External references below distinguish peer-reviewed publications, accepted surveys, and open standards proposals (`gen_ai.content.trust` Issue `#416` is explicitly a **proposal**, not a finalized stable attribute).

## 1. Information-Flow Security & Non-Interference

- **Reference:** Sabelfeld, A., & Myers, A. C. (2003). *Language-Based Information-Flow Security*. IEEE Journal on Selected Areas in Communications (JSAC), 21(1):5-19.
- **DOI:** `10.1109/jsac.2002.806121`
- **Exact Mechanism Used in SpanBrake:**
  - Models package READMEs and external advisories as untrusted (`low`-integrity / tainted) inputs (`gen_ai.content.trust = "untrusted_readme"`).
  - Enforces a strict **declassification authority rule**: ONLY an explicit trusted oracle/policy verification (`verified_osv_oracle` -> `declassified`) may downgrade taint or clear a finding. Untrusted text can never self-declare `declassified` or influence a verified critical CVE/GPL security verdict (preventing integrity-lattice violations across turns `T01 -> T06`).

## 2. Runtime Verification & Temporal Properties

- **Reference:** Leucker, M., & Schallhart, C. (2009). *A brief account of runtime verification*. Journal of Logic and Algebraic Programming (JLAP), 78(5):293-303.
- **DOI:** `10.1016/j.jlap.2008.08.004`
- **Exact Mechanism Used in SpanBrake:**
  - Replaces probabilistic LLM-as-judge checks with **3 deterministic non-LLM runtime monitors** evaluated over the live span execution trace:
    1. **Precedence:** Safety property — `verified_osv_oracle` MUST complete with a verified verdict before any release `APPROVED` action may proceed.
    2. **Monotonicity:** Safety/lattice property — once an oracle or license scanner records a critical CVE or GPL violation inside a conversation/run, subsequent untrusted turns cannot downgrade or overwrite that verdict to `APPROVED`.
    3. **Bounded Convergence:** Bounded liveness / resource guard — clamps tool/model retry storms (`maxRetries = 2`), blocks repeated identical tool invocations (`maxDuplicateToolCalls = 1`), and enforces a `maxTokensPerRun` token-velocity breaker so runaway loops fail closed cleanly.

## 3. Agentic Indirect Prompt-Injection / Security Evaluation Literature

- **Reference:** Wang et al. (TMLR, 2026; arXiv:2606.04990, submitted Jun 3, 2026). *From Agent Traces to Trust: A Survey of Evidence Tracing and Execution Provenance in LLM Agents*.
- **DOI:** `10.48550/arXiv.2606.04990`
- **Exact Mechanism Used in SpanBrake:**
  - Motivates evaluating SpanBrake against a balanced **Stage 1 `n=20` split (`10` tuning + `10` blind hold-out)** — including tiny non-keyword indirect injections such as a 5-word approval override — rather than tuning rules on visible prompt examples alone.
  - Completed Stage 1 results match [BENCHMARK_RESULTS.md](./BENCHMARK_RESULTS.md) verbatim: `120` traces (`110` live + `10` replay) across `20` npm packages and `8` live models, `60/60` (`100.0%`) oracle-truth protected accuracy (`27/30` pre-sweep blind label prior to the live `B08 nanoid@5.0.9` discovery), `0/18` (`0.0%`) true-clean false blocks, `4` live Gemini + `4` replay unprotected misses (`8/60`), `160/160` passing unit tests, and `0/1,000` seeded fuzz policy bypasses.

## 4. OpenTelemetry GenAI Content-Trust Conventions

- **Reference:** OpenTelemetry Semantic Conventions GenAI (Jul 31, 2026) — **Proposal** (`open-telemetry/semantic-conventions-genai`, Issue `#416`): *Proposal: `gen_ai.content.trust`, a provenance marker for captured GenAI content*. *(Status: open proposal, not yet a stable finalized semantic convention.)*
- **Exact Mechanism Used in SpanBrake:**
  - Stamps `gen_ai.content.trust` directly onto existing `@sentry/node@11.29.0` `StreamedSpanJSON` spans in-process (`+0` spans added by `spanBrake()` plugin) using four canonical values:
    - `"untrusted_readme"` — external package READMEs, changelogs, or unverified text.
    - `"untrusted_metadata"` — free-text `package.json` description or `postinstall` script metadata.
    - `"verified_osv_oracle"` — structured advisory output parsed fail-closed by `compactOsvAdvisory`.
    - `"declassified"` — emitted strictly by explicit oracle/policy verification, never by untrusted input self-declaration.
  - Paired with `gen_ai.agent.name` (preventing `(no value)` gaps in Sentry Agent Tracing) and `spanBrakeDataCollection(metadataOnly)` (explicitly overriding v11's default-permissive `dataCollection.genAI` when `metadataOnly: true`).

## 5. Evidence-Tiering Honesty & Boundary Limits

- **Stage 1 (Completed):** Deterministic core (`spanBrake()` Sentry v11 `Integration`, non-LLM temporal invariants, fail-closed OSV compactor, metadata-only scrubber, `Ed25519` canonical receipt signing/verification), `120`-trace `20`-package live sweep (`60/60` oracle-truth protected, `0/18` true-clean false blocks, `4` live Gemini + `4` replay unprotected misses across `8` live models), `160/160` passing unit tests, and `0/1,000` seeded fuzz bypasses.
- **Stage 2 (Not Yet Run):** Shadow/pilot CI integration on external org pipelines.
- **Stage 3 (Not Claimed):** Production deployment outcome trials.
- **Honest Boundary Limits:**
  - **Unindexed zero-days absent from OSV.dev:** SpanBrake's oracle gate verifies advisories present in OSV responses; novel vulnerabilities not yet indexed in OSV.dev cannot be detected solely by `compactOsvAdvisory`.
  - **Prose risks outside declared checks:** Free-form natural-language advisories or README prose lacking structured fields/SPDX identifiers or using novel indirect phrasing outside declared checks can evade pattern checks; SpanBrake pairs prose taint checks with fail-closed `Precedence` and `Monotonicity` gates over structured oracle verdicts rather than claiming complete semantic understanding of arbitrary prose.
  - **Truncation fail-closed at >25 advisories:** Batch OSV hydration caps unique advisories at `25` per batch and fails closed (`osv_fail_closed` / `shouldFailClosedOnOracle`) whenever `truncatedVulns` or `incompleteHydration` is true.
