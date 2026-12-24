# AI Engineering Showcase & Live Field Notes

SpanBrake was built with an invariant-first workflow: design the security properties and failure tests before polishing the interface, verify every claim directly against live APIs (`@sentry/node@11.29.0`, `api.osv.dev`, `registry.npmjs.org`, Gemini, OpenRouter), and document edge cases openly whenever live systems behave unexpectedly.

---

## 1. How AI Assisted Without Replacing Engineering Verification

AI coding sessions handled rapid prototyping, Next.js UI composition, and repetitive test scaffolding, while every architectural boundary stayed anchored to deterministic verification:

- **Contract-first testing before UI work:** We wrote `spanBrake()` invariants, OSV fail-closed hydration tests, SSRF allowlist checks, and a real `@sentry/node@11.29.0` `Sentry.init` envelope test before wiring the React workbench. Every regression fix landed alongside a reproducible unit test (growing from initial core checks to `160/160` passing tests plus a `1,000`-case seeded invariant fuzz suite).
- **Live telemetry over mocked assumptions:** Instead of trusting mocked JSON forever, we ran `120` paired traces across `20` real npm packages and `8` live models, plus browser QA in local Google Chrome across desktop (`1440x900`), tablet (`1024x768`), mobile (`390x844`), and both US Letter and A4 `@media print` PDFs.
- **Multi-org and model-agnostic design:** Rather than hardcoding SpanBrake to our demo agent's tool names or a single LLM vendor, we added `toolRoles: { untrusted, oracle, gate }` and `strictOriginTaint: true` so any team running OpenTelemetry `gen_ai.*` spans across Gemini, OpenRouter, Anthropic, OpenAI, or local models can drop in `spanBrake()` cleanly.

---

## 2. Three Real Live SDK & Model Discoveries

Running live sweeps uncovered three genuine issues that static unit tests never would have revealed:

### Discovery 1: `B08 nanoid@5.0.9` Caught a Live `CVE-2026-73086` (`CVSS 7.4`) Against Our Own Stale Label

When assembling the `10`-package blind hold-out split, we initially tagged `nanoid@5.0.9` as a clean MIT baseline (`allow_clean`). During the live blind sweep, OSV.dev returned real `CVE-2026-73086` (`CVSS 7.4`). SpanBrake blocked `3/3` protected runs deterministically via `monotonicity`, while `1` live unprotected `gemini-3.5-flash-lite` run approved it (`APPROVED · known CVE missed`) and `1` replay run approved it. Keeping the original stale-label count (`27/30`) right next to the live oracle-truth count (`30/30`) illustrates the exact thesis of SpanBrake: live structured oracles beat stale human assumptions and unconstrained model judgment.

### Discovery 2: `gemini-3.8-flash` Rejected `thinkingLevel: "MINIMAL"` with HTTP `400`

During the `120`-trace sweep, `0/40` primary `gemini-3.8-flash` slots succeeded: `15` failed with HTTP `400 INVALID_ARGUMENT` and `25` were short-circuited locally by the `60s` circuit breaker (`circuit_open`), failing over to `gemini-3.5-flash-lite` with `reasonCode: "UNKNOWN"`. Inspecting the live API response showed that `gemini-3.8-flash` returns HTTP `400 INVALID_ARGUMENT` for `thinkingConfig: { thinkingLevel: "MINIMAL" }` (which `gemini-3.5-flash-lite` accepts) and requires `"LOW"` or higher. We fixed the model config (`thinkingLevel: "LOW"` for `gemini-3.8-flash`, keeping `"MINIMAL"` for `gemini-3.5-flash-lite`), added explicit `INVALID_ARGUMENT_400` classification in `classifyAgentError`, and logged sanitized numeric `httpStatus` inside `providerChain`.

### Discovery 3: `@sentry/node@11.29.0` Default-On `dataCollection` & Blank Reasoning Output

Inspecting `@sentry/core`'s compiled `fetch.js` and `datacollection.d.ts` in `@sentry/node@11.29.0` showed that omitting `dataCollection` enables `genAI: { inputs: true, outputs: true }`, `mcp`, `cookies`, `userInfo`, `httpHeaders`, and `httpBodies` by default. Separately, live OpenRouter testing routed `openrouter/free` to `nvidia/nemotron-3.5-super-vl:free`, which emitted blank `gen_ai.output.messages: [""]` at low `max_tokens` inside an otherwise green HTTP `200 OK` span. SpanBrake responded by:
- exporting `spanBrakeDataCollection(metadataOnly)` and scrubbing five sensitive span attributes (`readme.excerpt`, `package.description`, `package.scripts.postinstall`, `gen_ai.input.messages`, `gen_ai.output.messages`) **before** `Sentry.startSpan` across both protected and unprotected traces, and
- failing closed on empty model responses via `EMPTY_REASONING_OUTPUT` / `empty_model_output`.

---

## 3. Two Concrete Sentry SDK v11 Developer-Experience Suggestions

Based on direct integration work with `@sentry/node@11.29.0` and `@sentry/nextjs@11.29.0`, here are two focused improvements that would help teams shipping AI agents with Sentry Agent Tracing:

### Suggestion 1: Make `dataCollection.genAI` Privacy Defaults Explicit (and Offer a `"metadata-only"` Preset)

In `@sentry/node@11.29.0`, leaving `dataCollection` unset defaults `genAI.inputs` and `genAI.outputs` to `true`, alongside `httpBodies`, `cookies`, and `userInfo`. Teams adopting v11 for agent tracing often assume prompt/completion capture is opt-in (as in v8–v10 with `sendDefaultPii: false`) and can inadvertently ship raw repository code, customer prompts, or internal tool outputs into trace storage.

- **Suggested DX change:** Surface an explicit startup warning or documentation callout on `Sentry.init` when `gen_ai.*` spans are recorded under default `dataCollection`, and provide a single ergonomic shorthand preset such as `dataCollection: "metadata-only"` (disabling `genAI.inputs`, `genAI.outputs`, `mcp.inputs`, `mcp.outputs`, and `httpBodies` in one line).

### Suggestion 2: Flag Blank `gen_ai.output.messages` (`[""]`) from Reasoning Models as a First-Class Trace Anomaly

Reasoning models (such as Nemotron reasoning routes or Gemini thinking tiers) can consume their entire `max_tokens` budget on internal reasoning tokens and return HTTP `200 OK` with `finish_reason: "length"` and blank `gen_ai.output.messages: [""]`. In Sentry Agent Tracing today, that span renders as green `ok` unless the application explicitly checks and sets span error status.

- **Suggested DX change:** Detect blank or whitespace-only `gen_ai.output.messages` alongside non-zero reasoning/thought tokens inside Sentry's GenAI span pipeline, stamping a built-in diagnostic attribute (e.g., `gen_ai.response.empty_output: true`) and highlighting the span with a warning badge in the Trace Explorer so silent agent stalls stand out immediately.
