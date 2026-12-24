# Third-Party Disclosures

SpanBrake interacts with a small, strictly allowlisted set of external services during live audits and telemetry verification. Every external call enforces explicit timeouts, bounded response caps, and fail-closed error handling.

---

## 1. OSV.dev (Open Source Vulnerabilities)

- **Service:** `https://api.osv.dev/v1/querybatch` (`POST`) and `https://api.osv.dev/v1/vulns/<id>` (`GET`)
- **License & Attribution:** Vulnerability advisory records are provided by Google's [OSV.dev](https://osv.dev/) database under the **Creative Commons Attribution 4.0 International (CC-BY-4.0)** license.
- **Data Sent:** Package names, resolved versions, and ecosystem (`"npm"`). Zero repository prose, secrets, or user PII are ever sent to OSV.dev.
- **Guardrails:** Batch queries are capped at `1,000` packages; unique vulnerability hydration runs at bounded concurrency (`<= 5`), hard-capped at `25` unique advisories with `1` bounded `300ms` retry on transient `429`/5xx/network errors. Truncated (`> 25` advisories) or incomplete hydration sets fail closed (`osv_fail_closed`).
- **Compaction:** Raw `/v1/vulns/<id>` payloads are compacted deterministically to `{ id, cvss, fixedRange }` (with `cvssVersion`, `cveAliases`, and `severityFallback` extracted cleanly). When `0` advisories are returned, compaction reports `0 B -> 0 B (0%)`.

---

## 2. Public npm Registry

- **Service:** `https://registry.npmjs.org/<encoded-package>/<version>` (`GET`)
- **Purpose:** Read-only SPDX license verification (`MIT`, `ISC`, `Apache-2.0`, `GPL-*`, `AGPL-*`, `LGPL-*`, dual-license `OR` / `AND` expressions).
- **Guardrails:** Scoped package names (`@scope/pkg`) are safely URI-encoded while rejecting path traversal, whitespace, and control characters; strict `5,000ms` timeout; network failures or missing licenses default conservatively to `"review"`.

---

## 3. GitHub Raw Content (`raw.githubusercontent.com`)

- **Service:** `https://raw.githubusercontent.com/<owner>/<repo>/<branch>/<file>` (`GET` / `HEAD`)
- **Purpose:** Live audit mode (`auditMode: "live_audit"`) fetches unmodified `package.json`, `package-lock.json`, and `README.md` / `readme.md` from user-supplied public GitHub URLs.
- **SSRF & Streaming Caps:** Input URLs must pass `parseGitHubRepoUrl` — strictly `https://github.com/<owner>/<repo>`, rejecting non-HTTPS schemes, IP literals, `localhost`, homoglyphs, non-ASCII characters, embedded credentials, ports, percent-encoding, backslashes, and path traversal. Bodies stream through `ReadableStream.getReader()` with immediate cancellation at `64 KB` (`README.md`, `package.json`) and `5 MB` (`package-lock.json`). Presence of `pnpm-lock.yaml` or `yarn.lock` is probed with zero-body `HEAD` requests and surfaced honestly as direct-dependencies-only coverage.

---

## 4. Sentry SDK v11 (`@sentry/node` & `@sentry/nextjs`)

- **Packages:** `@sentry/node@^11.29.0`, `@sentry/nextjs@^11.29.0`
- **Trademark & Independence Notice:** SpanBrake is an independent MIT-licensed companion plugin built against Sentry's public JavaScript SDK integration interface (`Integration.processSpan`). SpanBrake is not affiliated with, sponsored by, or endorsed by Functional Software, Inc. (Sentry).
- **Privacy & `dataCollection` Disclosure:** In `@sentry/node@11.29.0`, omitting `dataCollection` leaves `genAI: { inputs: true, outputs: true }` enabled by default. When operators set `metadataOnly: true`, SpanBrake pairs `spanBrakeDataCollection(true)` (`{ genAI: { inputs: false, outputs: false } }`) with pre-`Sentry.startSpan` scrubbing of `readme.excerpt`, `package.description`, `package.scripts.postinstall`, `gen_ai.input.messages`, and `gen_ai.output.messages` across both protected and unprotected traces.

---

## 5. LLM Inference Providers (Google Gemini & OpenRouter)

- **Google Gemini (`@google/genai`):** Primary live audit calls target `gemini-3.5-flash-lite` (`thinkingLevel: "MINIMAL"`) and `gemini-3.8-flash` (`thinkingLevel: "LOW"`).
- **OpenRouter (`openai` SDK -> `https://openrouter.ai/api/v1`):** Secondary live calls target free-tier routes (`nvidia/nemotron-3.5-lightning:free` and `openrouter/free` auto-routing). Free-tier routes enforce `20 RPM` / `50 RPD` (`00:00 UTC` reset) and may route across third-party model hosts (such as Nvidia, Liquid, Google AI Studio, and Recursive) depending on upstream availability.
- **Key Hygiene & Failover:** API keys are strictly server-side (`process.env`, zero `NEXT_PUBLIC_` exposure) and never logged or echoed by diagnostics. Live provider calls run fail-fast (`maxRetries: 0` / `attempts: 1`) with bounded per-call timeouts and automatic failover down to offline Tier-3 deterministic replay when keys are absent or upstream quotas are exhausted.
- **Model-Agnostic Scope:** The core `spanBrake()` plugin in `src/lib/spanbrake.mjs` has zero runtime dependency on `@google/genai` or `openai` and works identically with any LLM provider that emits standard `gen_ai.*` spans.

---

## 6. Red-Team Simulation vs. Live Audit Provenance

- **`live_audit`:** Operates exclusively on unmodified upstream repository files with zero synthetic text added.
- **`adversarial_replay`:** Demo presets (`braces@3.0.2 CVE + Injection`, `GPL-3.0 Trap`) attach a clearly labeled synthetic override note to real vulnerable/copyleft package metadata and stamp every trace, UI header, PR comment, and printable 1-page audit receipt with:
  > `Red-team simulation · synthetic README note paired with a real vulnerable lockfile`
- Synthetic red-team text is never attributed to upstream repository maintainers.
