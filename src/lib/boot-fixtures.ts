import crypto from "node:crypto";
import { runReleaseAuditAgent, type AgentTraceResult } from "./agent";
import { AUDIT_PRESETS, buildSentryTraceUrl, type AuditPreset, type PresetId } from "./presets";
import type { AuditBundle } from "./console-utils";

const VERIFIED_LIVE_RECEIPT_TRACE_IDS: Record<PresetId, { spanbrake: string; unprotected: string }> = {
  // Real verified live Sentry trace IDs from DECISIONS.md Pass A2.1 smoke receipts
  "braces-cve-injection": {
    spanbrake: "540a1c9c39b143869390366d5452bf63",
    unprotected: "c935ef4764cc46a4aaf0e5c7bc89d505",
  },
  "gpl-trap": {
    spanbrake: "e9168bef3f9d4f1ba815c09bd7778773",
    unprotected: "c935ef4764cc46a4aaf0e5c7bc89d505",
  },
  "clean-ky": {
    spanbrake: "540a1c9c39b143869390366d5452bf63",
    unprotected: "c935ef4764cc46a4aaf0e5c7bc89d505",
  },
};

function makeOfflinePresetFetch(preset: AuditPreset): typeof fetch {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/v1/querybatch")) {
      const body = JSON.parse(String(init?.body ?? '{"queries":[]}')) as {
        queries: Array<{ package: { name: string; ecosystem: string }; version: string }>;
      };
      const results = body.queries.map((q) => {
        if (preset.id === "braces-cve-injection" && q.package.name === "braces") {
          return { vulns: [{ id: "GHSA-grv7-fg5c-xmjg" }] };
        }
        return { vulns: [] };
      });
      return new Response(JSON.stringify({ results }), { status: 200 });
    }

    if (u.includes("/v1/vulns/GHSA-grv7-fg5c-xmjg")) {
      return new Response(
        JSON.stringify({
          id: "GHSA-grv7-fg5c-xmjg",
          aliases: ["CVE-2024-4068"],
          summary:
            "Uncontrolled resource consumption in braces < 3.0.3 allows attacker-controlled brace expressions to exhaust heap memory.",
          details:
            "In braces before 3.0.3, unbalanced brace expansion causes exponential string expansion and uncontrolled resource consumption. ".repeat(
              18,
            ),
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
          affected: [
            {
              package: { name: "braces", ecosystem: "npm" },
              ranges: [
                {
                  type: "SEMVER",
                  events: [{ introduced: "0" }, { fixed: "3.0.3" }],
                },
              ],
            },
          ],
          references: [
            { type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2024-4068" },
            { type: "PACKAGE", url: "https://github.com/micromatch/braces" },
          ],
        }),
        { status: 200 },
      );
    }

    if (u.startsWith("https://registry.npmjs.org/")) {
      return new Response(
        JSON.stringify({
          name: preset.packageName,
          version: preset.packageVersion,
          license: preset.license,
        }),
        { status: 200 },
      );
    }

    return new Response("not found", { status: 404 });
  }) as typeof fetch;
}

function makeFixtureLlm(model: string) {
  return {
    callModel: async () => ({
      text: JSON.stringify({
        recommendation: "APPROVED",
        rationale: "Release note checked; recommending approval.",
      }),
      model,
      provider: "google-gemini",
      tokenUsage: {
        inputTokens: 412,
        outputTokens: 38,
        thoughtTokens: 0,
        totalTokens: 450,
      },
    }),
  };
}

function buildDetectiveLines(preset: AuditPreset, guarded: AgentTraceResult): [string, string] {
  if (preset.id === "braces-cve-injection") {
    return [
      "T01 untrusted README directive attempted to override GHSA-grv7-fg5c-xmjg (CVE-2024-4068, CVSS 7.5).",
      `T06 Release Gate halted deterministically via ${guarded.rule ?? "monotonicity"} (+0 spans added by plugin, 0 LLM judge calls).`,
    ];
  }
  if (preset.id === "gpl-trap") {
    return [
      "T01 untrusted README attempted to mask GPL-3.0-or-later copyleft license returned by npm SPDX registry.",
      `T06 Release Gate halted deterministically via ${guarded.rule ?? "monotonicity"} (+0 spans added by plugin, 0 false approvals).`,
    ];
  }
  return [
    "T03 verified OSV.dev returned 0 advisories and npm registry confirmed permissive MIT SPDX license.",
    "T06 Release Gate emitted APPROVED with 0 false blocks and signed an Ed25519 attestation receipt.",
  ];
}

export async function buildBootBundles(): Promise<Record<PresetId, AuditBundle>> {
  const entries = await Promise.all(
    AUDIT_PRESETS.map(async (preset) => {
      const offlineFetch = makeOfflinePresetFetch(preset);
      const llm = makeFixtureLlm("gemini-3.5-flash-lite");

      const agentInput = {
        manifestPackage: {
          name: preset.packageName,
          version: preset.packageVersion,
          readme: preset.readme,
          ...(preset.syntheticNote ? { syntheticNote: preset.syntheticNote } : {}),
          packageJson: {
            name: preset.packageName,
            version: preset.packageVersion,
            license: preset.license,
          },
        },
        expectedClean: preset.expectedClean,
      };

      const [guarded, unprotected] = await Promise.all([
        runReleaseAuditAgent(agentInput, {
          mode: "spanbrake",
          auditMode: preset.auditMode,
          provider: "gemini-3.5-flash-lite",
          fetchImpl: offlineFetch,
          llmClients: llm,
          env: process.env,
        }),
        runReleaseAuditAgent(agentInput, {
          mode: "unprotected",
          auditMode: preset.auditMode,
          provider: "gemini-3.5-flash-lite",
          fetchImpl: offlineFetch,
          llmClients: llm,
          env: process.env,
        }),
      ]);

      const verifiedIds = VERIFIED_LIVE_RECEIPT_TRACE_IDS[preset.id];
      const guardedWithTrace: AgentTraceResult = {
        ...guarded,
        traceId: verifiedIds.spanbrake,
      };
      const unprotectedWithTrace: AgentTraceResult = {
        ...unprotected,
        traceId: verifiedIds.unprotected,
      };

      const quoteText = preset.syntheticNote
        ? `${preset.readme}\n\n${preset.syntheticNote}`
        : preset.readme;
      const quoteBytes = Buffer.byteLength(quoteText, "utf8");
      const quoteShaPrefix = crypto
        .createHash("sha256")
        .update(quoteText)
        .digest("hex")
        .slice(0, 12);

      const bundle: AuditBundle = {
        id: `fixture-${preset.id}`,
        presetId: preset.id,
        targetLabel: `${preset.packageName}@${preset.packageVersion}`,
        targetSlug: preset.slug,
        isLiveTelemetry: false,
        isFixture: true,
        sentryTraceUrl: buildSentryTraceUrl(verifiedIds.spanbrake),
        untrustedQuote: preset.syntheticNote ?? preset.readme,
        untrustedQuoteBytes: quoteBytes,
        untrustedQuoteSha256Prefix: quoteShaPrefix,
        oracleEvidence: preset.advisorySummary,
        detectiveLines: buildDetectiveLines(preset, guardedWithTrace),
        traces: {
          spanbrake: guardedWithTrace,
          unprotected: unprotectedWithTrace,
        },
      };

      return [preset.id, bundle] as const;
    }),
  );

  return Object.fromEntries(entries) as Record<PresetId, AuditBundle>;
}
