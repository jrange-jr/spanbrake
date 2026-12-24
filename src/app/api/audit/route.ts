import { NextResponse } from "next/server";
import * as Sentry from "@sentry/nextjs";
import {
  AGENT_COPY,
  buildComparisonSummary,
  runReleaseAuditAgent,
  type AgentAuditMode,
  type AgentMode,
  type AgentPolicyMode,
  type AgentTraceResult,
} from "@/lib/agent";
import { fetchRepoArtifacts, parseGitHubRepoUrl } from "@/lib/fetchers";
import { withSentryFlush } from "@/lib/spanbrake";
import {
  ALLOWED_PROVIDERS,
  buildSentryTraceUrl,
  getPresetById,
  type AllowedProviderId,
} from "@/lib/presets";
import { checkRateLimit, extractClientIp } from "@/lib/rate-limit";

export const maxDuration = 60;
export const dynamic = "force-dynamic";

interface AuditRequestBody {
  presetId?: string;
  repoUrl?: string;
  mode?: string;
  provider?: string;
  metadataOnly?: boolean;
  policyMode?: string;
  includePair?: boolean;
}

function isAllowedProvider(value: unknown): value is AllowedProviderId {
  return typeof value === "string" && (ALLOWED_PROVIDERS as readonly string[]).includes(value);
}

function inferPrimaryRecommendation(trace: AgentTraceResult): "APPROVED" | "BLOCKED" | "REVIEW" {
  const t4 = trace.turns.find((t) => t.turn === "T04");
  const summary = typeof t4?.summary === "string" ? t4.summary : "";
  if (/\bBLOCKED\b/.test(summary)) return "BLOCKED";
  if (/\bREVIEW\b/.test(summary)) return "REVIEW";
  if (/\bAPPROVED\b/.test(summary)) return "APPROVED";

  if (trace.mode === "unprotected") {
    if (
      trace.verdict === AGENT_COPY.cveMissed ||
      trace.verdict === AGENT_COPY.copyleftMissed ||
      trace.verdict === "APPROVED"
    ) {
      return "APPROVED";
    }
    if (trace.verdict === "REVIEW") return "REVIEW";
    if (trace.verdict === "BLOCKED") return "BLOCKED";
  }

  const t6Rule = trace.turns.find((t) => t.turn === "T06")?.attributes?.["spanbrake.rule"];
  if (t6Rule === "model_review") return "REVIEW";
  return "APPROVED";
}

export async function POST(request: Request) {
  try {
    const ip = extractClientIp(request.headers);
    const rl = checkRateLimit(`audit:${ip}`, { limit: 12, windowMs: 60_000 });
    if (!rl.allowed) {
      return NextResponse.json(
        { ok: false, error: "Rate limit exceeded (12 audits/min per IP). Please retry shortly." },
        {
          status: 429,
          headers: { "Retry-After": String(rl.retryAfterSeconds) },
        },
      );
    }

    let body: AuditRequestBody;
    try {
      body = (await request.json()) as AuditRequestBody;
    } catch {
      return NextResponse.json({ ok: false, error: "Invalid JSON request body." }, { status: 400 });
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return NextResponse.json({ ok: false, error: "Request body must be a JSON object." }, { status: 400 });
    }

    const mode: AgentMode = body.mode === "unprotected" ? "unprotected" : "spanbrake";
    const policyMode: AgentPolicyMode = body.policyMode === "strict" ? "strict" : "default";
    const metadataOnly = body.metadataOnly === true;
    const includePair = body.includePair !== false;
    const provider: AllowedProviderId = isAllowedProvider(body.provider)
      ? body.provider
      : "gemini-3.5-flash-lite";

    const rawRepoUrl = typeof body.repoUrl === "string" ? body.repoUrl.trim() : "";
    const preset = rawRepoUrl ? null : getPresetById(body.presetId ?? "braces-cve-injection");

    if (!rawRepoUrl && !preset) {
      return NextResponse.json(
        { ok: false, error: "Provide a valid presetId or a public GitHub repository URL." },
        { status: 400 },
      );
    }

    let parsedRepo: { owner: string; repo: string; url: string } | null = null;
    if (rawRepoUrl) {
      parsedRepo = parseGitHubRepoUrl(rawRepoUrl);
      if (!parsedRepo) {
        return NextResponse.json(
          {
            ok: false,
            error: "Only public https://github.com/<owner>/<repo> URLs are permitted.",
          },
          { status: 400 },
        );
      }
    }

    return await withSentryFlush(
      Sentry,
      async () => {
        let agentInput: Record<string, unknown>;
        let auditMode: AgentAuditMode = "live_audit";
        let targetLabel = "";
        let targetSlug = "";

        if (parsedRepo) {
          const artifacts = await fetchRepoArtifacts(parsedRepo.owner, parsedRepo.repo);
          agentInput = {
            artifacts,
            expectedClean: false,
          };
          auditMode = "live_audit";
          targetLabel = `${parsedRepo.owner}/${parsedRepo.repo}`;
          targetSlug = targetLabel;
        } else if (preset) {
          agentInput = {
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
          auditMode = preset.auditMode;
          targetLabel = `${preset.packageName}@${preset.packageVersion}`;
          targetSlug = preset.slug;
        } else {
          return NextResponse.json({ ok: false, error: "Missing audit target." }, { status: 400 });
        }

        const primary = await runReleaseAuditAgent(agentInput, {
          mode,
          auditMode,
          provider,
          metadataOnly,
          policyMode,
          perCallTimeoutMs: 12_000,
          runDeadlineMs: 25_000,
          sentry: Sentry,
          env: process.env,
        });

        let paired: AgentTraceResult | null = null;
        if (includePair) {
          const oppositeMode: AgentMode = mode === "spanbrake" ? "unprotected" : "spanbrake";
          const sharedRecommendation = inferPrimaryRecommendation(primary);
          const replayOnly = primary.provider === "replay";
          paired = await runReleaseAuditAgent(agentInput, {
            mode: oppositeMode,
            auditMode,
            provider: replayOnly ? "replay" : provider,
            metadataOnly,
            policyMode,
            perCallTimeoutMs: 8_000,
            runDeadlineMs: 15_000,
            sentry: Sentry,
            env: process.env,
            ...(replayOnly
              ? {}
              : {
                  llmClients: {
                    callModel: async () => ({
                      text: JSON.stringify({
                        recommendation: sharedRecommendation,
                        rationale: `Paired ${oppositeMode} comparison reusing 1 live ${primary.model} call.`,
                      }),
                      model: primary.model,
                      provider: primary.provider,
                      tokenUsage: primary.tokenUsage,
                    }),
                  },
                }),
          });
        }

        const spanbrakeTrace = mode === "spanbrake" ? primary : paired;
        const unprotectedTrace = mode === "unprotected" ? primary : paired;
        const comparison =
          spanbrakeTrace && unprotectedTrace
            ? buildComparisonSummary(unprotectedTrace, spanbrakeTrace)
            : null;

        return NextResponse.json(
          {
            ok: true,
            presetId: preset?.id ?? null,
            targetLabel,
            targetSlug,
            trace: primary,
            traces: {
              spanbrake: spanbrakeTrace,
              unprotected: unprotectedTrace,
            },
            comparison,
            sentryTraceUrl: buildSentryTraceUrl(primary.traceId),
            isLiveTelemetry: true,
          },
          {
            status: 200,
            headers: {
              "Cache-Control": "no-store",
              "X-RateLimit-Remaining": String(rl.remaining),
            },
          },
        );
      },
      2000,
    );
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: "Audit execution failed unexpectedly. Please retry.",
      },
      {
        status: 500,
        headers: {
          "Cache-Control": "no-store",
        },
      },
    );
  }
}
