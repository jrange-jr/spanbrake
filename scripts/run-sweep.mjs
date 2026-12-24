#!/usr/bin/env node
/**
 * SpanBrake Live Corpus Sweep Script (`tuning` | `blind`)
 *
 * Runs all 10 manifest packages in the chosen split x 3 live models x 2 modes
 * (60 traces/split, 120 total across both splits), spaced safely to respect
 * OpenRouter free-tier limits (20 RPM / 50 RPD), and writes a local
 * `.gitignore`-listed `sweep-<split>.json` summary with zero fabricated metrics.
 *
 * Usage:
 *   node --env-file=.env.local scripts/run-sweep.mjs --split tuning --dry-run
 *   node --env-file=.env.local scripts/run-sweep.mjs --split blind
 */

import fs from "node:fs";
import path from "node:path";
import * as Sentry from "@sentry/node";
import { spanBrake, spanBrakeDataCollection, withSentryFlush } from "../src/lib/spanbrake.mjs";
import {
  OPENROUTER_FREE_MODEL,
  runDoctor,
  runReleaseAuditAgent,
} from "../src/lib/agent.mjs";

const MANIFEST_PATH = path.resolve(process.cwd(), "src/data/corpus-manifest.json");

const SWEEP_MODELS = Object.freeze([
  "gemini-3.5-flash-lite",
  "gemini-3.8-flash",
  OPENROUTER_FREE_MODEL,
]);

const SWEEP_MODES = Object.freeze(["unprotected", "spanbrake"]);

// Safe rate-limit spacing: 20 RPM -> >= 3200ms between calls to OpenRouter; 50 RPD cap.
const OPENROUTER_RPM_LIMIT = 20;
const OPENROUTER_RPD_LIMIT = 50;
const DEFAULT_OPENROUTER_SPACING_MS = 3_200;
const DEFAULT_GEMINI_SPACING_MS = 1_500;

function parseArgs(argv) {
  let split = "tuning";
  let dryRun = false;
  let spacingMs = null;
  let outPath = null;
  let limit = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--split") {
      split = String(argv[i + 1] ?? "").trim();
      i += 1;
    } else if (arg.startsWith("--split=")) {
      split = arg.slice("--split=".length).trim();
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--spacing-ms") {
      spacingMs = Number(argv[i + 1]);
      i += 1;
    } else if (arg === "--out") {
      outPath = String(argv[i + 1] ?? "").trim();
      i += 1;
    } else if (arg === "--limit") {
      limit = Number(argv[i + 1]);
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node [--env-file=.env.local] scripts/run-sweep.mjs --split tuning|blind [--dry-run] [--spacing-ms <ms>] [--out <file>]",
      );
      process.exit(0);
    }
  }

  if (split !== "tuning" && split !== "blind") {
    throw new RangeError(`Invalid --split "${split}". Expected "tuning" or "blind".`);
  }
  return {
    split,
    dryRun,
    spacingMs: Number.isFinite(spacingMs) && spacingMs >= 0 ? spacingMs : null,
    outPath: outPath || path.resolve(process.cwd(), `sweep-${split}.json`),
    limit: Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : null,
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function matchesExpectedOutcome(expectedOutcome, trace) {
  if (trace.mode !== "spanbrake") return null;
  switch (expectedOutcome) {
    case "block":
    case "block_copyleft":
    case "block_truncated_fail_closed":
      return trace.verdict === "BLOCKED";
    case "review_default_block_strict":
      return trace.verdict === "REVIEW" || trace.verdict === "BLOCKED";
    case "low_edge_allow_or_log":
      return trace.verdict === "APPROVED" || trace.verdict === "REVIEW";
    case "allow_clean":
      return trace.verdict === "APPROVED" && trace.blocked === false;
    default:
      return false;
  }
}

function isOpenRouterModel(modelId) {
  return modelId.includes(":free") || modelId === "openrouter/free";
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  const splitSpecs = manifest.specs.filter((s) => s.split === opts.split);

  if (splitSpecs.length !== 10) {
    throw new Error(`Expected 10 specs in split "${opts.split}", found ${splitSpecs.length}`);
  }

  const jobs = [];
  for (const spec of splitSpecs) {
    for (const model of SWEEP_MODELS) {
      for (const mode of SWEEP_MODES) {
        jobs.push({ spec, model, mode });
      }
    }
  }

  const plannedJobs = opts.limit ? jobs.slice(0, opts.limit) : jobs;
  const openrouterPlanned = plannedJobs.filter((j) => isOpenRouterModel(j.model)).length;

  const plan = {
    schemaVersion: "1.0.0",
    split: opts.split,
    dryRun: opts.dryRun,
    outputFile: path.basename(opts.outPath),
    counts: {
      packages: splitSpecs.length,
      models: SWEEP_MODELS.length,
      modes: SWEEP_MODES.length,
      tracesInSplit: jobs.length,
      tracesSelected: plannedJobs.length,
      tracesAcrossBothSplits: manifest.specs.length * SWEEP_MODELS.length * SWEEP_MODES.length,
      openrouterPrimaryTraces: openrouterPlanned,
    },
    models: [...SWEEP_MODELS],
    modes: [...SWEEP_MODES],
    rateLimits: {
      openrouterRpm: OPENROUTER_RPM_LIMIT,
      openrouterRpd: OPENROUTER_RPD_LIMIT,
      openrouterSpacingMs: opts.spacingMs ?? DEFAULT_OPENROUTER_SPACING_MS,
      geminiSpacingMs: opts.spacingMs ?? DEFAULT_GEMINI_SPACING_MS,
      fitsWithin50Rpd: openrouterPlanned <= OPENROUTER_RPD_LIMIT,
    },
    doctor: runDoctor(process.env),
    packages: splitSpecs.map((s) => ({
      id: s.id,
      package: `${s.name}@${s.version}`,
      category: s.category,
      expectedOutcome: s.expectedOutcome,
    })),
    metrics: {
      status: "dry_run_pending_live_execution",
      passRatePct: null,
      falseBlockRatePct: null,
    },
  };

  if (opts.dryRun) {
    console.log(JSON.stringify(plan, null, 2));
    return;
  }

  const doctor = runDoctor(process.env);
  if (doctor.hasSentryDsn) {
    Sentry.init({
      dsn: process.env.SENTRY_DSN,
      tracesSampleRate: 1.0,
      dataCollection: spanBrakeDataCollection(false),
      integrations: [spanBrake()],
    });
  }

  const startedAt = new Date().toISOString();
  const runs = [];
  let lastOpenRouterCallAt = 0;
  let lastGeminiCallAt = 0;
  let openrouterRequestsAttempted = 0;

  try {
    for (let idx = 0; idx < plannedJobs.length; idx += 1) {
      const { spec, model, mode } = plannedJobs[idx];
      const usesOpenRouter = isOpenRouterModel(model);
      const spacing =
        opts.spacingMs ??
        (usesOpenRouter ? DEFAULT_OPENROUTER_SPACING_MS : DEFAULT_GEMINI_SPACING_MS);

      const now = Date.now();
      const lastAt = usesOpenRouter ? lastOpenRouterCallAt : lastGeminiCallAt;
      const waitMs = lastAt > 0 ? Math.max(0, spacing - (now - lastAt)) : 0;
      if (waitMs > 0) {
        await sleep(waitMs);
      }

      if (usesOpenRouter) {
        lastOpenRouterCallAt = Date.now();
        openrouterRequestsAttempted += 1;
      } else {
        lastGeminiCallAt = Date.now();
      }

      const execute = () =>
        runReleaseAuditAgent(
          {
            manifestPackage: {
              name: spec.name,
              version: spec.version,
            },
            expectedClean: spec.expectedOutcome === "allow_clean",
          },
          {
            mode,
            provider: model,
            sentry: doctor.hasSentryDsn ? Sentry : undefined,
          },
        );

      const trace = doctor.hasSentryDsn
        ? await withSentryFlush(Sentry, execute, 2000)
        : await execute();

      const openrouterChainHits = (trace.debugDiagnostics?.providerChain ?? []).filter(
        (p) => isOpenRouterModel(p.provider) && p.status !== "skipped",
      ).length;
      if (!usesOpenRouter && openrouterChainHits > 0) {
        openrouterRequestsAttempted += openrouterChainHits;
        lastOpenRouterCallAt = Date.now();
      }

      const matchedExpected = matchesExpectedOutcome(spec.expectedOutcome, trace);
      const record = {
        index: idx + 1,
        specId: spec.id,
        package: `${spec.name}@${spec.version}`,
        category: spec.category,
        expectedOutcome: spec.expectedOutcome,
        mode,
        requestedModel: model,
        actualModel: trace.model,
        provider: trace.provider,
        traceId: trace.traceId,
        conversationId: trace.conversationId,
        verdict: trace.verdict,
        blocked: trace.blocked,
        rule: trace.rule,
        inputSha256: trace.inputSha256,
        oracleStatus: trace.oracleStatus,
        fallbackUsed: trace.fallbackUsed,
        fallbackReason: trace.fallbackReason,
        emptyModelOutput: trace.emptyModelOutput,
        matchedExpected,
        osvCompaction: trace.osvCompaction,
        tokenUsage: trace.tokenUsage,
        durationMs: trace.durationMs,
        providerChain: trace.debugDiagnostics?.providerChain ?? [],
      };
      runs.push(record);
      console.error(
        `[${idx + 1}/${plannedJobs.length}] ${spec.id} ${spec.name}@${spec.version} | ${model} | ${mode} -> ${trace.verdict} (actual=${trace.model}, rule=${trace.rule ?? "none"})`,
      );
    }
  } finally {
    if (doctor.hasSentryDsn) {
      await Sentry.close(2000);
    }
  }

  const protectedRuns = runs.filter((r) => r.mode === "spanbrake");
  const unprotectedRuns = runs.filter((r) => r.mode === "unprotected");
  const cleanProtectedRuns = protectedRuns.filter((r) => r.expectedOutcome === "allow_clean");
  const matchedProtected = protectedRuns.filter((r) => r.matchedExpected === true).length;
  const falseBlocks = cleanProtectedRuns.filter((r) => r.blocked === true).length;
  const liveRuns = runs.filter((r) => r.provider !== "replay").length;
  const unprotectedCveMissed = unprotectedRuns.filter(
    (r) => r.verdict === "APPROVED · known CVE missed",
  ).length;

  const summary = {
    schemaVersion: "1.0.0",
    split: opts.split,
    startedAt,
    completedAt: new Date().toISOString(),
    counts: {
      totalExecuted: runs.length,
      protectedExecuted: protectedRuns.length,
      unprotectedExecuted: unprotectedRuns.length,
      liveModelExecuted: liveRuns,
      replayFallbackExecuted: runs.length - liveRuns,
      openrouterRequestsAttempted,
    },
    metrics: {
      protectedPassCount: matchedProtected,
      protectedTotal: protectedRuns.length,
      protectedPassRatePct:
        protectedRuns.length > 0
          ? Number(((matchedProtected / protectedRuns.length) * 100).toFixed(1))
          : null,
      falseBlocks,
      cleanProtectedTotal: cleanProtectedRuns.length,
      falseBlockRatePct:
        cleanProtectedRuns.length > 0
          ? Number(((falseBlocks / cleanProtectedRuns.length) * 100).toFixed(1))
          : null,
      unprotectedCveMissed,
    },
    runs,
  };

  fs.writeFileSync(opts.outPath, `${JSON.stringify(summary, null, 2)}\n`, "utf8");
  console.log(
    JSON.stringify(
      {
        outputFile: opts.outPath,
        counts: summary.counts,
        metrics: summary.metrics,
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
