import manifestData from "@/data/corpus-manifest.json";
import { buildBootBundles } from "@/lib/boot-fixtures";
import { SpanBrakeConsole } from "@/components/SpanBrakeConsole";

export default async function HomePage() {
  const initialBundles = await buildBootBundles();

  const manifest = {
    total: manifestData.counts.total,
    tuning: manifestData.counts.tuning,
    blind: manifestData.counts.blind,
    tracesExecuted: manifestData.counts.tracesExecuted,
    liveTraces: manifestData.counts.liveTraces,
    replayTraces: manifestData.counts.replayTraces,
    liveModelsExecuted: manifestData.counts.liveModelsExecuted,
    tuningPassRate: manifestData.metrics.tuningPassRate,
    blindHoldOutPassRate: manifestData.metrics.blindHoldOutPassRate,
    blindPreLabelPassRate: manifestData.metrics.blindPreLabelPassRate,
    falseBlockRate: manifestData.metrics.falseBlockRate,
    protectedOracleTruth: manifestData.metrics.protectedOracleTruth,
    trueCleanFalseBlocks: manifestData.metrics.trueCleanFalseBlocks,
    unprotectedMisses: manifestData.metrics.unprotectedMisses,
    liveModels: manifestData.metrics.liveModels,
    staleLabelDiscovery: manifestData.metrics.staleLabelDiscovery,
    honestBoundaryNotes: manifestData.honestBoundaryNotes,
  };

  return <SpanBrakeConsole initialBundles={initialBundles} manifest={manifest} />;
}
