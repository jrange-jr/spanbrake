import * as Sentry from "@sentry/nextjs";
import { spanBrake, spanBrakeDataCollection } from "./src/lib/spanbrake";

Sentry.init({
  dsn: process.env.SENTRY_DSN,
  tracesSampleRate: 1.0,
  dataCollection: spanBrakeDataCollection(false),
  integrations: [spanBrake()],
  _experiments: {
    agentSetupComplete: true,
  },
});
