import { withSentryConfig } from "@sentry/nextjs/config";

/** @type {import("next").NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  serverExternalPackages: ["@google/genai", "openai"],
};

export default withSentryConfig(nextConfig, {
  silent: true,
  telemetry: false,
});
