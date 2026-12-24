import { NextResponse } from "next/server";
import * as Sentry from "@sentry/nextjs";
import { runDoctor } from "@/lib/agent";
import { withSentryFlush } from "@/lib/spanbrake";
import { checkRateLimit, extractClientIp } from "@/lib/rate-limit";

export const maxDuration = 60;
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const ip = extractClientIp(request.headers);
  const rl = checkRateLimit(`health:${ip}`, { limit: 60, windowMs: 60_000 });
  if (!rl.allowed) {
    return NextResponse.json(
      { ok: false, error: "Rate limit exceeded. Retry shortly." },
      {
        status: 429,
        headers: { "Retry-After": String(rl.retryAfterSeconds) },
      },
    );
  }

  return withSentryFlush(
    Sentry,
    async () => {
      const doctor = runDoctor(process.env);
      return NextResponse.json(
        {
          ok: true,
          ...doctor,
        },
        {
          status: 200,
          headers: {
            "Cache-Control": "no-store",
          },
        },
      );
    },
    2000,
  );
}
