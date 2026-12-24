"use client";

import * as Sentry from "@sentry/nextjs";
import { useEffect } from "react";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    Sentry.captureException(error);
  }, [error]);

  return (
    <html lang="en" className="dark">
      <body className="flex min-h-screen items-center justify-center bg-[#09090B] p-6 text-[#FAFAFA]">
        <div className="max-w-md rounded-lg border border-[#222228] bg-[#111114] p-6">
          <p className="font-mono text-xs uppercase tracking-wider text-[#FB7185]">
            Runtime Error Captured
          </p>
          <h1 className="mt-2 text-lg font-semibold text-[#FAFAFA]">
            SpanBrake encountered an unexpected error
          </h1>
          <p className="mt-2 text-sm text-[#A1A1AA]">
            The exception has been recorded for inspection. Reset the console to continue.
          </p>
          <button
            type="button"
            onClick={() => reset()}
            className="mt-4 inline-flex min-h-[36px] items-center rounded-md bg-[#E5C158] px-4 text-sm font-medium text-[#09090B] hover:opacity-90"
          >
            Reload Console
          </button>
        </div>
      </body>
    </html>
  );
}
