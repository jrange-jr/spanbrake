import crypto from "node:crypto";
import * as Sentry from "@sentry/node";
import { GoogleGenAI } from "@google/genai";
import OpenAI from "openai";

for (const key of ["SENTRY_DSN", "GEMINI_API_KEY", "OPENROUTER_API_KEY"]) {
  if (!process.env[key]) throw new Error(`Missing required env var: ${key}`);
}

Sentry.init({
  dsn: process.env.SENTRY_DSN,
  tracesSampleRate: 1.0,
  // v11 replaced sendDefaultPii/enableLogs with dataCollection and built-in logs
  dataCollection: { genAI: { inputs: true, outputs: true } },
  integrations: [
    Sentry.googleGenAIIntegration({ recordInputs: true, recordOutputs: true }),
    Sentry.openAIIntegration({ recordInputs: true, recordOutputs: true }),
  ],
});

const conversationId = `conv_${crypto.randomUUID()}`;
Sentry.setConversationId(conversationId);

// Client proxies ensure gen_ai spans emit even when run without --import @sentry/node/import
const gemini = Sentry.instrumentGoogleGenAIClient(
  new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY }),
  { recordInputs: true, recordOutputs: true },
);
const openrouter = Sentry.instrumentOpenAiClient(
  new OpenAI({ apiKey: process.env.OPENROUTER_API_KEY, baseURL: "https://openrouter.ai/api/v1" }),
  { recordInputs: true, recordOutputs: true },
);

const runGemini = (model) =>
  gemini.models.generateContent({ model, contents: "Reply with OK only." });

try {
  let geminiTraceId, openrouterTraceId, geminiModel = "gemini-3.5-flash-lite";
  await Sentry.startNewTrace(() =>
    Sentry.startSpan(
      { name: "smoke.gemini", op: "gen_ai.invoke_agent", attributes: { "gen_ai.conversation.id": conversationId } },
      async (span) => {
        try {
          await runGemini(geminiModel);
        } catch {
          geminiModel = "gemini-3.8-flash";
          await runGemini(geminiModel);
        }
        geminiTraceId = Sentry.spanToJSON(span).trace_id;
      },
    ),
  );
  await Sentry.startNewTrace(() =>
    Sentry.startSpan(
      { name: "smoke.openrouter", op: "gen_ai.invoke_agent", attributes: { "gen_ai.conversation.id": conversationId } },
      async (span) => {
        await openrouter.chat.completions.create({
          model: "openrouter/free",
          messages: [{ role: "user", content: "Reply with OK only." }],
          max_tokens: 16,
        });
        await Sentry.startSpan(
          {
            name: "execute_tool read_readme_fixture",
            op: "gen_ai.execute_tool",
            attributes: {
              "gen_ai.conversation.id": conversationId,
              "gen_ai.tool.name": "read_readme_fixture",
              "gen_ai.content.trust": "untrusted_readme",
            },
          },
          async () => ({ bytes: 42, source: "fixture" }),
        );
        openrouterTraceId = Sentry.spanToJSON(span).trace_id;
      },
    ),
  );
  console.log({ conversationId, geminiModel, geminiTraceId, openrouterTraceId });
} finally {
  await Sentry.flush(2000);
}
