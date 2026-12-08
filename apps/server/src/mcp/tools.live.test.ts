/**
 * Opt-in live check: one real model turn per provider family with the FULL
 * advertised MCP tool list attached (the tools are not meant to be called).
 * One non-portable schema makes a provider refuse every request that carries
 * the list, even when no tool is called, so the assertion is simply "no 4xx".
 *
 * Skipped unless WSSP_MCP_LIVE=1 and MODEL_API_KEY are set; never runs in CI.
 * MODEL_BASE_URL (default OpenRouter) must speak the OpenAI chat-completions
 * API; WSSP_MCP_LIVE_MODELS overrides the model list (comma-separated,
 * `strict:` prefix for an OpenAI strict-mode turn); the turns stop once the
 * reported spend reaches MODEL_MAX_USD (default 1).
 *
 * Excluded from the hermetic suites (vitest.config.ts); run it from apps/server:
 *   WSSP_MCP_LIVE=1 MODEL_API_KEY=... pnpm exec vitest run --config ../../vitest.live.config.ts src/mcp/tools.live.test.ts
 */
import { MCP_TOOLS } from "@wssp/api/mcp/tool-contracts";
import { describe, expect, it, vi } from "vitest";

vi.mock("./tool-dispatch.js", () => ({ dispatchMcpTool: vi.fn() }));
vi.mock("../mcp-rate-limit.js", () => ({}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));
vi.mock("@wssp/db", () => ({ default: {} }));

import { portableInput } from "./tools";

type Json = Record<string, unknown>;
const live = process.env.WSSP_MCP_LIVE === "1" && Boolean(process.env.MODEL_API_KEY);
/** One model per family; `strict:` sends every tool with OpenAI `strict: true`. */
const DEFAULT_MODELS = [
  "strict:openai/gpt-6.1-terra",
  "openai/gpt-6.1-terra",
  "anthropic/claude-haiku-5.5",
  "google/gemini-3.8-flash",
  "google/gemini-4-neon",
  "x-ai/grok-4.7",
  "deepseek/deepseek-v4.1-flash",
];

/**
 * What a strict-mode client sends (OpenAI structured outputs): every property
 * required, optional ones nullable. The advertised schema is already closed.
 */
function strictSchema(schema: Json): Json {
  if (Array.isArray(schema.anyOf))
    return { ...schema, anyOf: (schema.anyOf as Json[]).map(strictSchema) };
  const out: Json = { ...schema };
  if (schema.items && typeof schema.items === "object")
    out.items = strictSchema(schema.items as Json);
  if (schema.type === "object" && schema.properties && typeof schema.properties === "object") {
    const required = new Set((schema.required as string[] | undefined) ?? []);
    out.properties = Object.fromEntries(
      Object.entries(schema.properties as Record<string, Json>).map(([name, value]) => {
        const lowered = strictSchema(value);
        if (required.has(name)) return [name, lowered];
        const { description, ...rest } = lowered;
        const branches = Array.isArray(rest.anyOf) ? (rest.anyOf as Json[]) : [rest];
        return [
          name,
          {
            anyOf: [...branches, { type: "null" }],
            ...(description === undefined ? {} : { description }),
          },
        ];
      }),
    );
    out.required = Object.keys(schema.properties as Json);
  }
  return out;
}

function toolList(strict: boolean) {
  return MCP_TOOLS.map((tool) => {
    const parameters = portableInput(tool).schema;
    return {
      type: "function",
      function: {
        name: tool.name,
        description: tool.description,
        parameters: strict ? strictSchema(parameters) : parameters,
        ...(strict ? { strict: true } : {}),
      },
    };
  });
}

describe.skipIf(!live)("live: every provider family accepts the full MCP tool list", () => {
  const base = (process.env.MODEL_BASE_URL || "https://openrouter.ai/api/v1").replace(/\/+$/, "");
  const maxUsd = Number(process.env.MODEL_MAX_USD || "1");
  const models = (process.env.WSSP_MCP_LIVE_MODELS || DEFAULT_MODELS.join(","))
    .split(",")
    .map((model) => model.trim())
    .filter(Boolean);
  let spentUsd = 0;

  for (const entry of models)
    it(entry, { timeout: 120_000 }, async () => {
      if (spentUsd >= maxUsd) throw new Error(`spend cap ${maxUsd} USD reached before ${entry}`);
      const strict = entry.startsWith("strict:");
      const model = strict ? entry.slice("strict:".length) : entry;
      const response = await fetch(`${base}/chat/completions`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${process.env.MODEL_API_KEY}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          model,
          messages: [
            { role: "user", content: "Reply with the single word ok. Do not call any tool." },
          ],
          tools: toolList(strict),
          tool_choice: "auto",
          max_tokens: 64,
          usage: { include: true },
          ...(strict ? { provider: { require_parameters: true } } : {}),
        }),
      });
      const text = await response.text();
      let cost = 0;
      let failed = false;
      try {
        const body = JSON.parse(text) as { usage?: { cost?: number }; error?: unknown };
        cost = typeof body.usage?.cost === "number" ? body.usage.cost : 0;
        // A gateway may relay an upstream refusal inside a 200.
        failed = body.error !== undefined && body.error !== null;
      } catch {
        // Not JSON: the status assertion below reports it.
      }
      spentUsd += cost;
      console.log(`[mcp-live] ${entry}: HTTP ${response.status}, cost ${cost.toFixed(5)} USD`);
      // The body never echoes the key; keep the failure readable.
      expect(response.status, `${entry}: ${text.slice(0, 2000)}`).toBeLessThan(400);
      expect(failed, `${entry}: ${text.slice(0, 2000)}`).toBe(false);
    });
});
