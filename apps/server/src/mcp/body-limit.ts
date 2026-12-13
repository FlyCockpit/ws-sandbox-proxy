import type { MiddlewareHandler } from "hono";
import { createBoundedJsonBodyReader } from "../bounded-json-body.js";
import { resolveClientIp } from "../client-ip.js";

export type McpBodyEnv = { Variables: { mcpBody: Uint8Array<ArrayBuffer> } };

/** Bound actual bytes, time and concurrent buffering, independently of Content-Length. */
export function mcpJsonBodyLimit({
  maxBytes = 1_048_576,
  deadlineMs = 60_000,
  maxReaders = 64,
  maxIpReaders = 8,
} = {}): MiddlewareHandler<McpBodyEnv> {
  const read = createBoundedJsonBodyReader({
    deadlineMs,
    globalReaders: maxReaders,
    subjectReaders: maxIpReaders,
  });
  return async (c, next) => {
    const length = c.req.header("content-length");
    if (length && (!/^\d+$/.test(length) || !Number.isSafeInteger(Number(length))))
      return c.newResponse(null, 400);
    if (length && Number(length) > maxBytes) return c.newResponse(null, 413);
    const encoding = c.req.header("content-encoding");
    if (encoding && encoding.toLowerCase() !== "identity") return c.newResponse(null, 415);
    const result = await read(c.req.raw, maxBytes, resolveClientIp(c));
    if ("status" in result)
      return new Response(null, {
        status: result.status,
        ...(result.status === 429 ? { headers: { "Retry-After": "1" } } : {}),
      });
    if (length && Number(length) !== result.bytes.byteLength) return c.newResponse(null, 400);
    c.set("mcpBody", result.bytes);
    await next();
  };
}
