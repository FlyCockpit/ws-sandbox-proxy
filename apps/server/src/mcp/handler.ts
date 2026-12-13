import {
  createMcpHandler,
  type McpHandlerRequestOptions,
  type McpHttpHandler,
  McpServer,
} from "@modelcontextprotocol/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { createBoundedJsonBodyReader } from "../bounded-json-body.js";
import { SERVER_VERSION } from "../version.js";
import { registerMcpTools } from "./tools.js";

export const MCP_TRANSPORT_OPTIONS = {
  legacy: "stateless",
  responseMode: "json",
  maxSubscriptions: 0,
  maxRequestBodySize: 1_048_576,
  keepAliveMs: 15_000,
} as const;

const JSON_BATCH_ERROR = {
  jsonrpc: "2.0",
  id: null,
  error: { code: -32600, message: "Invalid Request: JSON-RPC batching is not supported" },
} as const;

function isJsonContentType(value: string | null): boolean {
  return (value ?? "").toLowerCase().split(";")[0]?.trim() === "application/json";
}

// Standalone transport calls still use the same read limits as the endpoint.
const readBody = createBoundedJsonBodyReader({
  deadlineMs: 60_000,
  globalReaders: 64,
  subjectReaders: 64,
});

export type McpTransport = Omit<McpHttpHandler, "fetch"> & {
  fetch(
    request: Request,
    requestOptions?: McpHandlerRequestOptions,
    bufferedBody?: Uint8Array<ArrayBuffer>,
  ): Promise<Response>;
};

export function createMcpTransport(options?: { keepAliveMs?: number }): McpTransport {
  const handler = createMcpHandler(
    (ctx) => {
      const principal = ctx.authInfo?.extra?.principal as ServicePrincipal | undefined;
      if (!principal || principal.credentialKind === "API" || ctx.requestInfo?.signal?.aborted)
        throw new Error("MCP principal unavailable");
      const server = new McpServer(
        { name: "wssp", version: SERVER_VERSION },
        { capabilities: { tools: { listChanged: false } } },
      );
      const onCommittedPoolDelete = ctx.authInfo?.extra?.onCommittedPoolDelete as
        | ((poolId: string) => void)
        | undefined;
      registerMcpTools(server, principal, ctx.requestInfo?.signal, onCommittedPoolDelete);
      return server;
    },
    {
      ...MCP_TRANSPORT_OPTIONS,
      ...(options?.keepAliveMs !== undefined ? { keepAliveMs: options.keepAliveMs } : {}),
      onerror: () => console.error("[mcp] transport failed"),
    },
  );

  const fetch: McpTransport["fetch"] = async (request, requestOptions, bufferedBody) => {
    if (request.method.toUpperCase() !== "POST") return handler.fetch(request, requestOptions);
    if (requestOptions?.parsedBody !== undefined) {
      if (Array.isArray(requestOptions.parsedBody))
        return Response.json(JSON_BATCH_ERROR, { status: 400 });
      return handler.fetch(request, requestOptions);
    }
    if (!isJsonContentType(request.headers.get("content-type")))
      return handler.fetch(request, requestOptions);
    const bodyRead = bufferedBody
      ? { bytes: bufferedBody }
      : await readBody(request, MCP_TRANSPORT_OPTIONS.maxRequestBodySize, "transport");
    if (request.signal.aborted) return new Response(null, { status: 499 });
    if ("status" in bodyRead) {
      if (bodyRead.status === 413)
        return Response.json(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32000, message: "Request body too large" },
          },
          { status: 413 },
        );
      if (bodyRead.status === 400)
        return Response.json(
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
          { status: 400 },
        );
      return new Response(null, {
        status: bodyRead.status,
        ...(bodyRead.status === 429 ? { headers: { "Retry-After": "1" } } : {}),
      });
    }
    if (bodyRead.bytes.byteLength > 0) {
      let text: string;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(bodyRead.bytes);
      } catch {
        return Response.json(
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error: Invalid UTF-8" },
          },
          { status: 400 },
        );
      }
      try {
        const parsed: unknown = JSON.parse(text);
        if (Array.isArray(parsed)) return Response.json(JSON_BATCH_ERROR, { status: 400 });
        return handler.fetch(request, { ...requestOptions, parsedBody: parsed });
      } catch {
        // Fall through with valid UTF-8 so the SDK answers invalid JSON consistently.
      }
    }
    const rebuilt = new Request(request.url, {
      method: request.method,
      headers: request.headers,
      signal: request.signal,
      body: bodyRead.bytes,
    });
    return handler.fetch(rebuilt, requestOptions);
  };

  return { ...handler, fetch };
}
