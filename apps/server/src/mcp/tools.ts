import { randomUUID } from "node:crypto";
import type { McpServer, StandardSchemaWithJSON } from "@modelcontextprotocol/server";
import { ORPCError } from "@orpc/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import {
  MCP_TOOLS,
  type McpToolName,
  mcpParamDescription,
  SETUP_SCOPE,
  visibleMcpTools,
} from "@wssp/api/mcp/tool-contracts";
import { idempotencyKey as keySchema } from "@wssp/api/sandbox/contracts";
import type { receiptFailure } from "@wssp/api/sandbox/receipt-failure";
import type { SetupOutcome, SetupReceiptRequest } from "@wssp/api/sandbox/setup-receipts";
import { isSdkErrorCode, SDK_ERRORS } from "@wssp/sandbox-contracts";
import {
  consumeMcpCreateQuota,
  consumeMcpHostCommandQuota,
  consumeMcpSetupQuota,
} from "../mcp-rate-limit.js";
import { mcpError } from "./errors.js";
import { isSetupReplayTool, type SetupReplayDeps, withSetupReplay } from "./setup-replay.js";
import { dispatchMcpTool } from "./tool-dispatch.js";

export async function callMcpTool(
  principal: ServicePrincipal,
  name: string,
  raw: unknown,
  options: {
    signal?: AbortSignal;
    dispatch?: typeof dispatchMcpTool;
    createQuota?: (key: string) => Promise<void>;
    hostCommandQuota?: (key: string) => Promise<void>;
    setupQuota?: (key: string) => Promise<void>;
    replay?: SetupReplayDeps;
    failure?: typeof receiptFailure;
  } = {},
) {
  const tool = visibleMcpTools(principal.scopes).find((tool) => tool.name === name);
  // Hidden and nonexistent tools deliberately share exactly the same result.
  if (!tool)
    return { content: [{ type: "text" as const, text: `Tool ${name} not found` }], isError: true };
  let idempotencyKey: string | undefined;
  try {
    let input = raw;
    // Unkeyed mutations (preview tunnels) take no key: none is invented or echoed.
    if (tool.keyed) {
      const body =
        typeof raw === "object" && raw !== null && !Array.isArray(raw)
          ? (raw as Record<string, unknown>)
          : {};
      const checkedKey = keySchema.safeParse(body.idempotencyKey ?? randomUUID());
      if (!checkedKey.success) throw new ORPCError("BAD_REQUEST");
      idempotencyKey = checkedKey.data;
      input = { ...body, idempotencyKey };
    }
    const parsed = tool.input.safeParse(input);
    if (!parsed.success) throw new ORPCError("BAD_REQUEST");
    // Both boot a VM: one per-credential budget, like the service's create/connect budget.
    if (name === "sandbox_create" || name === "sandbox_start")
      await (options.createQuota ?? consumeMcpCreateQuota)(principal.keyId);
    if (name === "host_command_run")
      await (options.hostCommandQuota ?? consumeMcpHostCommandQuota)(principal.keyId);
    if (tool.scopes.some((scope) => scope === SETUP_SCOPE))
      await (options.setupQuota ?? consumeMcpSetupQuota)(principal.keyId);
    const dispatch = (receipt?: SetupReceiptRequest) =>
      (options.dispatch ?? dispatchMcpTool)(
        principal,
        tool.name as McpToolName,
        parsed.data,
        options.signal,
        receipt,
      );
    const dispatched = isSetupReplayTool(tool.name)
      ? await withSetupReplay(
          principal,
          tool.name,
          parsed.data as Record<string, unknown>,
          async (receipt) => (await dispatch(receipt)) as SetupOutcome,
          options.replay,
        )
      : await dispatch();
    const result = await withFailureDetail(principal, dispatched, options.failure);
    const structuredContent = { result, ...(idempotencyKey ? { idempotencyKey } : {}) };
    return {
      content: [{ type: "text" as const, text: JSON.stringify(structuredContent) }],
      structuredContent,
    };
  } catch (error) {
    return mcpError(error, idempotencyKey);
  }
}
/**
 * A FAILED receipt says why, like GET /v1/operations/{id} (F5): its public
 * `errorCode` plus the catalog `errorMessage`. Only the receipt this call's own
 * mutation returned is looked up; a failed lookup leaves the receipt as it is
 * (the change already happened and the idempotency key replays it).
 */
async function withFailureDetail(
  principal: ServicePrincipal,
  result: unknown,
  failure?: typeof receiptFailure,
): Promise<unknown> {
  if (typeof result !== "object" || result === null || Array.isArray(result)) return result;
  const record = result as Record<string, unknown>;
  if (typeof record.errorCode === "string" && record.errorMessage === undefined) {
    return isSdkErrorCode(record.errorCode)
      ? { ...record, errorMessage: SDK_ERRORS[record.errorCode][1] }
      : record;
  }
  if (record.state !== "FAILED" || typeof record.operationId !== "string" || "errorCode" in record)
    return record;
  // Loaded on this path only (no database import when the module loads); a
  // failed load or lookup keeps the receipt as it is.
  const operationId = record.operationId;
  const detail = await (async () => {
    const lookup = failure ?? (await import("@wssp/api/sandbox/receipt-failure")).receiptFailure;
    return lookup(principal, operationId);
  })().catch(() => null);
  return detail ? { ...record, ...detail } : record;
}

type McpTool = (typeof MCP_TOOLS)[number];
/** The tool's zod input with every property described in its JSON schema
 * (MCP clients show only the schema); validation stays the zod schema's. */
export function describedInput(tool: McpTool): StandardSchemaWithJSON {
  const standard = tool.input["~standard"];
  const describe = (schema: Record<string, unknown>) => {
    const properties = schema.properties as Record<string, Record<string, unknown>> | undefined;
    if (!properties) return schema;
    const described = Object.fromEntries(
      Object.entries(properties).map(([property, value]) => {
        const description = value.description ?? mcpParamDescription(tool, property);
        return [property, description === undefined ? value : { ...value, description }];
      }),
    );
    return { ...schema, properties: described };
  };
  return {
    "~standard": {
      ...standard,
      jsonSchema: {
        input: (options) => describe(standard.jsonSchema.input(options)),
        output: (options) => standard.jsonSchema.output(options),
      },
    },
  } as StandardSchemaWithJSON;
}
export function registerMcpTools(
  server: McpServer,
  principal: ServicePrincipal,
  signal?: AbortSignal,
) {
  for (const tool of visibleMcpTools(principal.scopes)) {
    server.registerTool<StandardSchemaWithJSON, StandardSchemaWithJSON>(
      tool.name,
      {
        description: tool.description,
        inputSchema: describedInput(tool),
        annotations: {
          readOnlyHint: !tool.mutating,
          destructiveHint:
            tool.mutating &&
            ![
              "sandbox_create",
              "pool_create",
              "pool_host_add",
              "template_create",
              "file_read",
              "file_list",
              "file_stat",
              "file_mkdir",
              "process_list",
              "sandbox_start",
              "sandbox_tunnel_expose",
              "host_command_queue",
              "host_file_read",
              "host_file_list",
            ].includes(tool.name),
          // With no caller-supplied key, repeating identical arguments creates a new key.
          idempotentHint: !tool.mutating,
        },
      },
      async (input) => callMcpTool(principal, tool.name, input, { signal }),
    );
  }
}
