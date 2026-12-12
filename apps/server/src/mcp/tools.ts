import { randomUUID } from "node:crypto";
import type { McpServer, StandardSchemaWithJSON } from "@modelcontextprotocol/server";
import { RequestInputError, requestIssues } from "@wssp/api/lib/request-input";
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
import {
  normalizePortableInput,
  type PortableMcpSchema,
  portableMcpSchema,
} from "./portable-schema.js";
import { isSetupReplayTool, type SetupReplayDeps, withSetupReplay } from "./setup-replay.js";
import { dispatchMcpTool } from "./tool-dispatch.js";

export async function callMcpTool(
  principal: ServicePrincipal,
  name: string,
  raw: unknown,
  options: {
    signal?: AbortSignal;
    dispatch?: typeof dispatchMcpTool;
    onCommittedPoolDelete?: (poolId: string) => void;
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
    // The only validation of a call: the SDK's registered validator passes input through.
    const normalized = normalizePortableInput(raw, portableInput(tool));
    if (normalized.issues.length)
      throw new RequestInputError(normalized.issues, { message: "Bad Request" });
    let input = normalized.input;
    // Unkeyed mutations (preview tunnels) take no key: none is invented or echoed.
    const history =
      name === "process_list" &&
      typeof input === "object" &&
      input !== null &&
      "all" in input &&
      input.all === true;
    if (tool.keyed && !history) {
      const body =
        typeof input === "object" && input !== null && !Array.isArray(input)
          ? (input as Record<string, unknown>)
          : {};
      const checkedKey = keySchema.safeParse(body.idempotencyKey ?? randomUUID());
      if (!checkedKey.success)
        throw new RequestInputError(
          requestIssues(keySchema, checkedKey.error.issues).map((issue) => ({
            ...issue,
            path: ["idempotencyKey", ...issue.path],
          })),
          { message: "Bad Request" },
        );
      idempotencyKey = checkedKey.data;
      input = { ...body, idempotencyKey };
    }
    const parsed = tool.input.safeParse(input);
    if (!parsed.success)
      throw new RequestInputError(
        requestIssues(
          tool.input,
          parsed.error.issues.map((issue) => ({
            ...issue,
            path: normalized.listPath(issue.path.map(pathSegment)),
          })),
        ),
        { message: "Bad Request" },
      );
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
        ...(tool.name === "pool_delete" && options.onCommittedPoolDelete
          ? ([options.onCommittedPoolDelete] as const)
          : []),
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

const pathSegment = (segment: PropertyKey): string | number =>
  typeof segment === "number" ? segment : String(segment);
type McpTool = (typeof MCP_TOOLS)[number];
const portable = new Map<string, PortableMcpSchema>();
/** The tool's advertised input schema, lowered once to the portable subset
 * (portable-schema.ts) with every property described; MCP clients show only
 * the schema. */
export function portableInput(tool: McpTool): PortableMcpSchema {
  const cached = portable.get(tool.name);
  if (cached) return cached;
  const generated = tool.input["~standard"].jsonSchema.input({
    target: "draft-2020-12",
  }) as Record<string, unknown>;
  const properties = (generated.properties ?? {}) as Record<string, Record<string, unknown>>;
  const described = Object.fromEntries(
    Object.entries(properties).map(([property, value]) => {
      const description = value.description ?? mcpParamDescription(tool, property);
      return [property, description === undefined ? value : { ...value, description }];
    }),
  );
  const lowered = portableMcpSchema({ ...generated, properties: described });
  portable.set(tool.name, lowered);
  return lowered;
}
/**
 * What the SDK registers: the portable JSON schema, and a validator that passes
 * input through, because `callMcpTool` validates every call against the zod
 * schema itself (after turning advertised `[{name, value}]` lists back into
 * maps) and answers a refusal as a structured BAD_REQUEST with issue paths.
 */
export function describedInput(tool: McpTool): StandardSchemaWithJSON {
  const schema = portableInput(tool).schema;
  return {
    "~standard": {
      version: 1,
      vendor: "wssp",
      validate: (value: unknown) => ({ value }),
      jsonSchema: {
        input: () => schema,
        output: () => schema,
      },
    },
  } as StandardSchemaWithJSON;
}
export function registerMcpTools(
  server: McpServer,
  principal: ServicePrincipal,
  signal?: AbortSignal,
  onCommittedPoolDelete?: (poolId: string) => void,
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
      async (input) => callMcpTool(principal, tool.name, input, { signal, onCommittedPoolDelete }),
    );
  }
}
