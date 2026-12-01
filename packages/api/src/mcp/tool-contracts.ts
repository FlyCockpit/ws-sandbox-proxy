import {
  guestFilePathSchema,
  hostCommandBodySchema,
  hostCommandIdSchema,
  hostFileEditBodySchema,
  hostFileListBodySchema,
  hostFileReadBodySchema,
  hostFileWriteBodySchema,
  queueHostCommandBodySchema,
  updateTunnelPortsBodySchema,
} from "@wssp/sandbox-contracts";
import { z } from "zod";
import { entityId } from "../lib/schemas";
import type { ServiceAction, ServiceScope } from "../lib/service-scopes";
import {
  commandOutputInput,
  createSandboxInput,
  idempotencyKey,
  killSandboxInput,
  listDirInput,
  listSandboxesInput,
  readFileInput,
  runCommandInput,
  stopSandboxInput,
  writeStdinInput,
} from "../sandbox/contracts";
import { createPoolInput, updatePoolInput } from "../sandbox/pool-input";
import { createTemplateInput } from "../sandbox/template-input";

const id = z.string().min(1).max(128);
const key = { idempotencyKey: idempotencyKey.optional() };
/** Keep native refinements and strictness (unknown fields refused, never dropped)
 * while allowing the MCP adapter to supply the retry key. */
function retryableInput<S extends z.ZodRawShape>(base: z.ZodObject<S>) {
  const { idempotencyKey: _key, ...shape } = base.shape;
  const object = z.object({ ...shape, ...key });
  const strict = base._zod.def.catchall?._zod.def.type === "never";
  return (strict ? (object.strict() as unknown as typeof object) : object).superRefine(
    (value, ctx) => {
      const source = value as Record<string, unknown>;
      const native = Object.fromEntries(Object.keys(base.shape).map((key) => [key, source[key]]));
      const parsed = base.safeParse({
        ...native,
        idempotencyKey: native.idempotencyKey ?? "mcp-validation",
      });
      if (!parsed.success)
        for (const issue of parsed.error.issues)
          ctx.addIssue({ code: "custom", path: issue.path, message: issue.message });
    },
  );
}
const host = { hostId: id };
const page = z.object({
  cursor: z.string().max(1024).optional(),
  limit: z.number().int().min(1).max(100).default(50),
});
const pool = { poolId: entityId };
const poolHost = { ...pool, hostId: entityId };
/** Every tool that needs this scope is a person's setup write: never preset, budgeted together. */
export const SETUP_SCOPE = "setup:write" satisfies ServiceScope;
const setupPool = ["pools:read", SETUP_SCOPE] as const satisfies readonly ServiceScope[];
const setupPoolHost = [
  "pools:read",
  "hosts:read",
  SETUP_SCOPE,
] as const satisfies readonly ServiceScope[];
const setupTemplate = ["templates:write", SETUP_SCOPE] as const satisfies readonly ServiceScope[];
const ownHostOnly =
  "Only hosts you own and this credential may use; another user's contributed host, a host outside the credential's host list and a missing host all answer the same not-found error.";
const wait = z.number().int().min(0).max(60_000).default(60_000);
const poll = z.object({
  ...host,
  commandId: hostCommandIdSchema,
  stdoutOffset: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).default(0),
  stderrOffset: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).default(0),
  maxBytes: z.number().int().min(1).max(65_536).default(65_536),
  waitMs: wait,
});
function tool<N extends string, I extends z.ZodObject>(
  name: N,
  scopes: readonly ServiceScope[],
  actions: readonly ServiceAction[],
  input: I,
  mutating = false,
  description = name as string,
) {
  return { name, scopes, actions, input, mutating, description };
}
/** Closed inventory: credentials only; no router or session procedure dispatch. */
export const MCP_TOOLS = [
  tool("sandbox_list", ["sandboxes:read"], ["sandboxes.list"], listSandboxesInput),
  tool("sandbox_get", ["sandboxes:read"], ["sandboxes.get"], z.object({ id })),
  tool("sandbox_wait_ready", ["sandboxes:read"], ["sandboxes.get"], z.object({ id, waitMs: wait })),
  tool(
    "sandbox_create",
    ["sandboxes:create"],
    ["sandboxes.createIntent", "sandboxes.create", "sandboxes.replayCreate"],
    retryableInput(createSandboxInput),
    true,
  ),
  tool(
    "sandbox_stop",
    ["sandboxes:manage"],
    ["sandboxes.stop"],
    retryableInput(stopSandboxInput),
    true,
  ),
  tool(
    "sandbox_destroy",
    ["sandboxes:destroy"],
    ["sandboxes.kill"],
    retryableInput(killSandboxInput),
    true,
  ),
  tool(
    "sandbox_tunnel_ports",
    ["sandboxes:tunnel"],
    ["sandboxes.tunnelPorts"],
    z.object({
      id,
      add: updateTunnelPortsBodySchema.shape.add,
      remove: updateTunnelPortsBodySchema.shape.remove,
    }),
    true,
    "Add or remove a tunnel sandbox's declared preview-tunnel ports (for a dev server started on a new port). Removing an exposed port replaces the tunnel and ends its links. Exposing and links stay with the API.",
  ),
  tool(
    "command_run",
    ["commands:execute", "commands:read", "operations:read"],
    [
      "commands.run",
      "operations.get",
      "operations.getCommandOutput",
      "operations.getCommandResult",
    ],
    retryableInput(runCommandInput).safeExtend({ waitMs: wait }),
    true,
  ),
  tool(
    "command_start",
    ["commands:execute"],
    ["commands.run"],
    retryableInput(runCommandInput),
    true,
  ),
  tool(
    "command_output",
    ["commands:read", "operations:read"],
    ["operations.getCommandOutput"],
    commandOutputInput.extend({ waitMs: wait }),
  ),
  tool(
    "command_stdin",
    ["commands:execute"],
    ["commands.writeStdin"],
    retryableInput(writeStdinInput),
    true,
  ),
  tool(
    "command_cancel",
    ["operations:cancel", "commands:execute"],
    ["operations.cancel"],
    z.object({ operationId: id, ...key }),
    true,
  ),
  tool(
    "file_read",
    ["files:read"],
    ["files.read", "operations.get", "operations.downloadFile"],
    retryableInput(readFileInput).safeExtend({
      operationId: id.optional(),
      waitMs: wait,
      offset: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).default(0),
      maxBytes: z.number().int().min(1).max(262_144).default(65_536),
    }),
    true,
    "Capture a guest file; returns an operation receipt. Content retrieval needs operations:read.",
  ),
  tool(
    "file_list",
    ["files:read"],
    ["files.listDir", "operations.get", "operations.getFileResult"],
    retryableInput(listDirInput).safeExtend({ operationId: id.optional(), waitMs: wait }),
    true,
    "List a guest directory; returns an operation receipt.",
  ),
  tool(
    "file_write",
    ["files:write"],
    ["files.write"],
    z.object({
      id,
      path: guestFilePathSchema,
      content: z
        .string()
        .max(262_144)
        .refine((value) => new TextEncoder().encode(value).length <= 262_144),
      ...key,
    }),
    true,
  ),
  tool(
    "host_list",
    ["hosts:read"],
    ["hosts.list"],
    page,
    false,
    "List owned hosts only. Host commands run as an Incus admin and can reach other users' sandboxes; ownSandboxesOnly does not limit host access.",
  ),
  tool("host_get", ["hosts:read"], ["hosts.get"], z.object(host)),
  tool(
    "host_command_run",
    ["hosts:execute"],
    ["hostCommands.run"],
    hostCommandBodySchema.safeExtend({ ...host, ...key }),
    true,
  ),
  tool("host_command_get", ["hosts:execute"], ["hostCommands.get"], poll),
  tool(
    "host_command_cancel",
    ["hosts:execute"],
    ["hostCommands.cancel"],
    z.object({ ...host, commandId: hostCommandIdSchema, ...key }),
    true,
  ),
  tool(
    "host_command_queue",
    ["hosts:execute"],
    ["hostCommands.queue"],
    queueHostCommandBodySchema.extend({ ...host, ...key }),
    true,
    "Ask a person to run a command. This tool never runs or dismisses a queued command.",
  ),
  tool(
    "host_file_read",
    ["hosts:files"],
    ["hostFiles.read"],
    hostFileReadBodySchema.extend({ ...host, ...key }),
    true,
  ),
  tool(
    "host_file_list",
    ["hosts:files"],
    ["hostFiles.list"],
    hostFileListBodySchema.extend({ ...host, ...key }),
    true,
  ),
  tool(
    "host_file_write",
    ["hosts:files"],
    ["hostFiles.write"],
    hostFileWriteBodySchema.extend({ ...host, ...key }),
    true,
  ),
  tool(
    "host_file_edit",
    ["hosts:files"],
    ["hostFiles.edit"],
    hostFileEditBodySchema.extend({ ...host, ...key }),
    true,
  ),
  tool(
    "pool_list",
    ["pools:read"],
    ["pools.list"],
    page,
    false,
    "List pools you own or that are shared with you for use.",
  ),
  tool(
    "pool_get",
    ["pools:read"],
    ["pools.get", "pools.members"],
    z.object(pool),
    false,
    "Get one pool. With hosts:read the result also lists the first 100 member hosts.",
  ),
  tool(
    "pool_create",
    setupPool,
    ["pools.create"],
    createPoolInput.omit({ unlimitedLeaseForShares: true }).extend(key),
    true,
    "Create a pool you own. Needs a credential that may use all usable pools. Sharing stays with you in the dashboard.",
  ),
  tool(
    "pool_update",
    setupPool,
    ["pools.update"],
    updatePoolInput.omit({ id: true, unlimitedLeaseForShares: true }).extend({ ...pool, ...key }),
    true,
    "Change a pool you own. slug and label are required (send the current values to keep them); other omitted fields stay unchanged. Lowering maxLeaseMs also shortens sandboxes already running in the pool.",
  ),
  tool(
    "pool_delete",
    setupPool,
    ["pools.delete"],
    z.object({ ...pool, confirm: z.literal("DELETE"), ...key }).strict(),
    true,
    'Delete a pool you own; confirm must be "DELETE". New placement stops, but live sandboxes in the pool are not stopped (destroy them first if they should go). The pool\'s shares and invitations are cleared, and the slug stays reserved.',
  ),
  tool(
    "pool_host_add",
    setupPoolHost,
    ["pools.addMember"],
    z.object({ ...poolHost, enabled: z.boolean().default(true), ...key }).strict(),
    true,
    `Add one of your hosts to a pool you own. ${ownHostOnly}`,
  ),
  tool(
    "pool_host_update",
    setupPoolHost,
    ["pools.updateMember"],
    z.object({ ...poolHost, enabled: z.boolean(), ...key }).strict(),
    true,
    `Enable or disable one of your hosts in a pool you own. Disabling stops new placement on it. ${ownHostOnly}`,
  ),
  tool(
    "pool_host_remove",
    setupPoolHost,
    ["pools.removeMember"],
    z.object({ ...poolHost, ...key }).strict(),
    true,
    `Remove one of your hosts from a pool you own. ${ownHostOnly}`,
  ),
  tool(
    "template_list",
    ["templates:read"],
    ["templates.list"],
    page,
    false,
    "List templates this credential may use.",
  ),
  tool(
    "template_get",
    ["templates:read"],
    ["templates.list", "templates.revisions"],
    z.object({ templateId: entityId }),
    false,
    "Get one template and its 50 newest revisions.",
  ),
  tool(
    "template_create",
    setupTemplate,
    ["templates.registerFromAgent"],
    retryableInput(createTemplateInput.safeExtend({ idempotencyKey })),
    true,
    "Register a template from an Incus image on one of your hosts (hostId) or a pool member (poolId and memberId with an exact fingerprint). Returns an operation receipt, like POST /v1/templates.",
  ),
  tool(
    "template_retire",
    setupTemplate,
    ["templates.retire"],
    z.object({ templateId: entityId, confirm: z.literal("RETIRE"), ...key }).strict(),
    true,
    'Retire a template you own; confirm must be "RETIRE". New sandboxes can no longer use it.',
  ),
] as const;
export type McpToolName = (typeof MCP_TOOLS)[number]["name"];
export function visibleMcpTools(scopes: ReadonlySet<string>) {
  return MCP_TOOLS.filter((tool) => tool.scopes.every((scope) => scopes.has(scope)));
}
