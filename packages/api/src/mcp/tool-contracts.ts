import {
  captureBodySchema,
  commandTimeoutSchema,
  cursorSchema,
  exposeTunnelBodySchema,
  guestFilePathSchema,
  hostCommandBodySchema,
  hostCommandIdSchema,
  hostFileEditBodySchema,
  hostFileListBodySchema,
  hostFileReadBodySchema,
  hostFileWriteBodySchema,
  processRefSchema,
  processSignalSchema,
  queueHostCommandBodySchema,
  sandboxTimeoutSchema,
  updateTunnelPortsBodySchema,
} from "@wssp/sandbox-contracts";
import { z } from "zod";
import { cursorPageInput } from "../lib/pagination";
import { entityId } from "../lib/schemas";
import type { ServiceAction, ServiceScope } from "../lib/service-scopes";
import {
  commandOutputInput,
  createSandboxInput,
  idempotencyKey,
  killSandboxInput,
  listDirInput,
  listProcessesInput,
  listSandboxesInput,
  mkdirInput,
  movePathInput,
  readFileInput,
  removePathInput,
  runCommandInput,
  setSandboxTimeoutInput,
  statPathInput,
  stopSandboxInput,
  writeStdinInput,
} from "../sandbox/contracts";
import { createPoolInput, updatePoolInput } from "../sandbox/pool-input";
import { createTemplateInput } from "../sandbox/template-input";

const id = z.string().min(1).max(128);
const key = { idempotencyKey: idempotencyKey.optional() };
/** Keep native refinements and strictness (unknown fields refused, never dropped)
 * while allowing the MCP adapter to supply the retry key. */
function retryableInput<S extends z.ZodRawShape, Excluded extends keyof S = never>(
  base: z.ZodObject<S>,
  excluded?: Excluded,
) {
  const { idempotencyKey: _key, ...fields } = base.shape;
  const shape = fields as Omit<typeof fields, Excluded>;
  if (excluded !== undefined) Reflect.deleteProperty(shape, excluded);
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
/** Agents pass a host's name as hostId unless told (e2e-hostcmd F-A). */
const hostRef =
  "Takes the host's `id` from host_list (not its name or slug); call host_list first. A host this credential cannot use (another user's, outside its host grant, or a wrong id) answers `sandbox.host_not_found`.";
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
/**
 * Parameter descriptions shared by every tool that has the parameter; a tool's
 * own `params` entry wins, and a description already on the schema is kept.
 * Every input property of every tool ends up described (contract test).
 */
const MCP_COMMON_PARAMS: Readonly<Record<string, string>> = {
  id: "Sandbox id: the `sandboxId` from sandbox_create or an `id` from sandbox_list (not the sandbox name).",
  idempotencyKey:
    "Optional retry key (same rules as the /v1 Idempotency-Key). Omitted: one is generated and returned. After a lost reply, retry with the same key and the same arguments; it never runs twice.",
  waitMs:
    "How long to wait for a result, in milliseconds (0-60000, default 60000). The call returns as soon as the result is ready; 0 returns at once.",
  cursor: "Opaque `nextCursor` from the previous page; omit for the first page.",
  limit: "Most items per page.",
  hostId:
    "The host's `id` from host_list: an opaque id, not the host's name or slug. Call host_list first to find it.",
  poolId: "Pool id from pool_list.",
  templateId: "Template id from template_list.",
  operationId: "Operation id returned by an earlier tool call.",
  commandId: "Host command id from host_command_run.",
  cpuCount: "Virtual CPUs. Omitted: the template's default.",
  memoryMiB: "Memory in MiB. Omitted: the template's default.",
  diskGiB: "Root disk in GiB (at least the template's minimum). Omitted: the template's default.",
};
const hostReadKey =
  "Optional request key (same rules as the /v1 Idempotency-Key; generated when omitted). A read is not replayed: retrying reads the file again and may see newer content.";
const detachedLifetime =
  "Runs until it exits, is stopped, reaches an explicit timeout, or the sandbox stops (including lease expiry) or is destroyed. A host reload or update drains running commands up to its quiesce limit, then stops the rest. An outage also ends the command if it lasts longer than the host’s max_carry. For a day-long command, arrange a lease that lasts at least a day.";
const commandFields = {
  argv: 'Program and arguments, run without a shell, e.g. ["ls", "-la"]. Give exactly one of argv or script. A bounded argv prefix is visible to readers with commands:read.',
  script:
    'Bash script text, run as the guest user with `/bin/bash -lc`, e.g. "cd app && npm test". Give exactly one of argv or script; to use another shell, pass it in argv.',
  cwd: "Working directory inside the VM (absolute). Omitted: the template's working directory, else the guest user's home.",
  startEvidence:
    "Advanced, normally omitted. `required` waits for the guest to report the start before the command counts as running.",
  stdinBase64:
    "All of the command's standard input at once, base64-encoded (one chunk of at most 32 KiB); its input is then closed. Omitted: input stays open for command_stdin.",
};
function tool<N extends string, I extends z.ZodObject>(
  name: N,
  scopes: readonly ServiceScope[],
  actions: readonly ServiceAction[],
  input: I,
  mutating: boolean,
  description: string,
  params: Readonly<Record<string, string>> = {},
  /** Takes an idempotency key (generated when omitted) and replays it. False
   * only where the native service has no key (preview tunnels, sent once like
   * the CLI's `ports` commands): no key is accepted or invented. */
  keyed: boolean = mutating,
) {
  return { name, scopes, actions, input, mutating, description, params, keyed };
}
const tunnelOnce =
  "Not replayed (no idempotency key, like the CLI's `wssp sandbox ports` commands): after a lost reply, check sandbox_tunnel_get before repeating.";
const fileResultWait =
  "With operations:read it waits up to waitMs and returns the result; without it, or while still pending, it returns the operation receipt. A retry with the same idempotencyKey never runs it twice and waits again.";
const entryPath = "Absolute path inside the VM (not `/`).";
const liveProcessListInput = retryableInput(listProcessesInput.strict()).safeExtend({
  operationId: id.optional(),
  waitMs: wait,
  all: z.literal(false).optional(),
});
const commandHistoryInput = cursorPageInput
  .extend({ id: listProcessesInput.shape.id, waitMs: wait, all: z.literal(true) })
  .strict();
// MCP advertises one portable object. Validate its selected branch with the
// native live census or history schema before either path can dispatch.
const processListInput = z
  .strictObject({
    ...liveProcessListInput.shape,
    all: z.boolean().optional(),
    limit: liveProcessListInput.shape.limit.removeDefault().optional(),
    cursor: cursorSchema.optional(),
  })
  .superRefine((input, ctx) => {
    const branch = input.all === true ? commandHistoryInput : liveProcessListInput;
    const parsed = branch.safeParse(input);
    if (!parsed.success)
      for (const issue of parsed.error.issues)
        ctx.addIssue({ code: "custom", path: issue.path, message: issue.message });
  });
/** Closed inventory: credentials only; no router or session procedure dispatch. */
export const MCP_TOOLS = [
  tool(
    "sandbox_list",
    ["sandboxes:read"],
    ["sandboxes.list"],
    listSandboxesInput,
    false,
    "List your sandboxes, newest first. By default every sandbox that is not deleted is listed, including ones still starting (REQUESTED, SCHEDULED, PROVISIONING, WAITING_FOR_CAPACITY); narrow with `states` or `status`. Use an item's `id` with sandbox_get, sandbox_wait_ready or command_run.",
    {
      states:
        'Only sandboxes in these states, e.g. ["READY"]. Omitted (and no `status`): every state except DELETED.',
      status:
        "`active` (every state except DELETED; the default here), `deleted` or `all`. With `states`, only those states that also match.",
      templateId: "Only sandboxes started from this template (id from template_list).",
      templateRevisionId: "Only sandboxes started from this template revision.",
      poolId: "Only sandboxes placed in this pool (id from pool_list).",
      startedAfter:
        "Only sandboxes that started running after this ISO 8601 time; sandboxes that have not started yet are left out.",
      order: "`desc` (newest first, default) or `asc`.",
    },
  ),
  tool(
    "sandbox_get",
    ["sandboxes:read"],
    ["sandboxes.get"],
    z.object({ id }),
    false,
    "Get one sandbox by id: its state (READY means commands can run), name, host, template and lease. To wait for a sandbox that is still starting, use sandbox_wait_ready.",
  ),
  tool(
    "sandbox_wait_ready",
    ["sandboxes:read"],
    ["sandboxes.get"],
    z.object({ id, waitMs: wait }),
    false,
    "Wait until a sandbox is no longer starting (REQUESTED, SCHEDULED, PROVISIONING, WAITING_FOR_CAPACITY) or waitMs passes, then return it. Pass the `sandboxId` from sandbox_create; if it is still starting, call again. READY means command_run can be used; FAILED or DELETED means it did not start (operation_get with the create's operationId says why).",
  ),
  tool(
    "sandbox_create",
    ["sandboxes:create"],
    ["sandboxes.createIntent", "sandboxes.create", "sandboxes.replayCreate"],
    retryableInput(createSandboxInput),
    true,
    "Create a sandbox (a KVM VM) from a template, in a pool (poolId) or on one of your hosts (sandboxHostId); give exactly one of poolId or sandboxHostId. Returns at once with `sandboxId`, `name`, `operationId` and the create operation's `state` (usually QUEUED); the VM is not ready yet. Next call sandbox_wait_ready with id = sandboxId until it is READY, then command_run. operation_get with the operationId shows progress and, if it failed, `errorCode`.",
    {
      template:
        "Template to start from: a template slug or id from template_list (its latest revision), `slug:tag`, `template/<templateId>` or `revision/<revisionId>`.",
      sandboxHostId:
        "Place it on this host of yours (id from host_list). Give exactly one of sandboxHostId or poolId.",
      poolId:
        "Place it in this pool (id from pool_list). Give exactly one of poolId or sandboxHostId.",
      expectedDisconnectGraceSeconds:
        "Pool creates: only place the sandbox if the pool keeps sandboxes through a host disconnect for at least this many seconds (0-2592000). Omitted: whatever the pool allows.",
      egress:
        'Outbound network. Omitted: open internet. `{domains: ["pypi.org"], cidrs: ["10.0.0.0/8"]}` allows only those destinations; `{mode: "open"}` is explicit open egress.',
      lifecycle:
        'What happens when the lease (`timeoutMs`) ends: `{onTimeout: "kill"}` (the default) or `{onTimeout: "stop"}`. `pause` and `autoResume: true` are not supported.',
      network:
        "Preview tunnels only: `{tunnelPorts: [3000]}` makes this a tunnel sandbox whose guest ports may be exposed. Omit otherwise.",
      credentials:
        'CLI logins to install in the guest (at most 8), e.g. [{"credentialId": "..."}].',
      guestSudo:
        "Give the guest user passwordless `sudo` (root) inside the VM. Omitted: on. Cannot be changed later.",
      nestedVirt:
        "Expose nested virtualization to this workload. Omitted: the template revision's default (off unless opted in). False overrides that default. Requires a consenting capable host; cannot be changed later.",
    },
  ),
  tool(
    "sandbox_capture",
    ["sandboxes:manage", "templates:write"],
    ["sandboxes.capture"],
    retryableInput(captureBodySchema.safeExtend({ id, idempotencyKey })),
    true,
    "Capture a sandbox's disk as a new template revision. Follow the returned operationId with operation_get. Omitted sizing defaults inherit from the source revision.",
    {
      templateId:
        "Owned target template id. Omit both target options to use the sandbox's template.",
      tag: "The tag to move to the new revision. Only latest is supported.",
      scrubPaths: "Extra absolute guest paths to remove before publishing the template.",
    },
  ),
  tool(
    "sandbox_stop",
    ["sandboxes:manage"],
    ["sandboxes.stop"],
    retryableInput(stopSandboxInput),
    true,
    "Stop a sandbox's VM but keep its disk, so it can be started again later. Returns the stop operation's receipt; sandbox_get shows STOPPED when it is done. Use sandbox_destroy to delete it instead.",
    {
      credentialCapture:
        "`skip` stops without copying the guest's CLI login files back to the vault. Omitted: they are copied back.",
    },
  ),
  tool(
    "sandbox_destroy",
    ["sandboxes:destroy"],
    ["sandboxes.kill"],
    retryableInput(killSandboxInput),
    true,
    "Destroy a sandbox: the VM and its disk are deleted. Returns `operationId`, `state` and `sandboxId`; operation_get follows it. Use this to clean up sandboxes you no longer need.",
    {
      credentialCapture:
        "`skip` destroys without copying the guest's CLI login files back to the vault. Omitted: they are copied back.",
    },
  ),
  tool(
    "sandbox_set_timeout",
    ["sandboxes:manage"],
    ["sandboxes.setTimeout"],
    retryableInput(setSandboxTimeoutInput),
    true,
    "Set a running sandbox's lease: it ends `timeoutMs` from now (extend or shorten it; 0 means no lease timer where policy allows it). What happens at the end (kill or stop) is unchanged. Returns `operationId`, `state` and `sandboxId`; sandbox_get shows the new expiry.",
    {
      timeoutMs:
        "New lease in milliseconds, counted from now, e.g. 3600000 for one hour. A value over the deployment, host or pool limit fails with `lease_exceeds_policy` and the allowed `maxTimeoutMs`.",
    },
  ),
  tool(
    "sandbox_start",
    ["sandboxes:manage"],
    ["sandboxes.reconnect"],
    z.object({ id, timeoutMs: sandboxTimeoutSchema.optional(), ...key }).strict(),
    true,
    "Start a STOPPED sandbox again with its disk (like `wssp sandbox start`). Returns the start operation's receipt at once. Next call operation_get with the operationId until it succeeds, then sandbox_get or sandbox_wait_ready until the sandbox is READY.",
    {
      timeoutMs:
        "New lease in milliseconds, counted from now; later starts reuse it. Omitted: the sandbox's remembered lease (from its create, a start or a renewal).",
    },
  ),
  tool(
    "sandbox_tunnel_ports",
    ["sandboxes:tunnel"],
    ["sandboxes.tunnelPorts"],
    z
      .object({
        id,
        add: updateTunnelPortsBodySchema.shape.add,
        remove: updateTunnelPortsBodySchema.shape.remove,
      })
      .strict(),
    true,
    "Add or remove declared preview-tunnel ports, like `wssp sandbox ports set`. Adding the first port enables tunnels on a running workload. Removing an exposed port replaces the tunnel and ends its links. Use sandbox_tunnel_expose to expose a declared port. Not replayed automatically (no idempotency key). After a lost reply, check sandbox_get with sandboxes:read or repeat the same add and remove against the current declaration.",
    {
      add: "Guest ports to declare, e.g. [5173].",
      remove: "Declared guest ports to remove.",
    },
    false,
  ),
  tool(
    "sandbox_tunnel_get",
    ["sandboxes:tunnel"],
    ["sandboxes.tunnelGet"],
    z.object({ id }).strict(),
    false,
    "Get a tunnel sandbox's preview tunnel (like `wssp sandbox ports get`): its exposed ports, `state` (pending, connecting, connected, suspended, error or closed) and gated preview `urls`. A URL opens only with an access link, which a person mints (`wssp sandbox ports link` or the dashboard); MCP never mints one.",
  ),
  tool(
    "sandbox_tunnel_expose",
    ["sandboxes:tunnel"],
    ["sandboxes.tunnelExpose"],
    z.object({ id, ports: exposeTunnelBodySchema.shape.ports }).strict(),
    true,
    `Expose guest ports declared at create or with sandbox_tunnel_ports, like \`wssp sandbox ports expose\`. Returns the tunnel; poll sandbox_tunnel_get until \`state\` is connected. Exposing the same ports again returns the tunnel unchanged (one in \`error\` is tried again). ${tunnelOnce}`,
    { ports: "Declared ports to expose, e.g. [3000]. Omitted: every declared port." },
    false,
  ),
  tool(
    "sandbox_tunnel_close",
    ["sandboxes:tunnel"],
    ["sandboxes.tunnelClose"],
    z.object({ id }).strict(),
    true,
    `Close a sandbox's preview tunnel (like \`wssp sandbox ports close\`): its URLs, links and browser sessions stop working; the sandbox keeps running. sandbox_tunnel_get shows \`closed\` and \`cleanup\` (done once nothing can reach it). Closing it again returns the closed tunnel, so a retry is harmless. ${tunnelOnce}`,
    {},
    false,
  ),
  tool(
    "operation_get",
    ["operations:read"],
    ["operations.get", "operations.getReceipt"],
    z.object({ operationId: id, waitMs: wait }),
    false,
    "Follow an operation returned by another tool (sandbox_create, sandbox_destroy, template_create, command_start, ...), like GET /v1/operations/{id}. Waits up to waitMs while it is pending, then returns its `state`, `outcome` (pending, succeeded, failed, ...), `sandboxId` and, on failure, `errorCode` with `errorMessage`. RUN_COMMAND includes `runningSince`, the host-confirmed start time, or null before confirmation. Only your own operations are visible.",
    {
      operationId: "The `operationId` from the tool call you want to follow.",
      waitMs:
        "How long to wait while the operation is pending, in milliseconds (0-60000, default 60000). A create that is queued for capacity answers at once.",
    },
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
    retryableInput(runCommandInput, "detached").safeExtend({ waitMs: wait }),
    true,
    "Run a foreground command in a READY sandbox. The command timer defaults to 120 seconds. The call returns when it reaches waitMs or its output budget. Execution can continue afterward. Give exactly one of argv (a program and its arguments) or script (bash text). Returns output pages and, when done, `result` with the exit code. If it is still running (`complete: false`), use the returned operationId and cursor to continue observing through command_output.",
    {
      ...commandFields,
      waitMs:
        "How long to wait for the command to finish, in milliseconds (0-60000, default 60000).",
    },
  ),
  tool(
    "command_start",
    ["commands:execute"],
    ["commands.run"],
    retryableInput(runCommandInput, "detached").superRefine((input, ctx) => {
      if (input.timeoutMs === undefined && !commandTimeoutSchema.safeParse(0).success)
        ctx.addIssue({ code: "custom", path: ["timeoutMs"], message: "sandbox.command_invalid" });
    }),
    true,
    `Start a detached command in a READY sandbox and return its operationId. Omitted timeoutMs defaults to 0 (no command timer). Read output with command_output, send input with command_stdin and stop it with command_cancel. ${detachedLifetime}`,
    {
      ...commandFields,
      timeoutMs:
        "Command timer in milliseconds (0 through 9007199254740991). Omitted or 0 means no command timer.",
    },
  ),
  tool(
    "command_output",
    ["commands:read", "operations:read"],
    ["operations.getCommandOutput"],
    commandOutputInput.extend({ waitMs: wait }),
    false,
    "Read the next page of a command's output from a cursor, waiting up to waitMs for new output. `complete: true` means the output stream is closed. Call again with `nextCursor` while more pages are available or the stream is open. Output is retained until the sandbox is destroyed or its retention limit evicts it. Evicted or previously purged output returns OUTPUT_EXPIRED (410). Use a smaller maxBytes such as 16384 for inline output.",
    {
      operationId: "The command's `operationId` from command_run or command_start.",
      cursor:
        "`nextCursor` from the previous page (or the `cursor` command_run returned); omit to start at the beginning.",
      maxBytes:
        "Most output bytes to return in this page. For output shown inline in an agent, ask for less, e.g. 16384.",
      waitMs:
        "How long to wait for new output while the command runs, in milliseconds (0-60000, default 60000).",
    },
  ),
  tool(
    "command_stdin",
    ["commands:execute"],
    ["commands.writeStdin"],
    retryableInput(writeStdinInput),
    true,
    "Send standard input to a running command that was started without `stdinBase64` (usually with command_start). Set `eof` to close its input; empty contentBase64 is only allowed with `eof: true`.",
    {
      operationId: "The command's `operationId` from command_start.",
      contentBase64: "Bytes to write, base64-encoded.",
      eof: "true closes the command's standard input after these bytes.",
    },
  ),
  tool(
    "command_cancel",
    ["operations:cancel", "commands:execute"],
    ["operations.cancel"],
    z.object({ operationId: id, ...key }),
    true,
    "Request cancellation of a command. Returns an asynchronous receipt. Use command_output or operation_get to observe completion. An already-finished command returns a successful no-op receipt with its recorded state.",
    { operationId: "The command's `operationId` from command_run or command_start." },
  ),
  tool(
    "process_list",
    ["commands:read"],
    ["processes.list", "operations.listCommands", "operations.get", "operations.getCommandResult"],
    processListInput,
    true,
    "List the commands running in a sandbox, as in `wssp sandbox ps`. Each item includes its process reference for process_signal, operationId for command_output, command line, cwd and start time. With operations:read the call can wait up to waitMs for the page. Otherwise it returns the operation receipt. To continue a pending live listing, repeat the call for the same sandbox with its operationId. Set all:true for accepted command history (including finished commands), newest first. History returns items and nextCursor immediately. History's runningSince is the host-confirmed start time, or null before confirmation. Anyone with commands:read and sandbox access can see the bounded literal argv prefix. History omits script text, environment and stdin. endedAt is the first recorded outcome time for a confirmed terminal command.",
    {
      all: "Return retained command history instead of the live process census.",
      limit: "Most processes or history entries per page.",
      cursor: "`nextCursor` from the previous page of this listing; omit for the first page.",
      operationId: "Live listing only. Continue a pending listing. For all:true, page with cursor.",
      idempotencyKey:
        "Live listing only. Reuse this key to retry the same request. For all:true, page with cursor.",
    },
  ),
  tool(
    "process_signal",
    ["commands:execute", "operations:cancel"],
    ["processes.signal", "operations.get", "operations.getSignalResult"],
    z
      .object({ process: processRefSchema, signal: processSignalSchema, waitMs: wait, ...key })
      .strict(),
    true,
    "Send a signal to a running command's process group in a sandbox. Pass the `process` object of an item from process_list unchanged. With operations:read the call waits up to waitMs for delivery of SIGTERM, SIGINT or SIGHUP. SIGKILL requests canonical cancellation (TERM, then KILL after a short grace period) and returns its cancel receipt. process_list or command_output then shows when the command has ended.",
    {
      process:
        "The `process` object of a process_list item, unchanged: {sandboxId, generation, processId, attempt, pid}.",
      signal:
        "SIGTERM (ask to stop), SIGINT (like Ctrl-C), SIGHUP or SIGKILL (request cancellation with a short grace period).",
    },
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
    "Read a file from a sandbox's VM. With operations:read it waits for the capture and returns base64 `contentBase64` (page through large files with offset); without it, it returns an operation receipt. To continue a pending read, repeat the call with its `operationId`.",
    {
      path: "Absolute file path inside the VM.",
      operationId: "Continue an earlier read of the same file instead of capturing it again.",
      offset: "Byte offset to start reading at (default 0).",
      maxBytes:
        "Most bytes to return (1-262144, default 65536); `truncated: true` means there is more.",
    },
  ),
  tool(
    "file_list",
    ["files:read"],
    ["files.listDir", "operations.get", "operations.getFileResult"],
    retryableInput(listDirInput).safeExtend({ operationId: id.optional(), waitMs: wait }),
    true,
    "List a directory in a sandbox's VM. With operations:read it waits and returns the entries; without it, it returns an operation receipt. To continue a pending listing, repeat the call with its `operationId`.",
    {
      path: "Absolute directory path inside the VM.",
      depth: "How many directory levels to include (1-8, default 1).",
      limit: "Most entries per page.",
      cursor: "`nextCursor` from the previous page of this listing; omit for the first page.",
      operationId: "Continue an earlier listing instead of starting a new one.",
    },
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
    "Write a UTF-8 text file (at most 256 KiB) at `path` in a sandbox's VM. Returns the upload's commit receipt.",
    {
      path: "Absolute file path inside the VM.",
      content: "The complete file content as UTF-8 text.",
    },
  ),
  tool(
    "file_stat",
    ["files:read"],
    ["files.stat", "operations.get", "operations.getFileResult"],
    retryableInput(statPathInput.strict()).safeExtend({ operationId: id.optional(), waitMs: wait }),
    true,
    `Get one entry's details (type, size, mode, owner) in a sandbox's VM (like \`wssp sandbox files stat\`). ${fileResultWait} To continue a pending stat, repeat the call with its \`operationId\`.`,
    {
      path: "Absolute path inside the VM.",
      operationId: "Continue an earlier stat of the same path instead of starting a new one.",
    },
  ),
  tool(
    "file_mkdir",
    ["files:write"],
    ["files.mkdir", "operations.get", "operations.getFileMutationResult"],
    retryableInput(mkdirInput.strict()).safeExtend({ waitMs: wait }),
    true,
    `Create a directory, and any missing parents, in a sandbox's VM (like \`wssp sandbox files mkdir\`). ${fileResultWait}`,
    { path: entryPath },
  ),
  tool(
    "file_remove",
    ["files:write"],
    ["files.remove", "operations.get", "operations.getFileMutationResult"],
    retryableInput(removePathInput.strict()).safeExtend({ waitMs: wait }),
    true,
    `Delete a file, or a directory with \`recursive: true\`, in a sandbox's VM (like \`wssp sandbox files rm\`). ${fileResultWait}`,
    {
      path: entryPath,
      recursive:
        "true deletes a directory and everything in it; omitted: only a file or an empty directory.",
    },
  ),
  tool(
    "file_move",
    ["files:write"],
    ["files.move", "operations.get", "operations.getRenameResult"],
    retryableInput(movePathInput.strict()).safeExtend({ waitMs: wait }),
    true,
    `Move or rename a file or directory in a sandbox's VM (like \`wssp sandbox files mv\`). ${fileResultWait} The result needs files:read too.`,
    {
      path: `Source: ${entryPath}`,
      destPath: "Destination: absolute path inside the VM (not `/`).",
    },
  ),
  tool(
    "host_list",
    ["hosts:read"],
    ["hosts.list"],
    page,
    false,
    "List owned hosts only. Host commands run as an Incus admin and can reach other users' sandboxes; ownSandboxesOnly does not limit host access.",
  ),
  tool(
    "host_get",
    ["hosts:read"],
    ["hosts.get"],
    z.object(host),
    false,
    `Get one of your hosts: connection status, capacity, draining state and agent host access settings. ${hostRef}`,
  ),
  tool(
    "host_command_run",
    ["hosts:execute"],
    ["hostCommands.run"],
    hostCommandBodySchema.safeExtend({ ...host, ...key }),
    true,
    `Run a command on one of your hosts as the wssp daemon user (needs agent host access enabled at the node). Give exactly one of argv or script. Returns status and base64 stdout/stderr with byte offsets; if it is still running, poll host_command_get with the commandId and offsets. ${hostRef}`,
    {
      argv: "Program and arguments, run without a shell. Give exactly one of argv or script.",
      script: "Shell script text. Give exactly one of argv or script.",
      cwd: "Working directory on the host (absolute).",
      timeoutMs: "Kill the command after this many milliseconds.",
      stdin:
        "true keeps the command's standard input open; no MCP tool writes to it, so leave it unset.",
      waitMs: "How long to wait for the command to finish before returning, in milliseconds.",
    },
  ),
  tool(
    "host_command_get",
    ["hosts:execute"],
    ["hostCommands.get"],
    poll,
    false,
    `Poll a host command started with host_command_run: status, exit code and the next base64 stdout/stderr bytes from the given offsets. For output shown inline in an agent, pass a smaller \`maxBytes\` (e.g. 16384) and page on. ${hostRef}`,
    {
      stdoutOffset:
        "Absolute stdout byte offset to continue from (the previous call's end offset).",
      stderrOffset:
        "Absolute stderr byte offset to continue from (the previous call's end offset).",
      maxBytes:
        "Most bytes per stream to return (1-65536, default 65536). For output shown inline in an agent, ask for less, e.g. 16384.",
    },
  ),
  tool(
    "host_command_cancel",
    ["hosts:execute"],
    ["hostCommands.cancel"],
    z.object({ ...host, commandId: hostCommandIdSchema, ...key }),
    true,
    `Cancel a running host command started with host_command_run. ${hostRef}`,
  ),
  tool(
    "host_command_queue",
    ["hosts:execute"],
    ["hostCommands.queue"],
    queueHostCommandBodySchema.extend({ ...host, ...key }),
    true,
    `Ask a person to run a command on one of your hosts. This tool never runs or dismisses a queued command. ${hostRef}`,
    {
      command: "The exact command you ask the person to run on the host.",
      reason: "Why it is needed, shown to the person.",
      expiresInHours: "Hours until the request expires (1-168).",
    },
  ),
  tool(
    "host_file_read",
    ["hosts:files"],
    ["hostFiles.read"],
    hostFileReadBodySchema.extend({ ...host, ...key }),
    true,
    `Read a text file on one of your hosts, inside the node's configured file roots. Returns masked content and an \`etag\` for host_file_write/host_file_edit. ${hostRef}`,
    {
      path: "Absolute file path on the host, inside a configured file root.",
      idempotencyKey: hostReadKey,
      offset: "Byte offset to start at.",
      maxBytes: "Most bytes to return.",
    },
  ),
  tool(
    "host_file_list",
    ["hosts:files"],
    ["hostFiles.list"],
    hostFileListBodySchema.extend({ ...host, ...key }),
    true,
    `List a directory on one of your hosts, inside the node's configured file roots. ${hostRef}`,
    {
      path: "Absolute directory path on the host, inside a configured file root.",
      idempotencyKey: hostReadKey,
    },
  ),
  tool(
    "host_file_write",
    ["hosts:files"],
    ["hostFiles.write"],
    hostFileWriteBodySchema.extend({ ...host, ...key }),
    true,
    `Write a text file on one of your hosts, inside the node's configured file roots. Pass the \`etag\` from host_file_read as expectedEtag to avoid overwriting someone else's change. ${hostRef}`,
    {
      path: "Absolute file path on the host, inside a configured file root.",
      content: "The complete new file content (text).",
      expectedEtag: "Only write if the file still has this etag (from host_file_read).",
      createOnly: "true refuses to overwrite an existing file.",
    },
  ),
  tool(
    "host_file_edit",
    ["hosts:files"],
    ["hostFiles.edit"],
    hostFileEditBodySchema.extend({ ...host, ...key }),
    true,
    `Edit a text file on one of your hosts by exact text replacement (each oldText must match once), inside the node's configured file roots. ${hostRef}`,
    {
      path: "Absolute file path on the host, inside a configured file root.",
      edits: "Up to 20 replacements, each {oldText, newText}; oldText must occur exactly once.",
      expectedEtag: "Only edit if the file still has this etag (from host_file_read).",
    },
  ),
  tool(
    "pool_list",
    ["pools:read"],
    ["pools.list"],
    page,
    false,
    "List pools you own or that are shared with you for use. Pass a pool's `id` as poolId to sandbox_create.",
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
    "Create a pool you own. Needs a credential that may use all usable pools. Sharing stays with you in the dashboard. Next add hosts with pool_host_add.",
    {
      slug: "Short unique name: lowercase letters, digits and inner hyphens.",
      label: "Display name.",
      maxLeaseMs: "Optional longest sandbox lease in this pool, in milliseconds.",
    },
  ),
  tool(
    "pool_update",
    setupPool,
    ["pools.update"],
    updatePoolInput.omit({ id: true, unlimitedLeaseForShares: true }).extend({ ...pool, ...key }),
    true,
    "Change a pool you own. slug and label are required (send the current values to keep them); other omitted fields stay unchanged, but null clears a limit, so never send null for a field you mean to keep. Lowering maxLeaseMs also shortens sandboxes already running in the pool.",
    {
      slug: "The pool's slug (send the current one to keep it).",
      label: "The pool's display name (send the current one to keep it).",
      maxLeaseMs:
        "Longest sandbox lease in milliseconds; null removes the limit. Omitted: unchanged; send the current value to keep it (strict-mode clients must send every field).",
      ownHostsOnly: "true places sandboxes only on your own member hosts.",
      preferOwnHosts: "true tries your own member hosts first.",
      capacityWaitMaxMs:
        "Longest a create may wait for capacity, in milliseconds; null uses the deployment limit. Omitted: unchanged; send the current value to keep it (strict-mode clients must send every field).",
      capacityQueuePerKeyMax:
        "Most creates one credential may have waiting for capacity; null uses the deployment limit. Omitted: unchanged; send the current value to keep it (strict-mode clients must send every field).",
      capacityQueuePerOwnerMax:
        "Most creates one user may have waiting for capacity; null uses the deployment limit. Omitted: unchanged; send the current value to keep it (strict-mode clients must send every field).",
      disconnectGraceSeconds: "Seconds a sandbox survives a disconnect of its host.",
      memberImageCacheMaxGiB:
        "GiB of other accounts' images each contributed member may cache; null means no pool limit. Omitted: unchanged; send the current value to keep it (strict-mode clients must send every field).",
    },
  ),
  tool(
    "pool_delete",
    setupPool,
    ["pools.delete"],
    z.object({ ...pool, confirm: z.literal("DELETE"), ...key }).strict(),
    true,
    'Delete a pool you own; confirm must be "DELETE". New placement stops, but live sandboxes in the pool are not stopped (destroy them first if they should go). The pool\'s shares and invitations are cleared, and the slug stays reserved.',
    { confirm: 'Must be exactly "DELETE".' },
  ),
  tool(
    "pool_host_add",
    setupPoolHost,
    ["pools.addMember"],
    z.object({ ...poolHost, enabled: z.boolean().default(true), ...key }).strict(),
    true,
    `Add one of your hosts to a pool you own. ${ownHostOnly}`,
    { enabled: "false adds the host without placing sandboxes on it yet (default true)." },
  ),
  tool(
    "pool_host_update",
    setupPoolHost,
    ["pools.updateMember"],
    z.object({ ...poolHost, enabled: z.boolean(), ...key }).strict(),
    true,
    `Enable or disable one of your hosts in a pool you own. Disabling stops new placement on it. ${ownHostOnly}`,
    { enabled: "true allows new sandboxes on this host in the pool; false stops new placement." },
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
    "List templates this credential may use. Pass a template's slug or `template/<id>` as `template` to sandbox_create.",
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
    "Register a template from an Incus virtual-machine image that already exists on one of your hosts (hostId) or on a pool member (poolId and memberId); give hostId, or poolId with memberId, not both. Returns an operation receipt like POST /v1/templates; a FAILED receipt carries `errorCode` and `errorMessage` (e.g. sandbox.template_image_missing when the alias is not on that host). Then use the template's slug with sandbox_create.",
    {
      hostId:
        "Your host whose local Incus image store has the image (id from host_list). Give hostId, or poolId with memberId.",
      poolId: "Pool whose member host has the image; use with memberId instead of hostId.",
      memberId:
        "The pool membership id (not a host id) of the member whose host has the image: `members.items[].id` from pool_get. Use with poolId.",
      imageRef:
        "With hostId: an Incus image alias on that host, e.g. `ubuntu-dev` or `local:ubuntu-dev` (see `incus image alias list`). Not a fingerprint or digest. With poolId and memberId: the image's exact fingerprint as `sha256:` followed by 64 lowercase hex digits.",
      cpuCount: "Default virtual CPUs for sandboxes from this template.",
      memoryMiB: "Default memory in MiB for sandboxes from this template.",
      nestedVirt:
        "Default nested virtualization for workloads from this revision. Omitted: false. Images cannot enable it; placement also requires host consent and capability.",
      slug: "Template slug: lowercase letters, digits and inner hyphens; unique among your templates.",
      label: "Display name.",
      defaultDiskGiB: "Root disk size a sandbox gets when it does not ask for one.",
      minDiskGiB:
        "Smallest root disk a sandbox may ask for (the image's real root size). Omitted: defaultDiskGiB.",
      architecture: "Image architecture. Omitted: x86_64.",
      guestVersion: "Optional free-form guest version label.",
      guestUid: "UID of the guest user inside the image.",
      guestGid: "GID of the guest user inside the image.",
      guestHome: "Home directory of the guest user inside the image.",
      guestShell: "Login shell of the guest user inside the image.",
    },
  ),
  tool(
    "template_retire",
    setupTemplate,
    ["templates.retire"],
    z.object({ templateId: entityId, confirm: z.literal("RETIRE"), ...key }).strict(),
    true,
    'Retire a template you own; confirm must be "RETIRE". New sandboxes can no longer use it.',
    { confirm: 'Must be exactly "RETIRE".' },
  ),
  tool(
    "template_delete",
    setupTemplate,
    ["templates.deleteFromAgent"],
    z.object({ templateId: entityId, confirm: z.literal("DELETE"), ...key }).strict(),
    true,
    'Permanently delete an archived template you own once nothing references any of its revisions; confirm must be "DELETE".',
    { confirm: 'Must be exactly "DELETE".' },
  ),
] as const;
const stream =
  "needs a long-lived bidirectional stream (shell, ssh, port forward, process attach); MCP never holds `sandboxes:connect` (decision 11-18)";
const notCli = "not part of the CLI's sandbox surface";
const links =
  "preview-tunnel access links are bearer secrets kept person-only: a minted link would land in the agent's transcript and its model provider's logs (docs/guide/tunnels.md)";
const webhooks = `webhook endpoints and their signing secrets; ${notCli}`;
const vault = `CLI-login vault (write-only login values, set up by a person); ${notCli}`;
/**
 * Every credential service action no tool reaches, with the reason (generated
 * into docs/mcp-tool-coverage.md). A contract test keeps this list exactly the
 * complement of the tools' actions.
 */
export const MCP_EXCLUDED_ACTIONS = {
  "capabilities.get": "credential self-inspection; an MCP client sees its grant as the tool list",
  "key.get": "key self-management (the calling credential); person-only",
  "key.revokeSelf": "key self-management (the calling credential); person-only",
  "hostCommands.writeStdin": `streaming stdin to a running host command; ${notCli}`,
  "hosts.storagePools": notCli,
  "pools.capacity": notCli,
  "pools.createFromApi":
    "API-key pool creation (pools:write); agents use pool_create (setup:write)",
  "pools.updateFromApi": "API-key pool updates (pools:write); agents use pool_update (setup:write)",
  "pools.deleteFromApi":
    "API-key pool deletion (pools:write); agents use pool_delete (setup:write)",
  "templates.create":
    "the SDK-key registration route; agents register templates with template_create (`templates.registerFromAgent`)",
  "templates.delete":
    "the API-key `/v1` deletion route (`templates:retire`); agents delete archived templates with template_delete (`templates.deleteFromAgent`)",
  "templates.availability": notCli,
  "templates.append": notCli,
  "templates.associate": notCli,
  "templates.setTag":
    "moving a tag changes what every unpinned create launches; a person moves tags with `/v1`, the CLI or the dashboard",
  "templates.build": notCli,
  "templates.buildsRead": "template-build metadata; no MCP build tool is exposed",
  "templates.retireFromApi":
    "the API-key `/v1` archive route (`templates:retire`); agents archive owned templates with template_retire (`templates.retire`)",
  "templates.retireRevision":
    "revision retirement is a person-approved CLI/SDK opt-in (`templates:retire`); no MCP tool retires a single revision",
  "sandboxes.probe": notCli,
  "sandboxes.update": `name, offload policy and metadata; ${notCli}`,
  "sandboxes.capabilities": notCli,
  "sandboxes.connect": stream,
  "sandboxes.tunnelLink": links,
  "sandboxes.tunnelLinkRevoke": links,
  "processes.connect": stream,
  "webhooks.list": webhooks,
  "webhooks.get": webhooks,
  "webhooks.create": webhooks,
  "webhooks.update": webhooks,
  "webhooks.delete": webhooks,
  "webhooks.rotateSecret": webhooks,
  "webhooks.test": webhooks,
  "webhooks.listDeliveries": webhooks,
  "webhooks.getDelivery": webhooks,
  "webhooks.redeliver": webhooks,
  "credentialDefinitions.list": vault,
  "credentialDefinitions.get": vault,
  "credentialDefinitions.create": vault,
  "credentialDefinitions.archive": vault,
  "credentials.list": vault,
  "credentials.get": vault,
  "credentials.create": vault,
  "credentials.update": vault,
  "credentials.delete": vault,
  "credentials.events": vault,
  "credentialAccounts.list": vault,
  "credentialAccounts.create": vault,
  "credentialAccounts.update": vault,
  "credentialAccounts.delete": vault,
  "credentialInstances.list": vault,
  "credentialInstances.create": vault,
  "credentialInstances.update": vault,
  "credentialInstances.delete": vault,
  "credentialInstances.writeValue": vault,
  "sandboxCredentials.attach": vault,
  "sandboxCredentials.free": vault,
  "credentialInstances.listLeases": vault,
  "credentialInstances.forceRelease": vault,
} as const satisfies Partial<Record<ServiceAction, string>>;
/** The description of each input property of a tool, for its JSON schema. */
export function mcpParamDescription(
  tool: { params: Readonly<Record<string, string>> },
  property: string,
): string | undefined {
  return tool.params[property] ?? MCP_COMMON_PARAMS[property];
}
export type McpToolName = (typeof MCP_TOOLS)[number]["name"];
export function visibleMcpTools(scopes: ReadonlySet<string>) {
  return MCP_TOOLS.filter((tool) => tool.scopes.every((scope) => scopes.has(scope)));
}
