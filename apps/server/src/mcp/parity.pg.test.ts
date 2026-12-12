import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";
import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "cd".repeat(32),
    BETTER_AUTH_URL: "http://localhost:3000",
    CAPACITY_RETRY_AFTER_SECONDS: 5,
    SANDBOX_MAX_TIMEOUT_MS: 86_400_000,
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: vi.fn(),
  consumeSandboxWriteBudget: vi.fn(),
}));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));

/**
 * The CLI-parity MCP tools against real PostgreSQL and the real credential
 * services: another owner's sandbox answers exactly like a missing one, an
 * `ownSandboxesOnly` credential gets the /v1 refusal, and a retry key replays
 * (same arguments) or conflicts (different arguments) as on /v1.
 */
const db = await pgTestDatabase();
const access = await import("@wssp/api/lib/sdk-key-access");
const { requestDigestMetadata } = await import("@wssp/api/sandbox/idempotency");
const { callMcpTool, describedInput } = await import("./tools");
afterAll(() => db.close());

const SCOPES = [
  "sandboxes:read",
  "sandboxes:manage",
  "sandboxes:tunnel",
  "commands:read",
  "commands:execute",
  "operations:read",
  "operations:cancel",
  "files:read",
  "files:write",
];

async function owner() {
  const id = `mcp-parity-${randomUUID()}`;
  await db.inspect.user.create({
    data: {
      id,
      email: `${id}@example.test`,
      name: "Owner",
      twoFactorEnabled: true,
      createdAt: new Date("2020-01-01"),
    },
  });
  const host = await seedLaunchHost(db.inspect, {
    data: { userId: id, slug: "lab", label: "Lab", status: "CONNECTED", connectionEpoch: 1 },
  });
  await db.inspect.sandboxHost.update({
    where: { id: host.id },
    data: {
      relayProtocolVersion: "1.0",
      relayProtocolEpoch: 1,
      admissionEpoch: 1,
      admissionRuntime: "FAKE",
      journalKeyVersion: 1,
      journalKeyId: requestDigestMetadata().requestDigestKeyId,
      journalKeyAcknowledgedEpoch: 1,
    },
  });
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: id,
      sandboxHostId: host.id,
      slug: "base",
      label: "Base",
      incusFingerprint: `sha256:${"a".repeat(64)}`,
    },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      userId: id,
      templateId: revision.id,
      sandboxHostId: host.id,
      originHostId: host.id,
      originPoolId: null,
      state: "READY",
    },
  });
  const startedAt = new Date();
  const command = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: id,
      sandboxId: sandbox.id,
      generation: 1,
      kind: "RUN_COMMAND",
      state: "RUNNING",
      dispatchAttempt: 1,
      dispatchedHostId: host.id,
      dispatchedConnectionEpoch: 1,
      resultVersion: 1,
      processId: randomUUID(),
      processPid: 42,
      processBootId: randomUUID(),
      processStartTicks: "123",
      processStartedAt: startedAt,
      processDescription: { cmd: "sleep", args: ["600"], argsTruncated: false, cwd: "/" },
      resultObservedAt: startedAt,
      idempotencyKey: randomUUID(),
      requestBodyHash: "a".repeat(64),
      ...requestDigestMetadata(),
    },
  });
  const process = {
    sandboxId: sandbox.id,
    generation: 1,
    processId: command.processId!,
    attempt: 1,
    pid: 42,
  };
  const mint = async (ownSandboxesOnly = false, scopes = SCOPES) => {
    const key = await db.inspect.sdkKey.create({
      data: {
        userId: id,
        kind: "AGENT_TOKEN",
        name: "agent",
        lookupPrefix: randomUUID(),
        secretDigest: randomUUID(),
        scopes,
        resourceMode: "ALL_OWNED",
        ownSandboxesOnly,
        expiresAt: new Date(Date.now() + 86_400_000),
      },
    });
    const principal = await access.revalidateSdkKey(key.id, id);
    if (!principal) throw new Error("Fixture agent token was refused.");
    return principal;
  };
  return { id, sandbox, command, process, principal: await mint(), mint };
}

/** Operations and receipts recorded for a sandbox (the seed's own included). */
async function queued(sandboxId: string) {
  return (
    (await db.inspect.sandboxOperation.count({ where: { sandboxId } })) +
    (await db.inspect.sandboxActionReceipt.count({ where: { sandboxId } }))
  );
}

/** Each parity tool's arguments for a sandbox (and its running command's process). */
function calls(sandboxId: string, process: Record<string, unknown>) {
  // A fresh retry key per tool: one key belongs to one request.
  const key = () => ({ idempotencyKey: `parity-${randomUUID()}` });
  return {
    file_stat: { id: sandboxId, path: "/etc/os-release", waitMs: 0, ...key() },
    file_mkdir: { id: sandboxId, path: "/home/user/data", waitMs: 0, ...key() },
    file_remove: { id: sandboxId, path: "/home/user/data", recursive: true, waitMs: 0, ...key() },
    file_move: {
      id: sandboxId,
      path: "/home/user/a",
      destPath: "/home/user/b",
      waitMs: 0,
      ...key(),
    },
    process_list: { id: sandboxId, waitMs: 0, ...key() },
    process_signal: { process: { ...process, sandboxId }, signal: "SIGTERM", waitMs: 0, ...key() },
    sandbox_set_timeout: { id: sandboxId, timeoutMs: 3_600_000, ...key() },
    sandbox_start: { id: sandboxId, ...key() },
    sandbox_tunnel_get: { id: sandboxId },
    sandbox_tunnel_expose: { id: sandboxId, ports: [3000] },
    sandbox_tunnel_close: { id: sandboxId },
  } as const;
}

it("answers another owner's sandbox exactly like a missing one, for every parity tool", async () => {
  const a = await owner();
  const b = await owner();
  const before = await queued(a.sandbox.id);
  const foreign = calls(a.sandbox.id, a.process);
  const missingId = `missing-${randomUUID()}`;
  for (const [name, args] of Object.entries(foreign)) {
    // The same retry key on both sides: the replies must be byte-identical.
    const missingArgs = {
      ...args,
      ...("id" in args ? { id: missingId } : {}),
      ...("process" in args ? { process: { ...args.process, sandboxId: missingId } } : {}),
    };
    const seen = await callMcpTool(b.principal, name, args);
    const missing = await callMcpTool(b.principal, name, missingArgs);
    expect(seen, name).toMatchObject({ isError: true });
    expect(seen, name).toEqual(missing);
    expect(JSON.stringify(seen), name).not.toContain(a.sandbox.id);
  }
  // Nothing was queued or recorded against the other owner's sandbox.
  expect(await queued(a.sandbox.id)).toBe(before);
});

it("gives an ownSandboxesOnly credential the /v1 refusal for a sandbox it did not create", async () => {
  const a = await owner();
  const own = await a.mint(true);
  const before = await queued(a.sandbox.id);
  for (const [name, args] of Object.entries(calls(a.sandbox.id, a.process))) {
    const reply = await callMcpTool(own, name, args);
    expect(reply, name).toMatchObject({
      isError: true,
      structuredContent: { error: { code: "FORBIDDEN" } },
    });
  }
  expect(await queued(a.sandbox.id)).toBe(before);
});

it("queues the owner's file and process operations, replays a retry key and refuses its reuse", async () => {
  const a = await owner();
  const args = calls(a.sandbox.id, a.process);
  for (const name of [
    "file_stat",
    "file_mkdir",
    "file_remove",
    "file_move",
    "process_list",
    "process_signal",
  ] as const) {
    const first = await callMcpTool(a.principal, name, args[name]);
    const replay = await callMcpTool(a.principal, name, args[name]);
    expect(first, `${name}: ${JSON.stringify(first)}`).not.toHaveProperty("isError");
    const receipt = (first as { structuredContent: { result: { operationId: string } } })
      .structuredContent.result;
    expect(receipt.operationId, name).toEqual(expect.any(String));
    expect(replay, name).toEqual(first);
    expect(await db.inspect.sandboxOperation.count({ where: { id: receipt.operationId } })).toBe(1);
    // The same key with different arguments is a conflict, never a second operation.
    const changed =
      name === "process_signal"
        ? { ...args[name], signal: "SIGINT" }
        : name === "process_list"
          ? { ...args[name], limit: 7 }
          : { ...args[name], path: "/home/user/other" };
    const conflict = await callMcpTool(a.principal, name, changed);
    expect(conflict, name).toMatchObject({
      isError: true,
      structuredContent: { error: { code: "sandbox.idempotency_conflict" } },
    });
  }
});

it("advances a real MCP command history cursor across a timestamp tie", async () => {
  const a = await owner();
  const reader = await a.mint(false, ["commands:read"]);
  const second = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: a.id,
      sandboxId: a.sandbox.id,
      generation: 1,
      kind: "RUN_COMMAND",
      state: "QUEUED",
      createdAt: a.command.createdAt,
      idempotencyKey: randomUUID(),
      requestBodyHash: a.command.requestBodyHash,
    },
  });
  const [older, newer] = [a.command.id, second.id].sort();
  expect(newer).toMatch(/^[a-z][a-z0-9]{23}$/);
  const args = { id: a.sandbox.id, all: true, limit: 1 };
  const before = await queued(a.sandbox.id);
  const first = await callMcpTool(reader, "process_list", args);
  expect(first.structuredContent).toEqual({
    result: {
      items: [expect.objectContaining({ operationId: newer })],
      nextCursor: expect.any(String),
    },
  });
  const { nextCursor } = (first.structuredContent as { result: { nextCursor: string } }).result;

  const { MCP_TOOLS } = await import("@wssp/api/mcp/tool-contracts");
  const tool = MCP_TOOLS.find(({ name }) => name === "process_list")!;
  const advertised = describedInput(tool)["~standard"].jsonSchema.input({
    target: "draft-2020-12",
  });
  const cursor = (advertised.properties as { cursor: { type: string; pattern: string } }).cursor;
  expect(cursor.type).toBe("string");
  expect(nextCursor).toHaveLength(66);
  expect(nextCursor).toMatch(new RegExp(cursor.pattern));
  expect(Buffer.from(nextCursor, "base64url").toString()).toContain(newer);

  const next = await callMcpTool(reader, "process_list", { ...args, cursor: nextCursor });
  expect(next.structuredContent).toEqual({
    result: { items: [expect.objectContaining({ operationId: older })], nextCursor: null },
  });
  for (const invalid of [
    { ...args, cursor: "a".repeat(129) },
    { ...args, cursor: "not-a-keyset" },
    { ...args, idempotencyKey: "history-key" },
    { ...args, operationId: newer },
    { ...args, all: false, cursor: nextCursor },
  ]) {
    const refused = await callMcpTool(reader, "process_list", invalid);
    expect(refused).toMatchObject({
      isError: true,
      structuredContent: { error: { code: "BAD_REQUEST" } },
    });
  }
  const denied = await a.mint(false, ["operations:read"]);
  expect(await callMcpTool(denied, "process_list", { ...args, cursor: nextCursor })).toEqual({
    isError: true,
    content: [{ type: "text", text: "Tool process_list not found" }],
  });
  expect(await queued(a.sandbox.id)).toBe(before);

  const expiresAt = new Date(Date.now() + 3_600_000);
  const census = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: a.id,
      sandboxId: a.sandbox.id,
      generation: 1,
      kind: "LIST_PROCESSES",
      state: "SUCCEEDED",
      dispatchAttempt: 1,
      resultVersion: 1,
      resultExpiresAt: expiresAt,
      idempotencyKey: randomUUID(),
      requestBodyHash: a.command.requestBodyHash,
    },
  });
  await db.inspect.sandboxOperationResult.create({
    data: {
      operationId: census.id,
      userId: a.id,
      sandboxId: a.sandbox.id,
      generation: 1,
      attempt: 1,
      version: 1,
      reservationBytes: 200,
      reservationState: "PUBLISHED",
      expiresAt,
      continuation: {
        lastKey: JSON.stringify([a.command.processStartedAt!.toISOString(), a.process.processId]),
        root: "/",
        depth: 1,
        limit: 1,
        generation: 1,
        kind: "LIST_PROCESSES",
      },
    },
  });
  const live = await callMcpTool(a.principal, "process_list", {
    id: a.sandbox.id,
    all: false,
    cursor: census.id,
    limit: 1,
    waitMs: 0,
    idempotencyKey: "live-page",
  });
  expect(live).toMatchObject({
    structuredContent: {
      result: { operationId: expect.any(String) },
      idempotencyKey: "live-page",
    },
  });
});

it("renews the owner's lease through the native service and replays the renewal", async () => {
  const a = await owner();
  const { sandbox_set_timeout: args } = calls(a.sandbox.id, a.process);
  const first = await callMcpTool(a.principal, "sandbox_set_timeout", args);
  expect(first).toMatchObject({
    structuredContent: { result: { sandboxId: a.sandbox.id }, idempotencyKey: args.idempotencyKey },
  });
  const renewed = await db.inspect.sandbox.findUniqueOrThrow({ where: { id: a.sandbox.id } });
  expect(renewed.leaseExpiresAt?.getTime()).toBeGreaterThan(Date.now() + 3_500_000);
  expect(await callMcpTool(a.principal, "sandbox_set_timeout", args)).toEqual(first);
  const conflict = await callMcpTool(a.principal, "sandbox_set_timeout", {
    ...args,
    timeoutMs: 60_000,
  });
  expect(conflict).toMatchObject({
    isError: true,
    structuredContent: { error: { code: "sandbox.idempotency_conflict" } },
  });
});

it("starts only a STOPPED sandbox: a READY one is refused like `wssp sandbox start`", async () => {
  const a = await owner();
  const reply = await callMcpTool(a.principal, "sandbox_start", { id: a.sandbox.id });
  expect(reply).toMatchObject({ isError: true });
  expect(
    await db.inspect.sandboxOperation.count({
      where: { sandboxId: a.sandbox.id, kind: "RECONNECT_SANDBOX" },
    }),
  ).toBe(0);
});
