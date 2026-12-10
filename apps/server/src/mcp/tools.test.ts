import { ORPCError } from "@orpc/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { beforeEach, expect, it, vi } from "vitest";

vi.mock("./tool-dispatch.js", () => ({ dispatchMcpTool: vi.fn() }));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));
vi.mock("@wssp/db", () => ({ default: {} }));

import {
  type SetupOutcome,
  type SetupReceiptRequest,
  SetupReceiptTaken,
} from "@wssp/api/sandbox/setup-receipts";
import { dispatchMcpTool } from "./tool-dispatch";
import { callMcpTool } from "./tools";

const dispatch = vi.mocked(dispatchMcpTool);
const p: ServicePrincipal = {
  kind: "sdkKey",
  credentialKind: "AGENT_TOKEN",
  keyId: "key",
  ownerId: "owner",
  expiresAt: null,
  resourceMode: "ALL_OWNED",
  ownSandboxesOnly: true,
  scopes: new Set(["sandboxes:create", "hosts:execute"]),
  allowedHostIds: "allOwned",
  allowedRevisionIds: "allOwned",
  allowedPoolIds: "allUsable",
};
beforeEach(() => {
  dispatch.mockReset().mockResolvedValue({ ok: true });
});
it("answers hidden tools exactly like unknown tools", async () => {
  const hidden = await callMcpTool(p, "sandbox_destroy", {});
  expect(hidden).toEqual({
    content: [{ type: "text", text: "Tool sandbox_destroy not found" }],
    isError: true,
  });
  expect(await callMcpTool(p, "missing", {})).toEqual({
    content: [{ type: "text", text: "Tool missing not found" }],
    isError: true,
  });
  expect(dispatch).not.toHaveBeenCalled();
});
it("generates a retry key once and preserves a supplied key in service input and result", async () => {
  const first = await callMcpTool(p, "host_command_run", { hostId: "host", script: "true" });
  expect(first).toMatchObject({ structuredContent: { idempotencyKey: expect.any(String) } });
  const sent = dispatch.mock.calls[0]![2] as { idempotencyKey: string };
  expect(first).toMatchObject({ structuredContent: { idempotencyKey: sent.idempotencyKey } });
  await callMcpTool(p, "host_command_run", {
    hostId: "host",
    script: "true",
    idempotencyKey: "stable-retry",
  });
  expect(dispatch.mock.calls[1]![2]).toMatchObject({ idempotencyKey: "stable-retry" });
});
it("preserves a generated key and retry hints on service errors without exposing internal error text", async () => {
  dispatch.mockRejectedValue(
    new ORPCError("CONFLICT", {
      message: "private SQL",
      data: { code: "host.node_offline", retryable: true, retryAfterSeconds: 7 },
    }),
  );
  const result = await callMcpTool(p, "host_command_run", {
    hostId: "host",
    script: "true",
    idempotencyKey: "retry",
  });
  expect(result).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: "host.node_offline",
        retryable: true,
        retryAfterSeconds: 7,
        idempotencyKey: "retry",
      },
    },
  });
  expect(JSON.stringify(result)).not.toContain("private SQL");
});
it("charges per-tool budgets before service dispatch and returns retryable rate errors", async () => {
  const result = await callMcpTool(
    p,
    "host_command_run",
    { hostId: "host", script: "true" },
    {
      hostCommandQuota: async () => {
        throw new ORPCError("TOO_MANY_REQUESTS", { data: { retryAfterSeconds: 10 } });
      },
    },
  );
  expect(result).toMatchObject({
    structuredContent: {
      error: { code: "TOO_MANY_REQUESTS", retryable: true, retryAfterSeconds: 10 },
    },
  });
  expect(dispatch).not.toHaveBeenCalled();
});

it("returns BAD_REQUEST for malformed retry keys without echoing them", async () => {
  const response = await callMcpTool(p, "host_command_run", {
    hostId: "host",
    script: "true",
    idempotencyKey: "bad key",
  });
  expect(response).toMatchObject({
    structuredContent: { error: { code: "BAD_REQUEST" } },
    isError: true,
  });
  expect(JSON.stringify(response)).not.toContain("bad key");
  expect(dispatch).not.toHaveBeenCalled();
});

const setup: ServicePrincipal = {
  ...p,
  scopes: new Set([
    "pools:read",
    "hosts:read",
    "templates:read",
    "templates:write",
    "setup:write",
    "hosts:execute",
  ]),
};
/**
 * The receipt table: the mocked service "commits" a receipt with its effect
 * whenever dispatch receives one; a taken key rolls back.
 */
function receipts() {
  const rows = new Map<string, { argsHash: string; outcome: SetupOutcome }>();
  const key = (r: SetupReceiptRequest) => `${r.tool}:${r.idempotencyKeyHash}`;
  return {
    rows,
    findReceipt: vi.fn(async (_: unknown, request: SetupReceiptRequest) => {
      return rows.get(key(request)) ?? null;
    }),
    commit(request: SetupReceiptRequest | undefined, outcome: SetupOutcome) {
      if (!request) return outcome;
      if (rows.has(key(request))) throw new SetupReceiptTaken();
      rows.set(key(request), { argsHash: request.argsHash, outcome });
      return outcome;
    },
  };
}
it("charges the setup budget for every setup:write tool and for no other tool", async () => {
  const setupQuota = vi.fn(async () => {});
  const table = receipts();
  const replay = { findReceipt: table.findReceipt, readPool: vi.fn(), authorize: vi.fn() };
  const calls: [string, Record<string, unknown>, boolean][] = [
    ["pool_list", {}, false],
    ["pool_get", { poolId: "pool" }, false],
    ["template_list", {}, false],
    ["template_get", { templateId: "tpl" }, false],
    ["host_command_run", { hostId: "host", script: "true" }, false],
    ["pool_create", { slug: "pool", label: "Pool" }, true],
    ["pool_update", { poolId: "pool", slug: "pool", label: "Pool" }, true],
    ["pool_delete", { poolId: "pool", confirm: "DELETE" }, true],
    ["pool_host_add", { poolId: "pool", hostId: "host" }, true],
    ["pool_host_update", { poolId: "pool", hostId: "host", enabled: false }, true],
    ["pool_host_remove", { poolId: "pool", hostId: "host" }, true],
    ["template_create", { slug: "tpl", label: "T", imageRef: "debian-12", hostId: "host" }, true],
    ["template_retire", { templateId: "tpl", confirm: "RETIRE" }, true],
    ["template_delete", { templateId: "tpl", confirm: "DELETE" }, true],
  ];
  for (const [name, args, charged] of calls) {
    setupQuota.mockClear();
    dispatch.mockResolvedValue({ poolId: "pool" });
    const result = await callMcpTool(setup, name, args, { setupQuota, replay });
    expect(result, name).not.toHaveProperty("isError");
    expect(setupQuota, name).toHaveBeenCalledTimes(charged ? 1 : 0);
    if (charged) expect(setupQuota).toHaveBeenCalledWith("key");
  }
});
it("refuses an over-budget setup write before the receipt lookup or the service", async () => {
  const table = receipts();
  const result = await callMcpTool(
    setup,
    "pool_delete",
    { poolId: "pool", confirm: "DELETE" },
    {
      setupQuota: async () => {
        throw new ORPCError("TOO_MANY_REQUESTS", { data: { retryAfterSeconds: 30 } });
      },
      replay: { findReceipt: table.findReceipt },
    },
  );
  expect(result).toMatchObject({
    structuredContent: { error: { code: "TOO_MANY_REQUESTS", retryAfterSeconds: 30 } },
  });
  expect(table.findReceipt).not.toHaveBeenCalled();
  expect(dispatch).not.toHaveBeenCalled();
});
it("replays a setup write with the same key and arguments without a second service call", async () => {
  const readPool = vi.fn().mockResolvedValue({ id: "pool", slug: "fresh" });
  const table = receipts();
  const replay = { findReceipt: table.findReceipt, readPool, authorize: vi.fn() };
  const args = { poolId: "pool", slug: "pool", label: "Renamed", idempotencyKey: "stable-setup" };
  dispatch.mockImplementation(async (_p, _name, _raw, _signal, receipt) =>
    table.commit(receipt, { poolId: "pool" }),
  );
  const first = await callMcpTool(setup, "pool_update", args, { setupQuota: vi.fn(), replay });
  expect(first).toMatchObject({
    structuredContent: {
      result: { poolId: "pool", pool: { slug: "fresh" } },
      idempotencyKey: "stable-setup",
    },
  });
  readPool.mockResolvedValue({ id: "pool", slug: "fresher" });
  const second = await callMcpTool(setup, "pool_update", args, { setupQuota: vi.fn(), replay });
  expect(second).toMatchObject({
    structuredContent: { result: { replayed: true, pool: { slug: "fresher" } } },
  });
  expect(dispatch).toHaveBeenCalledOnce();
  // The service received the receipt to record inside its write transaction.
  expect(dispatch.mock.calls[0]![4]).toMatchObject({ tool: "pool_update" });
  expect(JSON.stringify(dispatch.mock.calls[0]![4])).not.toContain("stable-setup");

  const conflict = await callMcpTool(
    setup,
    "pool_update",
    { ...args, label: "Other" },
    { setupQuota: vi.fn(), replay },
  );
  expect(conflict).toMatchObject({
    isError: true,
    structuredContent: {
      error: { code: "sandbox.idempotency_conflict", idempotencyKey: "stable-setup" },
    },
  });
  expect(dispatch).toHaveBeenCalledOnce();
});
it("concurrent same-key setup writes commit one effect; the other replays it", async () => {
  const table = receipts();
  const replay = { findReceipt: table.findReceipt, readPool: vi.fn(), authorize: vi.fn() };
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const effect = vi.fn();
  dispatch.mockImplementation(async (_p, _name, _raw, _signal, receipt) => {
    await gate;
    const outcome = table.commit(receipt, { templateId: "tpl" });
    effect();
    return outcome;
  });
  const args = { templateId: "tpl", confirm: "RETIRE", idempotencyKey: "retire-1" };
  const calls = [1, 2].map(() =>
    callMcpTool(setup, "template_retire", args, { setupQuota: vi.fn(), replay }),
  );
  await vi.waitFor(() => expect(dispatch).toHaveBeenCalledTimes(2));
  release();
  const results = await Promise.all(calls);
  expect(effect).toHaveBeenCalledOnce();
  expect(results.map((r) => r.structuredContent)).toEqual(
    expect.arrayContaining([
      { result: { templateId: "tpl", ok: true }, idempotencyKey: "retire-1" },
      { result: { replayed: true, templateId: "tpl", ok: true }, idempotencyKey: "retire-1" },
    ]),
  );
});
it("a receipt lost to a request still in flight is a retryable conflict", async () => {
  dispatch.mockRejectedValue(new SetupReceiptTaken());
  const result = await callMcpTool(
    setup,
    "pool_host_remove",
    { poolId: "pool", hostId: "host", idempotencyKey: "rm" },
    { setupQuota: vi.fn(), replay: { findReceipt: vi.fn(async () => null) } },
  );
  expect(result).toMatchObject({
    isError: true,
    structuredContent: { error: { code: "CONFLICT", retryable: true, retryAfterSeconds: 2 } },
  });
});
it("keeps template_create on its native receipt instead of a setup receipt", async () => {
  const table = receipts();
  dispatch.mockResolvedValue({ id: "receipt", state: "SUCCEEDED" });
  const result = await callMcpTool(
    setup,
    "template_create",
    { slug: "tpl", label: "T", imageRef: "debian-12", hostId: "host", idempotencyKey: "tc" },
    { setupQuota: vi.fn(), replay: { findReceipt: table.findReceipt } },
  );
  expect(result).toMatchObject({ structuredContent: { result: { id: "receipt" } } });
  expect(table.findReceipt).not.toHaveBeenCalled();
  expect(dispatch.mock.calls[0]![4]).toBeUndefined();
  expect(dispatch.mock.calls[0]![2]).toMatchObject({ idempotencyKey: "tc", hostId: "host" });
});
it("hides every setup tool from a credential without setup:write", async () => {
  const noSetup = {
    ...setup,
    scopes: new Set([...setup.scopes].filter((s) => s !== "setup:write")),
  };
  for (const name of [
    "pool_create",
    "pool_delete",
    "pool_host_add",
    "template_retire",
    "template_delete",
  ]) {
    expect(await callMcpTool(noSetup, name, {})).toEqual({
      content: [{ type: "text", text: `Tool ${name} not found` }],
      isError: true,
    });
  }
  expect(dispatch).not.toHaveBeenCalled();
});

const creator: ServicePrincipal = {
  ...p,
  scopes: new Set(["sandboxes:create", "sandboxes:manage"]),
};
it("accepts advertised name/value lists and the old map form for envs and metadata", async () => {
  const createQuota = vi.fn();
  const listed = await callMcpTool(
    creator,
    "sandbox_create",
    {
      template: "base",
      poolId: "pool",
      envs: [
        { name: "A", value: "1" },
        { name: "B", value: "2" },
      ],
      metadata: [{ name: "team", value: "x" }],
      offload: { mode: "after", afterMs: 60_000 },
      waitForCapacityMs: "unlimited",
    },
    { createQuota },
  );
  expect(listed).not.toHaveProperty("isError");
  expect(dispatch.mock.calls[0]![2]).toMatchObject({
    envs: { A: "1", B: "2" },
    metadata: { team: "x" },
    offload: { mode: "after", afterMs: 60_000 },
  });
  await callMcpTool(
    creator,
    "sandbox_create",
    { template: "base", poolId: "pool", envs: { A: "1" }, metadata: { team: "x" } },
    { createQuota },
  );
  expect(dispatch.mock.calls[1]![2]).toMatchObject({ envs: { A: "1" }, metadata: { team: "x" } });
});
it("answers BAD_REQUEST with the zod issue paths, never the refused values", async () => {
  const createQuota = vi.fn();
  const duplicate = await callMcpTool(
    creator,
    "sandbox_create",
    {
      template: "base",
      poolId: "pool",
      envs: [
        { name: "A", value: "secret-one" },
        { name: "A", value: "secret-two" },
      ],
    },
    { createQuota },
  );
  expect(duplicate).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: [{ path: ["envs", 1, "name"], message: expect.any(String) }],
      },
    },
  });
  expect(JSON.stringify(duplicate)).not.toContain("secret-");
  // The flat advertised offload still meets zod's exact branch: a mode without a delay refuses one.
  const refused = await callMcpTool(
    creator,
    "sandbox_create",
    { template: "base", poolId: "pool", offload: { mode: "on_stop", afterMs: 60_000 } },
    { createQuota },
  );
  expect(refused).toMatchObject({
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: expect.arrayContaining([expect.objectContaining({ path: ["offload"] })]),
      },
    },
  });
  // A rule only the description states (exactly one placement target) is still enforced.
  expect(
    await callMcpTool(
      creator,
      "sandbox_create",
      { template: "base", poolId: "pool", sandboxHostId: "host" },
      { createQuota },
    ),
  ).toMatchObject({
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: [{ path: [], message: "Choose exactly one placement target." }],
      },
    },
  });
  const badKey = await callMcpTool(creator, "sandbox_create", {
    template: "base",
    poolId: "pool",
    idempotencyKey: "bad key",
  });
  expect(badKey).toMatchObject({
    structuredContent: { error: { code: "BAD_REQUEST", issues: [{ path: ["idempotencyKey"] }] } },
  });
  expect(JSON.stringify(badKey)).not.toContain("bad key");
  expect(dispatch).not.toHaveBeenCalled();
});
it("accepts a strict-mode client's call with nulls for omitted fields", async () => {
  const createQuota = vi.fn();
  const result = await callMcpTool(
    creator,
    "sandbox_create",
    {
      template: "base",
      poolId: "pool",
      sandboxHostId: null,
      name: null,
      envs: null,
      metadata: null,
      offload: { mode: "on_stop", afterMs: null },
      network: null,
      waitForCapacityMs: null,
      idempotencyKey: null,
    },
    { createQuota },
  );
  expect(result).not.toHaveProperty("isError");
  const sent = dispatch.mock.calls[0]![2] as Record<string, unknown>;
  expect(sent).toMatchObject({ template: "base", poolId: "pool", offload: { mode: "on_stop" } });
  for (const field of ["sandboxHostId", "name", "envs", "metadata", "network", "waitForCapacityMs"])
    expect(sent, field).not.toHaveProperty(field);
  expect(sent.idempotencyKey).toEqual(expect.any(String));
});
it("points a refused list entry at the position the caller sent", async () => {
  const refused = await callMcpTool(
    creator,
    "sandbox_create",
    {
      template: "base",
      poolId: "pool",
      envs: [
        { name: "GOOD", value: "1" },
        { name: "1BAD", value: "2" },
      ],
    },
    { createQuota: vi.fn() },
  );
  expect(refused).toMatchObject({
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: expect.arrayContaining([expect.objectContaining({ path: ["envs", 1] })]),
      },
    },
  });
  expect(dispatch).not.toHaveBeenCalled();
});

it("refuses a host template with a fingerprint at tool input, naming imageRef (F1 plane parity)", async () => {
  const { TEMPLATE_IMAGE_TARGET_MESSAGE } = await import("@wssp/api/sandbox/template-input");
  const fingerprint = `sha256:${"a".repeat(64)}`;
  const result = await callMcpTool(
    setup,
    "template_create",
    { hostId: "host1", slug: "base", label: "Base", imageRef: fingerprint },
    { setupQuota: async () => {} },
  );
  expect(result).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: expect.arrayContaining([
          { path: ["imageRef"], message: TEMPLATE_IMAGE_TARGET_MESSAGE },
        ]),
      },
    },
  });
  expect(dispatch).not.toHaveBeenCalled();
});

it("answers a dispatch-level input refusal as BAD_REQUEST with issues, never an internal error", async () => {
  const { requestInput } = await import("../sandbox-api/errors.js");
  const { createTemplateInput } = await import("@wssp/api/sandbox/contracts");
  const { TEMPLATE_IMAGE_TARGET_MESSAGE } = await import("@wssp/api/sandbox/template-input");
  dispatch.mockImplementation(async () =>
    requestInput(createTemplateInput, {
      hostId: "host1",
      slug: "base",
      label: "Base",
      imageRef: `sha256:${"b".repeat(64)}`,
    }),
  );
  const result = await callMcpTool(p, "host_command_run", { hostId: "host", script: "true" });
  expect(result).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: "BAD_REQUEST",
        issues: [{ path: ["imageRef"], message: TEMPLATE_IMAGE_TARGET_MESSAGE }],
      },
    },
  });
  expect(JSON.stringify(result)).not.toContain("b".repeat(64));
});

it.each([
  [{ envs: { PRIVATE_MAP_KEY: ["PRIVATE_VALUE"] } }, ["envs"]],
  [
    {
      envs: [
        { name: "GOOD", value: "ok" },
        { name: "PRIVATE_MAP_KEY", value: ["PRIVATE_VALUE"] },
      ],
    },
    // envs is a record schema; an array-shaped value stops at that declared field.
    ["envs"],
  ],
  [{ envs: {}, PRIVATE_UNKNOWN_NAME: "PRIVATE_VALUE" }, []],
  [{ idempotencyKey: "PRIVATE KEY VALUE" }, ["idempotencyKey"]],
] as const)(
  "never echoes map keys, unknown names or invalid keys in issues: %j",
  async (bad, path) => {
    const result = await callMcpTool(
      creator,
      "sandbox_create",
      {
        template: "base",
        poolId: "pool",
        ...bad,
      },
      { createQuota: vi.fn() },
    );
    expect(result).toMatchObject({
      isError: true,
      structuredContent: {
        error: {
          code: "BAD_REQUEST",
          issues: expect.arrayContaining([
            expect.objectContaining({ path: [...path], message: expect.any(String) }),
          ]),
        },
      },
    });
    expect(JSON.stringify(result)).not.toContain("PRIVATE");
    expect(dispatch).not.toHaveBeenCalled();
  },
);
