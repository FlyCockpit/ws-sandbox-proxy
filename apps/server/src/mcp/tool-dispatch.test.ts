import { createHash } from "node:crypto";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  create: vi.fn(),
  write: vi.fn(),
  commit: vi.fn(),
  listHosts: vi.fn(),
  runCommand: vi.fn(),
  getCommandOutput: vi.fn(),
  getResult: vi.fn(),
  ports: vi.fn(),
  getPool: vi.fn(),
  listPools: vi.fn(),
  listMembers: vi.fn(),
  listTemplates: vi.fn(),
  listRevisions: vi.fn(),
  captureSandbox: vi.fn(),
  createPool: vi.fn(),
  updatePool: vi.fn(),
  deletePool: vi.fn(),
  addMember: vi.fn(),
  updateMember: vi.fn(),
  removeMember: vi.fn(),
  getTemplate: vi.fn(),
  retireTemplate: vi.fn(),
  deleteTemplateFromAgent: vi.fn(),
  registerTemplate: vi.fn(),
  readOperation: vi.fn(),
  createReceipt: vi.fn(),
  statPath: vi.fn(),
  mkdir: vi.fn(),
  removePath: vi.fn(),
  movePath: vi.fn(),
  listProcesses: vi.fn(),
  listCommands: vi.fn(),
  authorize: vi.fn(),
  cancelCommand: vi.fn(),
  signalProcess: vi.fn(),
  setTimeout: vi.fn(),
  reconnect: vi.fn(),
  tunnelGet: vi.fn(),
  tunnelExpose: vi.fn(),
  tunnelClose: vi.fn(),
}));
vi.mock("@wssp/api/sandbox/services/operation-views", () => ({ listCommands: mocks.listCommands }));
vi.mock("../sandbox-api/operation-read.js", () => ({ readOperation: mocks.readOperation }));
vi.mock("../sandbox-transfers/runtime.js", () => ({ transferStore: () => mocks }));
vi.mock("../sandbox-transfers/http-admission.js", () => ({
  admitted: (_principal: unknown, work: () => Promise<unknown>) => work(),
}));
vi.mock("@wssp/api/sandbox/sdk-reads", () => ({
  sdkGetSandbox: vi.fn(),
  sdkListSandboxes: vi.fn(),
  sdkListHosts: mocks.listHosts,
  toHostDto: vi.fn(),
  sdkGetOperation: vi.fn(),
  sdkGetPool: mocks.getPool,
  sdkListPools: mocks.listPools,
  sdkListPoolMembers: mocks.listMembers,
  sdkListTemplates: mocks.listTemplates,
  sdkListTemplateRevisions: mocks.listRevisions,
}));
vi.mock("@wssp/api/sandbox/services/pools", () => ({
  createPool: mocks.createPool,
  updatePool: mocks.updatePool,
  deletePool: mocks.deletePool,
  addPoolMember: mocks.addMember,
  updatePoolMember: mocks.updateMember,
  removePoolMember: mocks.removeMember,
}));
vi.mock("@wssp/api/sandbox/services/templates", () => ({
  getTemplate: mocks.getTemplate,
  retireTemplate: mocks.retireTemplate,
  deleteTemplateFromAgent: mocks.deleteTemplateFromAgent,
}));
vi.mock("@wssp/api/sandbox/image-store/captures", () => ({
  captureSandbox: mocks.captureSandbox,
}));
vi.mock("@wssp/api/sandbox/sdk-mutations", () => ({
  writeStdinReceipt: vi.fn(),
  cancelOperationReceipt: mocks.cancelCommand,
  mutationOperationReceipt: mocks.createReceipt,
  registerTemplateFromAgentReceipt: mocks.registerTemplate,
}));
vi.mock("@wssp/api/sandbox/operation-results", () => ({ getOperationResult: mocks.getResult }));
vi.mock("@wssp/api/sandbox/services/sandboxes", () => ({
  createSandbox: vi.fn(),
  stopSandbox: vi.fn(),
  killSandbox: vi.fn(),
  runCommand: mocks.runCommand,
  getCommandOutput: mocks.getCommandOutput,
  readFile: vi.fn(),
  listDir: vi.fn(),
  statPath: mocks.statPath,
  mkdir: mocks.mkdir,
  removePath: mocks.removePath,
  movePath: mocks.movePath,
  listProcesses: mocks.listProcesses,
  signalProcess: mocks.signalProcess,
  setSandboxTimeout: mocks.setTimeout,
  reconnectSandbox: mocks.reconnect,
}));
vi.mock("@wssp/api/sandbox/services/hosts", () => ({ getHost: vi.fn() }));
vi.mock("@wssp/api/sandbox/tunnels/service", () => ({
  updateSandboxTunnelPorts: mocks.ports,
  getSandboxTunnel: mocks.tunnelGet,
  exposeSandboxTunnel: mocks.tunnelExpose,
  closeSandboxTunnel: mocks.tunnelClose,
}));
vi.mock("@wssp/api/sandbox/services/host-commands", () => ({
  runHostCommand: vi.fn(),
  getHostCommand: vi.fn(),
  cancelHostCommand: vi.fn(),
}));
vi.mock("@wssp/api/sandbox/services/host-queued", () => ({ queueHostCommand: vi.fn() }));
vi.mock("@wssp/api/sandbox/services/host-files", () => ({
  readHostFile: vi.fn(),
  listHostDir: vi.fn(),
  writeHostFile: vi.fn(),
  editHostFile: vi.fn(),
}));
vi.mock("@wssp/api/lib/sdk-key-access", () => ({
  authorizeServiceAction: mocks.authorize,
  AgentTokenPolicyBlockedError: class AgentTokenPolicyBlockedError extends Error {},
  authenticateAgentTokenSecret: vi.fn(),
  principalForMcpGrant: vi.fn(),
  recheckServicePrincipal: vi.fn(),
  authorityMoved: vi.fn(),
  isAuthorityMoved: () => false,
}));
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_URL: "https://public.example", CAPACITY_RETRY_AFTER_SECONDS: 5 },
}));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCredentialQuota: vi.fn(),
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", () => ({ default: {} }));

import { ORPCError } from "@orpc/server";
import { parseRequestInput } from "@wssp/api/lib/request-input";
import { MCP_TOOLS } from "@wssp/api/mcp/tool-contracts";
import { hostNotFound, poolNotFound } from "@wssp/api/sandbox/errors";
import { sdkListSandboxes } from "@wssp/api/sandbox/sdk-reads";
import { createMcpAuthenticator } from "./auth";
import { createMcpTransport } from "./handler";
import { dispatchMcpTool as dispatchValidatedMcpTool } from "./tool-dispatch";

const dispatchMcpTool: typeof dispatchValidatedMcpTool = async (principal, name, raw, ...options) =>
  dispatchValidatedMcpTool(
    principal,
    name,
    parseRequestInput(MCP_TOOLS.find((tool) => tool.name === name)!.input, raw, "Bad Request"),
    ...options,
  );

import { callMcpTool } from "./tools";

const p: ServicePrincipal = {
  kind: "sdkKey",
  credentialKind: "AGENT_TOKEN",
  keyId: "key",
  ownerId: "owner",
  expiresAt: null,
  resourceMode: "ALL_OWNED",
  ownSandboxesOnly: true,
  scopes: new Set([
    "hosts:read",
    "files:write",
    "commands:execute",
    "commands:read",
    "operations:read",
  ]),
  allowedHostIds: "allOwned",
  allowedRevisionIds: "allOwned",
  allowedPoolIds: "allUsable",
};
beforeEach(() => {
  vi.clearAllMocks();
  mocks.create.mockResolvedValue({ id: "transfer", receivedBytes: 0 });
  mocks.write.mockResolvedValue({});
  mocks.commit.mockResolvedValue({ operationId: "operation" });
});
it("uses the native upload store with separate reservation and commit keys and recovers a completed upload", async () => {
  const input = {
    id: "sandbox",
    path: "/workspace/file",
    content: "hello",
    idempotencyKey: "stable",
  };
  expect(await dispatchMcpTool(p, "file_write", input)).toEqual({ operationId: "operation" });
  expect(mocks.create).toHaveBeenCalledWith(
    p,
    expect.objectContaining({ idempotencyKey: "stable", totalBytes: 5, direction: "UPLOAD" }),
  );
  const commitKey = `mcp:${createHash("sha256").update("mcp-file-write-commit\0stable").digest("hex")}`;
  expect(mocks.commit).toHaveBeenCalledWith(
    p,
    "transfer",
    commitKey,
    createHash("sha256").update("hello").digest("hex"),
  );
  mocks.create.mockResolvedValue({ id: "transfer", receivedBytes: 5 });
  mocks.write.mockClear();
  await dispatchMcpTool(p, "file_write", input);
  expect(mocks.write).not.toHaveBeenCalled();
  expect(mocks.commit.mock.calls[1]![2]).toBe(commitKey);
});
it("filters host_list to owned hosts and retains native pagination", async () => {
  mocks.listHosts.mockResolvedValue({
    items: [
      { id: "own", agentAccess: { owned: true, hostCommands: true, hostFiles: false } },
      { id: "shared", agentAccess: { owned: false } },
    ],
    nextCursor: "cursor",
  });
  expect(await dispatchMcpTool(p, "host_list", { limit: 20 })).toEqual({
    items: [{ id: "own", agentAccess: { owned: true, hostCommands: true, hostFiles: false } }],
    nextCursor: "cursor",
  });
  expect(mocks.listHosts).toHaveBeenCalledWith(p, { limit: 20 });
});

it("runs the legacy auth matrix through real tool dispatch and filters shared hosts", async () => {
  const hostPage = {
    items: [
      { id: "own", agentAccess: { owned: true, hostCommands: true, hostFiles: false } },
      { id: "shared-private", agentAccess: { owned: false } },
    ],
    nextCursor: null,
  };
  mocks.listHosts.mockResolvedValue(hostPage);
  const transport = createMcpTransport({ keepAliveMs: 0 });
  const lookup = vi.fn(async (token: string): Promise<ServicePrincipal | null> => {
    if (token === "wssp_agent_valid") return p;
    if (token === "wssp_agent_no_grant") return { ...p, scopes: new Set() };
    return null;
  });
  const quota = vi.fn(async () => {});
  const authenticate = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport,
    authenticateAgent: lookup,
    quota,
  });
  const requests = [
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "legacy-security-test", version: "1" },
      },
    },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "host_list", arguments: { limit: 20 } },
    },
  ];
  const send = async (body: unknown, token?: string) => {
    const response = await authenticate(
      new Request("https://public.example/mcp", {
        method: "POST",
        headers: {
          host: "public.example",
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
      }),
    );
    return { response, text: await response.text() };
  };
  try {
    for (const token of [undefined, "wssp_agent_revoked"]) {
      mocks.listHosts.mockClear();
      quota.mockClear();
      for (const body of requests) {
        const { response, text } = await send(body, token);
        expect(response.status).toBe(401);
        expect(text).not.toMatch(/shared-private|"own"/);
      }
      expect(mocks.listHosts).not.toHaveBeenCalled();
      expect(quota).not.toHaveBeenCalled();
    }

    const noGrantInit = await send(requests[0], "wssp_agent_no_grant");
    expect(noGrantInit.response.status).toBe(200);
    expect(noGrantInit.text).toContain('"protocolVersion":"2025-06-18"');
    const noGrantList = await send(requests[1], "wssp_agent_no_grant");
    expect(noGrantList.response.status).toBe(200);
    expect(noGrantList.text).not.toContain('"name":"host_list"');
    const noGrantCall = await send(requests[2], "wssp_agent_no_grant");
    expect(noGrantCall.text).toContain("Tool host_list not found");
    expect(mocks.listHosts).not.toHaveBeenCalled();

    const init = await send(requests[0], "wssp_agent_valid");
    expect(init.response.status).toBe(200);
    expect(init.text).toContain('"protocolVersion":"2025-06-18"');
    const list = await send(requests[1], "wssp_agent_valid");
    expect(list.text).toContain('"name":"host_list"');
    const call = await send(requests[2], "wssp_agent_valid");
    expect(call.response.status).toBe(200);
    expect(call.response.headers.get("mcp-session-id")).toBeNull();
    expect(call.text).toContain('"id":"own"');
    expect(call.text).not.toContain("shared-private");
    expect(mocks.listHosts).toHaveBeenCalledExactlyOnceWith(p, { limit: 20 });
    expect(quota).toHaveBeenLastCalledWith(p.keyId);
  } finally {
    await transport.close();
  }
});
it("starts command_run once and returns its final output and exit result", async () => {
  mocks.runCommand.mockResolvedValue({ operationId: "command", state: "QUEUED" });
  mocks.getCommandOutput.mockResolvedValue({
    chunks: [],
    gaps: [],
    complete: true,
    nextCursor: null,
    hasMore: false,
  });
  mocks.getResult.mockResolvedValue({ result: { type: "command", exitCode: 0 } });
  expect(
    await dispatchMcpTool(p, "command_run", {
      id: "sandbox",
      script: "true",
      idempotencyKey: "stable",
      waitMs: 0,
    }),
  ).toMatchObject({ complete: true, result: { result: { exitCode: 0 } } });
  expect(mocks.runCommand).toHaveBeenCalledOnce();
  expect(mocks.getResult).toHaveBeenCalledWith(p, { operationId: "command" });
});

it("submits detached intent only from command_start", async () => {
  mocks.runCommand.mockResolvedValue({ operationId: "command", state: "QUEUED" });
  const request = { id: "sandbox", script: "true", idempotencyKey: "stable" };
  await dispatchMcpTool(p, "command_start", request);
  expect(mocks.runCommand).toHaveBeenCalledWith(p, { ...request, detached: true });
  await expect(
    dispatchMcpTool(p, "command_run", { ...request, detached: true, waitMs: 0 }),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
});

it("returns host_get from the shared host DTO projection", async () => {
  const { getHost } = await import("@wssp/api/sandbox/services/hosts");
  const { toHostDto } = await import("@wssp/api/sandbox/sdk-reads");
  const dto = {
    id: "own",
    agentAccess: {
      owned: true,
      hostCommands: true,
      hostFiles: false,
    },
  };
  vi.mocked(getHost).mockResolvedValue(dto as never);
  vi.mocked(toHostDto).mockReturnValue(dto as never);
  expect(await dispatchMcpTool(p, "host_get", { hostId: "own" })).toEqual(dto);
  expect(toHostDto).toHaveBeenCalledWith(dto);
});

it("sandbox_tunnel_ports calls the native port update and validates its body", async () => {
  const dto = { sandboxId: "sbx", ports: [3000, 5173], revision: 2, state: "pending" };
  mocks.ports.mockResolvedValue(dto);
  expect(await dispatchMcpTool(p, "sandbox_tunnel_ports", { id: "sbx", add: [5173] })).toEqual(dto);
  expect(mocks.ports).toHaveBeenCalledWith(p, { id: "sbx", add: [5173] });
  await expect(
    dispatchMcpTool(p, "sandbox_tunnel_ports", { id: "sbx", add: [3000], remove: [3000] }),
  ).rejects.toThrow();
  await expect(dispatchMcpTool(p, "sandbox_tunnel_ports", { id: "sbx" })).rejects.toThrow();
  expect(mocks.ports).toHaveBeenCalledTimes(1);
});

const setup: ServicePrincipal = {
  ...p,
  scopes: new Set(["pools:read", "hosts:read", "templates:read", "templates:write", "setup:write"]),
};
/** No prior setup receipt: every call reaches the (mocked) service. */
function memoryReplay() {
  return { findReceipt: async () => null, authorize: vi.fn() };
}
/** The receipt request a setup service receives as its third argument. */
const receipt = (tool: string) => ({
  receipt: {
    tool,
    idempotencyKeyHash: expect.stringMatching(/^[a-f0-9]{64}$/),
    argsHash: expect.stringMatching(/^[a-f0-9]{64}$/),
  },
});
const call = (name: string, args: Record<string, unknown>, principal = setup) =>
  callMcpTool(principal, name, args, { setupQuota: vi.fn(), replay: memoryReplay() });

it("pool_get includes member hosts only for a credential that also holds hosts:read", async () => {
  mocks.getPool.mockResolvedValue({ id: "pool", memberCount: 1 });
  mocks.listMembers.mockResolvedValue({ items: [{ id: "m", hostId: "own" }], nextCursor: null });
  expect(await dispatchMcpTool(setup, "pool_get", { poolId: "pool" })).toEqual({
    id: "pool",
    memberCount: 1,
    members: { items: [{ id: "m", hostId: "own" }], nextCursor: null },
  });
  expect(mocks.listMembers).toHaveBeenCalledWith(setup, "pool", { limit: 100 });
  mocks.listMembers.mockClear();
  const poolsOnly: ServicePrincipal = { ...setup, scopes: new Set(["pools:read"]) };
  expect(await dispatchMcpTool(poolsOnly, "pool_get", { poolId: "pool" })).toEqual({
    id: "pool",
    memberCount: 1,
  });
  expect(mocks.listMembers).not.toHaveBeenCalled();
});

it("maps pool writes onto the credential services and replies from a fresh /v1 pool read", async () => {
  mocks.createPool.mockResolvedValue({ id: "new", unlimitedLeaseForShares: true, deletedAt: null });
  mocks.getPool.mockResolvedValue({ id: "new", slug: "pool", memberCount: 0 });
  const created = await call("pool_create", { slug: "pool", label: "Pool", maxLeaseMs: null });
  expect(mocks.createPool).toHaveBeenCalledWith(
    setup,
    { slug: "pool", label: "Pool", maxLeaseMs: null },
    receipt("pool_create"),
  );
  expect(created).toMatchObject({
    structuredContent: { result: { poolId: "new", pool: { id: "new", slug: "pool" } } },
  });
  // The raw service row (sharing policy, internal columns) never reaches the agent.
  expect(JSON.stringify(created)).not.toMatch(/unlimitedLeaseForShares|deletedAt/);

  await call("pool_update", { poolId: "new", slug: "pool", label: "Renamed", ownHostsOnly: true });
  expect(mocks.updatePool).toHaveBeenCalledWith(
    setup,
    { id: "new", slug: "pool", label: "Renamed", ownHostsOnly: true },
    receipt("pool_update"),
  );
  expect(await call("pool_delete", { poolId: "new", confirm: "DELETE" })).toMatchObject({
    structuredContent: { result: { poolId: "new", ok: true } },
  });
  expect(mocks.deletePool).toHaveBeenCalledWith(setup, { id: "new" }, receipt("pool_delete"));

  await call("pool_host_add", { poolId: "pool", hostId: "own" });
  expect(mocks.addMember).toHaveBeenCalledWith(
    setup,
    { poolId: "pool", sandboxHostId: "own", enabled: true },
    receipt("pool_host_add"),
  );
  await call("pool_host_update", { poolId: "pool", hostId: "own", enabled: false });
  expect(mocks.updateMember).toHaveBeenCalledWith(
    setup,
    { poolId: "pool", sandboxHostId: "own", enabled: false },
    receipt("pool_host_update"),
  );
  expect(await call("pool_host_remove", { poolId: "pool", hostId: "own" })).toMatchObject({
    structuredContent: { result: { poolId: "pool", hostId: "own", ok: true } },
  });
  expect(mocks.removeMember).toHaveBeenCalledWith(
    setup,
    { poolId: "pool", sandboxHostId: "own" },
    receipt("pool_host_remove"),
  );
});

it("answers foreign, shared-with-me and missing pools with one identical error", async () => {
  const responses = [];
  for (const poolId of ["foreign", "shared-with-me", "missing"]) {
    mocks.updatePool.mockRejectedValueOnce(poolNotFound());
    mocks.deletePool.mockRejectedValueOnce(poolNotFound());
    mocks.addMember.mockRejectedValueOnce(poolNotFound());
    const args = { poolId, idempotencyKey: "same-key" };
    responses.push(
      [
        await call("pool_update", { ...args, slug: "s", label: "l" }),
        await call("pool_delete", { ...args, confirm: "DELETE" }),
        await call("pool_host_add", { ...args, hostId: "own" }),
      ].map((r) => JSON.stringify(r)),
    );
  }
  expect(responses[1]).toEqual(responses[0]);
  expect(responses[2]).toEqual(responses[0]);
  expect(responses[0]![0]).toContain("sandbox.pool_not_found");
  for (const text of responses.flat()) expect(text).not.toMatch(/foreign|shared-with-me|missing/);
});

it("answers foreign, contributed, non-allowlisted and missing hosts with one identical error", async () => {
  const responses = [];
  for (const hostId of ["foreign", "contributed", "not-allowlisted", "missing"]) {
    mocks.addMember.mockRejectedValueOnce(hostNotFound());
    mocks.updateMember.mockRejectedValueOnce(hostNotFound());
    mocks.removeMember.mockRejectedValueOnce(hostNotFound());
    const args = { poolId: "pool", hostId, idempotencyKey: "same-key" };
    responses.push(
      [
        await call("pool_host_add", args),
        await call("pool_host_update", { ...args, enabled: false }),
        await call("pool_host_remove", args),
      ].map((r) => JSON.stringify(r)),
    );
  }
  for (const response of responses.slice(1)) expect(response).toEqual(responses[0]);
  expect(responses[0]![0]).toContain("sandbox.host_not_found");
});

it("passes service refusals for pool-limited credentials through without detail", async () => {
  mocks.createPool.mockRejectedValue(
    new ORPCError("FORBIDDEN", {
      message:
        "This credential is limited to selected pools; creating pools needs access to all usable pools.",
    }),
  );
  const limited = { ...setup, allowedPoolIds: new Set(["pool"]) };
  const result = await call("pool_create", { slug: "pool", label: "Pool" }, limited);
  expect(result).toMatchObject({
    isError: true,
    structuredContent: { error: { code: "FORBIDDEN" } },
  });
  expect(mocks.createPool).toHaveBeenCalledWith(
    limited,
    { slug: "pool", label: "Pool" },
    receipt("pool_create"),
  );
  expect(mocks.getPool).not.toHaveBeenCalled();
});

it("routes template tools through the native services and receipt", async () => {
  mocks.getTemplate.mockResolvedValue({
    id: "tpl",
    userId: "owner",
    slug: "tpl",
    label: "Template",
    archivedAt: null,
    createdAt: new Date(0),
    updatedAt: new Date(0),
  });
  mocks.listRevisions.mockResolvedValue({ items: [], nextCursor: null });
  const template = await dispatchMcpTool(setup, "template_get", { templateId: "tpl" });
  expect(template).toEqual({
    id: "tpl",
    slug: "tpl",
    label: "Template",
    archivedAt: null,
    createdAt: new Date(0).toISOString(),
    updatedAt: new Date(0).toISOString(),
    revisions: { items: [], nextCursor: null },
  });
  expect(mocks.listRevisions).toHaveBeenCalledWith(setup, { templateId: "tpl", limit: 50 });

  mocks.registerTemplate.mockResolvedValue({ id: "receipt" });
  await dispatchMcpTool(setup, "template_create", {
    slug: "tpl",
    label: "Template",
    imageRef: "debian-12",
    hostId: "own",
    idempotencyKey: "tc",
  });
  expect(mocks.registerTemplate).toHaveBeenCalledWith(
    setup,
    expect.objectContaining({ hostId: "own", slug: "tpl", idempotencyKey: "tc" }),
  );
  // Native strictness survives the MCP retry-key wrapper: a misspelt field is refused, never dropped.
  mocks.registerTemplate.mockClear();
  expect(
    await call("template_create", {
      slug: "tpl",
      label: "Template",
      imageRef: "debian-12",
      hostId: "own",
      guestUID: 2000,
    }),
  ).toMatchObject({ isError: true, structuredContent: { error: { code: "BAD_REQUEST" } } });
  expect(mocks.registerTemplate).not.toHaveBeenCalled();
  mocks.retireTemplate.mockResolvedValue({ ok: true });
  expect(await call("template_retire", { templateId: "tpl", confirm: "RETIRE" })).toMatchObject({
    structuredContent: { result: { templateId: "tpl", ok: true } },
  });
  expect(mocks.retireTemplate).toHaveBeenCalledWith(
    setup,
    { id: "tpl" },
    receipt("template_retire"),
  );
  mocks.deleteTemplateFromAgent.mockResolvedValue({ id: "tpl", deleted: true });
  expect(await call("template_delete", { templateId: "tpl", confirm: "DELETE" })).toMatchObject({
    structuredContent: { result: { templateId: "tpl", ok: true } },
  });
  expect(mocks.deleteTemplateFromAgent).toHaveBeenCalledWith(
    setup,
    { id: "tpl" },
    receipt("template_delete"),
  );
});

it("sandbox_list forwards list filters and uses the shared default", async () => {
  vi.mocked(sdkListSandboxes).mockResolvedValue({ items: [], nextCursor: null });
  await dispatchMcpTool(p, "sandbox_list", {});
  expect(sdkListSandboxes).toHaveBeenLastCalledWith(p, { limit: 20 });
  await dispatchMcpTool(p, "sandbox_list", { states: ["READY"] });
  expect(sdkListSandboxes).toHaveBeenLastCalledWith(p, { limit: 20, states: ["READY"] });
  await dispatchMcpTool(p, "sandbox_list", { status: "all" });
  expect(sdkListSandboxes).toHaveBeenLastCalledWith(p, { limit: 20, status: "all" });
});
it("sandbox_create returns the create receipt with the sandbox to follow", async () => {
  mocks.createReceipt.mockResolvedValue({
    operationId: "op",
    state: "QUEUED",
    sandboxId: "sbx",
    name: "brave-otter",
  });
  expect(
    await dispatchMcpTool(p, "sandbox_create", {
      template: "base",
      poolId: "pool",
      idempotencyKey: "create-1",
    }),
  ).toEqual({ operationId: "op", state: "QUEUED", sandboxId: "sbx", name: "brave-otter" });
  expect(mocks.createReceipt).toHaveBeenCalledWith(p, "create-1", "sandboxes.create");
});
it("sandbox_capture passes defaults and the retry key to the native capture service", async () => {
  const input = { id: "sbx", defaultCpu: 4, defaultMemoryGiB: 8.25, idempotencyKey: "capture-1" };
  const receipt = { operationId: "op", state: "QUEUED" };
  mocks.captureSandbox.mockResolvedValue(receipt);
  expect(await dispatchMcpTool(p, "sandbox_capture", input)).toEqual(receipt);
  expect(mocks.captureSandbox).toHaveBeenCalledWith(p, input);
});
it("operation_get is the /v1 operation read with its long-poll", async () => {
  mocks.readOperation.mockResolvedValue({ id: "op", state: "SUCCEEDED" });
  const signal = new AbortController().signal;
  expect(
    await dispatchMcpTool(p, "operation_get", { operationId: "op", waitMs: 5_000 }, signal),
  ).toEqual({ id: "op", state: "SUCCEEDED" });
  expect(mocks.readOperation).toHaveBeenCalledWith(p, "op", 5_000, signal);
});

describe("CLI sandbox parity tools", () => {
  const scoped = (...scopes: string[]): ServicePrincipal => ({
    ...p,
    scopes: new Set(scopes) as ServicePrincipal["scopes"],
  });
  beforeEach(async () => {
    const { sdkGetOperation } = await import("@wssp/api/sandbox/sdk-reads");
    vi.mocked(sdkGetOperation).mockResolvedValue({ id: "op", state: "SUCCEEDED" } as never);
    mocks.getResult.mockResolvedValue({ operationId: "op", result: { type: "x" } });
  });
  it.each([
    ["file_stat", mocks.statPath, { path: "/etc/os-release" }, ["files:read"]],
    ["file_mkdir", mocks.mkdir, { path: "/home/user/data" }, ["files:write"]],
    [
      "file_remove",
      mocks.removePath,
      { path: "/home/user/data", recursive: true },
      ["files:write"],
    ],
    ["file_move", mocks.movePath, { path: "/a", destPath: "/b" }, ["files:read", "files:write"]],
    ["process_list", mocks.listProcesses, { limit: 10 }, ["commands:read"]],
  ] as const)(
    "%s queues the native operation with the caller's key and returns its result",
    async (name, service, args, scopes) => {
      service.mockResolvedValue({ operationId: "op", state: "QUEUED" });
      const full = scoped(...scopes, "operations:read");
      const input = { id: "sbx", ...args, idempotencyKey: "key-1", waitMs: 0 };
      expect(await dispatchMcpTool(full, name, input)).toEqual({
        operationId: "op",
        result: { type: "x" },
      });
      expect(service).toHaveBeenCalledWith(
        full,
        expect.objectContaining({ id: "sbx", ...args, idempotencyKey: "key-1" }),
      );
      expect(service.mock.calls[0]![1]).not.toHaveProperty("waitMs");
      expect(mocks.getResult).toHaveBeenCalledWith(full, { operationId: "op" });
      // Without the result read's scopes: the receipt only, never a result read.
      mocks.getResult.mockClear();
      expect(await dispatchMcpTool(scoped(...scopes), name, input)).toEqual({
        operationId: "op",
        state: "QUEUED",
      });
      expect(mocks.getResult).not.toHaveBeenCalled();
    },
  );
  it("file_move without files:read returns the receipt (its result needs both file scopes)", async () => {
    mocks.movePath.mockResolvedValue({ operationId: "op", state: "QUEUED" });
    const input = { id: "sbx", path: "/a", destPath: "/b", idempotencyKey: "k", waitMs: 0 };
    expect(
      await dispatchMcpTool(scoped("files:write", "operations:read"), "file_move", input),
    ).toEqual({ operationId: "op", state: "QUEUED" });
    expect(mocks.getResult).not.toHaveBeenCalled();
  });
  it("a pending or failed operation returns the receipt with the operation, not a result", async () => {
    const { sdkGetOperation } = await import("@wssp/api/sandbox/sdk-reads");
    vi.mocked(sdkGetOperation).mockResolvedValue({ id: "op", state: "FAILED" } as never);
    mocks.mkdir.mockResolvedValue({ operationId: "op", state: "QUEUED" });
    expect(
      await dispatchMcpTool(scoped("files:write", "operations:read"), "file_mkdir", {
        id: "sbx",
        path: "/x",
        idempotencyKey: "k",
        waitMs: 0,
      }),
    ).toEqual({ operationId: "op", state: "QUEUED", operation: { id: "op", state: "FAILED" } });
    expect(mocks.getResult).not.toHaveBeenCalled();
  });
  it("file_stat and process_list continue an earlier operation without queuing another", async () => {
    const full = scoped("files:read", "commands:read", "operations:read");
    await dispatchMcpTool(full, "file_stat", {
      id: "sbx",
      path: "/x",
      operationId: "op",
      waitMs: 0,
    });
    mocks.authorize.mockResolvedValue({ sandboxId: "sbx", operationKind: "LIST_PROCESSES" });
    await dispatchMcpTool(full, "process_list", { id: "sbx", operationId: "op", waitMs: 0 });
    expect(mocks.statPath).not.toHaveBeenCalled();
    expect(mocks.listProcesses).not.toHaveBeenCalled();
    expect(mocks.getResult).toHaveBeenCalledTimes(2);
  });
  it("binds live continuation to the sandbox and census kind", async () => {
    const principal = scoped("commands:read", "operations:read");
    for (const target of [
      { sandboxId: "other", operationKind: "LIST_PROCESSES" },
      { sandboxId: "sbx", operationKind: "RUN_COMMAND" },
    ]) {
      mocks.authorize.mockResolvedValue(target);
      await expect(
        dispatchMcpTool(principal, "process_list", { id: "sbx", operationId: "op" }),
      ).rejects.toMatchObject({ code: "NOT_FOUND" });
    }
    expect(mocks.getResult).not.toHaveBeenCalled();
    expect(mocks.listProcesses).not.toHaveBeenCalled();
  });

  it("returns direct history pages without a replay key or live operation", async () => {
    const principal = scoped("commands:read");
    mocks.listCommands.mockResolvedValue({ items: [], nextCursor: null });
    const response = await callMcpTool(principal, "process_list", {
      id: "sbx",
      all: true,
      limit: 2,
    });
    expect(response.structuredContent).toEqual({ result: { items: [], nextCursor: null } });
    expect(mocks.listCommands).toHaveBeenCalledWith(principal, {
      id: "sbx",
      limit: 2,
      cursor: undefined,
    });
    expect(mocks.listProcesses).not.toHaveBeenCalled();
  });

  it("checks the immutable command kind before attempting cancellation or replay", async () => {
    const principal = scoped("commands:execute", "operations:cancel");
    const request = { operationId: "op", idempotencyKey: "cancel" };
    mocks.authorize.mockResolvedValue({ operationKind: "GET_FILE" });
    await expect(dispatchMcpTool(principal, "command_cancel", request)).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
    expect(mocks.cancelCommand).not.toHaveBeenCalled();
    mocks.authorize.mockResolvedValue({ operationKind: "RUN_COMMAND" });
    mocks.cancelCommand.mockResolvedValue({ operationId: "receipt", state: "SUCCEEDED" });
    await expect(dispatchMcpTool(principal, "command_cancel", request)).resolves.toMatchObject({
      state: "SUCCEEDED",
    });
    expect(mocks.cancelCommand).toHaveBeenCalledWith(principal, request);
  });

  it("process_signal signals the listed process; SIGKILL returns its cancel receipt", async () => {
    const ref = { sandboxId: "sbx", generation: 1, processId: "proc", attempt: 1, pid: 42 };
    const full = scoped("commands:execute", "operations:cancel", "operations:read");
    mocks.signalProcess.mockResolvedValue({ operationId: "op", state: "QUEUED" });
    expect(
      await dispatchMcpTool(full, "process_signal", {
        process: ref,
        signal: "SIGTERM",
        idempotencyKey: "sig",
        waitMs: 0,
      }),
    ).toEqual({ operationId: "op", result: { type: "x" } });
    expect(mocks.signalProcess).toHaveBeenCalledWith(full, {
      process: ref,
      signal: "SIGTERM",
      idempotencyKey: "sig",
    });
    mocks.getResult.mockClear();
    mocks.signalProcess.mockResolvedValue({ operationId: "cancel", state: "CANCELLED" });
    expect(
      await dispatchMcpTool(full, "process_signal", {
        process: ref,
        signal: "SIGKILL",
        idempotencyKey: "kill",
        waitMs: 0,
      }),
    ).toEqual({ operationId: "cancel", state: "CANCELLED" });
    expect(mocks.getResult).not.toHaveBeenCalled();
  });
  it("sandbox_set_timeout renews through the native service and receipt", async () => {
    mocks.createReceipt.mockResolvedValue({
      operationId: "op",
      state: "SUCCEEDED",
      sandboxId: "sbx",
    });
    expect(
      await dispatchMcpTool(p, "sandbox_set_timeout", {
        id: "sbx",
        timeoutMs: 3_600_000,
        idempotencyKey: "lease",
      }),
    ).toEqual({ operationId: "op", state: "SUCCEEDED", sandboxId: "sbx" });
    expect(mocks.setTimeout).toHaveBeenCalledWith(p, {
      id: "sbx",
      timeoutMs: 3_600_000,
      idempotencyKey: "lease",
    });
    expect(mocks.createReceipt).toHaveBeenCalledWith(p, "lease", "sandboxes.setTimeout", {
      sandboxId: "sbx",
    });
  });
  it("sandbox_start is the CLI's cold start, with or without a new lease", async () => {
    mocks.reconnect.mockResolvedValue({ operationId: "op", state: "QUEUED" });
    await dispatchMcpTool(p, "sandbox_start", { id: "sbx", idempotencyKey: "s1" });
    expect(mocks.reconnect).toHaveBeenLastCalledWith(p, {
      id: "sbx",
      mode: "cold",
      idempotencyKey: "s1",
    });
    await dispatchMcpTool(p, "sandbox_start", { id: "sbx", timeoutMs: 0, idempotencyKey: "s2" });
    expect(mocks.reconnect).toHaveBeenLastCalledWith(p, {
      id: "sbx",
      mode: "cold",
      timeoutMs: 0,
      idempotencyKey: "s2",
    });
  });
  it("tunnel tools call the native tunnel services with exactly the CLI's arguments", async () => {
    await dispatchMcpTool(p, "sandbox_tunnel_get", { id: "sbx" });
    expect(mocks.tunnelGet).toHaveBeenCalledWith(p, { id: "sbx" });
    await dispatchMcpTool(p, "sandbox_tunnel_expose", { id: "sbx" });
    await dispatchMcpTool(p, "sandbox_tunnel_expose", { id: "sbx", ports: [3000] });
    expect(mocks.tunnelExpose.mock.calls).toEqual([
      [p, { id: "sbx" }],
      [p, { id: "sbx", ports: [3000] }],
    ]);
    await dispatchMcpTool(p, "sandbox_tunnel_close", { id: "sbx" });
    expect(mocks.tunnelClose).toHaveBeenCalledWith(p, { id: "sbx" });
  });
  it("tunnel tools neither take nor echo an idempotency key (the native call has none)", async () => {
    const tunnel = scoped("sandboxes:tunnel");
    mocks.tunnelClose.mockResolvedValue({ sandboxId: "sbx", state: "closed" });
    const reply = await callMcpTool(tunnel, "sandbox_tunnel_close", { id: "sbx" });
    expect(reply).toEqual({
      content: [
        { type: "text", text: JSON.stringify({ result: { sandboxId: "sbx", state: "closed" } }) },
      ],
      structuredContent: { result: { sandboxId: "sbx", state: "closed" } },
    });
    const refused = await callMcpTool(tunnel, "sandbox_tunnel_close", {
      id: "sbx",
      idempotencyKey: "k",
    });
    expect(refused).toMatchObject({ isError: true });
    expect(mocks.tunnelClose).toHaveBeenCalledOnce();
  });
  it("keyed parity tools generate and return a key, and sandbox_start spends the create budget", async () => {
    mocks.reconnect.mockResolvedValue({ operationId: "op", state: "QUEUED" });
    const createQuota = vi.fn();
    const reply = (await callMcpTool(
      scoped("sandboxes:manage"),
      "sandbox_start",
      { id: "sbx" },
      {
        createQuota,
      },
    )) as { structuredContent: { idempotencyKey: string } };
    expect(reply.structuredContent.idempotencyKey).toMatch(/^[0-9a-f-]{36}$/);
    expect(createQuota).toHaveBeenCalledWith("key");
    expect(mocks.reconnect).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ idempotencyKey: reply.structuredContent.idempotencyKey }),
    );
  });
});
