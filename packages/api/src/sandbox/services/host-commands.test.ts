import { afterEach, beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: await (await import("@wssp/api/test/mock-prisma")).createMockPrisma(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: { BETTER_AUTH_SECRET: "host-poll-test" } }));
vi.mock("../budgets", () => ({ consumeSandboxWriteBudget: vi.fn() }));
vi.mock("../../lib/procedure-budget", () => ({ createProcedureBudget: () => vi.fn() }));
// These cases exercise the poll/audit race; authorization has its own service tests.
vi.mock("../../lib/sdk-key-access", () => ({
  authorizeServiceAction: vi.fn(),
  serviceProcedure: (_rules: unknown, handler: unknown) => handler,
}));
const { default: db } = await import("@wssp/db");
const { bindHostAccess, hostAccessError } = await import("../host-access");
const { getHostCommand } = await import("./host-commands");
const principal = {
  kind: "sdkKey" as const,
  credentialKind: "API" as const,
  keyId: "key",
  ownerId: "owner",
  ownSandboxesOnly: false,
  expiresAt: null,
  resourceMode: "ALL_OWNED" as const,
  scopes: new Set(["hosts:execute"] as const),
  allowedHostIds: "allOwned" as const,
  allowedRevisionIds: "allOwned" as const,
  allowedPoolIds: "allUsable" as const,
};
const poll = vi.fn();
const input = { hostId: "host", commandId: "a".repeat(22) };
const row = {
  state: "running",
  exitCode: null,
  reason: null,
  startedAt: new Date(1),
  finishedAt: null,
};
beforeEach(() => {
  vi.clearAllMocks();
  bindHostAccess({
    read: () => null,
    start: vi.fn(),
    poll,
    stdin: vi.fn(),
    cancel: vi.fn(),
    file: vi.fn(),
    lower: vi.fn(),
  });
});
afterEach(() => bindHostAccess(null));
it.each(["host.agent_access_off", "host.node_offline"] as const)(
  "rereads the audit after %s races the first read",
  async (code) => {
    db.hostAuditEvent.findFirst
      .mockResolvedValueOnce(row as never)
      .mockResolvedValueOnce({ ...row, state: "cancelled", finishedAt: new Date(2) } as never);
    poll.mockRejectedValue(hostAccessError(code));
    await expect(getHostCommand(principal, input)).resolves.toMatchObject({
      state: "cancelled",
      finishedAt: 2,
      stdout: { data: "" },
      stderr: { data: "" },
    });
    expect(db.hostAuditEvent.findFirst).toHaveBeenCalledTimes(2);
  },
);
it.each(["host.agent_access_off", "host.node_offline"] as const)(
  "preserves %s when the command is still running",
  async (code) => {
    db.hostAuditEvent.findFirst.mockResolvedValue(row as never);
    poll.mockRejectedValue(hostAccessError(code));
    await expect(getHostCommand(principal, input)).rejects.toMatchObject({ data: { code } });
  },
);
const nodeStatus = (state: string, extra: Record<string, unknown> = {}) => ({
  commandId: input.commandId,
  state,
  stdout: { offset: 0, data: "", dropped: false },
  stderr: { offset: 0, data: "", dropped: false },
  stdoutBytes: 0,
  stderrBytes: 0,
  ...extra,
});
// F-E: a finished command is never answered with host.node_offline.
it("returns an interrupted command's state, exit, reason and output from the node", async () => {
  db.hostAuditEvent.findFirst.mockResolvedValue({
    ...row,
    state: "interrupted",
    exitCode: 125,
    finishedAt: new Date(3),
  } as never);
  const interrupted = nodeStatus("interrupted", {
    exitCode: 125,
    reason: "supervisor_failed",
    finishedAt: 3,
    stdout: { offset: 0, data: "c28gZmFy", dropped: false },
    stdoutBytes: 6,
  });
  poll.mockResolvedValue(interrupted);
  await expect(getHostCommand(principal, input)).resolves.toEqual(interrupted);
  expect(poll).toHaveBeenCalledTimes(1);
});
it.each([
  ["the node is offline", () => poll.mockRejectedValue(hostAccessError("host.node_offline"))],
  ["agent access is off", () => poll.mockRejectedValue(hostAccessError("host.agent_access_off"))],
  ["the node no longer knows it", () => poll.mockResolvedValue(nodeStatus("unknown"))],
])("returns the recorded interrupted end when %s", async (_case, arrange) => {
  db.hostAuditEvent.findFirst.mockResolvedValue({
    ...row,
    state: "interrupted",
    exitCode: 125,
    reason: "disconnected",
    finishedAt: new Date(4),
  } as never);
  arrange();
  await expect(getHostCommand(principal, input)).resolves.toEqual({
    commandId: input.commandId,
    state: "interrupted",
    reason: "disconnected",
    exitCode: 125,
    startedAt: 1,
    finishedAt: 4,
    stdout: { offset: 0, data: "", dropped: false },
    stderr: { offset: 0, data: "", dropped: false },
    stdoutBytes: 0,
    stderrBytes: 0,
  });
  expect(db.hostAuditEvent.updateMany).not.toHaveBeenCalled();
});
it("never surfaces a reason that is not an end reason", async () => {
  db.hostAuditEvent.findFirst.mockResolvedValue({
    ...row,
    state: "cancelled",
    reason: "disconnected",
    finishedAt: new Date(5),
  } as never);
  poll.mockResolvedValue(nodeStatus("unknown"));
  const status = await getHostCommand(principal, input);
  expect(status.state).toBe("cancelled");
  expect(status).not.toHaveProperty("reason");
});
it("records the node's interrupt reason with the end state", async () => {
  db.hostAuditEvent.findFirst.mockResolvedValue(row as never);
  db.hostAuditEvent.updateMany.mockResolvedValue({ count: 1 } as never);
  poll.mockResolvedValue(
    nodeStatus("interrupted", { exitCode: 125, reason: "supervisor_failed", finishedAt: 6 }),
  );
  await getHostCommand(principal, input);
  expect(db.hostAuditEvent.updateMany).toHaveBeenCalledWith({
    where: expect.objectContaining({
      commandId: input.commandId,
      state: { in: ["running", "unknown"] },
    }),
    data: {
      state: "interrupted",
      exitCode: 125,
      reason: "supervisor_failed",
      finishedAt: new Date(6),
    },
  });
});
it("drops the node's interrupt reason when the command was recorded cancelled", async () => {
  db.hostAuditEvent.findFirst.mockResolvedValue({
    ...row,
    state: "cancelled",
    finishedAt: new Date(7),
  } as never);
  poll.mockResolvedValue(nodeStatus("interrupted", { reason: "policy_changed", finishedAt: 7 }));
  const status = await getHostCommand(principal, input);
  expect(status.state).toBe("cancelled");
  expect(status).not.toHaveProperty("reason");
});
