import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: await (await import("@wssp/api/test/mock-prisma")).createMockPrisma(),
}));
const { default: prisma } = await import("@wssp/db");
const db = prisma as unknown as import("../test/mock-prisma").MockPrisma;
const {
  claimSetupReceipt,
  findSetupReceipt,
  recordSetupReceipt,
  SETUP_RECEIPT_TTL_MS,
  SetupReceiptTaken,
  setupReceiptRequest,
  withSetupReceipt,
} = await import("./setup-receipts");

const agent = {
  kind: "sdkKey" as const,
  credentialKind: "AGENT_TOKEN" as const,
  ownSandboxesOnly: true,
  expiresAt: null,
  keyId: "key",
  ownerId: "owner",
  resourceMode: "ALL_OWNED" as const,
  scopes: new Set(["setup:write"]) as never,
  allowedHostIds: "allOwned" as const,
  allowedRevisionIds: "allOwned" as const,
  allowedPoolIds: "allUsable" as const,
};
const request = setupReceiptRequest("pool_delete", { poolId: "pool", idempotencyKey: "secret" });
const now = new Date("2030-01-01T00:00:00Z");
const tx = prisma as never;
const unique = {
  sdkKeyId_tool_idempotencyKeyHash: {
    sdkKeyId: "key",
    tool: "pool_delete",
    idempotencyKeyHash: request.idempotencyKeyHash,
  },
};

beforeEach(() => vi.clearAllMocks());

it("looks up only the credential's own live receipt and returns ids only", async () => {
  db.mcpSetupReceipt.findUnique.mockResolvedValue({
    userId: "owner",
    argsHash: request.argsHash,
    outcome: { poolId: "pool", label: "never returned" },
    expiresAt: new Date(now.getTime() + 1),
  } as never);
  expect(await findSetupReceipt(agent, request, now)).toEqual({
    argsHash: request.argsHash,
    outcome: { poolId: "pool" },
  });
  expect(db.mcpSetupReceipt.findUnique).toHaveBeenCalledWith({
    where: unique,
    select: { userId: true, argsHash: true, outcome: true, expiresAt: true },
  });
  // Expired (awaiting the sweep) is absent.
  db.mcpSetupReceipt.findUnique.mockResolvedValue({
    userId: "owner",
    argsHash: request.argsHash,
    outcome: {},
    expiresAt: now,
  } as never);
  expect(await findSetupReceipt(agent, request, now)).toBeNull();
});

it("refuses non-agent principals: receipts belong to MCP credentials", async () => {
  for (const owner of [
    { kind: "session" as const, ownerId: "owner" },
    { ...agent, credentialKind: "API" as const },
  ])
    await expect(findSetupReceipt(owner, request)).rejects.toMatchObject({ code: "FORBIDDEN" });
  expect(db.mcpSetupReceipt.findUnique).not.toHaveBeenCalled();
});

it("a claim drops this key's expired receipt, then refuses a live one", async () => {
  db.mcpSetupReceipt.findFirst.mockResolvedValueOnce(null);
  await claimSetupReceipt(tx, agent, request, now);
  expect(db.mcpSetupReceipt.deleteMany).toHaveBeenCalledWith({
    where: { ...unique.sdkKeyId_tool_idempotencyKeyHash, expiresAt: { lte: now } },
  });
  db.mcpSetupReceipt.findFirst.mockResolvedValueOnce({ id: "live" } as never);
  await expect(claimSetupReceipt(tx, agent, request, now)).rejects.toBeInstanceOf(
    SetupReceiptTaken,
  );
});

it("records hashes and ids with a 24-hour expiry; a unique violation is SetupReceiptTaken", async () => {
  await recordSetupReceipt(tx, agent, request, { poolId: "pool" }, now);
  expect(db.mcpSetupReceipt.create).toHaveBeenCalledWith({
    data: {
      userId: "owner",
      sdkKeyId: "key",
      tool: "pool_delete",
      idempotencyKeyHash: request.idempotencyKeyHash,
      argsHash: request.argsHash,
      outcome: { poolId: "pool" },
      expiresAt: new Date(now.getTime() + SETUP_RECEIPT_TTL_MS),
    },
    select: { id: true },
  });
  expect(JSON.stringify(db.mcpSetupReceipt.create.mock.calls)).not.toContain("secret");
  db.mcpSetupReceipt.create.mockRejectedValueOnce(Object.assign(new Error(), { code: "P2002" }));
  await expect(recordSetupReceipt(tx, agent, request, {}, now)).rejects.toBeInstanceOf(
    SetupReceiptTaken,
  );
  const other = new Error("db down");
  db.mcpSetupReceipt.create.mockRejectedValueOnce(other);
  await expect(recordSetupReceipt(tx, agent, request, {}, now)).rejects.toBe(other);
});

it("without a request the hook is just the work: no receipt reads or writes", async () => {
  const work = vi.fn(async () => "done");
  expect(await withSetupReceipt(tx, agent, undefined, () => ({}), work)).toBe("done");
  expect(db.mcpSetupReceipt.findFirst).not.toHaveBeenCalled();
  expect(db.mcpSetupReceipt.create).not.toHaveBeenCalled();
});

it("a failing write records no receipt", async () => {
  db.mcpSetupReceipt.findFirst.mockResolvedValueOnce(null);
  const failure = new Error("write failed");
  await expect(
    withSetupReceipt(
      tx,
      agent,
      request,
      () => ({}),
      async () => Promise.reject(failure),
    ),
  ).rejects.toBe(failure);
  expect(db.mcpSetupReceipt.create).not.toHaveBeenCalled();
});
