import { beforeEach, describe, expect, it, vi } from "vitest";
import { mockDeep } from "vitest-mock-extended";

vi.mock("@wssp/db", () => ({ default: mockDeep() }));
vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
// Pool write budgets are covered by budgets.test.ts; here only when they are spent.
const budget = vi.hoisted(() => vi.fn(async (_ownerId: string, _family: string) => {}));
vi.mock("../budgets", async (original) => ({
  ...(await original<typeof import("../budgets")>()),
  consumeSandboxWriteBudget: budget,
}));
vi.mock("rate-limiter-flexible", async (original) => {
  const actual = await original<typeof import("rate-limiter-flexible")>();
  return { ...actual, RateLimiterRedis: actual.RateLimiterMemory };
});

const { default: prisma } = await import("@wssp/db");
const { previewLeaseLowering } = await import("./pools");
const db = prisma as unknown as {
  sandboxPool: { findFirst: ReturnType<typeof vi.fn> };
  $queryRaw: ReturnType<typeof vi.fn>;
};

beforeEach(() => {
  db.sandboxPool.findFirst.mockResolvedValue({ id: "pool-1", userId: "owner" });
  db.$queryRaw.mockResolvedValue([]);
});

it("unit (mocked Prisma; real-DB counts: lease-enforcement.pg.test.ts) — the lowering preview spends an owner-scoped budget before querying, so one batched request cannot run it unbounded", async () => {
  const owner = { kind: "session" as const, ownerId: "owner" };
  const input = { scope: "pool" as const, poolId: "pool-1", maxLeaseMs: 3_600_000 };
  // One batch carrying more calls than the budget: the excess is refused.
  const outcomes = await Promise.allSettled(
    Array.from({ length: 31 }, () => previewLeaseLowering(owner, input)),
  );
  const refused = outcomes.filter((o) => o.status === "rejected");
  expect(outcomes.filter((o) => o.status === "fulfilled")).toHaveLength(30);
  expect(refused).toHaveLength(1);
  expect((refused[0] as PromiseRejectedResult).reason).toMatchObject({
    code: "TOO_MANY_REQUESTS",
  });
  // The refused call never reached the database.
  expect(db.sandboxPool.findFirst).toHaveBeenCalledTimes(30);
  // Another owner has an independent budget.
  await expect(
    previewLeaseLowering({ kind: "session", ownerId: "other" }, input),
  ).rejects.toMatchObject({ code: "NOT_FOUND" });
});

it("unit (mocked Prisma) — pool card summaries: owner-scoped aggregates per pool, in a constant number of queries", async () => {
  const { poolCardSummaries } = await import("./pools");
  const deep = prisma as unknown as {
    sandboxPoolMember: { groupBy: ReturnType<typeof vi.fn> };
    share: { groupBy: ReturnType<typeof vi.fn> };
  };
  deep.sandboxPoolMember.groupBy.mockResolvedValue([
    { poolId: "a", enabled: true, _count: { _all: 2 } },
    { poolId: "a", enabled: false, _count: { _all: 1 } },
  ]);
  deep.share.groupBy.mockResolvedValue([{ poolId: "a", _count: { _all: 3 } }]);
  db.$queryRaw.mockReset();
  db.$queryRaw.mockImplementation(async (strings: TemplateStringsArray) =>
    strings.join("?").includes("bool_or")
      ? [{ poolId: "a", max: 86_400_000, zero: false }]
      : [{ poolId: "a", memory: 98_304n, vcpu: 96n, connected: 1 }],
  );
  const owner = { kind: "session" as const, ownerId: "owner" };
  const summaries = await poolCardSummaries(owner, [
    { id: "a", maxLeaseMs: null },
    { id: "b", maxLeaseMs: 3_600_000 },
  ]);
  expect(summaries.get("a")).toEqual({
    hosts: { total: 3, enabled: 2, connected: 1 },
    people: 3,
    capacity: { memoryMiB: 98_304, vcpu: 96 },
    lease: { maxTimeoutMs: 86_400_000, timeoutZero: false },
  });
  // A pool with no usable host still answers, bounded by its own limit.
  expect(summaries.get("b")).toMatchObject({
    hosts: { total: 0, enabled: 0, connected: 0 },
    people: 0,
    capacity: { memoryMiB: 0, vcpu: 0 },
    lease: { maxTimeoutMs: 3_600_000 },
  });
  expect(deep.sandboxPoolMember.groupBy).toHaveBeenCalledWith(
    expect.objectContaining({
      where: { poolId: { in: ["a", "b"] }, userId: "owner", removedAt: null },
    }),
  );
  expect(deep.share.groupBy).toHaveBeenCalledWith(
    expect.objectContaining({ where: { poolId: { in: ["a", "b"] }, ownerUserId: "owner" } }),
  );
  expect(db.$queryRaw).toHaveBeenCalledTimes(2);
  expect(await poolCardSummaries(owner, [])).toEqual(new Map());
});

describe("unit (mocked Prisma; real-DB matrix: pools.pg.test.ts) — pool setup by MCP credentials (setup:write)", () => {
  const SETUP = ["pools:read", "hosts:read", "setup:write"];
  const deep = prisma as unknown as Record<string, Record<string, ReturnType<typeof vi.fn>>> & {
    $transaction: ReturnType<typeof vi.fn>;
  };
  /** A revalidating credential row; `poolIds` makes it a selected-pools grant. */
  function credential(
    kind: "API" | "AGENT_TOKEN" | "OAUTH_GRANT",
    over: {
      scopes?: string[];
      poolIds?: string[];
      hostIds?: string[];
      revokedAt?: Date;
      expiresAt?: Date;
    } = {},
  ) {
    const row = {
      id: `key-${kind}`,
      userId: "owner",
      kind,
      ownSandboxesOnly: true,
      resourceMode: over.hostIds ? "ALLOWLIST" : "ALL_OWNED",
      poolMode: over.poolIds ? "SELECTED" : "ALL_USABLE",
      scopes: over.scopes ?? SETUP,
      revokedAt: over.revokedAt ?? null,
      expiresAt: over.expiresAt ?? new Date(Date.now() + 86_400_000),
      HostAllowlist: (over.hostIds ?? []).map((sandboxHostId) => ({
        sandboxHostId,
        SandboxHost: { userId: "owner" },
      })),
      RevisionAllowlist: [],
      PoolAllowlist: (over.poolIds ?? []).map((poolId) => ({ poolId })),
      User: {
        banned: false,
        banExpires: null,
        deletionRequestedAt: null,
        twoFactorEnabled: true,
        createdAt: new Date("2020-01-01"),
        role: "user",
      },
    };
    deep.sdkKey!.findUnique!.mockResolvedValue(row);
    return {
      kind: "sdkKey" as const,
      credentialKind: kind,
      ownSandboxesOnly: true,
      expiresAt: row.expiresAt,
      keyId: row.id,
      ownerId: "owner",
      resourceMode: row.resourceMode as "ALL_OWNED" | "ALLOWLIST",
      scopes: new Set(row.scopes) as never,
      allowedHostIds: over.hostIds ? new Set(over.hostIds) : ("allOwned" as const),
      allowedRevisionIds: "allOwned" as const,
      allowedPoolIds: over.poolIds ? new Set(over.poolIds) : ("allUsable" as const),
    };
  }
  /** Authorization finds the pool as owned or shared-with-me (canUse). */
  function poolSeenAs(visibility: "owned" | "shared" | "missing") {
    deep.sandboxPool!.findFirst!.mockImplementation(async (args: { where: object }) => {
      if (visibility === "missing") return null;
      // The entry gate's owned-or-shared query uses OR; visiblePool is owner-only (AND).
      const ownerOnly = "AND" in args.where;
      return ownerOnly && visibility === "shared" ? null : { id: "pool-1", userId: "owner" };
    });
  }

  beforeEach(() => {
    vi.clearAllMocks();
    deep.appSetting!.findMany!.mockResolvedValue([]);
    deep.sdkKeyPoolAllowlist!.findMany!.mockResolvedValue([]);
    deep.user!.findUnique!.mockResolvedValue({ deletionRequestedAt: null });
    deep.$transaction.mockImplementation(async (work: (tx: unknown) => unknown) => work(prisma));
    db.$queryRaw.mockResolvedValue([]);
  });

  it("a kind API key never sets up pools, even if a row somehow held setup:write", async () => {
    const { createPool, deletePool, removePoolMember } = await import("./pools");
    poolSeenAs("owned");
    const key = credential("API");
    for (const call of [
      () => createPool(key, { slug: "p", label: "P" }),
      () => deletePool(credential("API"), { id: "pool-1" }),
      () => removePoolMember(credential("API"), { poolId: "pool-1", sandboxHostId: "host-1" }),
    ])
      await expect(call()).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(deep.$transaction).not.toHaveBeenCalled();
    expect(deep.sandboxHost!.findFirst).not.toHaveBeenCalled();
  });

  it("creating a pool needs all usable pools; sharing lifetime policy stays human", async () => {
    const { createPool, updatePool } = await import("./pools");
    await expect(
      createPool(credential("AGENT_TOKEN", { poolIds: ["pool-1"] }), { slug: "p", label: "P" }),
    ).rejects.toMatchObject({
      code: "FORBIDDEN",
      message:
        "This credential is limited to selected pools; creating pools needs access to all usable pools.",
    });
    await expect(
      createPool(credential("OAUTH_GRANT"), {
        slug: "p",
        label: "P",
        unlimitedLeaseForShares: true,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    poolSeenAs("owned");
    await expect(
      updatePool(credential("AGENT_TOKEN"), {
        id: "pool-1",
        slug: "p",
        label: "P",
        unlimitedLeaseForShares: false,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(deep.$transaction).not.toHaveBeenCalled();
  });

  it("an agent creates a pool for its owner and the request survives its own authority change", async () => {
    const { createPool } = await import("./pools");
    deep.sandboxPool!.create!.mockResolvedValue({ id: "pool-new", slug: "p" });
    const agent = credential("AGENT_TOKEN");
    await expect(createPool(agent, { slug: "p", label: "P" })).resolves.toEqual({
      id: "pool-new",
      slug: "p",
    });
    expect(deep.sandboxPool!.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: { slug: "p", label: "P", userId: "owner" } }),
    );
    // Entry authorization, the locked check inside the transaction, then the
    // re-authorization after its own hold.
    expect(deep.sdkKey!.findUnique).toHaveBeenCalledTimes(3);
    // Lock order inside the transaction: shared governance (global policy) →
    // owner → credential key → placement(31).
    const locks = db.$queryRaw.mock.calls.map((call) => (call[0] as string[]).join("?"));
    const policy = locks.findIndex((sql) => sql.includes("pg_advisory_xact_lock_shared(490049"));
    const owner = locks.findIndex((sql) => sql.includes('FROM "user"'));
    const key = locks.findIndex((sql) => sql.includes("FROM sdk_key"));
    const placement = locks.findIndex((sql) => sql.includes("pg_advisory_xact_lock("));
    expect(policy).toBe(0);
    expect(owner).toBeGreaterThan(policy);
    expect(key).toBeGreaterThan(owner);
    expect(placement).toBeGreaterThan(key);
    expect(locks[key]).toContain("FOR SHARE");
  });

  it("a revocation or narrowing that lands before the transaction refuses inside it; nothing is written", async () => {
    const { updatePool, deletePool, removePoolMember, updatePoolMember } = await import("./pools");
    poolSeenAs("owned");
    deep.sandboxHost!.findFirst!.mockResolvedValue({ id: "host-1" });
    deep.sandboxHost!.findUnique!.mockResolvedValue({ userId: "owner" });
    const target = { poolId: "pool-1", sandboxHostId: "host-1" };
    // Each is a durable refusal, never the retryable key.authority_changed.
    const changes = [
      // Revoked while the request waited on its budget.
      [() => credential("AGENT_TOKEN", { revokedAt: new Date() }), "FORBIDDEN"],
      // Pool allowlist narrowed to another pool: the pool is hidden.
      [() => credential("AGENT_TOKEN", { poolIds: ["pool-2"] }), "NOT_FOUND"],
      // setup:write removed (an OAuth re-consent or a narrowed token).
      [() => credential("AGENT_TOKEN", { scopes: ["pools:read", "hosts:read"] }), "FORBIDDEN"],
    ] as const;
    for (const [change, refusal] of changes)
      for (const call of [
        () => updatePool(credential("AGENT_TOKEN"), { id: "pool-1", slug: "p", label: "P" }),
        () => deletePool(credential("AGENT_TOKEN"), { id: "pool-1" }),
        () => updatePoolMember(credential("AGENT_TOKEN"), { ...target, enabled: false }),
        () => removePoolMember(credential("AGENT_TOKEN"), target),
      ]) {
        budget.mockImplementationOnce(async () => {
          change();
        });
        const error = await call().catch((e: unknown) => e);
        expect(error).toMatchObject({ code: refusal });
      }
    expect(deep.$transaction).toHaveBeenCalled();
    expect(deep.sandboxPool!.update).not.toHaveBeenCalled();
    expect(deep.sandboxPoolMember!.update).not.toHaveBeenCalled();
    expect(deep.sandboxPoolMember!.updateMany).not.toHaveBeenCalled();
  });

  it("a credential that expires while update/delete waits on the pool graph lock writes nothing", async () => {
    const { updatePool, deletePool } = await import("./pools");
    poolSeenAs("owned");
    for (const call of [
      (p: ReturnType<typeof credential>) => updatePool(p, { id: "pool-1", slug: "p", label: "P" }),
      (p: ReturnType<typeof credential>) => deletePool(p, { id: "pool-1" }),
    ]) {
      const now = Date.now();
      vi.useFakeTimers({ now, toFake: ["Date"] });
      try {
        const principal = credential("AGENT_TOKEN", { expiresAt: new Date(now + 60_000) });
        // The graph lock is the last wait: the token expires during it.
        db.$queryRaw.mockImplementation(async (sql: TemplateStringsArray) => {
          if (sql.join("?").includes("FROM sandbox_pool")) vi.setSystemTime(now + 120_000);
          return [];
        });
        const error = await call(principal).catch((e: unknown) => e);
        // Expired: a durable refusal, never the retryable key.authority_changed.
        expect(error).toMatchObject({ code: "FORBIDDEN" });
      } finally {
        vi.useRealTimers();
        db.$queryRaw.mockImplementation(async () => []);
      }
    }
    expect(deep.sandboxPool!.update).not.toHaveBeenCalled();
  });

  it("a grant narrowed while the write ran refuses the result", async () => {
    const { createPool } = await import("./pools");
    deep.sandboxPool!.create!.mockImplementation(async () => {
      credential("AGENT_TOKEN", { scopes: [...SETUP, "sandboxes:read"] });
      return { id: "pool-new" };
    });
    const error = await createPool(credential("AGENT_TOKEN"), { slug: "p", label: "P" }).catch(
      (e: unknown) => e,
    );
    expect(error).toMatchObject({
      code: "SERVICE_UNAVAILABLE",
      data: { code: "key.authority_changed" },
    });
    // The pool exists: only its result is withheld.
    expect(deep.sandboxPool!.create).toHaveBeenCalledOnce();
  });

  it("a shared-with-me pool is the same poolNotFound as a missing one, before any host lookup", async () => {
    const { addPoolMember, updatePoolMember, removePoolMember, updatePool, deletePool } =
      await import("./pools");
    const errors: unknown[] = [];
    for (const visibility of ["shared", "missing"] as const) {
      poolSeenAs(visibility);
      const target = { poolId: "pool-1", sandboxHostId: "host-1" };
      for (const call of [
        () => addPoolMember(credential("AGENT_TOKEN"), { ...target, enabled: true }),
        () => updatePoolMember(credential("AGENT_TOKEN"), { ...target, enabled: false }),
        () => removePoolMember(credential("AGENT_TOKEN"), target),
        () => updatePool(credential("AGENT_TOKEN"), { id: "pool-1", slug: "p", label: "P" }),
        () => deletePool(credential("AGENT_TOKEN"), { id: "pool-1" }),
      ])
        errors.push(await call().catch((error: unknown) => error));
    }
    for (const error of errors) expect(JSON.stringify(error)).toBe(JSON.stringify(errors.at(-1)));
    expect(errors.at(-1)).toMatchObject({ code: "NOT_FOUND", message: "Pool not found." });
    expect(deep.sandboxHost!.findFirst).not.toHaveBeenCalled();
    expect(deep.sandboxPoolMember!.updateMany).not.toHaveBeenCalled();
    // Neither spends the owner's pool budget or opens a transaction.
    expect(budget).not.toHaveBeenCalled();
    expect(deep.$transaction).not.toHaveBeenCalled();
  });

  it("with the owner's pool budget exhausted, a shared pool is still poolNotFound, like a missing one", async () => {
    const { ORPCError } = await import("@orpc/server");
    const { updatePool, deletePool, updatePoolMember, removePoolMember } = await import("./pools");
    budget.mockImplementation(async () => {
      throw new ORPCError("TOO_MANY_REQUESTS", { message: "Too many requests." });
    });
    try {
      const target = { poolId: "pool-1", sandboxHostId: "host-1" };
      const outcomes = async (visibility: "owned" | "shared" | "missing") => {
        poolSeenAs(visibility);
        deep.sandboxHost!.findFirst!.mockResolvedValue({ id: "host-1" });
        const settled: unknown[] = [];
        for (const owner of [
          credential("AGENT_TOKEN"),
          { kind: "session" as const, ownerId: "owner" },
        ])
          for (const call of [
            () => updatePool(owner, { id: "pool-1", slug: "p", label: "P" }),
            () => deletePool(owner, { id: "pool-1" }),
            () => updatePoolMember(owner, { ...target, enabled: false }),
            () => removePoolMember(owner, target),
          ])
            settled.push(await call().catch((e: unknown) => JSON.stringify(e)));
        return settled;
      };
      const missing = await outcomes("missing");
      expect(await outcomes("shared")).toEqual(missing);
      for (const error of missing) expect(error).toContain('"code":"NOT_FOUND"');
      // Only an owned pool reaches (and is refused by) the owner's budget.
      for (const error of await outcomes("owned")) expect(error).toContain("TOO_MANY_REQUESTS");
    } finally {
      budget.mockReset();
      budget.mockImplementation(async () => {});
    }
  });

  it("a foreign, contributed, non-allowlisted or missing host is one hostNotFound, before any write", async () => {
    const { addPoolMember, updatePoolMember, removePoolMember } = await import("./pools");
    poolSeenAs("owned");
    // The credential's own-host lookup finds none of them.
    deep.sandboxHost!.findFirst!.mockResolvedValue(null);
    const errors: unknown[] = [];
    for (const sandboxHostId of ["foreign", "contributed", "outside-allowlist", "missing"]) {
      const target = { poolId: "pool-1", sandboxHostId };
      const agent = () => credential("AGENT_TOKEN", { hostIds: ["host-1"] });
      errors.push(await addPoolMember(agent(), { ...target, enabled: true }).catch((e) => e));
      errors.push(await updatePoolMember(agent(), { ...target, enabled: true }).catch((e) => e));
      errors.push(await updatePoolMember(agent(), { ...target, enabled: false }).catch((e) => e));
      errors.push(await removePoolMember(agent(), target).catch((e) => e));
    }
    for (const error of errors) expect(JSON.stringify(error)).toBe(JSON.stringify(errors[0]));
    expect(errors[0]).toMatchObject({ code: "NOT_FOUND", message: "Host not found." });
    // The lookup is the credential's own-host view: owner and host allowlist.
    expect(deep.sandboxHost!.findFirst).toHaveBeenCalledWith({
      where: {
        AND: [
          { userId: "owner", id: { in: ["host-1"] } },
          { id: "missing", deletionRequestedAt: null },
        ],
      },
      select: { id: true },
    });
    // Disable and remove also reach a host whose deletion was requested (as for sessions).
    expect(deep.sandboxHost!.findFirst).toHaveBeenCalledWith({
      where: { AND: [{ userId: "owner", id: { in: ["host-1"] } }, { id: "missing" }] },
      select: { id: true },
    });
    expect(deep.$transaction).not.toHaveBeenCalled();
    expect(deep.sandboxHost!.findUnique).not.toHaveBeenCalled();
  });

  it("a session keeps the dashboard path: no credential lookup or agent host filter", async () => {
    const { createPool } = await import("./pools");
    deep.sandboxPool!.create!.mockResolvedValue({ id: "pool-new" });
    await expect(
      createPool(
        { kind: "session", ownerId: "owner" },
        { slug: "p", label: "P", unlimitedLeaseForShares: true },
      ),
    ).resolves.toEqual({ id: "pool-new" });
    expect(deep.sdkKey!.findUnique).not.toHaveBeenCalled();
  });

  /** The MCP receipt request (as `setupReceiptRequest` builds it). */
  const receipt = {
    tool: "pool_update" as const,
    idempotencyKeyHash: "k".repeat(64),
    argsHash: "a".repeat(64),
  };

  it("an MCP setup write claims and inserts its receipt inside the write transaction, after the write", async () => {
    const { updatePool } = await import("./pools");
    poolSeenAs("owned");
    deep.sandboxPool!.update!.mockResolvedValue({ id: "pool-1" });
    deep.mcpSetupReceipt!.findFirst!.mockResolvedValue(null);
    const order: string[] = [];
    deep.$transaction.mockImplementation(async (work: (tx: unknown) => unknown) => {
      order.push("begin");
      const result = await work(prisma);
      order.push("commit");
      return result;
    });
    deep.mcpSetupReceipt!.deleteMany!.mockImplementation(async () => order.push("expire"));
    deep.sandboxPool!.update!.mockImplementation(async () => {
      order.push("write");
      return { id: "pool-1" };
    });
    deep.mcpSetupReceipt!.create!.mockImplementation(async () => order.push("receipt"));
    await updatePool(
      credential("AGENT_TOKEN"),
      { id: "pool-1", slug: "p", label: "P" },
      { receipt },
    );
    expect(order).toEqual(["begin", "expire", "write", "receipt", "commit"]);
    expect(deep.mcpSetupReceipt!.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        userId: "owner",
        sdkKeyId: "key-AGENT_TOKEN",
        tool: "pool_update",
        idempotencyKeyHash: receipt.idempotencyKeyHash,
        argsHash: receipt.argsHash,
        outcome: { poolId: "pool-1" },
      }),
      select: { id: true },
    });
  });

  it("a live receipt for the key (a same-key request committed first) writes nothing", async () => {
    const { updatePool } = await import("./pools");
    const { SetupReceiptTaken } = await import("../setup-receipts");
    poolSeenAs("owned");
    deep.mcpSetupReceipt!.findFirst!.mockResolvedValue({ id: "receipt" });
    const error = await updatePool(
      credential("AGENT_TOKEN"),
      { id: "pool-1", slug: "p", label: "P" },
      { receipt },
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SetupReceiptTaken);
    expect(deep.sandboxPool!.update).not.toHaveBeenCalled();
    expect(deep.mcpSetupReceipt!.create).not.toHaveBeenCalled();
  });

  it("a receipt unique violation is the receipt race, never the pool-slug conflict", async () => {
    const { deletePool } = await import("./pools");
    const { SetupReceiptTaken } = await import("../setup-receipts");
    poolSeenAs("owned");
    deep.sandboxPool!.update!.mockResolvedValue({ id: "pool-1" });
    deep.mcpSetupReceipt!.findFirst!.mockResolvedValue(null);
    deep.mcpSetupReceipt!.create!.mockRejectedValue(
      Object.assign(new Error("unique"), { code: "P2002" }),
    );
    const error = await deletePool(
      credential("AGENT_TOKEN"),
      { id: "pool-1" },
      { receipt: { ...receipt, tool: "pool_delete" } },
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SetupReceiptTaken);
    expect(deep.mcpSetupReceipt!.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ tool: "pool_delete", outcome: { poolId: "pool-1" } }),
      }),
    );
  });

  it("a write that fails before its receipt records nothing; a session never records one", async () => {
    const { updatePool, createPool } = await import("./pools");
    poolSeenAs("owned");
    deep.mcpSetupReceipt!.findFirst!.mockResolvedValue(null);
    deep.sandboxPool!.update!.mockRejectedValue(Object.assign(new Error("dup"), { code: "P2002" }));
    await expect(
      updatePool(credential("AGENT_TOKEN"), { id: "pool-1", slug: "p", label: "P" }, { receipt }),
    ).rejects.toMatchObject({ code: "CONFLICT", message: "Pool slug is already reserved." });
    expect(deep.mcpSetupReceipt!.create).not.toHaveBeenCalled();
    // A receipt is an MCP credential's alone.
    deep.sandboxPool!.create!.mockResolvedValue({ id: "pool-new" });
    await expect(
      createPool({ kind: "session", ownerId: "owner" }, { slug: "p", label: "P" }, { receipt }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(deep.mcpSetupReceipt!.create).not.toHaveBeenCalled();
  });
});
