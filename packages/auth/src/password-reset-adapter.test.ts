import { beforeEach, describe, expect, it, vi } from "vitest";

// Keep the pinned Prisma adapter; only the database checkout/delegates are fake.
const db = vi.hoisted(() => ({
  user: { findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
  verification: {
    findFirst: vi.fn(),
    findMany: vi.fn(),
    create: vi.fn(),
    delete: vi.fn(),
    deleteMany: vi.fn(),
  },
  session: { findFirst: vi.fn() },
  $executeRaw: vi.fn(),
  $queryRaw: vi.fn(),
  $transaction: vi.fn(),
}));
vi.mock("@wssp/db", () => ({ default: db }));
vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 3 } }));
const { createPasswordResetAdapter } = await import("./password-reset-adapter");
const { releaseSlots, tryAcquireSlots } = await import("./lock-slots");
const adapter = createPasswordResetAdapter()({
  user: { additionalFields: { role: { type: "string", required: false } } },
});
type Selector = Parameters<typeof adapter.update>[0]["where"][number];
const user = { id: "InviteA", email: "InviteA@example.test", emailVerified: true };

beforeEach(() => {
  vi.clearAllMocks();
  db.user.findFirst.mockResolvedValue(user);
  db.user.create.mockImplementation(async ({ data }: { data: Record<string, unknown> }) => ({
    id: "created-user",
    ...data,
  }));
  db.user.update.mockResolvedValue(user);
  db.user.updateMany.mockResolvedValue({ count: 1 });
  db.verification.findMany.mockResolvedValue([]);
  db.verification.create.mockImplementation(
    async ({ data }: { data: Record<string, unknown> }) => ({
      id: "created-verification",
      ...data,
    }),
  );
  db.verification.deleteMany.mockResolvedValue({ count: 0 });
  db.session.findFirst.mockResolvedValue({ id: "session-1" });
  db.$executeRaw.mockResolvedValue(1);
  db.$queryRaw.mockImplementation(async (sql: TemplateStringsArray, id: string) =>
    sql.join("").includes("FOR NO KEY UPDATE") ? [{ id }] : [{ locked: true }],
  );
  db.$transaction.mockImplementation(async (run: (tx: typeof db) => Promise<unknown>) => run(db));
});

describe.each(["update", "updateMany"] as const)("activation %s selectors", (method) => {
  const write = (where: Selector[]) =>
    adapter[method]({ model: "user", where, update: { emailVerified: true } });

  it.each(["id", "email"])(
    "rejects case-insensitive %s before lookup, checkout or writes",
    async (field) => {
      await expect(
        write([{ field, value: user[field as "id" | "email"], mode: "insensitive" }]),
      ).rejects.toThrow("Activation requires an exact user selector");
      expect(db.user.findFirst).not.toHaveBeenCalled();
      expect(db.$transaction).not.toHaveBeenCalled();
      expect(db.$executeRaw).not.toHaveBeenCalled();
      expect(db.user.update).not.toHaveBeenCalled();
      expect(db.user.updateMany).not.toHaveBeenCalled();
      expect(db.verification.deleteMany).not.toHaveBeenCalled();
      expect(tryAcquireSlots(2)).toBe(true);
      releaseSlots(2);
    },
  );

  it.each<{ value: Selector["value"] }>([
    { value: ["InviteA", "invitea"] },
    { value: [1, 2] },
    { value: null },
    { value: 12 },
    { value: true },
    { value: new Date(0) },
  ])("rejects non-string selector $value before lookup, checkout or writes", async ({ value }) => {
    await expect(write([{ field: "id", value, operator: "eq" }])).rejects.toThrow(
      "Activation requires an exact user selector",
    );
    expect(db.user.findFirst).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(db.$executeRaw).not.toHaveBeenCalled();
    expect(db.user.update).not.toHaveBeenCalled();
    expect(db.user.updateMany).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
  });

  it.each<Selector[][]>([
    [],
    [
      { field: "id", value: "InviteA" },
      { field: "email", value: "other@example.test" },
    ],
    [{ field: "email", value: "InviteA", operator: "contains" }],
    [{ field: "name", value: "InviteA" }],
  ])("rejects non-exact/multi-target selector %j", async (...where) => {
    await expect(write(where)).rejects.toThrow("Activation requires an exact user selector");
    expect(db.user.findFirst).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(db.user.update).not.toHaveBeenCalled();
    expect(db.user.updateMany).not.toHaveBeenCalled();
  });

  it.each(["id", "email"] as const)(
    "accepts exact %s and invokes this method under the locks",
    async (field) => {
      await write([{ field, value: user[field], operator: "eq", mode: "sensitive" }]);
      expect(db.$transaction).toHaveBeenCalledOnce();
      expect(db.$executeRaw.mock.calls.map((args) => args[1])).toEqual(["password-write:InviteA"]);
      expect(db.$queryRaw).toHaveBeenCalledExactlyOnceWith(expect.anything(), user.id);
      expect(db.$executeRaw.mock.invocationCallOrder[0]).toBeLessThan(
        db.$queryRaw.mock.invocationCallOrder[0]!,
      );
      expect(db.$queryRaw.mock.invocationCallOrder[0]).toBeLessThan(
        db.user[method].mock.invocationCallOrder[0]!,
      );
      expect(db.user[method]).toHaveBeenCalledOnce();
      expect(db.user[method === "update" ? "updateMany" : "update"]).not.toHaveBeenCalled();
      expect(db.verification.deleteMany).toHaveBeenCalled();
    },
  );
});

const resetRow = () => ({
  id: "token-row",
  identifier: "reset-password:mailed",
  value: user.id,
  expiresAt: new Date(Date.now() + 60_000),
});
const consumeArgs = { model: "verification", where: [{ field: "id", value: "token-row" }] };
async function holdingReset(run: () => Promise<void>) {
  const { withPasswordWriteLock } = await import("./password-write-lock");
  await withPasswordWriteLock(
    "/reset-password",
    new Request("https://app.example.test/api/auth/reset-password", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: "mailed" }),
    }),
    async () => {
      await run();
      return new Response();
    },
    { getSession: async () => null },
  );
}
describe("reset consumption guards on the actual Prisma adapter", () => {
  it("refuses reset consumption outside the held request transaction", async () => {
    db.verification.findFirst.mockResolvedValue(resetRow());
    await expect(adapter.consumeOne(consumeArgs)).rejects.toThrow(
      "Reset consumption requires its password transaction",
    );
    expect(db.verification.delete).not.toHaveBeenCalled();
  });
  it.each(["missing", "owner", "identifier", "expired"] as const)(
    "rechecks %s after taking the owner fence",
    async (changed) => {
      const original = resetRow();
      const live =
        changed === "missing"
          ? null
          : {
              ...original,
              ...(changed === "owner" ? { value: "other-owner" } : {}),
              ...(changed === "identifier" ? { identifier: "reset-password:other" } : {}),
              ...(changed === "expired" ? { expiresAt: new Date(0) } : {}),
            };
      db.verification.findFirst
        .mockReset()
        .mockResolvedValueOnce(original)
        .mockResolvedValueOnce(original)
        .mockResolvedValueOnce(live);
      await holdingReset(async () => {
        await expect(
          adapter.transaction(async (tx) => tx.consumeOne(consumeArgs)),
        ).rejects.toMatchObject({ body: { code: "INVALID_TOKEN" } });
      });
      expect(db.verification.delete).not.toHaveBeenCalled();
      expect(db.user.updateMany).not.toHaveBeenCalled();
    },
  );
  it("refuses a missing owner before token consumption", async () => {
    db.verification.findFirst.mockResolvedValue(resetRow());
    db.$queryRaw.mockImplementation(async (sql: TemplateStringsArray) =>
      sql.join("").includes("FOR NO KEY UPDATE") ? [] : [{ locked: true }],
    );
    await holdingReset(async () => {
      await expect(
        adapter.transaction(async (tx) => tx.consumeOne(consumeArgs)),
      ).rejects.toMatchObject({ body: { code: "INVALID_TOKEN" } });
    });
    expect(db.verification.delete).not.toHaveBeenCalled();
  });
  it("refuses a reset token belonging to another lock owner", async () => {
    const row = resetRow();
    db.verification.findFirst
      .mockReset()
      .mockResolvedValueOnce(row)
      .mockResolvedValue({ ...row, value: "other-owner" });
    await holdingReset(async () => {
      await expect(adapter.transaction(async (tx) => tx.consumeOne(consumeArgs))).rejects.toThrow(
        /password-write lock/,
      );
    });
    expect(db.verification.delete).not.toHaveBeenCalled();
  });
  it("refuses consume after lapse but advertises the real transaction through failure", async () => {
    db.verification.findFirst.mockResolvedValue(resetRow());
    await holdingReset(async () => {
      const clock = vi.spyOn(performance, "now").mockReturnValue(performance.now() + 26_000);
      try {
        expect(adapter.options?.adapterConfig.transaction).not.toBe(false);
        await expect(adapter.transaction(async (tx) => tx.consumeOne(consumeArgs))).rejects.toThrow(
          /password-write lock/,
        );
        expect(adapter.options?.adapterConfig.transaction).not.toBe(false);
      } finally {
        clock.mockRestore();
      }
    });
    expect(
      db.$queryRaw.mock.calls.filter(([sql]) =>
        (sql as TemplateStringsArray).join("").includes("FOR NO KEY UPDATE"),
      ),
    ).toHaveLength(0);
    expect(db.verification.delete).not.toHaveBeenCalled();
    expect(adapter.options?.adapterConfig.transaction).toBe(false);
  });
  it("checks the live lock again after waiting for the owner row", async () => {
    db.verification.findFirst.mockResolvedValue(resetRow());
    let restoreClock: (() => void) | undefined;
    db.$queryRaw.mockImplementation(async (sql: TemplateStringsArray, id: string) => {
      if (sql.join("").includes("FOR NO KEY UPDATE")) {
        const clock = vi.spyOn(performance, "now").mockReturnValue(performance.now() + 26_000);
        restoreClock = () => clock.mockRestore();
        return [{ id }];
      }
      return [{ locked: true }];
    });
    try {
      await holdingReset(async () => {
        await expect(adapter.transaction(async (tx) => tx.consumeOne(consumeArgs))).rejects.toThrow(
          /password-write lock/,
        );
      });
    } finally {
      restoreClock?.();
    }
    expect(db.verification.delete).not.toHaveBeenCalled();
  });
});

it("ordinary user updates keep the nontransactional adapter behavior", async () => {
  await adapter.update({
    model: "user",
    where: [{ field: "id", value: user.id }],
    update: { name: "Renamed" },
  });
  expect(db.user.update).toHaveBeenCalledOnce();
  expect(db.$transaction).not.toHaveBeenCalled();
  expect(db.$executeRaw).not.toHaveBeenCalled();
  expect(db.$queryRaw).not.toHaveBeenCalled();
  expect(db.verification.deleteMany).not.toHaveBeenCalled();
});

it("non-reset verification consumption remains outside the reset gates", async () => {
  const row = { ...resetRow(), identifier: "2fa-challenge" };
  db.verification.findFirst.mockResolvedValue(row);
  db.verification.delete.mockResolvedValue(row);
  expect(await adapter.consumeOne(consumeArgs)).toMatchObject({ identifier: "2fa-challenge" });
  expect(db.verification.delete).toHaveBeenCalledOnce();
  expect(db.$transaction).not.toHaveBeenCalled();
  expect(db.$queryRaw).not.toHaveBeenCalled();
});

describe("Better Auth 1.7.29 duplicate reset deleteMany before consumeOne", () => {
  const dedupeArgs = {
    model: "verification",
    where: [
      { field: "identifier", value: "reset-password:mailed" },
      { field: "id", operator: "ne" as const, value: "token-row" },
    ],
  };

  it("acquires owner fence before deleting duplicate reset rows", async () => {
    const row = resetRow();
    db.verification.findFirst.mockResolvedValue(row);
    db.verification.findMany.mockResolvedValue([row]);
    db.verification.delete.mockResolvedValue(row);
    await holdingReset(async () => {
      await adapter.transaction(async (tx) => {
        await tx.deleteMany(dedupeArgs);
        await tx.consumeOne(consumeArgs);
      });
    });
    const ownerLockIdx = db.$queryRaw.mock.calls.findIndex(([sql]) =>
      (sql as TemplateStringsArray).join("").includes("FOR NO KEY UPDATE"),
    );
    expect(ownerLockIdx).toBeGreaterThanOrEqual(0);
    expect(db.verification.deleteMany).toHaveBeenCalled();
    expect(db.$queryRaw.mock.invocationCallOrder[ownerLockIdx]!).toBeLessThan(
      db.verification.deleteMany.mock.invocationCallOrder[0]!,
    );
  });

  it("refuses expired or missing reset rows before deleteMany runs", async () => {
    const row = resetRow();
    db.verification.findMany
      .mockReset()
      .mockResolvedValueOnce([row])
      .mockResolvedValueOnce([{ ...row, expiresAt: new Date(0) }]);
    await holdingReset(async () => {
      await expect(
        adapter.transaction(async (tx) => tx.deleteMany(dedupeArgs)),
      ).rejects.toMatchObject({ body: { code: "INVALID_TOKEN" } });
    });
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
  });
});

describe("first-admin bootstrap serialization under lockAdminGovernance", () => {
  it("leaves bootstrap tokens intact on regular or unverified admin user.create, and serializes verified admin create", async () => {
    const { BOOTSTRAP_TOKEN_IDENTIFIER, SETUP_TOKEN_PREFIX } = await import(
      "./user-creation-policy"
    );

    await adapter.create({
      model: "user",
      data: { name: "Regular", email: "user@example.test", role: "user", emailVerified: true },
    });
    await adapter.create({
      model: "user",
      data: {
        name: "Unverified Admin",
        email: "unverified-admin@example.test",
        role: "admin",
        emailVerified: false,
      },
    });
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(db.$queryRaw).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).not.toHaveBeenCalled();

    await adapter.create({
      model: "user",
      data: {
        name: "Verified Admin",
        email: "admin@example.test",
        role: "admin",
        emailVerified: true,
      },
    });
    expect(db.$transaction).toHaveBeenCalledOnce();
    expect(db.$queryRaw).toHaveBeenCalledOnce();
    expect(
      (db.$queryRaw.mock.calls[0]?.[0] as TemplateStringsArray | undefined)?.join(""),
    ).toContain("pg_advisory_xact_lock(490049::bigint)");
    expect(db.$queryRaw.mock.invocationCallOrder[0]!).toBeLessThan(
      db.user.create.mock.invocationCallOrder[2]!,
    );
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } },
    });
  });

  it("acquires lockAdminGovernance before password-write and owner locks when verifying an unverified admin, and skips 490049 on replay", async () => {
    const { BOOTSTRAP_TOKEN_IDENTIFIER, SETUP_TOKEN_PREFIX } = await import(
      "./user-creation-policy"
    );
    const adminUser = {
      id: "AdminA",
      email: "admin@example.test",
      role: "admin",
      emailVerified: false,
    };
    db.user.findFirst.mockResolvedValueOnce(adminUser);
    db.user.update.mockResolvedValueOnce({ ...adminUser, emailVerified: true });

    await adapter.update({
      model: "user",
      where: [{ field: "id", value: adminUser.id }],
      update: { emailVerified: true },
    });

    expect(db.$transaction).toHaveBeenCalledOnce();
    const govLockIdx = db.$queryRaw.mock.calls.findIndex(([sql]) =>
      (sql as TemplateStringsArray).join("").includes("pg_advisory_xact_lock(490049::bigint)"),
    );
    const ownerLockIdx = db.$queryRaw.mock.calls.findIndex(([sql]) =>
      (sql as TemplateStringsArray).join("").includes("FOR NO KEY UPDATE"),
    );
    expect(govLockIdx).toBeGreaterThanOrEqual(0);
    expect(ownerLockIdx).toBeGreaterThanOrEqual(0);
    expect(db.$queryRaw.mock.invocationCallOrder[govLockIdx]!).toBeLessThan(
      db.$executeRaw.mock.invocationCallOrder[0]!,
    );
    expect(db.$executeRaw.mock.invocationCallOrder[0]!).toBeLessThan(
      db.$queryRaw.mock.invocationCallOrder[ownerLockIdx]!,
    );
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } },
    });

    // Replaying verification for an already-verified admin does not acquire 490049
    // or purge bootstrap tokens.
    db.$queryRaw.mockClear();
    db.verification.deleteMany.mockClear();
    const alreadyVerifiedAdmin = { ...adminUser, emailVerified: true };
    db.user.findFirst.mockResolvedValueOnce(alreadyVerifiedAdmin);
    db.$queryRaw.mockResolvedValueOnce([{ id: adminUser.id, role: "admin", emailVerified: true }]);
    db.user.update.mockResolvedValueOnce(alreadyVerifiedAdmin);

    await adapter.update({
      model: "user",
      where: [{ field: "id", value: adminUser.id }],
      update: { emailVerified: true },
    });

    expect(
      db.$queryRaw.mock.calls.some(([sql]) =>
        (sql as TemplateStringsArray).join("").includes("pg_advisory_xact_lock(490049::bigint)"),
      ),
    ).toBe(false);
    expect(db.verification.deleteMany).not.toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).not.toHaveBeenCalledWith({
      where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } },
    });
  });
});

describe("reset-password verification insert serialization", () => {
  it("serializes reset-password verification inserts under the owner row lock without taking password-write", async () => {
    const expiresAt = new Date(Date.now() + 60_000);
    await adapter.create({
      model: "verification",
      data: {
        identifier: "reset-password:fresh-token",
        value: user.id,
        expiresAt,
      },
    });
    expect(db.$transaction).toHaveBeenCalledOnce();
    expect(db.$executeRaw).not.toHaveBeenCalled();
    expect(db.$queryRaw).toHaveBeenCalledExactlyOnceWith(expect.anything(), user.id);
    expect(
      (db.$queryRaw.mock.calls[0]?.[0] as TemplateStringsArray | undefined)?.join(""),
    ).toContain("FOR NO KEY UPDATE");
    expect(db.verification.create).toHaveBeenCalledOnce();
    expect(db.$queryRaw.mock.invocationCallOrder[0]!).toBeLessThan(
      db.verification.create.mock.invocationCallOrder[0]!,
    );
    expect(tryAcquireSlots(2)).toBe(true);
    releaseSlots(2);
  });

  it("reuses the active transaction when inserting a reset-password verification inside a reset transaction", async () => {
    db.verification.findFirst.mockResolvedValue(resetRow());
    await holdingReset(async () => {
      await adapter.transaction(async (tx) => {
        await tx.create({
          model: "verification",
          data: {
            identifier: "reset-password:nested-token",
            value: user.id,
            expiresAt: new Date(Date.now() + 60_000),
          },
        });
      });
    });
    // One transaction for withPasswordWriteLock, one for adapter.transaction (no extra nested tx).
    expect(db.$transaction).toHaveBeenCalledTimes(2);
    expect(
      db.$queryRaw.mock.calls.some(
        ([sql, id]) =>
          (sql as TemplateStringsArray).join("").includes("FOR NO KEY UPDATE") && id === user.id,
      ),
    ).toBe(true);
    expect(db.verification.create).toHaveBeenCalledOnce();
  });

  it.each<unknown>([undefined, null, "", 123, {}])(
    "rejects reset-password verification insert with invalid user id %j before locking or writing",
    async (badValue) => {
      await expect(
        adapter.create({
          model: "verification",
          data: {
            identifier: "reset-password:bad-value",
            value: badValue,
            expiresAt: new Date(Date.now() + 60_000),
          },
        }),
      ).rejects.toThrow("Reset password verification requires a non-empty user id");
      expect(db.$transaction).not.toHaveBeenCalled();
      expect(db.$queryRaw).not.toHaveBeenCalled();
      expect(db.verification.create).not.toHaveBeenCalled();
    },
  );

  it("leaves non-reset verification inserts untouched outside transactions and locks", async () => {
    await adapter.create({
      model: "verification",
      data: {
        identifier: "2fa-challenge-123",
        value: user.id,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(db.$queryRaw).not.toHaveBeenCalled();
    expect(db.$executeRaw).not.toHaveBeenCalled();
    expect(db.verification.create).toHaveBeenCalledOnce();
  });
});

describe("exact-ID snapshot linearization with real adapter and async owner lock", () => {
  type VerificationRow = {
    id: string;
    identifier: string;
    value: string;
    expiresAt: Date;
    createdAt: Date;
    updatedAt: Date;
  };

  async function createStatefulEnv() {
    vi.resetModules();
    // 4 pool connections -> 3 lock slots: a paused reset insert (1 slot) and
    // /change-password (2 slots: password-write + nested snapshot) run
    // concurrently without starving on the lock-slot semaphore.
    vi.doMock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 4 } }));

    let rows: VerificationRow[] = [];
    let nextId = 0;
    const advisoryLocks = new Set<string>();
    const ownerLocks = new Map<string, { txId: number; queue: { resolve: () => void }[] }>();
    let nextTxId = 0;
    let onOwnerWait: ((userId: string) => void) | undefined;
    let onVerificationCreate: ((data: Record<string, unknown>) => Promise<void>) | undefined;
    let onSessionFindFirst: (() => Promise<void>) | undefined;
    let sessionFindFirstCalls = 0;

    const matches = (row: VerificationRow, where?: Record<string, unknown>): boolean => {
      if (!where) return true;
      return Object.entries(where).every(([field, cond]) => {
        const val = row[field as keyof VerificationRow];
        if (cond && typeof cond === "object" && !(cond instanceof Date)) {
          const c = cond as { startsWith?: string; in?: unknown[] };
          if (c.startsWith !== undefined && !String(val).startsWith(c.startsWith)) return false;
          if (c.in !== undefined && !c.in.includes(val)) return false;
          return true;
        }
        return val === cond;
      });
    };

    const makeVerificationDelegate = () => ({
      create: async ({ data }: { data: Record<string, unknown> }) => {
        await onVerificationCreate?.(data);
        const now = new Date();
        const row: VerificationRow = {
          id: typeof data.id === "string" ? data.id : `v-${++nextId}`,
          identifier: String(data.identifier),
          value: String(data.value),
          expiresAt: (data.expiresAt as Date) ?? new Date(Date.now() + 60_000),
          createdAt: (data.createdAt as Date) ?? now,
          updatedAt: (data.updatedAt as Date) ?? now,
        };
        rows.push(row);
        return { ...row };
      },
      findMany: async ({ where }: { where?: Record<string, unknown> }) =>
        rows.filter((row) => matches(row, where)).map((row) => ({ ...row })),
      findFirst: async ({ where }: { where?: Record<string, unknown> }) =>
        rows.find((row) => matches(row, where)) ?? null,
      deleteMany: async ({ where }: { where?: Record<string, unknown> }) => {
        const before = rows.length;
        rows = rows.filter((row) => !matches(row, where));
        return { count: before - rows.length };
      },
      delete: async ({ where }: { where?: Record<string, unknown> }) => {
        const idx = rows.findIndex((row) => matches(row, where));
        if (idx < 0) throw new Error("not found");
        return rows.splice(idx, 1)[0]!;
      },
    });

    const acquireOwnerLock = async (txId: number, userId: string) => {
      const existing = ownerLocks.get(userId);
      if (!existing) {
        ownerLocks.set(userId, { txId, queue: [] });
        return;
      }
      if (existing.txId === txId) return;
      await new Promise<void>((resolve) => {
        existing.queue.push({ resolve });
        onOwnerWait?.(userId);
      });
      existing.txId = txId;
    };

    const releaseOwnerLocks = (txId: number, heldOwners: Set<string>) => {
      for (const userId of heldOwners) {
        const entry = ownerLocks.get(userId);
        if (!entry || entry.txId !== txId) continue;
        const next = entry.queue.shift();
        if (next) next.resolve();
        else ownerLocks.delete(userId);
      }
    };

    const statefulDb = {
      verification: makeVerificationDelegate(),
      session: {
        findFirst: async () => {
          sessionFindFirstCalls += 1;
          await onSessionFindFirst?.();
          return { id: "session-1" };
        },
      },
      $transaction: async <T>(work: (tx: unknown) => Promise<T>): Promise<T> => {
        const txId = ++nextTxId;
        const heldAdvisory = new Set<string>();
        const heldOwners = new Set<string>();
        const tx = {
          verification: makeVerificationDelegate(),
          session: {
            findFirst: async () => {
              sessionFindFirstCalls += 1;
              await onSessionFindFirst?.();
              return { id: "session-1" };
            },
          },
          $queryRaw: async (strings: TemplateStringsArray, value: string) => {
            const sql = strings.join("");
            if (sql.includes("FOR NO KEY UPDATE")) {
              await acquireOwnerLock(txId, value);
              heldOwners.add(value);
              return [{ id: value }];
            }
            if (sql.includes("pg_try_advisory_xact_lock")) {
              if (heldAdvisory.has(value)) return [{ locked: true }];
              if (advisoryLocks.has(value)) return [{ locked: false }];
              advisoryLocks.add(value);
              heldAdvisory.add(value);
              return [{ locked: true }];
            }
            throw new Error(`Unexpected SQL: ${sql}`);
          },
          $executeRaw: async () => 1,
        };
        try {
          return await work(tx);
        } finally {
          for (const key of heldAdvisory) advisoryLocks.delete(key);
          releaseOwnerLocks(txId, heldOwners);
        }
      },
    };

    vi.doMock("@wssp/db", () => ({ default: statefulDb }));

    const adapterMod = await import("./password-reset-adapter");
    const lockMod = await import("./password-write-lock");
    const revMod = await import("./credential-revocation");
    const slotsMod = await import("./lock-slots");
    const realAdapter = adapterMod.createPasswordResetAdapter(statefulDb as never)({
      user: { additionalFields: { role: { type: "string", required: false } } },
    });

    return {
      realAdapter,
      ...lockMod,
      ...revMod,
      ...slotsMod,
      advisoryLocks,
      ownerLocks,
      getRows: () => rows,
      setRows: (next: VerificationRow[]) => {
        rows = next;
      },
      getSessionFindFirstCalls: () => sessionFindFirstCalls,
      setOnOwnerWait: (fn: typeof onOwnerWait) => {
        onOwnerWait = fn;
      },
      setOnVerificationCreate: (fn: typeof onVerificationCreate) => {
        onVerificationCreate = fn;
      },
      setOnSessionFindFirst: (fn: typeof onSessionFindFirst) => {
        onSessionFindFirst = fn;
      },
      cleanup: async () => {
        vi.resetModules();
        vi.doMock("@wssp/db", () => ({ default: db }));
        vi.doMock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 3 } }));
      },
    };
  }

  it("blocks snapshotResetLinkIds on an in-flight reset insert's owner lock before session.findFirst, then captures and deletes that exact ID", async () => {
    const env = await createStatefulEnv();
    try {
      const insertPaused = Promise.withResolvers<void>();
      const releaseInsert = Promise.withResolvers<void>();
      const snapshotBlocked = Promise.withResolvers<void>();

      env.setOnVerificationCreate(async (data) => {
        if (data.identifier === "reset-password:racing-token") {
          insertPaused.resolve();
          await releaseInsert.promise;
        }
      });
      env.setOnOwnerWait((uid) => {
        if (uid === user.id) snapshotBlocked.resolve();
      });

      const insertPromise = env.realAdapter.create<
        {
          identifier: string;
          value: string;
          expiresAt: Date;
          createdAt: Date;
        },
        { id: string; identifier: string }
      >({
        model: "verification",
        data: {
          identifier: "reset-password:racing-token",
          value: user.id,
          expiresAt: new Date(Date.now() + 60_000),
          // Even with a future-skewed timestamp, lock order decides membership.
          createdAt: new Date(Date.now() + 3_600_000),
        },
      });
      await insertPaused.promise;

      let capturedInHandler: readonly string[] | undefined;
      const changePromise = env.withPasswordWriteLock(
        "/change-password",
        new Request("https://app.example.test/api/auth/change-password", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
        async () => {
          capturedInHandler = env.passwordChangePreExistingResetLinkIds();
          await env.revokePasswordResetLinks(user.id, { resetLinkIds: capturedInHandler });
          return new Response("ok");
        },
        { getSession: async () => ({ user: { id: user.id }, session: { id: "session-1" } }) },
      );

      // Wait until snapshotResetLinkIds is actively queued behind the insert's owner lock.
      await snapshotBlocked.promise;

      // Assert all contention invariants BEFORE releasing the paused insert.
      expect(env.advisoryLocks.has(env.passwordWriteLockKey(user.id))).toBe(true);
      const ownerLockState = env.ownerLocks.get(user.id);
      expect(ownerLockState).toBeDefined();
      expect(ownerLockState!.queue).toHaveLength(1);
      expect(env.getSessionFindFirstCalls()).toBe(0);
      expect(env.passwordWriteLockHeld()).toBe(false);

      releaseInsert.resolve();
      const [created, response] = await Promise.all([insertPromise, changePromise]);
      expect(created.identifier).toBe("reset-password:racing-token");
      expect(typeof created.id).toBe("string");
      expect(response.status).toBe(200);
      expect(env.getSessionFindFirstCalls()).toBe(1);
      expect(capturedInHandler).toEqual([created.id]);
      expect(Object.isFrozen(capturedInHandler)).toBe(true);
      expect(env.getRows()).toEqual([]);

      // All 3 lock slots are cleanly released.
      expect(env.tryAcquireSlots(3)).toBe(true);
      env.releaseSlots(3);
    } finally {
      await env.cleanup();
    }
  });

  it("preserves a reset link minted during a delayed session.findFirst (after snapshot released owner lock)", async () => {
    const env = await createStatefulEnv();
    try {
      const lookupPaused = Promise.withResolvers<void>();
      const releaseLookup = Promise.withResolvers<void>();
      const baseMs = Date.now();

      await env.realAdapter.create({
        model: "verification",
        data: {
          identifier: "reset-password:pre",
          value: user.id,
          expiresAt: new Date(baseMs + 60_000),
          createdAt: new Date(baseMs),
        },
      });

      env.setOnSessionFindFirst(async () => {
        lookupPaused.resolve();
        await releaseLookup.promise;
      });

      const changePromise = env.withPasswordWriteLock(
        "/change-password",
        new Request("https://app.example.test/api/auth/change-password", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
        async () => {
          await env.revokePasswordResetLinks(user.id, {
            resetLinkIds: env.passwordChangePreExistingResetLinkIds(),
          });
          return new Response("ok");
        },
        { getSession: async () => ({ user: { id: user.id }, session: { id: "session-1" } }) },
      );

      await lookupPaused.promise;
      // Owner lock was already released by snapshotResetLinkIds, so a concurrent
      // reset-link insert during session.findFirst completes immediately without waiting.
      const duringLookup = await env.realAdapter.create<
        { identifier: string; value: string; expiresAt: Date; createdAt: Date },
        { id: string; identifier: string }
      >({
        model: "verification",
        data: {
          identifier: "reset-password:during-lookup",
          value: user.id,
          expiresAt: new Date(baseMs + 60_000),
          // Even with an earlier timestamp than pre-link, it was inserted after snapshot.
          createdAt: new Date(baseMs - 60_000),
        },
      });

      releaseLookup.resolve();
      const response = await changePromise;
      expect(response.status).toBe(200);
      expect(env.getRows().map((row) => row.id)).toEqual([duringLookup.id]);
      expect(env.getRows().map((row) => row.identifier)).toEqual(["reset-password:during-lookup"]);
    } finally {
      await env.cleanup();
    }
  });

  it("revokes same-millisecond and future-skewed pre-boundary links while preserving same-millisecond and past-skewed post-boundary links", async () => {
    const env = await createStatefulEnv();
    try {
      const baseMs = Date.now();
      await env.realAdapter.create({
        model: "verification",
        data: {
          identifier: "reset-password:pre-same-ms",
          value: user.id,
          expiresAt: new Date(baseMs + 60_000),
          createdAt: new Date(baseMs),
        },
      });
      await env.realAdapter.create({
        model: "verification",
        data: {
          identifier: "reset-password:pre-future-skew",
          value: user.id,
          expiresAt: new Date(baseMs + 60_000),
          createdAt: new Date(baseMs + 3_600_000),
        },
      });

      let postSameMsId = "";
      let postPastSkewId = "";
      const response = await env.withPasswordWriteLock(
        "/change-password",
        new Request("https://app.example.test/api/auth/change-password", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
        async () => {
          const postSameMs = await env.realAdapter.create<
            { identifier: string; value: string; expiresAt: Date; createdAt: Date },
            { id: string }
          >({
            model: "verification",
            data: {
              identifier: "reset-password:post-same-ms",
              value: user.id,
              expiresAt: new Date(baseMs + 60_000),
              createdAt: new Date(baseMs),
            },
          });
          const postPastSkew = await env.realAdapter.create<
            { identifier: string; value: string; expiresAt: Date; createdAt: Date },
            { id: string }
          >({
            model: "verification",
            data: {
              identifier: "reset-password:post-past-skew",
              value: user.id,
              expiresAt: new Date(baseMs + 60_000),
              createdAt: new Date(baseMs - 3_600_000),
            },
          });
          postSameMsId = postSameMs.id;
          postPastSkewId = postPastSkew.id;
          await env.revokePasswordResetLinks(user.id, {
            resetLinkIds: env.passwordChangePreExistingResetLinkIds(),
          });
          return new Response("ok");
        },
        { getSession: async () => ({ user: { id: user.id }, session: { id: "session-1" } }) },
      );

      expect(response.status).toBe(200);
      expect(env.getRows().map((row) => row.id)).toEqual([postSameMsId, postPastSkewId]);
      expect(env.getRows().map((row) => row.identifier)).toEqual([
        "reset-password:post-same-ms",
        "reset-password:post-past-skew",
      ]);
    } finally {
      await env.cleanup();
    }
  });
});
