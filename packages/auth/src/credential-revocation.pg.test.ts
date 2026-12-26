import { randomUUID } from "node:crypto";
import type { Prisma } from "@wssp/db";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, afterEach, expect, it, vi } from "vitest";

const pgHooks = vi.hoisted(() => ({
  onVerificationCreate: undefined as ((args: unknown[], pid: number) => Promise<void>) | undefined,
  onSessionFindFirst: undefined as (() => void) | undefined,
}));

vi.mock("@wssp/db", async () => {
  const database = await (await import("@wssp/db/testing/pg")).pgTestDatabase();
  const { createPrismaClient } = await import("@wssp/db/client");
  // Pool of 4 (3 lock slots) lets a paused reset-link insert (1 slot) and
  // /change-password (2 slots: password-write + nested snapshot) contend on
  // PostgreSQL's real FOR NO KEY UPDATE row lock rather than the semaphore.
  const raw = createPrismaClient({ connectionString: database.url, max: 4 });
  const wrap = (client: typeof raw): typeof raw =>
    new Proxy(client, {
      get(target, property, receiver) {
        const value: unknown = Reflect.get(target, property, receiver);
        if (property === "$extends" && typeof value === "function")
          return (...args: unknown[]) => wrap(Reflect.apply(value, target, args));
        if (property !== "$transaction" || typeof value !== "function") return value;
        return (work: unknown, options?: unknown) => {
          if (typeof work !== "function") return Reflect.apply(value, target, [work, options]);
          return Reflect.apply(value, target, [
            async (tx: Prisma.TransactionClient) => {
              let pid: number | undefined;
              const observed = new Proxy(tx, {
                get(owner, key, innerReceiver) {
                  const member: unknown = Reflect.get(owner, key, innerReceiver);
                  if (key === "verification" && member && typeof member === "object") {
                    return new Proxy(member, {
                      get(delegate, method, delegateReceiver) {
                        const fn: unknown = Reflect.get(delegate, method, delegateReceiver);
                        if (method !== "create" || typeof fn !== "function") return fn;
                        return async (...args: unknown[]) => {
                          if (pgHooks.onVerificationCreate && pid === undefined) {
                            const [row] = await tx.$queryRaw<{ pid: number }[]>`
                              SELECT pg_backend_pid() AS pid`;
                            pid = row?.pid;
                          }
                          const result = await Reflect.apply(fn, delegate, args);
                          if (pgHooks.onVerificationCreate && pid !== undefined)
                            await pgHooks.onVerificationCreate(args, pid);
                          return result;
                        };
                      },
                    });
                  }
                  if (key === "session" && member && typeof member === "object") {
                    return new Proxy(member, {
                      get(delegate, method, delegateReceiver) {
                        const fn: unknown = Reflect.get(delegate, method, delegateReceiver);
                        if (method !== "findFirst" || typeof fn !== "function") return fn;
                        return (...args: unknown[]) => {
                          pgHooks.onSessionFindFirst?.();
                          return Reflect.apply(fn, delegate, args);
                        };
                      },
                    });
                  }
                  return member;
                },
              });
              return work(observed);
            },
            options,
          ]);
        };
      },
    });
  return { default: wrap(raw) };
});
vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 4 } }));

const database = await pgTestDatabase();
const { default: prisma } = await import("@wssp/db");
const { revokeCredentialsAfterPasswordChange, revokePasswordResetLinks, snapshotResetLinkIds } =
  await import("./credential-revocation");
const { createPasswordResetAdapter } = await import("./password-reset-adapter");
const { passwordChangePreExistingResetLinkIds, passwordWriteLockKey, withPasswordWriteLock } =
  await import("./password-write-lock");

afterEach(() => {
  pgHooks.onVerificationCreate = undefined;
  pgHooks.onSessionFindFirst = undefined;
});
afterAll(async () => {
  await prisma.$disconnect();
  await database.close();
});

it("revokes an approved extended user-login code on password change but preserves host enrollment", async () => {
  const userId = randomUUID();
  await database.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, emailVerified: true },
  });
  const makeCode = (scope: string) =>
    database.inspect.deviceCode.create({
      data: {
        userId,
        deviceCode: randomUUID(),
        userCode: randomUUID(),
        scope,
        status: "approved",
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
  const login = await makeCode("user-login access:write");
  const host = await makeCode("host-slug:x");
  await revokeCredentialsAfterPasswordChange(userId, { keepSessionToken: "changer-token" });
  expect(await database.inspect.deviceCode.findUnique({ where: { id: login.id } })).toBeNull();
  expect(await database.inspect.deviceCode.findUnique({ where: { id: host.id } })).not.toBeNull();
});

/** A verification row shaped like a mailed reset link for `owner`. */
const link = (owner: string, suffix: string, createdAt: Date) =>
  database.inspect.verification.create({
    data: {
      identifier: `reset-password:${suffix}`,
      value: owner,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdAt,
    },
  });

it("snapshots pre-existing reset links under the owner lock and deletes only those exact IDs (real DB)", async () => {
  const userId = randomUUID();
  const otherUserId = randomUUID();
  await database.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, emailVerified: true },
  });
  await database.inspect.user.create({
    data: {
      id: otherUserId,
      name: "Other",
      email: `${otherUserId}@example.test`,
      emailVerified: true,
    },
  });
  const baseMs = Date.now();
  // Pre-existing links include both same-ms and future-skewed timestamps, plus
  // another owner's link and a non-reset verification row for the same owner.
  const preSameMs = await link(userId, `pre-same-${randomUUID()}`, new Date(baseMs));
  const preFutureSkew = await link(userId, `pre-future-${randomUUID()}`, new Date(baseMs + 60_000));
  const otherLink = await link(otherUserId, `other-${randomUUID()}`, new Date(baseMs - 60_000));
  const nonReset = await database.inspect.verification.create({
    data: {
      identifier: `2fa-${randomUUID()}`,
      value: userId,
      expiresAt: new Date(baseMs + 3_600_000),
      createdAt: new Date(baseMs - 60_000),
    },
  });

  const snapshot = await snapshotResetLinkIds(userId);
  expect([...snapshot].sort()).toEqual([preSameMs.id, preFutureSkew.id].sort());

  // Post-snapshot links (same-ms and past-skewed) must survive exact-ID revocation.
  const postSameMs = await link(userId, `post-same-${randomUUID()}`, new Date(baseMs));
  const postPastSkew = await link(userId, `post-past-${randomUUID()}`, new Date(baseMs - 60_000));

  await revokePasswordResetLinks(userId, { resetLinkIds: snapshot });
  expect(
    await database.inspect.verification.findUnique({ where: { id: preSameMs.id } }),
  ).toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: preFutureSkew.id } }),
  ).toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postSameMs.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postPastSkew.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: otherLink.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: nonReset.id } }),
  ).not.toBeNull();

  // Empty snapshot skips deletion completely, preserving post-snapshot links.
  await revokePasswordResetLinks(userId, { resetLinkIds: Object.freeze([]) });
  expect(
    await database.inspect.verification.findUnique({ where: { id: postSameMs.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postPastSkew.id } }),
  ).not.toBeNull();
});

it("serializes a real password-reset-adapter insert against /change-password snapshot on PostgreSQL's owner row lock", async () => {
  const userId = randomUUID();
  await database.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, emailVerified: true },
  });
  const session = await database.inspect.session.create({
    data: { userId, token: randomUUID(), expiresAt: new Date(Date.now() + 3_600_000) },
  });

  const adapter = createPasswordResetAdapter(prisma)({});
  const racingIdentifier = `reset-password:racing-${randomUUID()}`;
  const postIdentifier = `reset-password:post-${randomUUID()}`;
  const insertPaused = Promise.withResolvers<number>();
  const releaseInsert = Promise.withResolvers<void>();
  const handlerEntered = Promise.withResolvers<void>();
  const proceedHandler = Promise.withResolvers<void>();
  let sessionFindFirstCalls = 0;

  pgHooks.onVerificationCreate = async (args, pid) => {
    const data = (args[0] as { data?: { identifier?: string } } | undefined)?.data;
    if (data?.identifier === racingIdentifier) {
      insertPaused.resolve(pid);
      await releaseInsert.promise;
    }
  };
  pgHooks.onSessionFindFirst = () => {
    sessionFindFirstCalls += 1;
  };

  const baseMs = Date.now();
  const insertPromise = adapter.create<
    { identifier: string; value: string; expiresAt: Date; createdAt: Date },
    { id: string; identifier: string }
  >({
    model: "verification",
    data: {
      identifier: racingIdentifier,
      value: userId,
      expiresAt: new Date(baseMs + 3_600_000),
      // Future-skewed timestamp: PostgreSQL lock order, not clock order, decides.
      createdAt: new Date(baseMs + 60_000),
    },
  });

  let changePromise: Promise<Response> | undefined;
  let capturedSnapshot: readonly string[] | undefined;
  let postSnapshotRow: { id: string; identifier: string } | undefined;

  try {
    const insertPid = await insertPaused.promise;

    changePromise = withPasswordWriteLock(
      "/change-password",
      new Request("https://app.example.test/api/auth/change-password", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      }),
      async () => {
        capturedSnapshot = passwordChangePreExistingResetLinkIds();
        handlerEntered.resolve();
        await proceedHandler.promise;
        await revokePasswordResetLinks(userId, { resetLinkIds: capturedSnapshot });
        return new Response("ok", { status: 200 });
      },
      { getSession: async () => ({ user: { id: userId }, session: { id: session.id } }) },
    );

    // Poll PostgreSQL's pg_stat_activity until snapshotResetLinkIds's real
    // `FOR NO KEY UPDATE` transaction is actively blocked by `insertPid`.
    let blockedBackend: { pid: number; blocking: number[] } | undefined;
    const waitDeadline = performance.now() + 5_000;
    while (performance.now() < waitDeadline) {
      const rows = await database.inspect.$queryRaw<{ pid: number; blocking: number[] }[]>`
        SELECT pid, pg_blocking_pids(pid) AS blocking
        FROM pg_stat_activity
        WHERE datname = current_database()
          AND pid <> pg_backend_pid()
          AND state = 'active'
          AND wait_event_type = 'Lock'
          AND query LIKE '%FOR NO KEY UPDATE%'`;
      blockedBackend = rows.find((row) => row.blocking.includes(insertPid));
      if (blockedBackend) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }

    // Assert every real-PostgreSQL contention invariant BEFORE releasing the insert:
    // 1. snapshotResetLinkIds is actively blocked on PostgreSQL's row lock held by insertPid.
    expect(blockedBackend).toBeDefined();
    // 2. password-write advisory lock is already held in PostgreSQL.
    const [advisoryProbe] = await database.inspect.$queryRaw<{ locked: boolean }[]>`
      SELECT pg_try_advisory_xact_lock(hashtext(${passwordWriteLockKey(userId)})) AS locked`;
    expect(advisoryProbe?.locked).toBe(false);
    // 3. session.findFirst has not run yet and the handler has not entered.
    expect(sessionFindFirstCalls).toBe(0);
    expect(capturedSnapshot).toBeUndefined();

    // Release the paused insert so it commits and unblocks snapshotResetLinkIds.
    releaseInsert.resolve();
    const racingRow = await insertPromise;

    await handlerEntered.promise;
    expect(sessionFindFirstCalls).toBe(1);
    expect(capturedSnapshot).toEqual([racingRow.id]);
    expect(Object.isFrozen(capturedSnapshot)).toBe(true);

    // While /change-password still holds password-write (outside its ALS scope),
    // mint a second reset link via the production adapter with a past-skewed
    // timestamp. It must succeed immediately (owner lock was released after
    // snapshot and reset inserts never acquire password-write) and survive revocation.
    postSnapshotRow = await adapter.create<
      { identifier: string; value: string; expiresAt: Date; createdAt: Date },
      { id: string; identifier: string }
    >({
      model: "verification",
      data: {
        identifier: postIdentifier,
        value: userId,
        expiresAt: new Date(baseMs + 3_600_000),
        createdAt: new Date(baseMs - 60_000),
      },
    });

    proceedHandler.resolve();
    const response = await changePromise;
    expect(response.status).toBe(200);

    // Verify final PostgreSQL state: racing pre-snapshot link deleted, post-snapshot preserved.
    expect(
      await database.inspect.verification.findUnique({ where: { id: racingRow.id } }),
    ).toBeNull();
    expect(
      await database.inspect.verification.findUnique({ where: { id: postSnapshotRow.id } }),
    ).toMatchObject({ id: postSnapshotRow.id, identifier: postIdentifier, value: userId });
  } finally {
    releaseInsert.resolve();
    proceedHandler.resolve();
    await Promise.allSettled([insertPromise, changePromise]);
  }
});
