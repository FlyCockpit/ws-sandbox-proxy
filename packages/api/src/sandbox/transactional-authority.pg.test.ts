import { randomUUID } from "node:crypto";
import { FORCE_2FA_PUBLIC_USERS_SETTING_KEY } from "@wssp/auth/two-factor-policy";
import { lockAdminGovernance } from "@wssp/db/admin-governance";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";
import { authorizeServiceAction } from "../lib/sdk-key-access";
import { consumeSandboxWriteBudget } from "./budgets";
import { lockOwnerPlacement } from "./direct-placement";
import { lockPoolGraph } from "./pool-locks";
import { cancelAction } from "./process-controls";
import { signalProcessAction } from "./process-signals";
import { killSandbox, stopSandbox, updateSandbox } from "./services/sandboxes";
import { mintCredentialKey, revokeSdkKey } from "./services/sdk-keys";
import { allOwnedPoolKey, poolFixture, poolKey } from "./testing/pool-fixtures";
import { seedAcceptedOperation, seedSandboxInstance } from "./testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "transactional-authority-fixture",
    BETTER_AUTH_URL: "http://localhost:3000",
    SANDBOX_REQUEST_HMAC_SECRET: "ab".repeat(32),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("./budgets", () => ({
  consumeCreateConnectBudget: vi.fn(async () => {}),
  consumeSandboxWriteBudget: vi.fn(async () => {}),
}));

const db = await pgTestDatabase();
afterAll(() => db.close());
const outcome = <T>(pending: Promise<T>) =>
  pending.then(
    (value) => ({ value, error: undefined }),
    (error: unknown) => ({ value: undefined, error }),
  );
const before = { name: "old-name", offloadMode: "ON_STOP", metadata: { customer: "old" } } as const;
const update = {
  name: "new-name",
  offload: { mode: "on_pressure" },
  metadata: { customer: "new" },
} as const;
const after = { name: "new-name", offloadMode: "ON_PRESSURE", metadata: { customer: "new" } };

async function fixture() {
  const f = await poolFixture(db);
  const member = await db.inspect.sandboxPoolMember.findFirstOrThrow({
    where: { poolId: f.pool.id, sandboxHostId: f.host.id },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      ...before,
      userId: f.id,
      templateId: f.revision.id,
      sandboxHostId: f.host.id,
      originHostId: f.host.id,
      originPoolId: f.pool.id,
      usagePoolId: f.pool.id,
      usageMemberId: member.id,
      state: "READY",
    },
  });
  const row = () => db.inspect.sandbox.findUniqueOrThrow({ where: { id: sandbox.id } });
  return { ...f, sandbox, row };
}

it.each([
  ["sandboxes.stop", false],
  ["sandboxes.kill", false],
  ["operations.cancel", false],
  ["processes.signal", false],
  ["processes.signal", true],
] as const)(
  "same-host custody change while %s waits uses the current grant (allowed: %s)",
  async (action, allowed) => {
    const f = await fixture();
    // The key did not create this sandbox. Only current custody grants access.
    const { principal } = await allOwnedPoolKey(f, [f.pool.id]);
    const pool = allowed
      ? null
      : await db.inspect.sandboxPool.create({
          data: { userId: f.id, slug: "other-pool", label: "Other pool" },
        });
    const member = pool
      ? await db.inspect.sandboxPoolMember.create({
          data: { userId: f.id, hostOwnerId: f.id, poolId: pool.id, sandboxHostId: f.host.id },
        })
      : null;
    const processId = randomUUID();
    const command = await seedAcceptedOperation(db.inspect, {
      data: {
        userId: f.id,
        sandboxId: f.sandbox.id,
        generation: f.sandbox.generation,
        kind: "RUN_COMMAND",
        state: "ACCEPTED",
        dispatchAttempt: 1,
        acceptedAttempt: 1,
        dispatchedHostId: f.host.id,
        dispatchedConnectionEpoch: f.host.connectionEpoch,
        processId,
        processPid: 42,
        processBootId: randomUUID(),
        processStartTicks: "123",
        processStartedAt: new Date(),
        resultVersion: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "a".repeat(64),
      },
    });
    const target =
      action === "operations.cancel" || action === "processes.signal"
        ? { operationId: command.id }
        : { sandboxId: f.sandbox.id };
    await expect(authorizeServiceAction(principal, action, target)).resolves.toMatchObject({
      sandboxId: f.sandbox.id,
    });
    const budget = vi.mocked(consumeSandboxWriteBudget);
    budget.mockClear();
    const gate = db.pauseAt("move", { after: /sandbox_instance.*FOR NO KEY UPDATE/ });
    const move = db.run("move", () =>
      db.prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM sandbox_instance WHERE id = ${f.sandbox.id} FOR NO KEY UPDATE`;
        await tx.sandbox.update({
          where: { id: f.sandbox.id },
          data: { usagePoolId: pool?.id ?? null, usageMemberId: member?.id ?? null },
        });
      }),
    );
    const key = randomUUID();
    const signalInput = {
      process: {
        sandboxId: f.sandbox.id,
        generation: command.generation,
        processId,
        pid: 42,
        attempt: 1,
      },
      idempotencyKey: key,
      signal: "SIGTERM" as const,
    };
    await gate.waitReached();
    const request = outcome(
      db.run("effect", async () => {
        if (action === "processes.signal") return signalProcessAction(principal, signalInput);
        if (action === "operations.cancel")
          return cancelAction(principal, { operationId: command.id, idempotencyKey: key });
        const teardown = action === "sandboxes.stop" ? stopSandbox : killSandbox;
        return teardown(principal, { id: f.sandbox.id, idempotencyKey: key });
      }),
    );
    try {
      expect((await db.waitUntilBlocked("effect", { by: "move" })).query).toMatch(
        /sandbox_instance.*FOR NO KEY UPDATE/,
      );
    } finally {
      gate.release();
    }
    await move;
    const result = await request;
    if (allowed) {
      expect(result.value).toMatchObject({ operationId: expect.any(String), state: "QUEUED" });
      expect(await signalProcessAction(principal, signalInput)).toEqual(result.value);
      const signal = await db.inspect.sandboxOperation.findUniqueOrThrow({
        where: { userId_idempotencyKey: { userId: f.id, idempotencyKey: key } },
      });
      expect(signal).toMatchObject({ kind: "SIGNAL_PROCESS", authorizingKeyId: principal.keyId });
      expect(await db.inspect.outboxEvent.findMany({ where: { userId: f.id }, take: 2 })).toEqual([
        expect.objectContaining({
          eventType: "sandbox.process_signal_requested",
          operationId: signal.id,
        }),
      ]);
    } else {
      expect(result.error).toMatchObject({ code: "FORBIDDEN" });
      expect(
        await db.inspect.sandboxOperation.count({ where: { userId: f.id, idempotencyKey: key } }),
      ).toBe(0);
      expect(await db.inspect.outboxEvent.count({ where: { userId: f.id } })).toBe(0);
    }
    if (action === "processes.signal") expect(budget.mock.calls).toEqual([[f.id, "termination"]]);
    expect(await f.row()).toMatchObject({
      ...before,
      sandboxHostId: f.host.id,
      generation: f.sandbox.generation,
      state: "READY",
      usagePoolId: pool?.id ?? null,
      usageMemberId: member?.id ?? null,
    });
    expect(
      await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: command.id } }),
    ).toMatchObject({ state: "ACCEPTED", dispatchAttempt: 1 });
    expect(await db.inspect.sandboxActionReceipt.count({ where: { userId: f.id } })).toBe(0);
  },
);

it.each(["pool", "host", "host still granted", "still granted"] as const)(
  "a metadata, name and offload update uses the grant after waiting for %s",
  async (changed) => {
    const f = await fixture();
    const shared = changed === "pool" ? await poolFixture(db) : null;
    const share = shared
      ? await db.inspect.share.create({
          data: {
            poolId: shared.pool.id,
            ownerUserId: shared.id,
            granteeUserId: f.id,
            canUse: true,
          },
        })
      : null;
    if (shared)
      await db.inspect.sandbox.update({
        where: { id: f.sandbox.id },
        data: { usagePoolId: shared.pool.id, usageMemberId: null },
      });
    const lockHost = changed === "host" || changed === "host still granted";
    const { principal } = lockHost
      ? await poolKey(db, f)
      : await allOwnedPoolKey(f, shared ? [shared.pool.id] : undefined);
    if (lockHost) {
      const boot = await db.inspect.sandboxOperation.findFirstOrThrow({
        where: { userId: f.id, sandboxId: f.sandbox.id, kind: "CREATE_SANDBOX" },
      });
      await db.inspect.sandboxOperation.update({
        where: { id: boot.id },
        data: { authorizingKeyId: principal.keyId },
      });
    }
    await expect(
      authorizeServiceAction(principal, "sandboxes.update", { sandboxId: f.sandbox.id }),
    ).resolves.toMatchObject({ sandboxId: f.sandbox.id });
    const gate = db.pauseAt("grant", {
      after:
        changed === "pool"
          ? /sandbox_pool.*FOR UPDATE/
          : lockHost
            ? /sandbox_host.*FOR UPDATE/
            : /hashtextextended\(\?, 31\)/,
    });
    const grant = db.run("grant", () =>
      db.prisma.$transaction(async (tx) => {
        if (share) {
          await lockPoolGraph(tx, [share.poolId]);
          await tx.share.delete({ where: { id: share.id } });
        } else if (lockHost) {
          await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${f.host.id} FOR UPDATE`;
          if (changed === "host")
            await tx.sdkKeyHostAllowlist.delete({
              where: {
                sdkKeyId_sandboxHostId: { sdkKeyId: principal.keyId, sandboxHostId: f.host.id },
              },
            });
        } else {
          await lockOwnerPlacement(tx, f.id);
        }
      }),
    );
    await gate.waitReached();
    const effect = outcome(
      db.run("effect", () => updateSandbox(principal, { id: f.sandbox.id, ...update })),
    );
    try {
      const blocked = await db.waitUntilBlocked("effect", { by: "grant" });
      expect(blocked.query).toMatch(
        share
          ? /sandbox_pool.*FOR SHARE/s
          : lockHost
            ? /sandbox_host.*FOR SHARE/s
            : /hashtextextended\(\$\d+, 31\)/,
      );
    } finally {
      gate.release();
    }
    await grant;
    const result = await effect;
    const allowed = changed === "still granted" || changed === "host still granted";
    if (allowed) expect(result.value).toMatchObject({ name: update.name });
    else expect(result.error).toMatchObject({ code: "FORBIDDEN" });
    expect(await f.row()).toMatchObject({
      ...(allowed ? after : before),
      generation: f.sandbox.generation,
      state: "READY",
    });
    expect(await db.inspect.sandboxOperation.count({ where: { userId: f.id } })).toBe(1);
    expect(await db.inspect.sandboxActionReceipt.count({ where: { userId: f.id } })).toBe(0);
    expect(await db.inspect.outboxEvent.count({ where: { userId: f.id } })).toBe(0);
  },
);

it("a rename that wins K commits before a pending revocation", async () => {
  const f = await fixture();
  const { key, principal } = await allOwnedPoolKey(f);
  const gate = db.pauseAt("effect", { after: /hashtextextended\(\?, 31\)/ });
  const effect = outcome(
    db.run("effect", () => updateSandbox(principal, { id: f.sandbox.id, ...update })),
  );
  await gate.waitReached();
  const revoke = db.run("revoke", () => revokeSdkKey(f.owner, { id: key.id }));
  try {
    expect((await db.waitUntilBlocked("revoke", { by: "effect" })).query).toMatch(/sdk_key/);
  } finally {
    gate.release();
  }
  await effect;
  await revoke;
  expect(await f.row()).toMatchObject(after);
  await expect(
    updateSandbox(principal, { id: f.sandbox.id, name: "rejected" }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
});

it("required 2FA committed before the shared policy lock refuses the write", async () => {
  const f = await fixture();
  await db.inspect.user.update({
    where: { id: f.id },
    data: { twoFactorEnabled: false, createdAt: new Date(0) },
  });
  const key = FORCE_2FA_PUBLIC_USERS_SETTING_KEY;
  const original = await db.inspect.appSetting.findUnique({ where: { key } });
  const gate = db.pauseAt("policy", { after: /pg_advisory_xact_lock\(490049::bigint\)/ });
  const policy = db.run("policy", () =>
    db.prisma.$transaction(async (tx) => {
      await lockAdminGovernance(tx);
      await tx.appSetting.upsert({
        where: { key },
        create: { key, value: "true" },
        update: { value: "true" },
      });
    }),
  );
  try {
    await gate.waitReached();
    const effect = outcome(
      db.run("effect", () => updateSandbox(f.owner, { id: f.sandbox.id, ...update })),
    );
    expect((await db.waitUntilBlocked("effect", { by: "policy" })).query).toMatch(
      /pg_advisory_xact_lock_shared/,
    );
    gate.release();
    await policy;
    expect((await effect).error).toMatchObject({ code: "FORBIDDEN" });
    expect(await f.row()).toMatchObject(before);
  } finally {
    gate.release();
    await policy;
    if (original)
      await db.inspect.appSetting.update({ where: { key }, data: { value: original.value } });
    else await db.inspect.appSetting.deleteMany({ where: { key } });
  }
});

it("session revocation that wins the row lock leaves no sandbox write", async () => {
  const f = await fixture();
  const gate = db.pauseAt("revoke", { after: "session.delete" });
  const revoke = db.run("revoke", () =>
    db.prisma.$transaction(async (tx) => {
      await tx.session.delete({ where: { id: f.owner.sessionId } });
    }),
  );
  await gate.waitReached();
  const effect = outcome(
    db.run("effect", () => updateSandbox(f.owner, { id: f.sandbox.id, ...update })),
  );
  try {
    expect((await db.waitUntilBlocked("effect", { by: "revoke" })).query).toMatch(
      /FROM session.*FOR SHARE/,
    );
  } finally {
    gate.release();
  }
  await revoke;
  expect((await effect).error).toMatchObject({ code: "UNAUTHORIZED" });
  expect(await f.row()).toMatchObject(before);
});

it("a sandbox write that pins its session commits before standalone revocation", async () => {
  const f = await fixture();
  const gate = db.pauseAt("effect", { after: /FROM session.*FOR SHARE/ });
  const effect = db.run("effect", () => updateSandbox(f.owner, { id: f.sandbox.id, ...update }));
  await gate.waitReached();
  const revoke = db.run("revoke", () =>
    db.prisma.$transaction((tx) => tx.session.delete({ where: { id: f.owner.sessionId } })),
  );
  try {
    await db.waitUntilBlocked("revoke", { by: "effect" });
    expect(await f.row()).toMatchObject(before);
  } finally {
    gate.release();
  }
  await effect;
  await revoke;
  expect(await f.row()).toMatchObject(after);
  await expect(
    updateSandbox(f.owner, { id: f.sandbox.id, name: "rejected" }),
  ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
});

it.each([
  ["API", "expires"],
  ["AGENT_TOKEN", "expires"],
  ["API", "live"],
  ["AGENT_TOKEN", "live"],
  ["API", "revoked"],
  ["AGENT_TOKEN", "revoked"],
] as const)("%s mint leaves the correct rows when the session is %s", async (kind, session) => {
  const f = await fixture();
  const input = {
    name: "Browser key",
    scopes: ["sandboxes:read" as const],
    resourceMode: "ALLOWLIST" as const,
    hostIds: [f.host.id],
    templateRevisionIds: [f.revision.id],
    poolIds: [f.pool.id],
    poolMode: "SELECTED" as const,
    expiresAt: new Date(Date.now() + 86_400_000),
  };
  const gate = db.pauseAt("blocker", {
    after: session === "revoked" ? "session.delete" : /sandbox_host.*FOR UPDATE/,
  });
  const block = db.run("blocker", () =>
    db.prisma.$transaction(async (tx) => {
      if (session === "revoked") await tx.session.delete({ where: { id: f.owner.sessionId } });
      else await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${f.host.id} FOR UPDATE`;
    }),
  );
  await gate.waitReached();
  if (session === "expires")
    await db.inspect
      .$executeRaw`UPDATE session SET "expiresAt" = clock_timestamp() AT TIME ZONE 'UTC' + interval '2 seconds' WHERE id = ${f.owner.sessionId}`;
  const minted = outcome(db.run("mint", () => mintCredentialKey(f.owner, input, kind)));
  try {
    const blocked = await db.waitUntilBlocked("mint", { by: "blocker" });
    expect(blocked.query).toMatch(session === "revoked" ? /FROM session/ : /FROM sandbox_host/);
    if (session === "expires") await db.inspect.$queryRaw`SELECT 1 FROM pg_sleep(2.1)`;
  } finally {
    gate.release();
  }
  await block;
  const result = await minted;
  if (session === "live") expect(result.value?.key.kind).toBe(kind);
  else expect(result.error).toMatchObject({ code: "UNAUTHORIZED" });
  const count = session === "live" ? 1 : 0;
  expect(await db.inspect.sdkKey.count({ where: { userId: f.id, kind } })).toBe(count);
  expect(await db.inspect.sdkKeyPoolAllowlist.count({ where: { poolId: f.pool.id } })).toBe(count);
  expect(await db.inspect.sdkKeyHostAllowlist.count({ where: { sandboxHostId: f.host.id } })).toBe(
    count,
  );
});
