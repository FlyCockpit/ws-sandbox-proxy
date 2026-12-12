vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "key-sandbox-limit-fixture",
    RATE_LIMIT_SDK_KEY_MAX_POINTS: 3000,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));

/**
 * `SdkKey.maxLiveSandboxes` under real PostgreSQL: the count runs under the
 * owner placement lock (31) that `resolvePlacement` takes on the direct and the
 * pool path, so concurrent creates of one key at its limit serialize and
 * exactly one wins; a replay resolves before the check; waiting creates count;
 * a destroy frees a slot; other keys and sessions are unaffected.
 */
import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { authenticateAgentTokenSecret, authenticateSdkKeySecret } from "../lib/sdk-key-access";
import { seedEndpoint } from "../webhooks/testing/fixtures";
import { runCapacityQueuePass } from "./capacity-queue";
import { countKeyLiveSandboxes } from "./key-sandbox-limit";
import { leaseNow } from "./lease";
import { createAgentToken } from "./services/agent-tokens";
import { createSandbox, killSandbox } from "./services/sandboxes";
import { createSdkKey, listSdkKeys } from "./services/sdk-keys";
import { allOwnedPoolKey, poolFixture } from "./testing/pool-fixtures";

const db = await pgTestDatabase();
afterAll(() => db.close());

type Fixture = Awaited<ReturnType<typeof poolFixture>>;
const LOCK_31 = /pg_advisory_xact_lock\(hashtextextended\(\?, 31\)\)/;
const settle = <T>(promise: Promise<T>) =>
  promise.then(
    (value) => ({ value, error: undefined }),
    (error: unknown) => ({ value: undefined, error }),
  );

async function limitedKey(f: Fixture, maxLiveSandboxes: number) {
  const key = await createSdkKey(f.owner, {
    name: "limited service key",
    resourceMode: "ALL_OWNED",
    hostIds: [],
    templateRevisionIds: [],
    scopes: ["pools:read", "sandboxes:create", "sandboxes:read", "sandboxes:destroy"],
    maxLiveSandboxes,
    requestsPerMinute: 750,
  });
  const principal = await authenticateSdkKeySecret(key.secret);
  if (!principal) throw new Error("Fixture SDK key inactive");
  return { ...key, principal };
}
function limitReached(maxLiveSandboxes: number, liveSandboxes: number) {
  return {
    code: "CONFLICT",
    data: { code: "sandbox.key_limit_reached", maxLiveSandboxes, liveSandboxes },
  };
}
const pooled = (f: Fixture, extra: Record<string, unknown> = {}) => ({
  ...f.input,
  idempotencyKey: randomUUID(),
  ...extra,
});

describe("key live-sandbox limit", () => {
  it("two concurrent pool creates of one key at limit 1: exactly one wins", async () => {
    const f = await poolFixture(db);
    const key = await limitedKey(f, 1);
    const gate = db.pauseAt("first", { after: LOCK_31 });
    const first = settle(db.run("first", () => createSandbox(key.principal, pooled(f))));
    await gate.waitReached();
    const second = settle(db.run("second", () => createSandbox(key.principal, pooled(f))));
    // The second create waits for the first's placement lock before counting.
    await db.waitUntilBlocked("second", { by: "first" });
    gate.release();
    const [a, b] = [await first, await second];
    expect(a.error).toBeUndefined();
    expect(b.error).toMatchObject(limitReached(1, 1));
    expect(await db.inspect.sandbox.count({ where: { userId: f.id } })).toBe(1);
    expect(await countKeyLiveSandboxes(db.inspect, f.id, key.key.id)).toBe(1);
  });

  it("the direct path is limited too, and an idempotent replay at the limit still succeeds", async () => {
    const f = await poolFixture(db);
    const key = await limitedKey(f, 1);
    expect(key.key).toMatchObject({ maxLiveSandboxes: 1, requestsPerMinute: 750 });
    expect(key.principal.requestsPerMinute).toBe(750);
    expect((await listSdkKeys(f.owner, {})).items).toMatchObject([
      { id: key.key.id, maxLiveSandboxes: 1, requestsPerMinute: 750 },
    ]);
    await seedEndpoint(db.inspect, f.id, { events: ["sandbox.created"] });
    const input = { template: "base", sandboxHostId: f.host.id, idempotencyKey: randomUUID() };
    const created = await createSandbox(key.principal, input);
    await expect(
      createSandbox(key.principal, { ...input, idempotencyKey: randomUUID() }),
    ).rejects.toMatchObject(limitReached(1, 1));
    await expect(createSandbox(key.principal, input)).resolves.toMatchObject({ id: created.id });
    expect(await db.inspect.sandbox.count({ where: { userId: f.id } })).toBe(1);
    expect(
      await db.inspect.webhookEvent.findMany({ where: { userId: f.id }, take: 2 }),
    ).toMatchObject([
      { type: "sandbox.created", sandboxId: created.id, facts: { to: "REQUESTED" } },
    ]);
  });

  it("serializes a queue admission against a direct create and places the reserved slot at the limit", async () => {
    const f = await poolFixture(db);
    const key = await limitedKey(f, 1);
    await seedEndpoint(db.inspect, f.id, { events: ["sandbox.created", "sandbox.ready"] });
    // The direct host has capacity. Only the pooled host must wait.
    await db.inspect.sandboxPoolMember.updateMany({
      where: { poolId: f.pool.id, sandboxHostId: f.other.id },
      data: { enabled: false },
    });
    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { memoryReservedMiB: 65536 },
    });
    const queued = pooled(f, { waitForCapacityMs: 3_600_000, metadata: { tenant: "opening" } });
    const direct = { template: "base", sandboxHostId: f.other.id, idempotencyKey: randomUUID() };
    const gate = db.pauseAt("queue", { after: LOCK_31 });
    const first = settle(db.run("queue", () => createSandbox(key.principal, queued)));
    let second: ReturnType<typeof settle<Awaited<ReturnType<typeof createSandbox>>>>;
    try {
      await gate.waitReached();
      second = settle(db.run("direct", () => createSandbox(key.principal, direct)));
      await db.waitUntilBlocked("direct", { by: "queue" });
    } finally {
      gate.release();
    }
    const [admitted, refused] = await Promise.all([first, second]);
    expect(admitted.error).toBeUndefined();
    expect(refused.error).toMatchObject(limitReached(1, 1));
    const id = admitted.value!.id;
    const where = { id };
    const waiting = await db.inspect.sandbox.findUniqueOrThrow({ where });
    expect(waiting.state).toBe("WAITING_FOR_CAPACITY");
    await expect(createSandbox(key.principal, queued)).resolves.toMatchObject({ id });
    expect(await countKeyLiveSandboxes(db.inspect, f.id, key.key.id)).toBe(1);

    await db.inspect.sandbox.update({ where, data: { metadata: { tenant: "updated" } } });
    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { memoryReservedMiB: 0 },
    });
    await runCapacityQueuePass(leaseNow, () => false, { poolIds: [f.pool.id] });
    expect(await db.inspect.sandbox.findUniqueOrThrow({ where })).toMatchObject({
      state: "REQUESTED",
      sandboxHostId: f.host.id,
    });
    expect(await countKeyLiveSandboxes(db.inspect, f.id, key.key.id)).toBe(1);
    expect(await db.inspect.sandbox.count({ where: { userId: f.id } })).toBe(1);
    await expect(createSandbox(key.principal, queued)).resolves.toMatchObject({ id });

    await db.inspect.sandbox.update({ where, data: { state: "READY" } });
    const size = {
      cpuCount: waiting.cpuCount,
      memoryMiB: waiting.memoryMiB,
      diskGiB: waiting.diskGiB,
      templateRevisionId: waiting.templateRevisionId,
    };
    expect(
      await db.inspect.webhookEvent.findMany({
        where: { userId: f.id, sandboxId: id },
        orderBy: { seq: "asc" },
        take: 3,
      }),
    ).toMatchObject([
      {
        type: "sandbox.created",
        facts: { to: "WAITING_FOR_CAPACITY", metadata: { tenant: "opening" }, ...size },
      },
      {
        type: "sandbox.ready",
        facts: { from: "REQUESTED", to: "READY", metadata: { tenant: "updated" }, ...size },
      },
    ]);
  });

  it("a waiting-for-capacity create counts, and destroying it frees the slot", async () => {
    const f = await poolFixture(db);
    const key = await limitedKey(f, 1);
    await db.inspect.sandboxHost.updateMany({
      where: { id: { in: [f.host.id, f.other.id] } },
      data: { memoryReservedMiB: 65536 },
    });
    const waiting = await createSandbox(key.principal, pooled(f, { waitForCapacityMs: 3_600_000 }));
    expect((await db.inspect.sandbox.findUniqueOrThrow({ where: { id: waiting.id } })).state).toBe(
      "WAITING_FOR_CAPACITY",
    );
    await expect(
      createSandbox(key.principal, pooled(f, { waitForCapacityMs: 3_600_000 })),
    ).rejects.toMatchObject(limitReached(1, 1));
    await killSandbox(key.principal, { id: waiting.id, idempotencyKey: randomUUID() });
    expect((await db.inspect.sandbox.findUniqueOrThrow({ where: { id: waiting.id } })).state).toBe(
      "DELETED",
    );
    expect(await countKeyLiveSandboxes(db.inspect, f.id, key.key.id)).toBe(0);
    await expect(
      createSandbox(key.principal, pooled(f, { waitForCapacityMs: 3_600_000 })),
    ).resolves.toBeDefined();
  });

  it("a sandbox on a lost host (HOST_LOST) frees its slot", async () => {
    const f = await poolFixture(db);
    const key = await limitedKey(f, 1);
    const input = { template: "base", sandboxHostId: f.host.id, idempotencyKey: randomUUID() };
    const created = await createSandbox(key.principal, input);
    await expect(
      createSandbox(key.principal, { ...input, idempotencyKey: randomUUID() }),
    ).rejects.toMatchObject(limitReached(1, 1));
    // HOST_LOST only ever leads to RECLAIMING or DELETED.
    await db.inspect.sandbox.update({ where: { id: created.id }, data: { state: "HOST_LOST" } });
    expect(await countKeyLiveSandboxes(db.inspect, f.id, key.key.id)).toBe(0);
    await expect(
      createSandbox(key.principal, { ...input, idempotencyKey: randomUUID() }),
    ).resolves.toBeDefined();
  });

  it("other keys and browser sessions of the owner are unaffected by one key's limit", async () => {
    const f = await poolFixture(db);
    const limited = await limitedKey(f, 1);
    const other = await allOwnedPoolKey(f);
    await createSandbox(limited.principal, pooled(f));
    await expect(createSandbox(limited.principal, pooled(f))).rejects.toMatchObject(
      limitReached(1, 1),
    );
    await expect(createSandbox(other.principal, pooled(f))).resolves.toBeDefined();
    await expect(createSandbox(f.owner, pooled(f))).resolves.toBeDefined();
    // Their sandboxes do not count against the limited key.
    expect(await countKeyLiveSandboxes(db.inspect, f.id, limited.key.id)).toBe(1);
    expect(await db.inspect.sandbox.count({ where: { userId: f.id } })).toBe(3);
  });

  it("an agent token uses the same live-sandbox allowance at the shared create service", async () => {
    const f = await poolFixture(db);
    const key = await createAgentToken(f.owner, {
      name: "limited agent",
      resourceMode: "ALL_OWNED",
      scopes: ["pools:read", "sandboxes:create", "sandboxes:read"],
      expiresAt: new Date(Date.now() + 3_600_000),
      maxLiveSandboxes: 1,
    });
    const principal = await authenticateAgentTokenSecret(key.secret);
    if (!principal) throw new Error("Fixture agent token inactive");
    expect(principal.requestsPerMinute).toBeUndefined();
    const created = await createSandbox(principal, f.input);
    await expect(createSandbox(principal, pooled(f))).rejects.toMatchObject(limitReached(1, 1));
    await expect(createSandbox(principal, f.input)).resolves.toMatchObject({ id: created.id });
  });

  it("the column CHECK refuses a limit outside 1..1000", async () => {
    const f = await poolFixture(db);
    const key = await allOwnedPoolKey(f);
    for (const value of [0, 1001])
      await expect(
        db.inspect.sdkKey.update({ where: { id: key.key.id }, data: { maxLiveSandboxes: value } }),
      ).rejects.toBeDefined();
  });

  it("the request budget CHECK accepts null and both boundaries", async () => {
    const f = await poolFixture(db);
    const key = await allOwnedPoolKey(f);
    expect(key.key.requestsPerMinute).toBeNull();
    expect(key.principal.requestsPerMinute).toBeNull();
    const where = { id: key.key.id };
    for (const requestsPerMinute of [1, 100_000, null]) {
      await expect(
        db.inspect.sdkKey.update({ where, data: { requestsPerMinute } }),
      ).resolves.toMatchObject({ requestsPerMinute });
    }
    for (const requestsPerMinute of [0, 100_001]) {
      await expect(
        db.inspect.sdkKey.update({ where, data: { requestsPerMinute } }),
      ).rejects.toBeDefined();
    }
  });
});
