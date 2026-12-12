vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "retained-grant-pools-fixture",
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
 * Retained history/cleanup grants never bypass pool selection (retgrant):
 * an ALL_OWNED key with SELECTED pools reads, lists, stops, destroys and
 * cancels another creator's sandbox (the dashboard's or another key's) only
 * while the sandbox's current custody pool is selected, queued and placed
 * alike. Only the key that created a sandbox keeps reading and destroying it
 * after it loses the pool grant.
 */
import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { runCapacityQueuePass } from "../sandbox/capacity-queue";
import { leaseNow } from "../sandbox/lease";
import { cancelAction } from "../sandbox/process-controls";
import {
  cancelOperation,
  createSandbox,
  getOperation,
  getSandbox,
  killSandbox,
  listSandboxes,
  stopSandbox,
} from "../sandbox/services/sandboxes";
import { createSdkKey } from "../sandbox/services/sdk-keys";
import { allOwnedPoolKey, poolFixture } from "../sandbox/testing/pool-fixtures";
import { authenticateSdkKeySecret } from "./sdk-key-access";
import { API_KEY_SCOPES } from "./sdk-key-rules";

const db = await pgTestDatabase();
afterAll(() => db.close());

type Fixture = Awaited<ReturnType<typeof poolFixture>>;
const DENIED = { code: "FORBIDDEN", message: "Sandbox resource grants are required." };
const REFUSED = { code: "FORBIDDEN" };

async function setup() {
  const f = await poolFixture(db);
  const poolB = await db.inspect.sandboxPool.create({
    data: { userId: f.id, slug: "pool-b", label: "Pool B" },
  });
  await db.inspect.sandboxPoolMember.create({
    data: { userId: f.id, hostOwnerId: f.id, poolId: poolB.id, sandboxHostId: f.host.id },
  });
  // Every create waits for capacity until `promote`.
  await db.inspect.sandboxHost.updateMany({
    where: { id: { in: [f.host.id, f.other.id] } },
    data: { memoryReservedMiB: 65536 },
  });
  const allPools = (await allOwnedPoolKey(f)).principal;
  return { f, poolB, allPools };
}

async function selectedKey(f: Fixture, poolIds: string[]) {
  const key = await createSdkKey(f.owner, {
    name: "selected pools",
    resourceMode: "ALL_OWNED",
    poolMode: "SELECTED",
    poolIds,
    // pools:write and webhooks:write need an all-pools key.
    scopes: API_KEY_SCOPES.filter((scope) => scope !== "pools:write" && scope !== "webhooks:write"),
  });
  return { key, principal: await authenticate(key.secret) };
}
async function authenticate(secret: string) {
  const principal = await authenticateSdkKeySecret(secret);
  if (!principal) throw new Error("Fixture SDK key inactive");
  return principal;
}
const queued = (f: Fixture, poolId: string) => ({
  ...f.input,
  poolId,
  idempotencyKey: randomUUID(),
  waitForCapacityMs: 3_600_000,
});
async function promote(f: Fixture, poolIds: string[]) {
  await db.inspect.sandboxHost.updateMany({
    where: { id: f.host.id },
    data: { memoryReservedMiB: 0 },
  });
  await runCapacityQueuePass(leaseNow, () => false, { poolIds });
}
async function row(id: string) {
  return db.inspect.sandbox.findUniqueOrThrow({ where: { id } });
}
async function createOperationId(sandboxId: string) {
  return (
    await db.inspect.sandboxOperation.findFirstOrThrow({
      where: { sandboxId, kind: "CREATE_SANDBOX" },
    })
  ).id;
}
type Principal = Parameters<typeof getSandbox>[0];
async function listed(principal: Principal) {
  return (await listSandboxes(principal, { limit: 50 })).items.map((item) => item.id);
}

async function operations(sandboxId: string) {
  return db.inspect.sandboxOperation.findMany({
    where: { sandboxId },
    select: { id: true, state: true },
    orderBy: { id: "asc" },
  });
}

/** Every retained read and cleanup of `id` by `principal` is refused; nothing changes. */
async function expectAllDenied(principal: Principal, id: string) {
  const before = { sandbox: await row(id), operations: await operations(id) };
  const operationId = await createOperationId(id);
  await expect(getSandbox(principal, { id })).rejects.toMatchObject(DENIED);
  await expect(getOperation(principal, { operationId })).rejects.toMatchObject(REFUSED);
  await expect(stopSandbox(principal, { id, idempotencyKey: randomUUID() })).rejects.toMatchObject(
    REFUSED,
  );
  await expect(killSandbox(principal, { id, idempotencyKey: randomUUID() })).rejects.toMatchObject(
    REFUSED,
  );
  await expect(cancelOperation(principal, { operationId })).rejects.toMatchObject(REFUSED);
  expect(await listed(principal)).not.toContain(id);
  const after = await row(id);
  expect({ state: after.state, generation: after.generation }).toEqual({
    state: before.sandbox.state,
    generation: before.sandbox.generation,
  });
  expect(await operations(id)).toEqual(before.operations);
}

describe("a selected-pool key and another creator's sandbox", () => {
  it("outside the selection is refused before and after queue promotion; inside it and all-pools keys are allowed", async () => {
    const { f, poolB, allPools } = await setup();
    const { principal: selected } = await selectedKey(f, [f.pool.id]);
    const dashboardB = await createSandbox(f.owner, queued(f, poolB.id));
    const otherKeyB = await createSandbox(allPools, queued(f, poolB.id));
    const dashboardA = await createSandbox(f.owner, queued(f, f.pool.id));
    const otherKeyA = await createSandbox(allPools, queued(f, f.pool.id));
    const outside = [dashboardB.id, otherKeyB.id];
    const inside = [dashboardA.id, otherKeyA.id];
    for (const id of [...outside, ...inside])
      expect((await row(id)).state).toBe("WAITING_FOR_CAPACITY");

    const check = async () => {
      for (const id of outside) await expectAllDenied(selected, id);
      for (const id of inside) {
        await expect(getSandbox(selected, { id })).resolves.toMatchObject({ id });
        await expect(
          getOperation(selected, { operationId: await createOperationId(id) }),
        ).resolves.toMatchObject({ sandboxId: id });
      }
      expect((await listed(selected)).sort()).toEqual([...inside].sort());
      for (const id of [...outside, ...inside])
        await expect(getSandbox(allPools, { id })).resolves.toMatchObject({ id });
      expect((await listed(allPools)).sort()).toEqual([...outside, ...inside].sort());
    };

    await check();
    await promote(f, [f.pool.id, poolB.id]);
    for (const id of [...outside, ...inside]) {
      expect(await row(id)).toMatchObject({ state: "REQUESTED", sandboxHostId: f.host.id });
    }
    await check();

    // Cleanup inside the selection and by an all-pools key is still allowed.
    await expect(
      stopSandbox(selected, { id: dashboardA.id, idempotencyKey: randomUUID() }),
    ).resolves.toBeDefined();
    await expect(
      killSandbox(selected, { id: otherKeyA.id, idempotencyKey: randomUUID() }),
    ).resolves.toBeDefined();
    await expect(
      killSandbox(allPools, { id: dashboardB.id, idempotencyKey: randomUUID() }),
    ).resolves.toBeDefined();
  });

  it("a waiting create inside the selection is destroyed by the selected key", async () => {
    const { f } = await setup();
    const { principal: selected } = await selectedKey(f, [f.pool.id]);
    const waiting = await createSandbox(f.owner, queued(f, f.pool.id));
    await killSandbox(selected, { id: waiting.id, idempotencyKey: randomUUID() });
    expect((await row(waiting.id)).state).toBe("DELETED");
  });

  it("a cancel receipt replays for its key after the key loses the pool", async () => {
    const { f } = await setup();
    const { key, principal: selected } = await selectedKey(f, [f.pool.id]);
    const waiting = await createSandbox(f.owner, queued(f, f.pool.id));
    const input = {
      operationId: await createOperationId(waiting.id),
      idempotencyKey: randomUUID(),
    };
    const receipt = await cancelAction(selected, input);
    expect((await row(waiting.id)).state).toBe("DELETED");
    await db.inspect.sdkKeyPoolAllowlist.deleteMany({
      where: { sdkKeyId: key.id, poolId: f.pool.id },
    });
    const lost = await authenticate(key.secret);
    await expect(cancelAction(lost, input)).resolves.toEqual(receipt);
    // Another key never replays this key's receipt.
    const { principal: other } = await selectedKey(f, [f.pool.id]);
    await expect(cancelAction(other, input)).rejects.toMatchObject({
      data: { code: "sandbox.idempotency_conflict" },
    });
    // A fresh cancel of the same operation is no replay: custody is required.
    await expect(
      cancelAction(lost, { ...input, idempotencyKey: randomUUID() }),
    ).rejects.toMatchObject(REFUSED);
  });
});

describe("retained cleanup of the key's own sandbox", () => {
  it("the creating key still reads, lists and destroys its sandbox after losing the pool; another creator's stays refused", async () => {
    const { f, poolB } = await setup();
    const { key, principal: creator } = await selectedKey(f, [f.pool.id, poolB.id]);
    const own = await createSandbox(creator, queued(f, poolB.id));
    const dashboardB = await createSandbox(f.owner, queued(f, poolB.id));
    await promote(f, [poolB.id]);
    expect((await row(own.id)).state).toBe("REQUESTED");
    await db.inspect.sandboxHost.updateMany({
      where: { id: { in: [f.host.id, f.other.id] } },
      data: { memoryReservedMiB: 65536 },
    });
    const ownQueued = await createSandbox(creator, queued(f, poolB.id));
    expect((await row(ownQueued.id)).state).toBe("WAITING_FOR_CAPACITY");

    await db.inspect.sdkKeyPoolAllowlist.deleteMany({
      where: { sdkKeyId: key.id, poolId: poolB.id },
    });
    const lost = await authenticate(key.secret);

    for (const id of [own.id, ownQueued.id]) {
      await expect(getSandbox(lost, { id })).resolves.toMatchObject({ id });
      await expect(
        getOperation(lost, { operationId: await createOperationId(id) }),
      ).resolves.toMatchObject({ sandboxId: id });
    }
    expect((await listed(lost)).sort()).toEqual([own.id, ownQueued.id].sort());
    await expectAllDenied(lost, dashboardB.id);

    await expect(
      killSandbox(lost, { id: own.id, idempotencyKey: randomUUID() }),
    ).resolves.toMatchObject({ id: own.id });
    await killSandbox(lost, { id: ownQueued.id, idempotencyKey: randomUUID() });
    expect((await row(ownQueued.id)).state).toBe("DELETED");
  });
});
