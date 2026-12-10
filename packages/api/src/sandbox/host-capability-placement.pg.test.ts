vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "host-capability-placement-fixture",
  },
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("./sharing-budgets", () => ({
  consumePoolCapacityRead: async () => {},
  consumeSharingWrite: async () => {},
  consumeInviteAccept: async () => {},
  consumeLeasePreview: async () => {},
  consumeInviteIssue: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { runCapacityQueuePass } from "./capacity-queue";
import { getPoolCapacity } from "./capacity-view";
import { targetHasCapabilities } from "./host-capabilities";
import { leaseNow } from "./lease";
import { createSandbox } from "./services/sandboxes";
import { poolFixture } from "./testing/pool-fixtures";
import { seedTemplateRevision } from "./testing/resource-fixtures";

/**
 * imgcap I3/I5/I7: a revision that requires `image.bootIdentity` is created
 * only on a host whose current admitted epoch has it; old revisions place
 * everywhere; the refusal is typed and static; an upgraded host's reconnect
 * lifts it.
 */
const db = await pgTestDatabase();
afterAll(() => db.close());
type Fixture = Awaited<ReturnType<typeof poolFixture>>;
const missing = {
  data: {
    code: "sandbox.host_capability_missing",
    capability: "image.bootIdentity",
    fix: "upgrade_host",
  },
};
const direct = (f: Fixture, hostId = f.host.id) => ({
  template: "base",
  sandboxHostId: hostId,
  idempotencyKey: randomUUID(),
});
const pooled = (f: Fixture, extra: Record<string, unknown> = {}) => ({
  ...f.input,
  idempotencyKey: randomUUID(),
  ...extra,
});
const row = (id: string) => db.inspect.sandbox.findUniqueOrThrow({ where: { id } });

/** The host's admitted features on its current epoch (fixture hosts are FAKE
 * and, like a current daemon, admit the capability unless a test says not). */
async function admitted(hostId: string, bootIdentity: boolean) {
  await db.inspect.sandboxHost.update({
    where: { id: hostId },
    data: {
      daemonFeatures: {
        egressPolicy: true,
        terminal: true,
        ...(bootIdentity ? { bootIdentity: 1 } : {}),
      },
    },
  });
}
async function requires(f: Fixture, capabilities: string[]) {
  await db.inspect.sandboxTemplateRevision.update({
    where: { id: f.revision.id },
    data: { requiredCapabilities: capabilities },
  });
}

describe("placement matrix (old/new host × old/new revision)", () => {
  it.each([
    { revision: [] as string[], host: false, places: true },
    { revision: [] as string[], host: true, places: true },
    { revision: ["image.bootIdentity"], host: false, places: false },
    { revision: ["image.bootIdentity"], host: true, places: true },
  ])("direct create: revision $revision on host bootIdentity=$host", async (c) => {
    const f = await poolFixture(db);
    await requires(f, c.revision);
    await admitted(f.host.id, c.host);
    const create = createSandbox(f.owner, direct(f));
    if (c.places) expect(await row((await create).id)).toMatchObject({ sandboxHostId: f.host.id });
    else await expect(create).rejects.toMatchObject(missing);
  });

  it.each([false, true])(
    "pool create of an old revision places on any host (cap=%s)",
    async (cap) => {
      const f = await poolFixture(db);
      await admitted(f.host.id, cap);
      await admitted(f.other.id, cap);
      expect((await createSandbox(f.owner, pooled(f))).id).toBeTruthy();
    },
  );
});

it("a mixed pool places a new revision on the capable host only", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await admitted(f.host.id, false);
  await admitted(f.other.id, true);
  for (let i = 0; i < 2; i++) {
    const created = await createSandbox(f.owner, pooled(f));
    expect(await row(created.id)).toMatchObject({ sandboxHostId: f.other.id });
  }
  const view = await getPoolCapacity(f.owner, { id: f.pool.id, template: "base" });
  expect(view.hosts.find((host) => host.id === f.host.id)?.excludedBy).toBe("host_capability");
  expect(view.hosts.find((host) => host.id === f.other.id)?.excludedBy).not.toBe("host_capability");
});

it("an all-old pool refuses at once with the typed error and never queues", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await admitted(f.host.id, false);
  await admitted(f.other.id, false);
  await expect(
    createSandbox(f.owner, pooled(f, { waitForCapacityMs: 3_600_000 })),
  ).rejects.toMatchObject(missing);
  expect(await db.inspect.sandboxCapacityWait.count({ where: { userId: f.id } })).toBe(0);
  expect(await db.inspect.sandbox.count({ where: { userId: f.id } })).toBe(0);
});

it("reconnect after a host update lifts the refusal (pending hello waits, admission places)", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await admitted(f.host.id, false);
  await expect(createSandbox(f.owner, direct(f))).rejects.toMatchObject(missing);
  const before = await db.inspect.sandboxHost.findUniqueOrThrow({ where: { id: f.host.id } });
  // The other host is unusable; the updated host's new hello is registered
  // but its admission has not landed yet: waitable, not refused.
  await db.inspect.sandboxPoolMember.updateMany({
    where: { poolId: f.pool.id, sandboxHostId: f.other.id },
    data: { enabled: false },
  });
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: {
      admissionEpoch: null,
      admissionRuntime: null,
      daemonRuntime: "FAKE",
      daemonFeatures: { helloBootIdentity: 1 },
    },
  });
  const waiting = await createSandbox(f.owner, pooled(f, { waitForCapacityMs: 3_600_000 }));
  expect(waiting.state).toBe("WAITING_FOR_CAPACITY");
  // The admission of the same epoch lands with the capability.
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: {
      admissionEpoch: before.admissionEpoch,
      admissionRuntime: before.admissionRuntime,
      daemonFeatures: { egressPolicy: true, terminal: true, bootIdentity: 1 },
    },
  });
  await runCapacityQueuePass(leaseNow, () => false, { poolIds: [f.pool.id] });
  expect(await row(waiting.id)).toMatchObject({ state: "REQUESTED", sandboxHostId: f.host.id });
  expect((await createSandbox(f.owner, direct(f))).id).toBeTruthy();
});

it("a hello that lacks the capability never makes a pending host count", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await db.inspect.sandboxHost.updateMany({
    where: { userId: f.id },
    data: {
      admissionEpoch: null,
      admissionRuntime: null,
      daemonRuntime: "FAKE",
      daemonFeatures: {},
    },
  });
  await expect(
    createSandbox(f.owner, pooled(f, { waitForCapacityMs: 3_600_000 })),
  ).rejects.toMatchObject({ data: { code: "sandbox.pool_no_compatible_host" } });
});

it("a waiting head never reserves a host it cannot be created on", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await admitted(f.host.id, false);
  await admitted(f.other.id, true);
  // The capable host is full: the new-revision create waits on it only.
  await db.inspect.sandboxHost.update({
    where: { id: f.other.id },
    data: { memoryReservedMiB: 65536 },
  });
  const waiting = await createSandbox(f.owner, pooled(f, { waitForCapacityMs: 3_600_000 }));
  expect(waiting.state).toBe("WAITING_FOR_CAPACITY");
  // A create of an old revision (another template) still gets the old host.
  await seedTemplateRevision(db.inspect, {
    data: {
      userId: f.id,
      sandboxHostId: f.host.id,
      slug: "old",
      label: "Old",
      incusFingerprint: `sha256:${"b".repeat(64)}`,
    },
  });
  const old = await createSandbox(
    f.owner,
    pooled(f, { template: "old", waitForCapacityMs: 3_600_000 }),
  );
  expect(await row(old.id)).toMatchObject({ sandboxHostId: f.host.id });
  expect(await row(waiting.id)).toMatchObject({ state: "WAITING_FOR_CAPACITY" });
});

it("a waiting create ends host_capability_missing once no pool host has the capability (imgcap I5)", async () => {
  const f = await poolFixture(db);
  await requires(f, ["image.bootIdentity"]);
  await admitted(f.host.id, false);
  await admitted(f.other.id, true);
  await db.inspect.sandboxHost.update({
    where: { id: f.other.id },
    data: { memoryReservedMiB: 65536 },
  });
  const waiting = await createSandbox(f.owner, pooled(f, { waitForCapacityMs: 3_600_000 }));
  expect(waiting.state).toBe("WAITING_FOR_CAPACITY");
  // The only capable host is rolled back to an older daemon.
  await admitted(f.other.id, false);
  await runCapacityQueuePass(leaseNow, () => false, { poolIds: [f.pool.id] });
  expect(await row(waiting.id)).toMatchObject({
    state: "DELETED",
    lastErrorCode: "host_capability_missing",
  });
  expect(
    await db.inspect.sandboxOperation.findFirstOrThrow({
      where: { sandboxId: waiting.id, kind: "CREATE_SANDBOX" },
      select: { state: true, errorCode: true },
    }),
  ).toEqual({ state: "FAILED", errorCode: "host_capability_missing" });
});

it("a build's output may use any capable enabled member of the target (imgcap I3)", async () => {
  const f = await poolFixture(db);
  const target = { poolId: f.pool.id, requestedHostId: null };
  const need = ["image.bootIdentity"];
  const check = () => db.prisma.$transaction((tx) => targetHasCapabilities(tx, f.id, target, need));
  await admitted(f.host.id, false);
  await admitted(f.other.id, true);
  expect(await check()).toBe(true);
  // A disabled member does not count.
  await db.inspect.sandboxPoolMember.updateMany({
    where: { poolId: f.pool.id, sandboxHostId: f.other.id },
    data: { enabled: false },
  });
  expect(await check()).toBe(false);
  // A member that never connected (no hello yet) never refuses.
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: { status: "DISCONNECTED", admissionRuntime: null, admissionEpoch: null },
  });
  expect(await check()).toBe(true);
  expect(await db.prisma.$transaction((tx) => targetHasCapabilities(tx, f.id, target, []))).toBe(
    true,
  );
});
