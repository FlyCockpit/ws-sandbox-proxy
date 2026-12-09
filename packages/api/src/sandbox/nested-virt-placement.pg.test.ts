vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "nested-virt-placement-fixture",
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
import { afterAll, expect, it, vi } from "vitest";
import { runCapacityQueuePass } from "./capacity-queue";
import { getPoolCapacity } from "./capacity-view";
import { leaseNow } from "./lease";
import { createSandbox, reconnectSandbox } from "./services/sandboxes";
import { poolFixture } from "./testing/pool-fixtures";
import { seedMintSession, seedTemplateRevision } from "./testing/resource-fixtures";

const db = await pgTestDatabase();
afterAll(() => db.close());
type Fixture = Awaited<ReturnType<typeof poolFixture>>;
const refused = { data: { code: "sandbox.unsupported_capability", reason: "nested_virt" } };
const direct = (f: Fixture, extra: Record<string, unknown> = {}) => ({
  template: "base",
  sandboxHostId: f.host.id,
  idempotencyKey: randomUUID(),
  ...extra,
});
const row = (id: string) => db.inspect.sandbox.findUniqueOrThrow({ where: { id } });
async function capability(hostId: string, nestedVirt: boolean, nestedVirtForOthers = false) {
  await db.inspect.sandboxHost.update({
    where: { id: hostId },
    data: {
      daemonFeatures: { egressPolicy: true, terminal: true, nestedVirt, nestedVirtForOthers },
    },
  });
}

it("defaults off, inherits the revision, permits explicit opt-in, and lets false override inheritance", async () => {
  const f = await poolFixture(db);
  expect((await row((await createSandbox(f.owner, direct(f))).id)).nestedVirt).toBe(false);
  await expect(createSandbox(f.owner, direct(f, { nestedVirt: true }))).rejects.toMatchObject(
    refused,
  );
  await capability(f.host.id, true);
  const opted = await createSandbox(f.owner, direct(f, { nestedVirt: true }));
  expect(opted.nestedVirt).toBe(true);
  await db.inspect.sandboxTemplateRevision.update({
    where: { id: f.revision.id },
    data: { nestedVirt: true },
  });
  const inherited = await createSandbox(f.owner, direct(f));
  expect((await row(inherited.id)).nestedVirt).toBe(true);
  await capability(f.host.id, false);
  const overridden = await createSandbox(f.owner, direct(f, { nestedVirt: false }));
  expect((await row(overridden.id)).nestedVirt).toBe(false);
});

it("keeps live admission separate from nesting support when a capable host goes offline", async () => {
  const f = await poolFixture(db);
  await capability(f.host.id, true);
  await db.inspect.sandboxHost.update({ where: { id: f.host.id }, data: { admissionEpoch: 0 } });
  await expect(createSandbox(f.owner, direct(f, { nestedVirt: true }))).rejects.toMatchObject({
    data: { code: "sandbox.host_unavailable" },
  });
  await expect(
    createSandbox(f.owner, { ...f.input, nestedVirt: true, waitForCapacityMs: 3_600_000 }),
  ).resolves.toMatchObject({ state: "WAITING_FOR_CAPACITY", nestedVirt: true });
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: {
      admissionEpoch: null,
      admissionRuntime: null,
      daemonRuntime: "INCUS_KVM",
      daemonFeatures: { helloNestedVirt: true },
    },
  });
  await runCapacityQueuePass(leaseNow, () => false, { poolIds: [f.pool.id] });
  expect(
    await db.inspect.sandboxCapacityWait.count({ where: { userId: f.id, state: "WAITING" } }),
  ).toBe(1);
});

it("reports an unsupported capability without queueing if the pool has no opted-in host", async () => {
  const f = await poolFixture(db);
  await expect(
    createSandbox(f.owner, {
      ...f.input,
      nestedVirt: true,
      waitForCapacityMs: 3_600_000,
    }),
  ).rejects.toMatchObject(refused);
  expect(await db.inspect.sandboxCapacityWait.count({ where: { userId: f.id } })).toBe(0);
});

it("foreign placement requires both admitted booleans and selects the consenting host", async () => {
  const f = await poolFixture(db);
  const id = randomUUID();
  await db.inspect.user.create({
    data: {
      id,
      name: "Nested grantee",
      email: `${id}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
    },
  });
  const owner = await seedMintSession(db.inspect, { kind: "session", ownerId: id });
  await db.inspect.share.create({
    data: { poolId: f.pool.id, ownerUserId: f.id, granteeUserId: id },
  });
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: id,
      sandboxHostId: f.host.id,
      slug: "foreign",
      label: "Foreign",
      incusFingerprint: f.revision.incusFingerprint,
    },
  });
  const { id: _availabilityId, ...availability } =
    await db.inspect.sandboxTemplateAvailability.findFirstOrThrow({
      where: { revisionId: revision.id, hostId: f.host.id },
    });
  await db.inspect.sandboxTemplateAvailability.create({
    data: { ...availability, hostId: f.other.id },
  });
  const input = {
    poolId: f.pool.id,
    template: `revision/${revision.id}`,
    nestedVirt: true,
    idempotencyKey: randomUUID(),
  };
  await capability(f.host.id, true, false);
  await capability(f.other.id, false, true);
  await expect(createSandbox(owner, input)).rejects.toMatchObject(refused);
  await capability(f.other.id, true, true);
  const created = await createSandbox(owner, input);
  expect(await row(created.id)).toMatchObject({ nestedVirt: true, sandboxHostId: f.other.id });
});

it("capacity views and queued placement keep the accepted requirement", async () => {
  const f = await poolFixture(db);
  await capability(f.other.id, true);
  await db.inspect.sandboxTemplateRevision.update({
    where: { id: f.revision.id },
    data: { nestedVirt: true },
  });
  const view = await getPoolCapacity(f.owner, { id: f.pool.id, template: "base" });
  expect(view.hosts.find((host) => host.id === f.host.id)?.excludedBy).toBe("nested_virt");
  await db.inspect.sandboxHost.updateMany({
    where: { userId: f.id },
    data: { memoryReservedMiB: 65536 },
  });
  const waiting = await createSandbox(f.owner, { ...f.input, waitForCapacityMs: 3_600_000 });
  expect(waiting).toMatchObject({ state: "WAITING_FOR_CAPACITY", nestedVirt: true });
  expect(
    (await db.inspect.sandboxCapacityWait.findUniqueOrThrow({ where: { sandboxId: waiting.id } }))
      .intent,
  ).toMatchObject({ nestedVirt: true });
  await db.inspect.sandboxHost.updateMany({
    where: { userId: f.id },
    data: { memoryReservedMiB: 0 },
  });
  await runCapacityQueuePass(leaseNow, () => false, { poolIds: [f.pool.id] });
  expect(await row(waiting.id)).toMatchObject({
    state: "REQUESTED",
    nestedVirt: true,
    sandboxHostId: f.other.id,
  });
});

it("idempotency replays the accepted requirement and refuses a changed boolean", async () => {
  const f = await poolFixture(db);
  await capability(f.host.id, true);
  const input = direct(f, { nestedVirt: true });
  const first = await createSandbox(f.owner, input);
  await capability(f.host.id, false);
  expect((await createSandbox(f.owner, input)).id).toBe(first.id);
  await expect(createSandbox(f.owner, { ...input, nestedVirt: false })).rejects.toMatchObject({
    code: "CONFLICT",
  });
});

it("cold reconnect rechecks consent before writing the next generation", async () => {
  const f = await poolFixture(db);
  await capability(f.host.id, true);
  const created = await createSandbox(f.owner, direct(f, { nestedVirt: true }));
  await db.inspect.sandboxOperation.updateMany({
    where: { sandboxId: created.id },
    data: { state: "SUCCEEDED" },
  });
  await db.inspect.outboxEvent.updateMany({
    where: { aggregateId: created.id },
    data: { processedAt: new Date() },
  });
  await db.inspect.sandbox.update({
    where: { id: created.id },
    data: { state: "STOPPED", liveResourcesHeld: false },
  });
  await db.inspect.sandboxHost.update({ where: { id: f.host.id }, data: { liveCount: 0 } });
  await capability(f.host.id, false);
  await expect(
    reconnectSandbox(f.owner, { id: created.id, mode: "cold", idempotencyKey: randomUUID() }),
  ).rejects.toMatchObject(refused);
  expect(await row(created.id)).toMatchObject({
    state: "STOPPED",
    generation: created.generation,
    nestedVirt: true,
  });
});
