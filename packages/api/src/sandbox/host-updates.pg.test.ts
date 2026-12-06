import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "host-updates-pg-test-secret",
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
}));

import {
  advanceHostUpdateBatch,
  advanceHostUpdateBatches,
  startAllHostUpdates,
  stopAllHostUpdates,
} from "./host-update-batches";
import {
  applyHostUpdateProgress,
  claimHostUpdate,
  expireHostUpdates,
  type HostUpdatePort,
  lockOwnerUpdateBatches,
  sendClaimedHostUpdate,
  setHostUpdatePolicy,
  startHostUpdate,
} from "./host-updates";
import { deleteHost } from "./services/hosts";

const db = await pgTestDatabase();
afterAll(() => db.close());
const update = {
  channel: 1 as const,
  remote: "allowed" as const,
  method: "self-replace" as const,
  underService: true,
  target: "x86_64-unknown-linux-musl",
  guardVersion: 1,
  pendingAction: null,
};
async function fixture() {
  const userId = randomUUID();
  await db.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test` },
  });
  const host = await db.inspect.sandboxHost.create({
    data: {
      userId,
      slug: "node",
      label: "Node",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  const session = await db.inspect.session.create({
    data: { userId, token: randomUUID(), expiresAt: new Date(Date.now() + 60_000) },
  });
  return { userId, hostId: host.id, sessionId: session.id };
}
it("the partial unique index refuses a second active update but permits ended history", async () => {
  const f = await fixture();
  const data = {
    userId: f.userId,
    hostId: f.hostId,
    fromVersion: "1.0.0",
    toVersion: "1.1.0",
    artifactSha256: "a".repeat(64),
    rollbackAfterSecs: 180,
  };
  await db.inspect.sandboxHostUpdate.create({ data: { ...data, id: randomUUID() } });
  await expect(
    db.inspect.sandboxHostUpdate.create({ data: { ...data, id: randomUUID() } }),
  ).rejects.toMatchObject({ code: "P2002" });
  await expect(
    db.inspect.sandboxHostUpdate.create({
      data: { ...data, id: randomUUID(), endedAt: new Date(), phase: "FAILED" },
    }),
  ).resolves.toMatchObject({ phase: "FAILED" });
});
it("concurrent starts serialize on the host lock and produce exactly one committed claim and offer", async () => {
  const f = await fixture();
  const port: HostUpdatePort = {
    release: async () => ({
      version: "1.1.0",
      available: true,
      artifacts: { [update.target]: "a".repeat(64) },
      digest: "digest",
    }),
    live: () => ({ connectionEpoch: 1, update }),
    send: vi.fn(() => true),
  };
  const gate = db.pauseAt("first", { before: "sandboxHostUpdate.create" });
  const first = db.run("first", () =>
    startHostUpdate(f.userId, f.hostId, f.sessionId, "1.1.0", port),
  );
  await gate.waitReached();
  // H is already held before insertion: another connection cannot take it.
  try {
    await expect(
      db.run("lock-probe", () =>
        db.prisma.$transaction(async (tx) => {
          await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${f.hostId} FOR UPDATE NOWAIT`;
        }),
      ),
    ).rejects.toMatchObject({
      code: "P2010",
      meta: expect.objectContaining({
        driverAdapterError: expect.objectContaining({
          cause: expect.objectContaining({ code: "55P03" }),
        }),
      }),
    });
  } finally {
    gate.release();
  }
  const second = db.run("second", () =>
    startHostUpdate(f.userId, f.hostId, f.sessionId, "1.1.0", port),
  );
  const results = await Promise.allSettled([first, second]);
  expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  expect(
    await db.inspect.sandboxHostUpdate.count({ where: { hostId: f.hostId, endedAt: null } }),
  ).toBe(1);
  expect(port.send).toHaveBeenCalledTimes(1);
});

async function startBatchFixture() {
  const f = await fixture();
  const port: HostUpdatePort = {
    release: async () => ({
      version: "1.1.0",
      available: true,
      artifacts: { [update.target]: "a".repeat(64) },
      digest: "digest",
    }),
    live: () => ({ connectionEpoch: 1, update }),
    send: vi.fn(() => true),
  };
  return { ...f, port };
}

it.each(["before", "after"] as const)(
  "Stop waits for an in-flight Start paused %s batch insertion and retires the committed batch",
  async (when) => {
    const f = await startBatchFixture();
    const gate = db.pauseAt(
      "start",
      when === "before"
        ? { before: "sandboxHostUpdateBatch.create" }
        : { after: "sandboxHostUpdateBatch.create" },
    );
    const starting = db.run("start", () =>
      startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port),
    );
    await gate.waitReached();
    const stopping = db.run("stop", () => stopAllHostUpdates(f.userId));
    try {
      const blocked = await db.waitUntilBlocked("stop", { by: "start" });
      expect(blocked.query).toContain("pg_advisory_xact_lock");
    } finally {
      gate.release();
    }
    const { batchId } = await starting;
    await stopping;
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
    ).toMatchObject({ state: "STOPPED", stopReason: "stopped" });
  },
);

it("concurrent Update all calls serialize before insertion and the loser returns batch_in_progress", async () => {
  const f = await startBatchFixture();
  const gate = db.pauseAt("first", { before: "sandboxHostUpdateBatch.create" });
  const first = db.run("first", () => startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port));
  await gate.waitReached();
  const second = db.run("second", () =>
    startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port),
  );
  const rejected = expect(second).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "batch_in_progress" },
  });
  try {
    const blocked = await db.waitUntilBlocked("second", { by: "first" });
    expect(blocked.query).toContain("pg_advisory_xact_lock");
  } finally {
    gate.release();
  }
  await first;
  await rejected;
  expect(await db.inspect.sandboxHostUpdateBatch.count({ where: { userId: f.userId } })).toBe(1);
  expect(f.port.send).toHaveBeenCalledOnce();
});

it("the Start/Stop lock is owner-scoped", async () => {
  const f = await startBatchFixture();
  const other = await fixture();
  const gate = db.pauseAt("start", { before: "sandboxHostUpdateBatch.create" });
  const starting = db.run("start", () =>
    startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port),
  );
  await gate.waitReached();
  try {
    await db.run("other-stop", () => stopAllHostUpdates(other.userId));
  } finally {
    gate.release();
  }
  const { batchId } = await starting;
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
  ).toMatchObject({ userId: f.userId, state: "RUNNING" });
});

async function batchFixture() {
  const f = await fixture();
  const session = await db.inspect.session.create({
    data: { userId: f.userId, token: randomUUID(), expiresAt: new Date(Date.now() + 60_000) },
  });
  const batch = await db.inspect.sandboxHostUpdateBatch.create({
    data: {
      userId: f.userId,
      sessionId: session.id,
      hostIds: [f.hostId],
      targetVersion: "1.1.0",
      targetSha256Digest: "digest",
      Steps: {
        create: [{ position: 0, hostId: f.hostId, userId: f.userId, state: "PENDING" }],
      },
    },
  });
  const release = {
    version: "1.1.0",
    available: true,
    artifacts: { [update.target]: "a".repeat(64) },
    digest: "digest",
  };
  const port: HostUpdatePort = {
    release: async () => release,
    live: () => ({ connectionEpoch: 1, update }),
    send: vi.fn(() => true),
  };
  return { ...f, session, batch, port, release };
}
it("Stop between committed claim and send prevents an offer under the batch lock", async () => {
  const f = await batchFixture();
  const claim = await db.run("claim", () =>
    db.prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, f.userId);
      await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE id = ${f.batch.id} FOR UPDATE`;
      return claimHostUpdate(tx, f.port, {
        ...f,
        sessionId: f.session.id,
        batchId: f.batch.id,
        now: new Date(),
      });
    }),
  );
  await db.run("stop", () => stopAllHostUpdates(f.userId));
  expect(await db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release))).toBe(false);
  expect(f.port.send).not.toHaveBeenCalled();
  expect(await db.inspect.sandboxHostUpdate.count({ where: { id: claim.id } })).toBe(0);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "STOPPED", stopReason: "stopped" });
});
it.each(["deleted", "expired", "wrong_owner", "impersonated"])(
  "does not offer after starting browser session becomes %s",
  async (state) => {
    const f = await batchFixture();
    if (state === "deleted") await db.inspect.session.delete({ where: { id: f.session.id } });
    else if (state === "wrong_owner") {
      const other = await fixture();
      await db.inspect.session.update({
        where: { id: f.session.id },
        data: { userId: other.userId },
      });
    } else
      await db.inspect.session.update({
        where: { id: f.session.id },
        data: state === "expired" ? { expiresAt: new Date(0) } : { impersonatedBy: "admin" },
      });
    await advanceHostUpdateBatch(f.batch.id, f.userId, f.port);
    expect(f.port.send).not.toHaveBeenCalled();
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
    ).toMatchObject({ state: "STOPPED", stopReason: "session_ended" });
  },
);

async function committedClaim(f: Awaited<ReturnType<typeof batchFixture>>, batch = true) {
  return db.run("claim", () =>
    db.prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, f.userId);
      if (batch)
        await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE id = ${f.batch.id} FOR UPDATE`;
      return claimHostUpdate(tx, f.port, {
        userId: f.userId,
        hostId: f.hostId,
        sessionId: f.session.id,
        release: f.release,
        batchId: batch ? f.batch.id : undefined,
        now: new Date(),
      });
    }),
  );
}

it("a Stop that wins the batch lock commits while the sender waits, preventing send", async () => {
  const f = await batchFixture();
  const claim = await committedClaim(f);
  const gate = db.pauseAt("stop", { before: "sandboxHostUpdateBatch.updateMany" });
  const stopping = db.run("stop", () => stopAllHostUpdates(f.userId));
  await gate.waitReached();
  const sending = db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release));
  try {
    await db.waitUntilBlocked("send", { by: "stop" });
    expect(f.port.send).not.toHaveBeenCalled();
  } finally {
    gate.release();
  }
  await stopping;
  expect(await sending).toBe(false);
  expect(f.port.send).not.toHaveBeenCalled();
});

it("Stop cannot commit between the sender's locked batch read and send decision", async () => {
  const f = await batchFixture();
  const claim = await committedClaim(f);
  const gate = db.pauseAt("send", { after: "sandboxHostUpdateBatch.findFirst" });
  const sending = db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release));
  await gate.waitReached();
  const stopping = db.run("stop", () => stopAllHostUpdates(f.userId));
  try {
    await db.waitUntilBlocked("stop", { by: "send" });
    expect(f.port.send).not.toHaveBeenCalled();
  } finally {
    gate.release();
  }
  expect(await sending).toBe(true);
  await stopping;
  expect(f.port.send).toHaveBeenCalledOnce();
});

it.each(["deleted", "expired"] as const)(
  "batch session %s after its read while the sender waits prevents send and stops the batch",
  async (state) => {
    const f = await batchFixture();
    const claim = await committedClaim(f);
    const gate = db.pauseAt("send", { after: "sandboxHostUpdateBatch.findFirst" });
    const sending = db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release));
    await gate.waitReached();
    try {
      if (state === "deleted") await db.inspect.session.delete({ where: { id: f.session.id } });
      else
        await db.inspect.session.update({
          where: { id: f.session.id },
          data: { expiresAt: new Date(0) },
        });
    } finally {
      gate.release();
    }
    expect(await sending).toBe(false);
    expect(f.port.send).not.toHaveBeenCalled();
    expect(await db.inspect.sandboxHostUpdate.count({ where: { id: claim.id } })).toBe(0);
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
    ).toMatchObject({ state: "STOPPED", stopReason: "session_ended" });
  },
);

it.each(["deleted", "expired"] as const)(
  "single-host start refuses a session %s while waiting after claim insertion",
  async (state) => {
    const f = await batchFixture();
    const gate = db.pauseAt("start", { after: "sandboxHostUpdate.create" });
    const starting = db.run("start", () =>
      startHostUpdate(f.userId, f.hostId, f.session.id, "1.1.0", f.port),
    );
    // Attach the rejection assertion before allowing the transaction to proceed.
    const rejected = expect(starting).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    await gate.waitReached();
    try {
      if (state === "deleted") await db.inspect.session.delete({ where: { id: f.session.id } });
      else
        await db.inspect.session.update({
          where: { id: f.session.id },
          data: { expiresAt: new Date(0) },
        });
    } finally {
      gate.release();
    }
    await rejected;
    expect(f.port.send).not.toHaveBeenCalled();
    expect(
      await db.inspect.sandboxHostUpdate.count({ where: { hostId: f.hostId, endedAt: null } }),
    ).toBe(0);
  },
);

it("session deletion waits for the final SHARE-locked send decision", async () => {
  const f = await batchFixture();
  const claim = await committedClaim(f, false);
  const gate = db.pauseAt("send", { after: "session.findUnique" });
  const sending = db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release));
  await gate.waitReached();
  const deleting = db.run("signout", () =>
    db.prisma.$transaction((tx) => tx.session.delete({ where: { id: f.session.id } })),
  );
  try {
    await db.waitUntilBlocked("signout", { by: "send" });
  } finally {
    gate.release();
  }
  expect(await sending).toBe(true);
  await deleting;
  expect(f.port.send).toHaveBeenCalledOnce();
});

it("production sweep order (expireHostUpdates then advanceHostUpdateBatches) stops when an awaited single update times out", async () => {
  const f = await batchFixture();
  const second = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f.batch.id },
    data: { hostIds: [f.hostId, second.id], position: 0 },
  });
  await db.inspect.sandboxHostUpdateBatchStep.create({
    data: {
      batchId: f.batch.id,
      position: 1,
      hostId: second.id,
      userId: f.userId,
      state: "PENDING",
    },
  });
  const now = new Date();
  const deadlineAt = new Date(now.getTime() + 10_000);
  const single = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "RESTARTING",
      deadlineAt,
    },
  });
  // First tick observes the active single update and links step 0 to it.
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: single.id });
  // Host restarts into target version without confirming health, then deadline passes.
  await db.inspect.sandboxHost.update({
    where: { id: f.hostId },
    data: { daemonVersion: "1.1.0", lastHeartbeatAt: deadlineAt },
  });
  // Exact production sweep ordering: expireHostUpdates() FIRST, then advanceHostUpdateBatches().
  expect(await expireHostUpdates(deadlineAt)).toBe(1);
  await advanceHostUpdateBatches(f.port, deadlineAt);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "STOPPED", stopReason: "timed_out", position: 0 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "STOPPED", updateId: single.id });
  expect(f.port.send).not.toHaveBeenCalled();
});

it("retries a batch offer after REFUSED/in_progress when no active DB row exists", async () => {
  const f = await batchFixture();
  const second = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-retry",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f.batch.id },
    data: { hostIds: [f.hostId, second.id], position: 0 },
  });
  await db.inspect.sandboxHostUpdateBatchStep.create({
    data: {
      batchId: f.batch.id,
      position: 1,
      hostId: second.id,
      userId: f.userId,
      state: "PENDING",
    },
  });
  const t0 = new Date();
  const refused = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      batchId: f.batch.id,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "REFUSED",
      reason: "in_progress",
      endedAt: t0,
    },
  });
  await db.inspect.sandboxHostUpdateBatchStep.update({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    data: { state: "AWAITING_UPDATE", updateId: refused.id },
  });
  const t1 = new Date(t0.getTime() + 15_000);
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, t1);
  expect(f.port.send).toHaveBeenCalledOnce();
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 0, unavailableSince: t0 });
  const retryRow = await db.inspect.sandboxHostUpdate.findFirst({
    where: { batchId: f.batch.id, hostId: f.hostId, endedAt: null },
  });
  expect(retryRow).not.toBeNull();
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: retryRow!.id });
  await db.inspect.sandboxHostUpdate.update({
    where: { id: retryRow!.id },
    data: { phase: "CONFIRMED", endedAt: new Date(t1.getTime() + 5_000) },
  });
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, new Date(t1.getTime() + 10_000));
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 1, unavailableSince: null });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE", updateId: retryRow!.id });
});

it("r6 regression (Codex M1): R=REFUSED/in_progress then prior U confirms advances without false refused stop", async () => {
  const f = await batchFixture();
  const second = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-codex-m1",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f.batch.id },
    data: { hostIds: [f.hostId, second.id], position: 0 },
  });
  await db.inspect.sandboxHostUpdateBatchStep.create({
    data: {
      batchId: f.batch.id,
      position: 1,
      hostId: second.id,
      userId: f.userId,
      state: "PENDING",
    },
  });
  const now = new Date();
  const prior = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: "AAAAAAAAAAAAAAAAAAAAAA",
      userId: f.userId,
      hostId: f.hostId,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "TIMED_OUT",
      reason: "restarting",
      createdAt: new Date(now.getTime() - 60_000),
      endedAt: new Date(now.getTime() - 30_000),
    },
  });
  // Batch offers R; daemon replies REFUSED/in_progress while finishing prior U.
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
  const stepAfterOffer = await db.inspect.sandboxHostUpdateBatchStep.findUnique({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
  });
  expect(stepAfterOffer?.state).toBe("AWAITING_UPDATE");
  const retryOfferId = stepAfterOffer!.updateId!;
  await applyHostUpdateProgress(
    { hostId: f.hostId, userId: f.userId, connectionEpoch: 1 },
    {
      type: "host.update.progress",
      updateId: retryOfferId,
      phase: "refused",
      reason: "in_progress",
    },
    new Date(now.getTime() + 1_000),
  );
  // Prior U finishes and reports CONFIRMED, and the host now advertises 1.1.0.
  await db.inspect.sandboxHost.update({
    where: { id: f.hostId },
    data: { daemonVersion: "1.1.0", lastHeartbeatAt: new Date(now.getTime() + 2_000) },
  });
  await applyHostUpdateProgress(
    { hostId: f.hostId, userId: f.userId, connectionEpoch: 1 },
    { type: "host.update.progress", updateId: prior.id, phase: "confirmed" },
    new Date(now.getTime() + 2_000),
  );
  // Step 0 is now explicitly linked to prior U (CONFIRMED), never shadowed by R.
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: prior.id });
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, new Date(now.getTime() + 3_000));
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 1, stopReason: null });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE", updateId: prior.id });
});

it("r6 regression (Adversarial M1): TIMED_OUT update ended before batch.createdAt blocks already_current advancement", async () => {
  const f = await startBatchFixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-adv-m1",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 1,
    },
  });
  const h3 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-3-adv-m1",
      label: "Node 3",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 2,
    },
  });
  const beforeBatch = new Date(Date.now() - 60_000);
  const preTimedOut = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: h2.id,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "TIMED_OUT",
      reason: "quiescing",
      createdAt: new Date(beforeBatch.getTime() - 60_000),
      endedAt: beforeBatch,
    },
  });
  const now = new Date();
  const { batchId } = await startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port, now);
  // Canary (f.hostId) was offered at step 0; H2 swaps into 1.1.0 unconfirmed while canary runs.
  await db.inspect.sandboxHost.update({
    where: { id: h2.id },
    data: { daemonVersion: "1.1.0", lastHeartbeatAt: now },
  });
  const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUnique({
    where: { batchId_position: { batchId, position: 0 } },
  });
  await db.inspect.sandboxHostUpdate.update({
    where: { id: step0!.updateId! },
    data: { phase: "CONFIRMED", endedAt: now },
  });
  // Advance from canary (position 0 -> 1).
  await advanceHostUpdateBatch(batchId, f.userId, f.port, now);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
  ).toMatchObject({ state: "RUNNING", position: 1 });
  // Next tick visits H2: sees already_current + unresolved preTimedOut -> MUST STOP, never touch H3.
  (f.port.send as ReturnType<typeof vi.fn>).mockClear();
  await advanceHostUpdateBatch(batchId, f.userId, f.port, now);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
  ).toMatchObject({ state: "STOPPED", stopReason: "timed_out", position: 1 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 1 } },
    }),
  ).toMatchObject({ state: "STOPPED", updateId: preTimedOut.id });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 2 } },
    }),
  ).toMatchObject({ state: "STOPPED", updateId: null });
  expect(f.port.send).not.toHaveBeenCalled();
  expect(await db.inspect.sandboxHostUpdate.count({ where: { hostId: h3.id } })).toBe(0);
});

it("links REFUSED/in_progress directly to an existing active update row instead of creating a competing outcome", async () => {
  const f = await batchFixture();
  const second = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-relink",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f.batch.id },
    data: { hostIds: [f.hostId, second.id], position: 0 },
  });
  await db.inspect.sandboxHostUpdateBatchStep.create({
    data: {
      batchId: f.batch.id,
      position: 1,
      hostId: second.id,
      userId: f.userId,
      state: "PENDING",
    },
  });
  const now = new Date();
  const refused = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      batchId: f.batch.id,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "REFUSED",
      reason: "in_progress",
      endedAt: now,
    },
  });
  const active = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "DOWNLOADING",
      deadlineAt: new Date(now.getTime() + 60_000),
    },
  });
  await db.inspect.sandboxHostUpdateBatchStep.update({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    data: { state: "AWAITING_UPDATE", updateId: refused.id },
  });
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
  expect(f.port.send).not.toHaveBeenCalled();
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: active.id });
  await db.inspect.sandboxHostUpdate.update({
    where: { id: active.id },
    data: { phase: "CONFIRMED", endedAt: now },
  });
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 1 });
});

it.each(["CONFIRMED", "ROLLED_BACK", "FAILED"] as const)(
  "external startHostUpdate for a future batch host links its step explicitly and settles on %s",
  async (outcome) => {
    const f = await startBatchFixture();
    const h2 = await db.inspect.sandboxHost.create({
      data: {
        userId: f.userId,
        slug: `node-2-ext-${outcome.toLowerCase()}`,
        label: "Node 2",
        status: "CONNECTED",
        lastHeartbeatAt: new Date(),
        connectionEpoch: 1,
        daemonVersion: "1.0.0",
        daemonUpdate: update,
        liveCount: 1,
      },
    });
    const now = new Date();
    const { batchId } = await startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port, now);
    // Start a single-host update on H2 while the batch is still on canary (position 0).
    const { updateId: extId } = await startHostUpdate(
      f.userId,
      h2.id,
      f.sessionId,
      "1.1.0",
      f.port,
      now,
    );
    expect(
      await db.inspect.sandboxHostUpdateBatchStep.findUnique({
        where: { batchId_position: { batchId, position: 1 } },
      }),
    ).toMatchObject({ state: "AWAITING_UPDATE", updateId: extId });
    // Complete canary (step 0) and settle H2's external update.
    const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 0 } },
    });
    await db.inspect.sandboxHostUpdate.update({
      where: { id: step0!.updateId! },
      data: { phase: "CONFIRMED", endedAt: now },
    });
    await db.inspect.sandboxHostUpdate.update({
      where: { id: extId },
      data: {
        phase: outcome,
        reason: outcome === "FAILED" ? "internal" : null,
        endedAt: now,
      },
    });
    // Tick 1 advances past canary (0 -> 1); Tick 2 evaluates step 1 directly via extId.
    await advanceHostUpdateBatch(batchId, f.userId, f.port, now);
    (f.port.send as ReturnType<typeof vi.fn>).mockClear();
    await advanceHostUpdateBatch(batchId, f.userId, f.port, now);
    expect(f.port.send).not.toHaveBeenCalled();
    if (outcome === "CONFIRMED") {
      expect(
        await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
      ).toMatchObject({ state: "DONE", position: 2 });
    } else {
      expect(
        await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
      ).toMatchObject({ state: "STOPPED", stopReason: outcome.toLowerCase(), position: 1 });
    }
  },
);

it("unlinks step back to PENDING when an external update to an older version confirms, then offers targetVersion", async () => {
  const f = await batchFixture();
  const now = new Date();
  const older = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      fromVersion: "1.0.0",
      toVersion: "1.0.5",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "CONFIRMED",
      endedAt: now,
    },
  });
  await db.inspect.sandboxHostUpdateBatchStep.update({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
    data: { state: "AWAITING_UPDATE", updateId: older.id },
  });
  await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
  expect(f.port.send).toHaveBeenCalledOnce();
  const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUnique({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
  });
  expect(step0?.state).toBe("AWAITING_UPDATE");
  expect(step0?.updateId).not.toBe(older.id);
});

it("unlinks an unsent external startHostUpdate from a running batch step when send fails", async () => {
  const f = await startBatchFixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-unsent",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 1,
    },
  });
  const { batchId } = await startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port);
  (f.port.send as ReturnType<typeof vi.fn>).mockReturnValueOnce(false);
  await expect(
    startHostUpdate(f.userId, h2.id, f.sessionId, "1.1.0", f.port),
  ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "host_offline" } });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 1 } },
    }),
  ).toMatchObject({ state: "PENDING", updateId: null });
});

it("advances past a host deleted while its step was AWAITING_UPDATE", async () => {
  const f = await startBatchFixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-del",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 1,
    },
  });
  const { batchId } = await startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port);
  // Canary is AWAITING_UPDATE; deleting the host cascades its update row and sets updateId=null.
  await db.inspect.sandboxHost.delete({ where: { id: f.hostId } });
  await advanceHostUpdateBatch(batchId, f.userId, f.port);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
  ).toMatchObject({ state: "RUNNING", position: 1 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE", updateId: null });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 1 } },
    }),
  ).toMatchObject({ hostId: h2.id });
});

it("rejects mismatched expectedVersion before creating any claim or batch", async () => {
  const f = await startBatchFixture();
  await expect(
    startHostUpdate(f.userId, f.hostId, f.sessionId, "1.0.9", f.port),
  ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "release_changed" } });
  await expect(startAllHostUpdates(f.userId, f.sessionId, "1.0.9", f.port)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "release_changed" },
  });
  expect(await db.inspect.sandboxHostUpdate.count({ where: { userId: f.userId } })).toBe(0);
  expect(await db.inspect.sandboxHostUpdateBatch.count({ where: { userId: f.userId } })).toBe(0);
  expect(f.port.send).not.toHaveBeenCalled();
});

it.each([false, true] as const)(
  "REFUSED/already_current advances only when no unresolved TIMED_OUT exists (timedOut=%s)",
  async (hasTimedOut) => {
    const f = await batchFixture();
    const second = await db.inspect.sandboxHost.create({
      data: {
        userId: f.userId,
        slug: `node-2-ac-${hasTimedOut}`,
        label: "Node 2",
        status: "CONNECTED",
        lastHeartbeatAt: new Date(),
        connectionEpoch: 1,
        daemonVersion: "1.0.0",
        daemonUpdate: update,
      },
    });
    await db.inspect.sandboxHostUpdateBatch.update({
      where: { id: f.batch.id },
      data: { hostIds: [f.hostId, second.id], position: 0 },
    });
    await db.inspect.sandboxHostUpdateBatchStep.create({
      data: {
        batchId: f.batch.id,
        position: 1,
        hostId: second.id,
        userId: f.userId,
        state: "PENDING",
      },
    });
    const now = new Date();
    if (hasTimedOut)
      await db.inspect.sandboxHostUpdate.create({
        data: {
          id: randomUUID(),
          userId: f.userId,
          hostId: f.hostId,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          artifactSha256: "a".repeat(64),
          rollbackAfterSecs: 180,
          phase: "TIMED_OUT",
          reason: "restarting",
          endedAt: new Date(now.getTime() - 60_000),
        },
      });
    const refused = await db.inspect.sandboxHostUpdate.create({
      data: {
        id: randomUUID(),
        userId: f.userId,
        hostId: f.hostId,
        batchId: f.batch.id,
        fromVersion: "1.0.0",
        toVersion: "1.1.0",
        artifactSha256: "a".repeat(64),
        rollbackAfterSecs: 180,
        phase: "REFUSED",
        reason: "already_current",
        endedAt: now,
      },
    });
    await db.inspect.sandboxHostUpdateBatchStep.update({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
      data: { state: "AWAITING_UPDATE", updateId: refused.id },
    });
    await advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now);
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
    ).toMatchObject(
      hasTimedOut
        ? { state: "STOPPED", stopReason: "timed_out", position: 0 }
        : { state: "RUNNING", position: 1 },
    );
  },
);

it("r8 concurrency (Codex M1): startAllHostUpdates vs startHostUpdate serializes on the owner batch advisory lock without deadlock", async () => {
  const f = await startBatchFixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-m1-barrier",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 1,
    },
  });
  const gate = db.pauseAt("single", { before: "sandboxHostUpdate.create" });
  const single = db.run("single", () =>
    startHostUpdate(f.userId, f.hostId, f.sessionId, "1.1.0", f.port),
  );
  await gate.waitReached();
  const startAll = db.run("startAll", () =>
    startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port),
  );
  const settled = Promise.allSettled([single, startAll]);
  try {
    const blocked = await db.waitUntilBlocked("startAll", { by: "single", timeoutMs: 3_000 });
    expect(blocked.query).toContain("pg_advisory_xact_lock");
  } finally {
    gate.release();
  }
  const [singleResult, batchResult] = await settled;
  expect(singleResult.status).toBe("fulfilled");
  expect(batchResult.status).toBe("fulfilled");
  if (batchResult.status === "fulfilled") {
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({
        where: { id: batchResult.value.batchId },
      }),
    ).toMatchObject({ state: "RUNNING", hostIds: [h2.id] });
  }
  expect(f.port.send).toHaveBeenCalledTimes(2);
});

it("r8 concurrency (Adversarial M2A): failed external sendClaimedHostUpdate atomically unlinks and deletes under the batch lock so advanceHostUpdateBatch cannot re-link", async () => {
  const f = await batchFixture();
  const otherSession = await db.inspect.session.create({
    data: { userId: f.userId, token: randomUUID(), expiresAt: new Date(Date.now() + 60_000) },
  });
  const claim = await db.run("claim-ext", () =>
    db.prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, f.userId);
      await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE "userId" = ${f.userId} AND state = 'RUNNING' ORDER BY id FOR UPDATE`;
      return claimHostUpdate(tx, f.port, {
        userId: f.userId,
        hostId: f.hostId,
        sessionId: otherSession.id,
        release: f.release,
        now: new Date(),
      });
    }),
  );
  expect(claim.linkedStep).toMatchObject({
    batchId: f.batch.id,
    position: 0,
    previousState: "PENDING",
  });
  // Expire/delete the external caller's browser session while the batch's own session stays valid.
  await db.inspect.session.delete({ where: { id: otherSession.id } });
  const gate = db.pauseAt("send", { after: "sandboxHostUpdateBatchStep.updateMany" });
  const sending = db.run("send", () => sendClaimedHostUpdate(f.port, claim, f.release));
  const rejected = expect(sending).rejects.toMatchObject({ code: "UNAUTHORIZED" });
  await gate.waitReached();
  const advancing = db.run("advance", () => advanceHostUpdateBatch(f.batch.id, f.userId, f.port));
  const advanceSettled = Promise.allSettled([advancing]);
  try {
    const blocked = await db.waitUntilBlocked("advance", { by: "send", timeoutMs: 2_000 });
    expect(blocked.query).toContain("pg_advisory_xact_lock");
  } finally {
    gate.release();
  }
  await rejected;
  const [advanceRes] = await advanceSettled;
  expect(advanceRes.status).toBe("fulfilled");
  const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUnique({
    where: { batchId_position: { batchId: f.batch.id, position: 0 } },
  });
  expect(step0?.state).toBe("AWAITING_UPDATE");
  expect(step0?.updateId).not.toBeNull();
  expect(step0?.updateId).not.toBe(claim.id);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 0 });
});

it("r8 concurrency (Adversarial M2B): unsent sendClaimedHostUpdate unlinks any AWAITING_UPDATE step matching updateId even without claim.linkedStep", async () => {
  const f = await startBatchFixture();
  const release = await f.port.release();
  // Claim before any batch exists so claim.linkedStep is undefined.
  const claim = await db.run("claim-unlinked", () =>
    db.prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, f.userId);
      return claimHostUpdate(tx, f.port, {
        userId: f.userId,
        hostId: f.hostId,
        sessionId: f.sessionId,
        release,
        now: new Date(),
      });
    }),
  );
  expect(claim.linkedStep).toBeUndefined();
  const batch = await db.inspect.sandboxHostUpdateBatch.create({
    data: {
      userId: f.userId,
      sessionId: f.sessionId,
      hostIds: [f.hostId],
      targetVersion: "1.1.0",
      targetSha256Digest: "digest",
      Steps: {
        create: [
          {
            position: 0,
            hostId: f.hostId,
            userId: f.userId,
            state: "AWAITING_UPDATE",
            updateId: claim.id,
          },
        ],
      },
    },
  });
  (f.port.send as ReturnType<typeof vi.fn>).mockReturnValueOnce(false);
  expect(await sendClaimedHostUpdate(f.port, claim, release)).toBe(false);
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "PENDING", updateId: null });
  await advanceHostUpdateBatch(batch.id, f.userId, f.port);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 0 });
  expect(f.port.send).toHaveBeenCalledTimes(2);
});

it("r8 concurrency (Adversarial M3A): sweep vs startAllHostUpdates post-send transaction fences stale unavailability writes", async () => {
  const f = await startBatchFixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-m3-a",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      liveCount: 1,
    },
  });
  const t0 = new Date();
  const t1 = new Date(t0.getTime() + 15_000);
  let postSendGate: ReturnType<typeof db.pauseAt> | undefined;
  let resolveArmed!: () => void;
  const gateArmed = new Promise<void>((resolve) => {
    resolveArmed = resolve;
  });
  let sendCount = 0;
  f.port.send = vi.fn(() => {
    sendCount += 1;
    if (sendCount === 1) {
      postSendGate = db.pauseAt("startAll", {
        before: /^sql:SELECT (1 AS locked|id FROM "user")/,
      });
      resolveArmed();
      return false;
    }
    return true;
  });
  const starting = db.run("startAll", () =>
    startAllHostUpdates(f.userId, f.sessionId, "1.1.0", f.port, t0),
  );
  await Promise.race([
    gateArmed,
    starting.then(() => {
      throw new Error("startAll finished before arming postSendGate");
    }),
  ]);
  await postSendGate!.waitReached();
  try {
    // Sweep recovers h1, confirms U2, and advances the batch to position 1 (h2).
    await db.run("sweep-1", () => advanceHostUpdateBatches(f.port, t1));
    const batch = await db.inspect.sandboxHostUpdateBatch.findFirstOrThrow({
      where: { userId: f.userId },
    });
    const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUniqueOrThrow({
      where: { batchId_position: { batchId: batch.id, position: 0 } },
    });
    expect(step0.state).toBe("AWAITING_UPDATE");
    await db.inspect.sandboxHostUpdate.update({
      where: { id: step0.updateId! },
      data: { phase: "CONFIRMED", endedAt: t1 },
    });
    await db.run("sweep-2", () => advanceHostUpdateBatches(f.port, t1));
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batch.id } }),
    ).toMatchObject({ state: "RUNNING", position: 1, unavailableSince: null });
  } finally {
    postSendGate!.release();
  }
  const { batchId } = await starting;
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: batchId } }),
  ).toMatchObject({ state: "RUNNING", position: 1, unavailableSince: null });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE" });
  expect(h2.id).toBeTruthy();
});

it("r8 concurrency (Adversarial M3B): RETRYING_BUSY post-send does not resurrect stale retrySince onto the next host", async () => {
  const f2 = await batchFixture();
  const f2h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f2.userId,
      slug: "node-2-m3-b",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  const now = new Date();
  const staleSince = new Date(now.getTime() - 9 * 60_000 - 55_000);
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f2.batch.id },
    data: { hostIds: [f2.hostId, f2h2.id], position: 0, unavailableSince: staleSince },
  });
  await db.inspect.sandboxHostUpdateBatchStep.update({
    where: { batchId_position: { batchId: f2.batch.id, position: 0 } },
    data: { state: "RETRYING_BUSY", updateId: null },
  });
  await db.inspect.sandboxHostUpdateBatchStep.create({
    data: {
      batchId: f2.batch.id,
      position: 1,
      hostId: f2h2.id,
      userId: f2.userId,
      state: "PENDING",
    },
  });
  let gateB: ReturnType<typeof db.pauseAt> | undefined;
  let resolveArmedB!: () => void;
  const armedB = new Promise<void>((resolve) => {
    resolveArmedB = resolve;
  });
  f2.port.send = vi.fn(() => {
    if (!gateB) {
      gateB = db.pauseAt("retryTick", {
        before: /^sql:SELECT (1 AS locked|id FROM "user")/,
      });
      resolveArmedB();
    }
    return true;
  });
  const tickB = db.run("retryTick", () =>
    advanceHostUpdateBatch(f2.batch.id, f2.userId, f2.port, now),
  );
  await Promise.race([
    armedB,
    tickB.then(() => {
      throw new Error("tickB finished before arming gateB");
    }),
  ]);
  await gateB!.waitReached();
  try {
    const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUniqueOrThrow({
      where: { batchId_position: { batchId: f2.batch.id, position: 0 } },
    });
    await db.inspect.sandboxHostUpdate.update({
      where: { id: step0.updateId! },
      data: { phase: "CONFIRMED", endedAt: now },
    });
    await db.run("sweep-b", () => advanceHostUpdateBatch(f2.batch.id, f2.userId, f2.port, now));
  } finally {
    gateB!.release();
  }
  await tickB;
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f2.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 1, unavailableSince: null });
});

it("r8 concurrency (Adversarial M3C): expired sent=false post-send does not stop a step already re-claimed by the sweep", async () => {
  const f3 = await batchFixture();
  const now = new Date();
  const expiredSince = new Date(now.getTime() - 10 * 60_000);
  await db.inspect.sandboxHostUpdateBatch.update({
    where: { id: f3.batch.id },
    data: { unavailableSince: expiredSince },
  });
  let gateC: ReturnType<typeof db.pauseAt> | undefined;
  let resolveArmedC!: () => void;
  const armedC = new Promise<void>((resolve) => {
    resolveArmedC = resolve;
  });
  let sendC = 0;
  f3.port.send = vi.fn(() => {
    sendC += 1;
    if (sendC === 1) {
      gateC = db.pauseAt("staleFail", {
        before: /^sql:SELECT (1 AS locked|id FROM "user")/,
      });
      resolveArmedC();
      return false;
    }
    return true;
  });
  const tickC = db.run("staleFail", () =>
    advanceHostUpdateBatch(f3.batch.id, f3.userId, f3.port, now),
  );
  await Promise.race([
    armedC,
    tickC.then(() => {
      throw new Error("tickC finished before arming gateC");
    }),
  ]);
  await gateC!.waitReached();
  let recoveredUpdateId: string | null = null;
  try {
    await db.run("sweep-c", () => advanceHostUpdateBatch(f3.batch.id, f3.userId, f3.port, now));
    const step0 = await db.inspect.sandboxHostUpdateBatchStep.findUniqueOrThrow({
      where: { batchId_position: { batchId: f3.batch.id, position: 0 } },
    });
    recoveredUpdateId = step0.updateId;
    expect(step0.state).toBe("AWAITING_UPDATE");
    expect(recoveredUpdateId).not.toBeNull();
  } finally {
    gateC!.release();
  }
  await tickC;
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f3.batch.id } }),
  ).toMatchObject({ state: "RUNNING", position: 0 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: f3.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: recoveredUpdateId });
});

it.each(["busy_retry", "older_confirmed"] as const)(
  "r9 concurrency (Codex R8 M1): deleteHost vs advanceHostUpdateBatch (%s) serializes on sandbox_host without 40P01 deadlock",
  async (mode) => {
    const f = await batchFixture();
    const h2 = await db.inspect.sandboxHost.create({
      data: {
        userId: f.userId,
        slug: `node-2-del-${mode}`,
        label: "Node 2",
        status: "CONNECTED",
        lastHeartbeatAt: new Date(),
        connectionEpoch: 1,
        daemonVersion: "1.0.0",
        daemonUpdate: update,
      },
    });
    const now = new Date();
    await db.inspect.sandboxHostUpdateBatch.update({
      where: { id: f.batch.id },
      data: { hostIds: [f.hostId, h2.id], position: 0 },
    });
    await db.inspect.sandboxHostUpdateBatchStep.create({
      data: {
        batchId: f.batch.id,
        position: 1,
        hostId: h2.id,
        userId: f.userId,
        state: "PENDING",
      },
    });
    const linked = await db.inspect.sandboxHostUpdate.create({
      data: {
        id: randomUUID(),
        userId: f.userId,
        hostId: f.hostId,
        batchId: mode === "busy_retry" ? f.batch.id : null,
        fromVersion: "1.0.0",
        toVersion: mode === "busy_retry" ? "1.1.0" : "1.0.5",
        artifactSha256: "a".repeat(64),
        rollbackAfterSecs: 180,
        phase: mode === "busy_retry" ? "REFUSED" : "CONFIRMED",
        reason: mode === "busy_retry" ? "in_progress" : null,
        endedAt: new Date(now.getTime() - 10_000),
      },
    });
    await db.inspect.sandboxHostUpdateBatchStep.update({
      where: { batchId_position: { batchId: f.batch.id, position: 0 } },
      data: { state: "AWAITING_UPDATE", updateId: linked.id },
    });

    const deleteGate = db.pauseAt("delete", { before: "sandboxHost.deleteMany" });
    const deleting = db.run("delete", () =>
      deleteHost({ kind: "session", ownerId: f.userId }, { id: f.hostId }),
    );
    await deleteGate.waitReached();
    const advancing = db.run("advance", () =>
      advanceHostUpdateBatch(f.batch.id, f.userId, f.port, now),
    );
    const settled = Promise.allSettled([deleting, advancing]);
    try {
      const blocked = await db.waitUntilBlocked("advance", { by: "delete", timeoutMs: 3_000 });
      expect(blocked.query).toContain("sandbox_host");
    } finally {
      deleteGate.release();
    }
    const [deleteResult, advanceResult] = await settled;
    expect(deleteResult.status).toBe("fulfilled");
    expect(advanceResult.status).toBe("fulfilled");
    if (deleteResult.status === "fulfilled")
      expect(deleteResult.value).toEqual({ ok: true, pending: false });
    expect(await db.inspect.sandboxHost.findUnique({ where: { id: f.hostId } })).toBeNull();
    expect(
      await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: f.batch.id } }),
    ).toMatchObject({ state: "RUNNING", position: 1, unavailableSince: null });
    expect(
      await db.inspect.sandboxHostUpdateBatchStep.findUnique({
        where: { batchId_position: { batchId: f.batch.id, position: 0 } },
      }),
    ).toMatchObject({ state: "DONE", updateId: null });
    expect(f.port.send).not.toHaveBeenCalled();
  },
);

it("r9 Nit: expireHostUpdates skips a concurrently deleted host (returns 0) and continues expiring remaining rows", async () => {
  const f = await fixture();
  const h2 = await db.inspect.sandboxHost.create({
    data: {
      userId: f.userId,
      slug: "node-2-expire-del",
      label: "Node 2",
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
    },
  });
  const now = new Date();
  await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: f.hostId,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "DOWNLOADING",
      deadlineAt: new Date(now.getTime() - 2_000),
    },
  });
  const u2 = await db.inspect.sandboxHostUpdate.create({
    data: {
      id: randomUUID(),
      userId: f.userId,
      hostId: h2.id,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      artifactSha256: "a".repeat(64),
      rollbackAfterSecs: 180,
      phase: "DOWNLOADING",
      deadlineAt: new Date(now.getTime() - 1_000),
    },
  });

  const gate = db.pauseAt("expire", { after: "sandboxHostUpdate.findMany" });
  const expiring = db.run("expire", () => expireHostUpdates(now));
  await gate.waitReached();
  try {
    await db.run("delete-first", () =>
      deleteHost({ kind: "session", ownerId: f.userId }, { id: f.hostId }),
    );
  } finally {
    gate.release();
  }
  expect(await expiring).toBe(1);
  expect(await db.inspect.sandboxHostUpdate.findUnique({ where: { id: u2.id } })).toMatchObject({
    phase: "TIMED_OUT",
    reason: "downloading",
    deadlineAt: null,
  });
});

it("r9 follow-up: claimHostUpdate, sendClaimedHostUpdate, and setHostUpdatePolicy handle concurrently deleted hosts without RelayFenceRejected", async () => {
  // 1. startHostUpdate / claimHostUpdate against a concurrently deleted host -> NOT_FOUND.
  const f1 = await fixture();
  const release = {
    version: "1.1.0",
    available: true,
    artifacts: { [update.target]: "a".repeat(64) },
    digest: "digest",
  };
  const port1: HostUpdatePort = {
    release: async () => release,
    live: () => ({ connectionEpoch: 1, update }),
    send: vi.fn(() => true),
  };
  const deleteGate1 = db.pauseAt("del-claim", { before: "sandboxHost.deleteMany" });
  const deleting1 = db.run("del-claim", () =>
    deleteHost({ kind: "session", ownerId: f1.userId }, { id: f1.hostId }),
  );
  await deleteGate1.waitReached();
  const starting1 = db.run("claim-start", () =>
    startHostUpdate(f1.userId, f1.hostId, f1.sessionId, "1.1.0", port1),
  );
  const settled1 = Promise.allSettled([deleting1, starting1]);
  try {
    const blocked = await db.waitUntilBlocked("claim-start", { by: "del-claim", timeoutMs: 3_000 });
    expect(blocked.query).toContain("sandbox_host");
  } finally {
    deleteGate1.release();
  }
  const [delRes1, startRes1] = await settled1;
  expect(delRes1.status).toBe("fulfilled");
  expect(startRes1.status).toBe("rejected");
  if (startRes1.status === "rejected")
    expect(startRes1.reason).toMatchObject({ code: "NOT_FOUND" });
  expect(port1.send).not.toHaveBeenCalled();

  // 2. setHostUpdatePolicy against a concurrently deleted host -> NOT_FOUND.
  const f2 = await fixture();
  const deleteGate2 = db.pauseAt("del-policy", { before: "sandboxHost.deleteMany" });
  const deleting2 = db.run("del-policy", () =>
    deleteHost({ kind: "session", ownerId: f2.userId }, { id: f2.hostId }),
  );
  await deleteGate2.waitReached();
  const setting2 = db.run("set-policy", () => setHostUpdatePolicy(f2.userId, f2.hostId, "OFF"));
  const settled2 = Promise.allSettled([deleting2, setting2]);
  try {
    const blocked = await db.waitUntilBlocked("set-policy", { by: "del-policy", timeoutMs: 3_000 });
    expect(blocked.query).toContain("sandbox_host");
  } finally {
    deleteGate2.release();
  }
  const [delRes2, policyRes2] = await settled2;
  expect(delRes2.status).toBe("fulfilled");
  expect(policyRes2.status).toBe("rejected");
  if (policyRes2.status === "rejected")
    expect(policyRes2.reason).toMatchObject({ code: "NOT_FOUND" });

  // 3. sendClaimedHostUpdate when the host is deleted between claim and send returns false cleanly,
  // never throws RelayFenceRejected, and leaves the batch recoverable on the next tick.
  const b1 = await batchFixture();
  const claimNow = new Date();
  const claim = await db.prisma.$transaction(async (tx) => {
    await lockOwnerUpdateBatches(tx, b1.userId);
    return claimHostUpdate(tx, b1.port, {
      userId: b1.userId,
      sessionId: b1.session.id,
      hostId: b1.hostId,
      batchId: b1.batch.id,
      batchStep: { batchId: b1.batch.id, position: 0, previousState: "PENDING" },
      release,
      now: claimNow,
    });
  });
  const deleteGate3 = db.pauseAt("del-send", { before: "sandboxHost.deleteMany" });
  const deleting3 = db.run("del-send", () =>
    deleteHost({ kind: "session", ownerId: b1.userId }, { id: b1.hostId }),
  );
  await deleteGate3.waitReached();
  const sending3 = db.run("send-claim", () => sendClaimedHostUpdate(b1.port, claim, release));
  const settled3 = Promise.allSettled([deleting3, sending3]);
  try {
    const blocked = await db.waitUntilBlocked("send-claim", { by: "del-send", timeoutMs: 3_000 });
    expect(blocked.query).toContain("sandbox_host");
  } finally {
    deleteGate3.release();
  }
  const [delRes3, sendRes3] = await settled3;
  expect(delRes3.status).toBe("fulfilled");
  expect(sendRes3).toEqual({ status: "fulfilled", value: false });
  expect(b1.port.send).not.toHaveBeenCalled();
  expect(await db.inspect.sandboxHostUpdate.findUnique({ where: { id: claim.id } })).toBeNull();
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: b1.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE", updateId: null });
  await advanceHostUpdateBatch(b1.batch.id, b1.userId, b1.port, claimNow);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: b1.batch.id } }),
  ).toMatchObject({ state: "DONE", position: 1 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: b1.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE", updateId: null });

  // 4. Mid-sweep host deletion between claim commit and send in advanceHostUpdateBatches never
  // throws RelayFenceRejected and still advances a second running batch in the same sweep tick.
  const b2 = await batchFixture();
  const b3 = await batchFixture();
  const sweepNow = new Date();
  const firstBatch = b2.batch.id < b3.batch.id ? b2 : b3;
  const secondBatch = b2.batch.id < b3.batch.id ? b3 : b2;
  let midSweepGate: ReturnType<typeof db.pauseAt> | undefined;
  let resolveArmed!: () => void;
  const gateArmed = new Promise<void>((resolve) => {
    resolveArmed = resolve;
  });
  let firstBatchClaimed = false;
  const sweepPort: HostUpdatePort = {
    release: async () => release,
    live: (hostId) => {
      if (hostId === firstBatch.hostId) {
        if (!firstBatchClaimed) {
          firstBatchClaimed = true;
          // Arm after tx 1's lockOwnerUpdateBatches so the pause hits sendClaimedHostUpdate's
          // tx 2 start, once tx 1 has committed and released all locks.
          midSweepGate = db.pauseAt("sweep", { before: /^sql:SELECT 1 AS locked/ });
          resolveArmed();
        }
        return { connectionEpoch: 1, update };
      }
      return hostId === secondBatch.hostId ? { connectionEpoch: 1, update } : null;
    },
    send: vi.fn(() => true),
  };
  const sweeping = db.run("sweep", () => advanceHostUpdateBatches(sweepPort, sweepNow));
  await Promise.race([
    gateArmed,
    sweeping.then(() => {
      throw new Error("sweep finished before arming midSweepGate");
    }),
  ]);
  await midSweepGate!.waitReached();
  try {
    await db.run("del-mid-sweep", () =>
      deleteHost({ kind: "session", ownerId: firstBatch.userId }, { id: firstBatch.hostId }),
    );
  } finally {
    midSweepGate!.release();
  }
  await expect(sweeping).resolves.toBeUndefined();
  expect(sweepPort.send).not.toHaveBeenCalledWith(
    firstBatch.hostId,
    firstBatch.userId,
    expect.any(Number),
    expect.anything(),
  );
  expect(sweepPort.send).toHaveBeenCalledWith(
    secondBatch.hostId,
    secondBatch.userId,
    1,
    expect.objectContaining({ type: "host.update.offer", version: "1.1.0" }),
  );
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: secondBatch.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "AWAITING_UPDATE" });
  await advanceHostUpdateBatch(firstBatch.batch.id, firstBatch.userId, sweepPort, sweepNow);
  expect(
    await db.inspect.sandboxHostUpdateBatch.findUnique({ where: { id: firstBatch.batch.id } }),
  ).toMatchObject({ state: "DONE", position: 1 });
  expect(
    await db.inspect.sandboxHostUpdateBatchStep.findUnique({
      where: { batchId_position: { batchId: firstBatch.batch.id, position: 0 } },
    }),
  ).toMatchObject({ state: "DONE", updateId: null });
});
