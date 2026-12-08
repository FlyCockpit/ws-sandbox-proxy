import type { Prisma } from "@wssp/db";
import { beforeEach, expect, it, vi } from "vitest";
import { mockDeep } from "vitest-mock-extended";

vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep<typeof import("@wssp/db").default>(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: { SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4) },
}));
vi.mock("@wssp/db/account-deletion", () => ({ lockOwnerForAdmission: vi.fn() }));

import prisma from "@wssp/db";
import {
  advanceHostUpdateBatch,
  startAllHostUpdates,
  stopAllHostUpdates,
} from "./host-update-batches";
import type { HostUpdatePort } from "./host-updates";

const db = vi.mocked(prisma, true);
const release = { version: "1.1.0", available: true, artifacts: {}, digest: "digest" };
const port = {
  release: vi.fn<HostUpdatePort["release"]>(),
  live: vi.fn<HostUpdatePort["live"]>(),
  send: vi.fn<HostUpdatePort["send"]>(),
};
const batch = () =>
  mockDeep<Prisma.SandboxHostUpdateBatchGetPayload<Record<string, never>>>({
    id: "b",
    userId: "u",
    sessionId: "browser",
    unavailableSince: null,
    hostIds: ["canary", "next"],
    position: 0,
    targetVersion: "1.1.0",
    targetSha256Digest: "digest",
    state: "RUNNING",
    createdAt: new Date(0),
  });
const step = (
  overrides: Partial<Prisma.SandboxHostUpdateBatchStepGetPayload<Record<string, never>>> = {},
) =>
  mockDeep<Prisma.SandboxHostUpdateBatchStepGetPayload<Record<string, never>>>({
    batchId: "b",
    position: 0,
    hostId: "canary",
    userId: "u",
    state: "PENDING",
    updateId: null,
    ...overrides,
  });

beforeEach(() => {
  vi.resetAllMocks();
  db.$queryRaw.mockResolvedValue([{ id: "b", now: new Date() }]);
  db.$transaction.mockImplementation(async (callback) => {
    if (typeof callback !== "function") throw new Error("Expected interactive transaction");
    return callback(db);
  });
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(batch());
  db.sandboxHostUpdateBatch.updateMany.mockResolvedValue({ count: 1 });
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(step());
  db.sandboxHostUpdateBatchStep.updateMany.mockResolvedValue({ count: 1 });
  port.release.mockResolvedValue(release);
  db.session.findUnique.mockResolvedValue(
    mockDeep<Prisma.SessionGetPayload<Record<string, never>>>({ id: "browser" }),
  );
  db.session.findFirst.mockResolvedValue(
    mockDeep<Prisma.SessionGetPayload<Record<string, never>>>({ id: "browser" }),
  );
});

it("waits for the canary's terminal result without starting a second host", async () => {
  const now = new Date();
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "u1" }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      id: "u1",
      batchId: "b",
      phase: "VERIFYING",
      endedAt: null,
      deadlineAt: new Date(now.getTime() + 60_000),
    }),
  );
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatch.updateMany).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});

it.each(["FAILED", "REFUSED", "TIMED_OUT", "ROLLED_BACK"] as const)(
  "stops at the first %s",
  async (phase) => {
    db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
      step({ state: "AWAITING_UPDATE", updateId: "u1" }),
    );
    db.sandboxHostUpdate.findFirst.mockResolvedValue(
      mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
        id: "u1",
        phase,
        reason: phase === "REFUSED" ? "opted_out" : null,
        endedAt: new Date(),
      }),
    );
    await advanceHostUpdateBatch("b", "u", port);
    expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ state: "STOPPED", stopReason: phase.toLowerCase() }),
      }),
    );
    expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: { state: "STOPPED", updateId: "u1" },
      }),
    );
    expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith({
      where: {
        batchId: "b",
        userId: "u",
        position: { gt: 0 },
        state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
      },
      data: { state: "STOPPED" },
    });
    expect(port.send).not.toHaveBeenCalled();
  },
);

it("advances only after confirmation of the linked update", async () => {
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "u1" }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      id: "u1",
      phase: "CONFIRMED",
      toVersion: "1.1.0",
      endedAt: new Date(),
    }),
  );
  await advanceHostUpdateBatch("b", "u", port);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { state: "DONE", updateId: "u1" } }),
  );
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      where: expect.objectContaining({ position: 0 }),
      data: { position: 1, unavailableSince: null },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("stops before the next offer if the release digest changes", async () => {
  port.release.mockResolvedValue({ ...release, digest: "changed" });
  await advanceHostUpdateBatch("b", "u", port);
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ state: "STOPPED", stopReason: "release_changed" }),
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("Stop all changes the owned batch without interrupting the active host update", async () => {
  await stopAllHostUpdates("u");
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      where: { userId: "u", state: "RUNNING" },
      data: expect.objectContaining({ state: "STOPPED", stopReason: "stopped" }),
    }),
  );
  expect(db.sandboxHostUpdate.updateMany).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});

it("refuses startAll when the server release changed after the dialog opened", async () => {
  await expect(startAllHostUpdates("u", "browser", "1.0.9", port)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "release_changed" },
  });
  expect(db.sandboxHostUpdateBatch.create).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});

it("reports an existing running batch as batch_in_progress", async () => {
  await expect(startAllHostUpdates("u", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "batch_in_progress" },
  });
  expect(db.sandboxHostUpdateBatch.create).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});

it("maps the running-batch unique violation to batch_in_progress after rollback", async () => {
  db.$transaction.mockRejectedValueOnce(Object.assign(new Error("unique"), { code: "P2002" }));
  await expect(startAllHostUpdates("u", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "batch_in_progress" },
  });
  expect(port.send).not.toHaveBeenCalled();
});

it("preserves database errors unrelated to a unique violation", async () => {
  const error = Object.assign(new Error("database unavailable"), { code: "P1001" });
  db.$transaction.mockRejectedValueOnce(error);
  await expect(startAllHostUpdates("u", "browser", "1.1.0", port)).rejects.toBe(error);
});

it("Update all snapshots only eligible owned hosts with the canary first and creates step rows", async () => {
  const update = {
    channel: 1 as const,
    remote: "allowed" as const,
    method: "self-replace" as const,
    underService: true,
    target: "x86_64-unknown-linux-musl",
    disabled: false,
    disabledReason: null,
    guardVersion: 2,
    pendingAction: null,
  };
  const row = (id: string, liveCount: number) =>
    mockDeep<Prisma.SandboxHostGetPayload<{ include: { Updates: true } }>>({
      id,
      userId: "u",
      label: id,
      status: "CONNECTED",
      lastHeartbeatAt: new Date(),
      connectionEpoch: 1,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      deletionRequestedAt: null,
      remoteUpdatePolicy: "ALLOWED",
      liveCount,
      Updates: [],
    });
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(null);
  db.sandboxHostUpdateBatch.create.mockResolvedValue(batch());
  db.sandboxHost.findMany.mockResolvedValue([
    row("busy", 3),
    row("canary", 0),
    { ...row("off", 0), remoteUpdatePolicy: "OFF" },
  ]);
  port.release.mockResolvedValue({ ...release, artifacts: { [update.target]: "a".repeat(64) } });
  port.live.mockReturnValue({ connectionEpoch: 1, update });
  expect(await startAllHostUpdates("u", "browser", "1.1.0", port)).toEqual({ batchId: "b" });
  expect(db.sandboxHostUpdateBatch.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({
        userId: "u",
        sessionId: "browser",
        hostIds: ["canary", "busy"],
        Steps: {
          create: [
            { position: 0, hostId: "canary", userId: "u", state: "PENDING" },
            { position: 1, hostId: "busy", userId: "u", state: "PENDING" },
          ],
        },
      }),
    }),
  );
  expect(db.sandboxHost.findMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: { userId: "u", deletionRequestedAt: null }, take: 100 }),
  );
});

it.each([null, "revoked", "expired", "wrong_owner", "impersonated"])(
  "stops before offering when starting session is %s",
  async (state) => {
    if (state === null)
      db.sandboxHostUpdateBatch.findFirst.mockResolvedValue({ ...batch(), sessionId: null });
    db.session.findFirst.mockResolvedValue(null);
    const now = new Date();
    await advanceHostUpdateBatch("b", "u", port, now);
    expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ stopReason: "session_ended" }) }),
    );
    if (state !== null)
      expect(db.session.findFirst).toHaveBeenCalledWith({
        where: { id: "browser", userId: "u", expiresAt: { gt: now }, impersonatedBy: null },
        select: { id: true },
      });
    expect(port.send).not.toHaveBeenCalled();
  },
);

it.each(["host_offline", "release_unavailable"] as const)(
  "waits for transient %s and stops after ten continuous minutes",
  async (reason) => {
    const start = new Date();
    if (reason === "release_unavailable")
      port.release.mockResolvedValue({ ...release, available: false });
    else {
      db.sandboxHost.findFirst.mockResolvedValue(
        mockDeep<Prisma.SandboxHostGetPayload<Record<string, never>>>({
          id: "canary",
          deletionRequestedAt: null,
          status: "DISCONNECTED",
        }),
      );
      db.sandboxHostUpdate.findFirst.mockResolvedValue(null);
    }
    await advanceHostUpdateBatch("b", "u", port, start);
    expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenLastCalledWith(
      expect.objectContaining({ data: { unavailableSince: start } }),
    );
    db.sandboxHostUpdateBatch.findFirst.mockResolvedValue({ ...batch(), unavailableSince: start });
    db.sandboxHostUpdateBatch.updateMany.mockClear();
    await advanceHostUpdateBatch("b", "u", port, new Date(start.getTime() + 599_999));
    expect(db.sandboxHostUpdateBatch.updateMany).not.toHaveBeenCalled();
    await advanceHostUpdateBatch("b", "u", port, new Date(start.getTime() + 600_000));
    expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ state: "STOPPED", stopReason: `${reason}_timeout` }),
      }),
    );
    expect(port.send).not.toHaveBeenCalled();
  },
);

it("resumes an offline host without changing the frozen release and clears the outage after sending", async () => {
  const now = new Date();
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue({
    ...batch(),
    unavailableSince: new Date(now.getTime() - 300_000),
  });
  const ad = {
    channel: 1 as const,
    remote: "allowed" as const,
    method: "self-replace" as const,
    underService: true,
    target: "x86_64-unknown-linux-musl",
    disabled: false,
    disabledReason: null,
    guardVersion: 2,
    pendingAction: null,
  };
  port.release.mockResolvedValue({ ...release, artifacts: { [ad.target]: "a".repeat(64) } });
  port.live.mockReturnValue({ connectionEpoch: 1, update: ad });
  port.send.mockReturnValue(true);
  db.sandboxHost.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostGetPayload<Record<string, never>>>({
      id: "canary",
      userId: "u",
      status: "CONNECTED",
      connectionEpoch: 1,
      lastHeartbeatAt: now,
      deletionRequestedAt: null,
      daemonVersion: "1.0.0",
      daemonUpdate: ad,
      remoteUpdatePolicy: "ALLOWED",
    }),
  );
  let claimedId: string | undefined;
  db.sandboxHostUpdate.create.mockImplementationOnce((async (args: { data: { id: string } }) => {
    claimedId = args.data.id;
    return { id: claimedId };
  }) as never);
  db.sandboxHostUpdateBatchStep.findFirst
    .mockResolvedValueOnce(step())
    .mockImplementationOnce((async () => ({
      ...step({ state: "AWAITING_UPDATE", updateId: claimedId ?? null }),
      Update: { phase: "REQUESTED" },
    })) as never);
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(
      mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({ phase: "REQUESTED" }),
    );
  db.sandboxHostUpdate.deleteMany.mockResolvedValue({ count: 1 });
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(port.send).toHaveBeenCalledOnce();
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenLastCalledWith(
    expect.objectContaining({ data: { unavailableSince: null } }),
  );
});

it("clears a recovered manifest outage while awaiting the current host", async () => {
  const now = new Date();
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue({
    ...batch(),
    unavailableSince: now,
  });
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "u1" }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      id: "u1",
      batchId: "b",
      phase: "DOWNLOADING",
      endedAt: null,
      deadlineAt: new Date(now.getTime() + 60_000),
    }),
  );
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { unavailableSince: null } }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("skips a host deleted mid-batch and advances rather than stopping", async () => {
  db.sandboxHost.findFirst.mockResolvedValue(null);
  await advanceHostUpdateBatch("b", "u", port);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { state: "DONE", updateId: null } }),
  );
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { position: 1, unavailableSince: null },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("skips a tombstoned host mid-batch", async () => {
  db.sandboxHost.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostGetPayload<Record<string, never>>>({
      id: "canary",
      userId: "u",
      deletionRequestedAt: new Date(),
    }),
  );
  await advanceHostUpdateBatch("b", "u", port);
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { position: 1, unavailableSince: null },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

const readyHost = (now: Date) =>
  mockDeep<Prisma.SandboxHostGetPayload<Record<string, never>>>({
    id: "canary",
    userId: "u",
    status: "CONNECTED",
    lastHeartbeatAt: now,
    connectionEpoch: 1,
    deletionRequestedAt: null,
    daemonVersion: "1.0.0",
    remoteUpdatePolicy: "ALLOWED",
    daemonUpdate: {
      channel: 1,
      remote: "allowed",
      method: "self-replace",
      underService: true,
      target: "x86_64-unknown-linux-musl",
      disabled: false,
      disabledReason: null,
      guardVersion: 2,
      pendingAction: null,
    },
  });

function readyBatchHost(now: Date) {
  const row = readyHost(now);
  db.sandboxHost.findFirst.mockResolvedValue(row);
  port.live.mockReturnValue({
    connectionEpoch: 1,
    update: {
      channel: 1,
      remote: "allowed",
      method: "self-replace",
      underService: true,
      target: "x86_64-unknown-linux-musl",
      disabled: false,
      disabledReason: null,
      guardVersion: 2,
      pendingAction: null,
    },
  });
  port.release.mockResolvedValue({
    ...release,
    artifacts: { "x86_64-unknown-linux-musl": "a".repeat(64) },
  });
  return row;
}

it("skips a host brought current externally when no active or TIMED_OUT update exists", async () => {
  const now = new Date();
  const row = readyBatchHost(now);
  db.sandboxHost.findFirst.mockResolvedValue({ ...row, daemonVersion: "1.1.0" });
  db.sandboxHostUpdate.findFirst.mockResolvedValue(null);
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { position: 1, unavailableSince: null },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("links an active single update onto the step and stops when that linked update times out", async () => {
  const now = new Date();
  const row = readyBatchHost(now);
  // Even a restarted daemon advertising the target is not confirmed yet.
  db.sandboxHost.findFirst.mockResolvedValue({ ...row, daemonVersion: "1.1.0" });
  const deadlineAt = new Date(now.getTime() + 60_000);
  const active = mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
    id: "single",
    endedAt: null,
    deadlineAt,
  });
  db.sandboxHostUpdate.findFirst.mockResolvedValueOnce(active).mockResolvedValueOnce(active);
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { state: "AWAITING_UPDATE", updateId: "single" },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
  // After expiry, the step inspects its linked update row directly and stops.
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "single" }),
  );
  db.sandboxHostUpdateBatch.updateMany.mockClear();
  db.sandboxHostUpdate.findFirst.mockResolvedValueOnce(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      id: "single",
      phase: "TIMED_OUT",
      reason: "restarting",
      toVersion: "1.1.0",
      endedAt: deadlineAt,
      deadlineAt: null,
    }),
  );
  await advanceHostUpdateBatch("b", "u", port, deadlineAt);
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ state: "STOPPED", stopReason: "timed_out" }),
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("refuses to advance on already_current when any unresolved TIMED_OUT update for targetVersion exists", async () => {
  const now = new Date();
  const row = readyBatchHost(now);
  db.sandboxHost.findFirst.mockResolvedValue({ ...row, daemonVersion: "1.1.0" });
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null) // active check in claimHostUpdate
    .mockResolvedValueOnce(null) // active check in resolveAlreadyCurrent
    .mockResolvedValueOnce(
      mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
        id: "pre-batch-timed-out",
        phase: "TIMED_OUT",
        toVersion: "1.1.0",
      }),
    );
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { state: "STOPPED", updateId: "pre-batch-timed-out" },
    }),
  );
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ state: "STOPPED", stopReason: "timed_out" }),
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("advances once a linked single update confirms the batch target version", async () => {
  const now = new Date();
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "single" }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValueOnce(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      id: "single",
      phase: "CONFIRMED",
      toVersion: "1.1.0",
      endedAt: now,
    }),
  );
  await advanceHostUpdateBatch("b", "u", port, now);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { state: "DONE", updateId: "single" } }),
  );
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: { position: 1, unavailableSince: null },
    }),
  );
  expect(port.send).not.toHaveBeenCalled();
});

it("retries a REFUSED/in_progress batch offer when no active DB row exists, bounded by unavailableSince", async () => {
  const retryAt = new Date();
  const refusedAt = new Date(retryAt.getTime() - 19_000);
  readyBatchHost(retryAt);
  port.send.mockReturnValue(true);
  const refused = mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
    id: "batch-refused",
    phase: "REFUSED",
    reason: "in_progress",
  });
  refused.createdAt = new Date(refusedAt.getTime() - 500);
  refused.endedAt = refusedAt;
  let retryClaimId: string | undefined;
  db.sandboxHostUpdate.create.mockImplementationOnce((async (args: { data: { id: string } }) => {
    retryClaimId = args.data.id;
    return { id: retryClaimId };
  }) as never);
  db.sandboxHostUpdateBatchStep.findFirst
    .mockResolvedValueOnce(step({ state: "AWAITING_UPDATE", updateId: "batch-refused" }))
    .mockImplementationOnce((async () => ({
      ...step({ state: "AWAITING_UPDATE", updateId: retryClaimId ?? null }),
      Update: { phase: "REQUESTED" },
    })) as never);
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(refused) // linked update lookup
    .mockResolvedValueOnce(null) // active check in REFUSED/in_progress handler
    .mockResolvedValueOnce(null) // active check in RETRYING_BUSY guard
    .mockResolvedValueOnce(null) // active check inside claimHostUpdate
    .mockResolvedValueOnce(
      mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
        phase: "REQUESTED",
      }),
    ); // sendClaimedHostUpdate active lookup
  await advanceHostUpdateBatch("b", "u", port, retryAt);
  expect(port.send).toHaveBeenCalledOnce();
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenLastCalledWith(
    expect.objectContaining({ data: { unavailableSince: refusedAt } }),
  );
  // Once 10 minutes elapse from the first refusal, further retries stop cleanly.
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue({
    ...batch(),
    unavailableSince: refusedAt,
  });
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "batch-refused" }),
  );
  db.sandboxHostUpdateBatch.updateMany.mockClear();
  port.send.mockClear();
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(refused) // linked update lookup
    .mockResolvedValueOnce(null); // active check
  await advanceHostUpdateBatch("b", "u", port, new Date(refusedAt.getTime() + 10 * 60_000));
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ state: "STOPPED", stopReason: "timed_out" }),
    }),
  );
});

it.each(["opted_out", "disabled", "unsupported_method", "not_under_service"])(
  "keeps stopping for owner-actionable %s",
  async (reason) => {
    const now = new Date();
    const row = readyBatchHost(now);
    const changes = {
      opted_out: { remote: "off" },
      disabled: { disabled: true },
      unsupported_method: { method: "cargo" },
      not_under_service: { underService: false },
    };
    const changed = Object.hasOwn(changes, reason) ? Reflect.get(changes, reason) : {};
    db.sandboxHost.findFirst.mockResolvedValue({
      ...row,
      daemonUpdate: {
        channel: 1,
        remote: "allowed",
        method: "self-replace",
        underService: true,
        target: "x86_64-unknown-linux-musl",
        disabled: false,
        disabledReason: null,
        guardVersion: 2,
        ...changed,
      },
    });
    db.sandboxHostUpdate.findFirst.mockResolvedValue(null);
    await advanceHostUpdateBatch("b", "u", port, now);
    expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ state: "STOPPED", stopReason: "refused" }),
      }),
    );
    expect(port.send).not.toHaveBeenCalled();
  },
);

it("skips cleanly when the target host disappears before the host row lock in advanceHostUpdateBatch", async () => {
  db.sandboxHostUpdateBatchStep.findFirst.mockResolvedValue(
    step({ state: "AWAITING_UPDATE", updateId: "u-busy" }),
  );
  // Query order in main tx: advisory lock -> batch FOR UPDATE -> host FOR UPDATE (0 rows).
  db.$queryRaw
    .mockResolvedValueOnce([{ locked: 1 }])
    .mockResolvedValueOnce([{ id: "b" }])
    .mockResolvedValueOnce([]);
  await advanceHostUpdateBatch("b", "u", port);
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { state: "DONE", updateId: null } }),
  );
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { position: 1, unavailableSince: null } }),
  );
  expect(db.sandboxHostUpdate.create).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});
