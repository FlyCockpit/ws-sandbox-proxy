import { readFileSync } from "node:fs";
import type { Prisma, SandboxHost } from "@wssp/db";
import { helloUpdateSchema, RELEASE_GUARD_VERSION } from "@wssp/sandbox-contracts";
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
  applyHostUpdateProgress,
  claimHostUpdate,
  expireHostUpdates,
  type HostUpdatePort,
  sendClaimedHostUpdate,
  setHostUpdatePolicy,
  startHostUpdate,
  storeHostUpdateState,
} from "./host-updates";

const db = vi.mocked(prisma, true);
const ad = helloUpdateSchema.parse({
  channel: 1,
  remote: "allowed",
  method: "self-replace",
  underService: true,
  target: "x86_64-unknown-linux-musl",
  disabled: false,
  disabledReason: null,
  guardVersion: RELEASE_GUARD_VERSION,
  pendingAction: null,
});
const release = {
  version: "1.1.0",
  available: true,
  artifacts: { [ad.target]: "a".repeat(64) },
  digest: "digest",
};
const port = {
  release: vi.fn<HostUpdatePort["release"]>(),
  live: vi.fn<HostUpdatePort["live"]>(),
  send: vi.fn<HostUpdatePort["send"]>(),
};
const sender = { hostId: "h", userId: "u", connectionEpoch: 3, isCurrent: () => true };
const host = () =>
  mockDeep<SandboxHost>({
    id: "h",
    userId: "u",
    connectionEpoch: 3,
    status: "CONNECTED",
    lastHeartbeatAt: new Date(),
    deletionRequestedAt: null,
    remoteUpdatePolicy: "ALLOWED",
    daemonVersion: "1.0.0",
    daemonUpdate: ad,
  });
const stored = (phase: Prisma.SandboxHostUpdateGetPayload<Record<string, never>>["phase"]) =>
  mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
    id: "AAAAAAAAAAAAAAAAAAAAAA",
    phase,
    rollbackAfterSecs: 180,
    hostId: "h",
    userId: "u",
    endedAt: null,
  });
beforeEach(() => {
  vi.resetAllMocks();
  db.$transaction.mockImplementation(async (callback) => {
    if (typeof callback !== "function") throw new Error("Expected interactive transaction");
    return callback(db);
  });
  db.$queryRaw.mockResolvedValue([{ id: "h", connectionEpoch: 3, now: new Date() }]);
  db.session.findUnique.mockResolvedValue(
    mockDeep<Prisma.SessionGetPayload<Record<string, never>>>({ id: "browser" }),
  );
  db.sandboxHost.findFirst.mockResolvedValue(host());
  db.sandboxHostUpdate.findFirst.mockResolvedValue(null);
  db.sandboxHostUpdate.updateMany.mockResolvedValue({ count: 1 });
  db.sandboxHostUpdate.deleteMany.mockResolvedValue({ count: 1 });
  db.sandboxHost.updateMany.mockResolvedValue({ count: 1 });
  port.release.mockResolvedValue(release);
  port.live.mockReturnValue({ connectionEpoch: 3, update: ad });
  port.send.mockReturnValue(true);
});
it("claims before offering and rechecks the committed host and session", async () => {
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(stored("REQUESTED"));
  const result = await startHostUpdate("u", "h", "browser", "1.1.0", port);
  expect(result.updateId).toMatch(/^[A-Za-z0-9_-]{21}[AQgw]$/);
  expect(db.$queryRaw).toHaveBeenCalled();
  expect(db.sandboxHostUpdate.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ id: result.updateId, userId: "u", hostId: "h" }),
    }),
  );
  expect(port.send).toHaveBeenCalledWith(
    "h",
    "u",
    3,
    expect.objectContaining({
      type: "host.update.offer",
      updateId: result.updateId,
      requiredGuardVersion: RELEASE_GUARD_VERSION,
    }),
  );
  expect(db.sandboxHostUpdate.create.mock.invocationCallOrder[0]).toBeLessThan(
    port.send.mock.invocationCallOrder[0]!,
  );
});
it("refuses non-owned hosts without creating or sending", async () => {
  db.sandboxHost.findFirst.mockResolvedValue(null);
  await expect(startHostUpdate("other", "h", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "NOT_FOUND",
  });
  expect(db.sandboxHostUpdate.create).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});
it.each(["no-channel", "remote-off", "policy-off"])("never offers when %s", async (gate) => {
  if (gate === "no-channel") port.live.mockReturnValue({ connectionEpoch: 3, update: null });
  if (gate === "remote-off")
    port.live.mockReturnValue({ connectionEpoch: 3, update: { ...ad, remote: "off" } });
  if (gate === "policy-off")
    db.sandboxHost.findFirst.mockResolvedValue({ ...host(), remoteUpdatePolicy: "OFF" });
  await expect(startHostUpdate("u", "h", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "CONFLICT",
  });
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdate.create).not.toHaveBeenCalled();
});
it("refuses a stale confirmed expectedVersion before creating a claim", async () => {
  await expect(startHostUpdate("u", "h", "browser", "1.0.9", port)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { code: "release_changed" },
  });
  expect(db.sandboxHostUpdate.create).not.toHaveBeenCalled();
  expect(port.send).not.toHaveBeenCalled();
});
it("deletes a committed claim when send fails", async () => {
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(stored("REQUESTED"));
  port.send.mockReturnValue(false);
  await expect(startHostUpdate("u", "h", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "CONFLICT",
  });
  expect(db.sandboxHostUpdate.deleteMany).toHaveBeenCalledWith({
    where: { id: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/), phase: "REQUESTED" },
  });
});
it("rechecks policy after claim commit, before sending", async () => {
  db.sandboxHost.findFirst
    .mockResolvedValueOnce(host())
    .mockResolvedValueOnce({ ...host(), remoteUpdatePolicy: "OFF" });
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(stored("REQUESTED"));
  await expect(startHostUpdate("u", "h", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "CONFLICT",
  });
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdate.deleteMany).toHaveBeenCalled();
});
it("stores a sanitized guard refusal and returns settlement only after transaction completion", async () => {
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("VERIFYING"));
  let commit: (() => void) | undefined;
  const committed = new Promise<void>((resolve) => {
    commit = resolve;
  });
  db.$transaction.mockImplementation(async (callback) => {
    if (typeof callback !== "function") throw new Error("Expected interactive transaction");
    const value: unknown = await callback(db);
    await committed;
    return value;
  });
  let settled = false;
  const writing = applyHostUpdateProgress(sender, {
    type: "host.update.progress",
    updateId: "AAAAAAAAAAAAAAAAAAAAAA",
    phase: "refused",
    reason: "guard_upgrade_required",
    detail: "sudo /wssp\u202e host guard install",
  }).then((value) => {
    settled = true;
    return value;
  });
  await vi.waitFor(() => expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalled());
  expect(settled).toBe(false);
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      where: expect.objectContaining({ phase: "VERIFYING" }),
      data: expect.objectContaining({
        phase: "REFUSED",
        detail: "sudo /wssp host guard install",
        endedAt: expect.any(Date),
      }),
    }),
  );
  expect(db.sandboxHostUpdate.updateMany.mock.calls[0]?.[0].data).not.toHaveProperty(
    "pendingCommand",
  );
  commit!();
  expect(await writing).toEqual({ applied: true, settled: true });
});
it("ignores backwards progress and permits a final result to replace timeout", async () => {
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("VERIFYING"));
  expect(
    await applyHostUpdateProgress(sender, {
      type: "host.update.progress",
      updateId: "AAAAAAAAAAAAAAAAAAAAAA",
      phase: "downloading",
    }),
  ).toEqual({ applied: false, settled: false });
  expect(db.sandboxHostUpdate.updateMany).not.toHaveBeenCalled();
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("TIMED_OUT"));
  expect(
    (
      await applyHostUpdateProgress(sender, {
        type: "host.update.progress",
        updateId: "AAAAAAAAAAAAAAAAAAAAAA",
        phase: "confirmed",
      })
    ).settled,
  ).toBe(true);
});
it("settles unknown ids without changing rows", async () => {
  expect(
    await applyHostUpdateProgress(sender, {
      type: "host.update.progress",
      updateId: "AAAAAAAAAAAAAAAAAAAAAA",
      phase: "confirmed",
    }),
  ).toEqual({ applied: false, settled: true });
  expect(db.sandboxHostUpdate.updateMany).not.toHaveBeenCalled();
});
it("times out bounded due rows with a phase and deadline CAS", async () => {
  db.sandboxHostUpdate.findMany.mockResolvedValue([stored("DOWNLOADING")]);
  const now = new Date();
  expect(await expireHostUpdates(now)).toBe(1);
  expect(db.sandboxHostUpdate.findMany).toHaveBeenCalledWith(
    expect.objectContaining({ take: 200 }),
  );
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalledWith({
    where: {
      id: "AAAAAAAAAAAAAAAAAAAAAA",
      phase: "DOWNLOADING",
      endedAt: null,
      deadlineAt: { lte: now },
    },
    data: { phase: "TIMED_OUT", reason: "downloading", endedAt: now, deadlineAt: null },
  });
});
it("owner policy is locked and scoped, and missing hosts refuse", async () => {
  expect(await setHostUpdatePolicy("u", "h", "OFF")).toEqual({ ok: true });
  expect(db.sandboxHost.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: { id: "h", userId: "u", deletionRequestedAt: null } }),
  );
  db.$queryRaw.mockResolvedValueOnce([]);
  await expect(setHostUpdatePolicy("other", "h", "OFF")).rejects.toMatchObject({
    code: "NOT_FOUND",
  });
});

it("retries a lost phase CAS so a final report can replace a concurrent timeout", async () => {
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(stored("RESTARTING"))
    .mockResolvedValueOnce(stored("TIMED_OUT"));
  db.sandboxHostUpdate.updateMany
    .mockResolvedValueOnce({ count: 0 })
    .mockResolvedValueOnce({ count: 1 });
  expect(
    await applyHostUpdateProgress(sender, {
      type: "host.update.progress",
      updateId: "AAAAAAAAAAAAAAAAAAAAAA",
      phase: "confirmed",
    }),
  ).toEqual({ applied: true, settled: true });
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenLastCalledWith(
    expect.objectContaining({
      where: expect.objectContaining({ phase: "TIMED_OUT" }),
      data: expect.objectContaining({ phase: "CONFIRMED" }),
    }),
  );
});

it("keeps downloading and verifying within one twenty-minute deadline", async () => {
  const started = new Date();
  const deadlineAt = new Date(started.getTime() + 20 * 60_000);
  db.sandboxHostUpdate.findFirst.mockResolvedValue({ ...stored("DOWNLOADING"), deadlineAt });
  await applyHostUpdateProgress(
    sender,
    { type: "host.update.progress", updateId: "AAAAAAAAAAAAAAAAAAAAAA", phase: "verifying" },
    new Date(started.getTime() + 14 * 60_000),
  );
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: expect.objectContaining({ deadlineAt }) }),
  );
});
it.each(["REFUSED", "FAILED"] as const)(
  "accepts only a later confirmed final word after host %s",
  async (phase) => {
    const endedAt = new Date();
    db.sandboxHostUpdate.findFirst.mockResolvedValue({ ...stored(phase), endedAt });
    const frame = {
      type: "host.update.progress" as const,
      updateId: "AAAAAAAAAAAAAAAAAAAAAA",
      phase: "confirmed" as const,
    };
    expect(await applyHostUpdateProgress(sender, frame, new Date(endedAt.getTime() - 1))).toEqual({
      applied: false,
      settled: true,
    });
    expect(await applyHostUpdateProgress(sender, frame, new Date(endedAt.getTime() + 1))).toEqual({
      applied: true,
      settled: true,
    });
    expect(await applyHostUpdateProgress(sender, frame, endedAt)).toEqual({
      applied: true,
      settled: true,
    });
    expect(db.hostAuditEvent.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ actor: "AGENT", kind: "HOST_UPDATE_RESULT" }),
      }),
    );
  },
);
it("attributes server timeouts to the agent plane, never a person", async () => {
  db.sandboxHostUpdate.findMany.mockResolvedValue([stored("DOWNLOADING")]);
  await expireHostUpdates();
  expect(db.hostAuditEvent.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ actor: "AGENT", kind: "HOST_UPDATE_RESULT" }),
    }),
  );
});

it("never sends a committed batch claim after Stop", async () => {
  const claim = await claimHostUpdate(db, port, {
    userId: "u",
    sessionId: "browser",
    hostId: "h",
    batchId: "b",
    release,
    now: new Date(),
  });
  const { stopAllHostUpdates } = await import("./host-update-batches");
  await stopAllHostUpdates("u");
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(null);
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("REQUESTED"));
  expect(await sendClaimedHostUpdate(port, claim, release)).toBe(false);
  expect(db.sandboxHostUpdateBatch.findFirst).toHaveBeenCalledWith({
    where: { id: "b", userId: "u", state: "RUNNING" },
    select: { sessionId: true },
  });
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdate.deleteMany).toHaveBeenCalledWith({
    where: { id: claim.id, phase: "REQUESTED" },
  });
});
it("stores only validated structured guard action fields, independently of progress detail", async () => {
  const action = {
    kind: "guard_install",
    binary: "/opt/wssp-1.1.0",
    daemonUser: "host-user",
    version: "1.1.0",
    sha256: "a".repeat(64),
  };
  expect(
    await storeHostUpdateState(
      sender,
      helloUpdateSchema.parse({
        ...ad,
        pendingAction: { ...action, command: "arbitrary text", future: true },
      }),
    ),
  ).toBe(true);
  expect(db.sandboxHost.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { daemonUpdate: { ...ad, pendingAction: action } } }),
  );
});

it("rejects a single-host start if its browser session ended before the send", async () => {
  db.sandboxHostUpdate.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(stored("REQUESTED"));
  db.session.findUnique.mockResolvedValue(null);
  await expect(startHostUpdate("u", "h", "browser", "1.1.0", port)).rejects.toMatchObject({
    code: "UNAUTHORIZED",
  });
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdate.deleteMany).toHaveBeenCalledWith({
    where: { id: expect.any(String), phase: "REQUESTED" },
  });
});
it("stops a batch when its session ends after admission but before send", async () => {
  const claim = await claimHostUpdate(db, port, {
    userId: "u",
    sessionId: "browser",
    hostId: "h",
    batchId: "b",
    release,
    now: new Date(),
  });
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateBatchGetPayload<Record<string, never>>>({
      sessionId: "browser",
    }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("REQUESTED"));
  db.session.findUnique.mockResolvedValue(null);
  expect(await sendClaimedHostUpdate(port, claim, release)).toBe(false);
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdateBatch.updateMany).toHaveBeenCalledWith({
    where: { id: "b", userId: "u", state: "RUNNING" },
    data: { state: "STOPPED", stopReason: "session_ended", endedAt: expect.any(Date) },
  });
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith({
    where: {
      batchId: "b",
      userId: "u",
      state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
    },
    data: { state: "STOPPED" },
  });
});

it("persists disabled state and its reason without dropping them from the advertisement", async () => {
  const update = helloUpdateSchema.parse({
    ...ad,
    disabled: true,
    disabledReason: "state unavailable",
  });
  await storeHostUpdateState(sender, update);
  expect(db.sandboxHost.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({
      data: {
        daemonUpdate: expect.objectContaining({
          disabled: true,
          disabledReason: "state unavailable",
        }),
      },
    }),
  );
});

it("skips a concurrently deleted host in expireHostUpdates and continues expiring later rows", async () => {
  const deletedRow = { ...stored("DOWNLOADING"), id: "AAAAAAAAAAAAAAAAAAAAAA", hostId: "h1" };
  const survivingRow = { ...stored("DOWNLOADING"), id: "BBBBBBBBBBBBBBBBBBBBBA", hostId: "h2" };
  db.sandboxHostUpdate.findMany.mockResolvedValue([deletedRow, survivingRow]);
  // Call order per row: advisory lock -> host FOR UPDATE.
  db.$queryRaw
    .mockResolvedValueOnce([{ locked: 1 }])
    .mockResolvedValueOnce([])
    .mockResolvedValueOnce([{ locked: 1 }])
    .mockResolvedValueOnce([{ id: "h2" }]);
  const now = new Date();
  expect(await expireHostUpdates(now)).toBe(1);
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalledTimes(1);
  expect(db.sandboxHostUpdate.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: expect.objectContaining({ id: survivingRow.id }) }),
  );
  expect(db.hostAuditEvent.create).toHaveBeenCalledTimes(1);
  expect(db.hostAuditEvent.create).toHaveBeenCalledWith(
    expect.objectContaining({ data: expect.objectContaining({ sandboxHostId: "h2" }) }),
  );
});

it("returns false and cleans up without throwing when a claimed host is deleted before send", async () => {
  const claim = await claimHostUpdate(db, port, {
    userId: "u",
    sessionId: "browser",
    hostId: "h",
    batchId: "b",
    batchStep: { batchId: "b", position: 0, previousState: "PENDING" },
    release,
    now: new Date(),
  });
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateBatchGetPayload<Record<string, never>>>({
      sessionId: "browser",
    }),
  );
  db.sandboxHostUpdate.findFirst.mockResolvedValue(stored("REQUESTED"));
  // Call order in sendClaimedHostUpdate: advisory lock -> running batches -> host FOR UPDATE (0 rows).
  db.$queryRaw
    .mockResolvedValueOnce([{ locked: 1 }])
    .mockResolvedValueOnce([{ id: "b" }])
    .mockResolvedValueOnce([]);
  expect(await sendClaimedHostUpdate(port, claim, release)).toBe(false);
  expect(port.send).not.toHaveBeenCalled();
  expect(db.sandboxHostUpdateBatchStep.updateMany).toHaveBeenCalledWith({
    where: {
      batchId: "b",
      position: 0,
      userId: "u",
      updateId: claim.id,
      state: "AWAITING_UPDATE",
    },
    data: { state: "PENDING", updateId: null },
  });
  expect(db.sandboxHostUpdate.deleteMany).toHaveBeenCalledWith({
    where: { id: claim.id, phase: "REQUESTED" },
  });
});

it("enforces the single lock-order rule across every host-update batch/step entry point", () => {
  const hostUpdatesSrc = readFileSync(new URL("./host-updates.ts", import.meta.url), "utf8");
  const batchesSrc = readFileSync(new URL("./host-update-batches.ts", import.meta.url), "utf8");

  const extractFunction = (source: string, name: string) => {
    const start = source.indexOf(`export async function ${name}(`);
    expect(start, `missing export async function ${name}`).toBeGreaterThanOrEqual(0);
    const nextExport = source.indexOf("\nexport ", start + 1);
    return nextExport === -1 ? source.slice(start) : source.slice(start, nextExport);
  };

  const entryPoints: readonly [string, string, number][] = [
    [hostUpdatesSrc, "sendClaimedHostUpdate", 2],
    [hostUpdatesSrc, "startHostUpdate", 1],
    [hostUpdatesSrc, "applyHostUpdateProgress", 1],
    [hostUpdatesSrc, "expireHostUpdates", 1],
    [batchesSrc, "startAllHostUpdates", 1],
    [batchesSrc, "advanceHostUpdateBatch", 2],
    [batchesSrc, "stopAllHostUpdates", 1],
  ];

  for (const [source, name, expectedTxCount] of entryPoints) {
    const body = extractFunction(source, name);
    const txMatches = [...body.matchAll(/\$transaction\(async\s*\(tx\)\s*=>\s*\{/g)];
    expect(txMatches.length, `${name} transaction count`).toBe(expectedTxCount);
    for (const match of txMatches) {
      const txBody = body.slice(match.index! + match[0].length);
      expect(
        txBody,
        `${name} must call await lockOwnerUpdateBatches(tx, ...) first inside every $transaction`,
      ).toMatch(/^\s*await lockOwnerUpdateBatches\(tx,/);
    }
  }

  // Cleanup helpers must never touch bare prisma outside a locked transaction.
  expect(hostUpdatesSrc).not.toMatch(/unlinkUnsentBatchStep\(\s*prisma\b/);
  expect(hostUpdatesSrc).not.toMatch(/prisma\.sandboxHostUpdate\.deleteMany\(/);

  // Host lock must precede step reads/mutations in advanceHostUpdateBatch so
  // concurrent deleteHost FK cascades (host -> update -> step) cannot deadlock.
  const advanceMain = extractFunction(batchesSrc, "advanceHostUpdateBatch");
  const firstTxStart = advanceMain.indexOf("$transaction(async (tx) => {");
  const secondTxStart = advanceMain.indexOf("$transaction(async (tx) => {", firstTxStart + 1);
  const advanceTx1 = advanceMain.slice(firstTxStart, secondTxStart);
  const hostLockIdx = advanceTx1.indexOf(
    'SELECT id FROM sandbox_host WHERE id = ${hostId} AND "userId" = ${userId} FOR UPDATE',
  );
  const stepFindIdx = advanceTx1.indexOf("tx.sandboxHostUpdateBatchStep.findFirst(");
  const pendingMarkIdx = advanceTx1.indexOf('markStep("PENDING"');
  const busyMarkIdx = advanceTx1.indexOf('markStep("RETRYING_BUSY"');
  expect(hostLockIdx).toBeGreaterThan(-1);
  expect(stepFindIdx).toBeGreaterThan(hostLockIdx);
  expect(pendingMarkIdx).toBeGreaterThan(hostLockIdx);
  expect(busyMarkIdx).toBeGreaterThan(hostLockIdx);

  // sendClaimedHostUpdate must lock sandbox_host before unlinkUnsentBatchStep in both txs.
  const sendBody = extractFunction(hostUpdatesSrc, "sendClaimedHostUpdate");
  const sendTx1Start = sendBody.indexOf("$transaction(async (tx) => {");
  const sendTx2Start = sendBody.indexOf("$transaction(async (tx) => {", sendTx1Start + 1);
  const sendTx1 = sendBody.slice(sendTx1Start, sendTx2Start);
  const sendTx2 = sendBody.slice(sendTx2Start);
  expect(sendTx1.indexOf("SELECT id FROM sandbox_host WHERE id =")).toBeGreaterThan(-1);
  expect(sendTx1.indexOf("unlinkUnsentBatchStep(tx,")).toBeGreaterThan(
    sendTx1.indexOf("SELECT id FROM sandbox_host WHERE id ="),
  );
  expect(sendTx2.indexOf("SELECT id FROM sandbox_host WHERE id =")).toBeGreaterThan(-1);
  expect(sendTx2.indexOf("unlinkUnsentBatchStep(tx,")).toBeGreaterThan(
    sendTx2.indexOf("SELECT id FROM sandbox_host WHERE id ="),
  );

  // claimHostUpdate, sendClaimedHostUpdate, expireHostUpdates, and setHostUpdatePolicy
  // must all use non-throwing owner-scoped FOR UPDATE rather than lockHostForHello.
  const claimBody = extractFunction(hostUpdatesSrc, "claimHostUpdate");
  expect(claimBody).toContain("SELECT id FROM sandbox_host WHERE id =");
  expect(claimBody).toContain('if (locked.length !== 1) throw new ORPCError("NOT_FOUND");');
  const expireBody = extractFunction(hostUpdatesSrc, "expireHostUpdates");
  expect(expireBody).toContain(
    'SELECT id FROM sandbox_host WHERE id = ${row.hostId} AND "userId" = ${row.userId} FOR UPDATE',
  );
  expect(expireBody).toContain("if (locked.length !== 1) return 0;");
  const policyBody = extractFunction(hostUpdatesSrc, "setHostUpdatePolicy");
  expect(policyBody).toContain("SELECT id FROM sandbox_host WHERE id =");
  expect(policyBody).toContain('if (locked.length !== 1) throw new ORPCError("NOT_FOUND");');
  expect(hostUpdatesSrc).not.toContain("lockHostForHello");
});
