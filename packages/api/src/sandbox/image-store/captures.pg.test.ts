vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "captures-fixture",
  },
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
/** S3 mode and a fake store for the storage-wait tests; peer otherwise. */
const store = vi.hoisted(() => ({ s3: false, aborted: [] as string[] }));
vi.mock("./config", async (original) => ({
  ...(await original<typeof import("./config")>()),
  imageDistributionMode: () => (store.s3 ? "s3" : "peer"),
}));
vi.mock("./s3", async (original) => ({
  ...(await original<typeof import("./s3")>()),
  imageStore: () =>
    store.s3
      ? {
          abortMultipart: async (_key: string, uploadId: string) => {
            store.aborted.push(uploadId);
          },
        }
      : null,
}));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));

import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { isUniqueConstraintViolation } from "../../lib/prisma-errors";
import type { ServicePrincipal } from "../../lib/sdk-key-access";
import { ACTIVE_BUILD_STATES } from "../../template-builds/decide";
import { lockOwnerPlacement } from "../direct-placement";
import * as outbox from "../outbox";
import { toOperationDto } from "../sdk-reads";
import { createSandbox } from "../services/sandboxes";
import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../testing/resource-fixtures";
import {
  captureHold,
  captureSandbox,
  finalizeCapture,
  recordCaptureResult,
  sweepCaptures,
  UPLOAD_STALL_MS,
  uploadLostAfterMs,
} from "./captures";
import { endTemplateUpload } from "./store-failure";
import { rethrowSlugCollision, throwIfSlugCollision } from "./template-slug";

const db = await pgTestDatabase();
afterAll(() => db.close());

const FEATURES = {
  egressPolicy: true,
  terminal: true,
  bootIdentity: 1,
  image: {
    fetch: true,
    serve: true,
    publish: true,
    capture: true,
    acceptForeign: false,
    leaseFromReady: true,
    captureStorageMarkers: [],
  },
};

async function fixture() {
  const ownerId = randomUUID();
  await db.inspect.user.create({
    data: { id: ownerId, name: "O", email: `${ownerId}@example.test`, twoFactorEnabled: true },
  });
  const host = await seedLaunchHost(db.inspect, {
    data: {
      userId: ownerId,
      slug: "cap",
      label: "cap",
      status: "CONNECTED",
      egressEnforcement: true,
      daemonFeatures: FEATURES,
      imageCacheEpoch: 1,
      imageCacheCapBytes: 1n << 34n,
      imageCacheUsedBytes: 0n,
      imageCacheForeignBytes: 0n,
    },
  });
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: ownerId,
      sandboxHostId: host.id,
      slug: "base",
      label: "Base",
      incusFingerprint: `sha256:${"1".repeat(64)}`,
    },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      userId: ownerId,
      templateId: revision.id,
      sandboxHostId: host.id,
      originHostId: host.id,
      state: "STOPPED",
      // Smaller than the base revision's 32 GiB default (E1-A-04).
      diskGiB: 16,
    },
  });
  await db.inspect.sandboxTemplate.update({
    where: { id: revision.templateId },
    data: { captureKeep: 1 },
  });
  const owner = { kind: "session" as const, ownerId };
  const counters = async () => {
    const h = await db.inspect.sandboxHost.findUniqueOrThrow({ where: { id: host.id } });
    const p = await db.inspect.sandboxHostStoragePool.findFirstOrThrow({
      where: { sandboxHostId: host.id },
    });
    return { memory: h.memoryReservedMiB, vcpu: h.vcpuReserved, disk: p.diskReservedGiB };
  };
  return { ownerId, owner, host, revision, sandbox, counters };
}

const fp = (n: number) => `sha256:${String(n).padStart(64, "0")}`;

it.each([false, true])(
  "capture inherits revision nesting=%s even when the source sandbox overrides it",
  async (nestedVirt) => {
    const f = await fixture();
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.revision.id },
      data: { nestedVirt },
    });
    await db.inspect.sandbox.update({
      where: { id: f.sandbox.id },
      data: { nestedVirt: !nestedVirt },
    });
    const operationId = await capture(f);
    await hostResult(f, operationId, 91);
    const result = await finalizeCapture(operationId);
    expect(result.kind).toBe("finalized");
    if (result.kind !== "finalized") throw new Error("Capture did not finalize");
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: result.revisionId },
        select: { nestedVirt: true },
      }),
    ).toEqual({ nestedVirt });
  },
);

it("a published capture requires image.bootIdentity whatever its parent required (imgcap I1)", async () => {
  const f = await fixture();
  // The parent predates the fence (requires nothing); its capture never does.
  expect(
    (
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: f.revision.id },
        select: { requiredCapabilities: true },
      })
    ).requiredCapabilities,
  ).toEqual([]);
  const operationId = await capture(f);
  await hostResult(f, operationId, 92);
  const result = await finalizeCapture(operationId);
  if (result.kind !== "finalized") throw new Error("Capture did not finalize");
  expect(
    await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
      where: { id: result.revisionId },
      select: { requiredCapabilities: true },
    }),
  ).toEqual({ requiredCapabilities: ["image.bootIdentity"] });
});

/** The migration's own backfill statement (between its markers); found by
 * name, so a re-timestamp (`db:migrate:rebase`) keeps the test. */
function backfillSql(): string {
  const dir = new URL("../../../../db/prisma/migrations/", import.meta.url);
  const folder = readdirSync(dir).find((name) => name.endsWith("_host_capability_fence"));
  if (!folder) throw new Error("host_capability_fence migration missing");
  const sql = readFileSync(new URL(`${folder}/migration.sql`, dir), "utf8");
  const start = sql.indexOf("-- wssp:backfill-boot-identity:start");
  const end = sql.indexOf("-- wssp:backfill-boot-identity:end");
  if (start < 0 || end < start) throw new Error("backfill markers missing");
  return sql.slice(start, end);
}

describe("boot-identity backfill from recorded host updates (imgcap, migration)", () => {
  it.each([
    { label: "1.5.0 confirmed before the capture", updates: [["1.5.0", -60]], requires: true },
    { label: "a 1.5.0 release candidate", updates: [["1.5.0-rc.1", -60]], requires: true },
    { label: "a later release", updates: [["1.6.2+build.7", -60]], requires: true },
    { label: "1.4.1 only", updates: [["1.4.1", -60]], requires: false },
    { label: "1.5.0 confirmed after the capture", updates: [["1.5.0", 60]], requires: false },
    {
      label: "rolled forward then back before the capture",
      updates: [
        ["1.5.0", -120],
        ["1.4.1", -60],
      ],
      requires: false,
    },
    { label: "an unparseable version", updates: [["v1.5", -60]], requires: false },
    { label: "no recorded update", updates: [], requires: false },
  ] as const)("$label → requires=$requires", async ({ updates, requires }) => {
    const f = await fixture();
    const operationId = await capture(f);
    await hostResult(f, operationId, 93);
    const result = await finalizeCapture(operationId);
    if (result.kind !== "finalized") throw new Error("Capture did not finalize");
    // As if published before the fence: no requirement recorded yet.
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: result.revisionId },
      data: { requiredCapabilities: [] },
    });
    const { capturedAt } = await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
      where: { operationId },
      select: { capturedAt: true },
    });
    for (const [toVersion, offsetSeconds] of updates)
      await db.inspect.sandboxHostUpdate.create({
        data: {
          id: randomUUID(),
          hostId: f.host.id,
          userId: f.ownerId,
          toVersion,
          artifactSha256: "a".repeat(64),
          rollbackAfterSecs: 300,
          phase: "CONFIRMED",
          endedAt: new Date(capturedAt!.getTime() + offsetSeconds * 1000),
        },
      });
    await db.inspect.$executeRawUnsafe(backfillSql());
    expect(
      (
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
          where: { id: result.revisionId },
          select: { requiredCapabilities: true },
        })
      ).requiredCapabilities,
    ).toEqual(requires ? ["image.bootIdentity"] : []);
    // Revisions of other kinds never change.
    expect(
      (
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
          where: { id: f.revision.id },
          select: { requiredCapabilities: true },
        })
      ).requiredCapabilities,
    ).toEqual([]);
  });
});

async function capture(f: Awaited<ReturnType<typeof fixture>>, tag = "nightly") {
  const { operationId } = await captureSandbox(f.owner, {
    id: f.sandbox.id,
    idempotencyKey: randomUUID(),
    tag,
  });
  return operationId;
}

async function hostResult(
  f: Awaited<ReturnType<typeof fixture>>,
  operationId: string,
  n: number,
  facts: Record<string, unknown> = {},
) {
  return db.inspect.$transaction((tx) =>
    recordCaptureResult(tx, {
      operationId,
      hostId: f.host.id,
      epoch: 1,
      result: { fingerprint: fp(n), sizeBytes: 4096, architecture: "x86_64", ...facts },
    }),
  );
}

describe("capture resource defaults", () => {
  it("uses the verified disk floor and parent default, then creates from the captured CPU and RAM defaults", async () => {
    const f = await fixture();
    const request = {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      tag: "nightly",
      defaultCpu: 4,
      defaultMemoryGiB: 8.25,
    };
    const { operationId } = await captureSandbox(f.owner, request);
    expect(await captureSandbox(f.owner, request)).toMatchObject({ operationId });
    await expect(captureSandbox(f.owner, { ...request, defaultCpu: 5 })).rejects.toMatchObject({
      data: { code: "sandbox.idempotency_conflict" },
    });
    await db.inspect.sandboxOperation.update({
      where: { id: operationId },
      data: { state: "ACCEPTED" },
    });
    expect(await hostResult(f, operationId, 7, { shrunkDiskGiB: 18 })).toBe(false);
    expect(
      await hostResult(f, operationId, 7, {
        shrunkDiskGiB: 10,
        shrinkWarning: "published_unshrunk",
      }),
    ).toBe(false);
    expect(await hostResult(f, operationId, 7, { shrunkDiskGiB: 10 })).toBe(true);
    const outcome = await finalizeCapture(operationId);
    if (outcome.kind !== "finalized") throw new Error("capture did not finalize");
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: outcome.revisionId },
        select: { minDiskGiB: true, defaultDiskGiB: true, cpuCount: true, memoryMiB: true },
      }),
    ).toEqual({ minDiskGiB: 10, defaultDiskGiB: 32, cpuCount: 4, memoryMiB: 8448 });
    const create = {
      template: `revision/${outcome.revisionId}`,
      sandboxHostId: f.host.id,
    };
    await expect(
      createSandbox(f.owner, { ...create, idempotencyKey: randomUUID() }),
    ).resolves.toMatchObject({ diskGiB: 32, cpuCount: 4, memoryMiB: 8448 });
    await expect(
      createSandbox(f.owner, {
        ...create,
        idempotencyKey: randomUUID(),
        diskGiB: 10,
        cpuCount: 2,
        memoryMiB: 1024,
      }),
    ).resolves.toMatchObject({ diskGiB: 10, cpuCount: 2, memoryMiB: 1024 });
    await expect(
      createSandbox(f.owner, { ...create, idempotencyKey: randomUUID(), diskGiB: 9 }),
    ).rejects.toMatchObject({ data: { code: "sandbox.disk_below_image" } });
  });

  it("keeps the original floor and surfaces a warning when shrink fails", async () => {
    const f = await fixture();
    const { operationId } = await captureSandbox(f.owner, {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      defaultDiskGiB: 8,
    });
    await db.inspect.sandboxOperation.update({
      where: { id: operationId },
      data: { state: "ACCEPTED" },
    });
    expect(await hostResult(f, operationId, 7, { shrinkWarning: "published_unshrunk" })).toBe(true);
    const outcome = await finalizeCapture(operationId);
    if (outcome.kind !== "finalized") throw new Error("capture did not finalize");
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: outcome.revisionId },
      }),
    ).toMatchObject({
      minDiskGiB: 16,
      defaultDiskGiB: 16,
      cpuCount: f.revision.cpuCount,
      memoryMiB: f.revision.memoryMiB,
    });
    const operation = await db.inspect.sandboxOperation.findUniqueOrThrow({
      where: { id: operationId },
      include: { Capture: true },
    });
    expect(toOperationDto(operation)).toMatchObject({ shrinkWarning: "published_unshrunk" });
  });
});

describe("capture lifecycle against real PostgreSQL", () => {
  it("acceptance → host result → finalizer: revision, availability, artifact, tag, retention, hold released exactly once", async () => {
    const f = await fixture();
    const before = await f.counters();
    const hold = captureHold(f.sandbox.diskGiB);
    const first = await capture(f);
    expect(await f.counters()).toEqual({
      memory: before.memory + hold.memoryMiB,
      vcpu: before.vcpu + hold.vcpu,
      disk: before.disk + hold.diskGiB,
    });
    const row = await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
      where: { operationId: first },
    });
    expect(row).toMatchObject({ state: "PENDING", resourcesHeld: true, stoppedCapture: true });
    // A second capture of the same sandbox (or host) is busy.
    await expect(capture(f)).rejects.toMatchObject({
      data: { code: "sandbox.capture_busy" },
      message: expect.stringContaining("still running or cleaning up. Retry shortly."),
    });
    // Reconnect is refused while the stopped root is being copied (M2).
    expect(await finalizeCapture(first)).toEqual({ kind: "waiting" });

    // The outbox dispatched it and the host accepted it before the result.
    await db.inspect.sandboxOperation.update({ where: { id: first }, data: { state: "ACCEPTED" } });
    expect(await hostResult(f, first, 1)).toBe(true);
    const running = await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: first } });
    expect(running).toMatchObject({ state: "RUNNING", progressPhase: "finalizing" });
    // OD-1: the source could reach guest root, so the revision is tainted.
    await db.inspect.sandbox.update({ where: { id: f.sandbox.id }, data: { guestRoot: true } });
    const outcome = await finalizeCapture(first);
    expect(outcome.kind).toBe("finalized");
    const revisionId = outcome.kind === "finalized" ? outcome.revisionId : "";
    const revision = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
      where: { id: revisionId },
    });
    expect(revision).toMatchObject({
      sourceKind: "CAPTURE",
      parentRevisionId: f.revision.id,
      capturedFromSandboxId: f.sandbox.id,
      captureTag: "nightly",
      incusFingerprint: fp(1),
      revision: 2,
      // The image is the captured VM's 16 GiB root (its floor); creates
      // still default to the parent's 32 GiB.
      minDiskGiB: 16,
      defaultDiskGiB: 32,
      capturedWithGuestRoot: true,
      builtWithWsspRecipe: false,
    });
    expect(
      await db.inspect.sandboxTemplateAvailability.findFirstOrThrow({
        where: { revisionId, hostId: f.host.id },
      }),
    ).toMatchObject({ status: "AVAILABLE", verifiedConnectionEpoch: 1, sizeBytes: 4096n });
    expect(
      await db.inspect.sandboxImageArtifact.findFirstOrThrow({
        where: { userId: f.ownerId, fingerprint: fp(1) },
      }),
    ).toMatchObject({ storeKind: "PEER", state: "LOCAL" });
    expect(
      await db.inspect.sandboxTemplateTag.findFirstOrThrow({
        where: { templateId: f.revision.templateId, tag: "nightly" },
      }),
    ).toMatchObject({ revisionId });
    const done = await db.inspect.sandboxOperation.findUniqueOrThrow({
      where: { id: first },
      include: {
        Capture: { select: { revisionId: true, errorDetail: true, symlinkedPaths: true } },
      },
    });
    expect(done.state).toBe("SUCCEEDED");
    expect(toOperationDto(done).capturedRevisionId).toBe(revisionId);
    expect(await f.counters()).toEqual(before);
    // Finalizing again changes nothing: the hold is released exactly once.
    expect(await finalizeCapture(first)).toEqual({ kind: "skipped" });
    expect(await f.counters()).toEqual(before);

    // A second capture under the same tag retires the first (captureKeep 1).
    const second = await capture(f);
    await hostResult(f, second, 2);
    const next = await finalizeCapture(second);
    expect(next.kind).toBe("finalized");
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }),
    ).toMatchObject({ retiredReason: "retention" });
    expect(await f.counters()).toEqual(before);
  });

  it("a finalizer failure (template archived) fails the capture, releases the hold and reports the fingerprint for image.release", async () => {
    const f = await fixture();
    const before = await f.counters();
    const op = await capture(f);
    await hostResult(f, op, 3);
    await db.inspect.sandboxTemplate.update({
      where: { id: f.revision.templateId },
      data: { archivedAt: new Date() },
    });
    const outcomes = await sweepCaptures();
    expect(outcomes.find((o) => o.operationId === op)?.outcome).toEqual({
      kind: "failed",
      fingerprint: fp(3),
      hostId: f.host.id,
      ownerId: f.ownerId,
    });
    expect(
      await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: op } }),
    ).toMatchObject({ state: "FAILED", errorCode: "capture_failed" });
    expect(await f.counters()).toEqual(before);
  });

  it("a host that fails the capture before a result releases the hold once", async () => {
    const f = await fixture();
    const before = await f.counters();
    const op = await capture(f);
    await db.inspect.sandboxOperation.update({
      where: { id: op },
      data: { state: "FAILED", errorCode: "capture_failed" },
    });
    expect(await finalizeCapture(op)).toEqual({
      kind: "failed",
      fingerprint: null,
      hostId: f.host.id,
      ownerId: f.ownerId,
    });
    expect(await finalizeCapture(op)).toEqual({ kind: "skipped" });
    expect(await f.counters()).toEqual(before);
  });
});

describe("the storage wait ends every capture with a cause (I1)", () => {
  afterEach(() => {
    store.s3 = false;
    store.aborted = [];
  });
  const MIN = 60_000;

  /** A recorded capture waiting in S3 mode (STORING); its clock and image. */
  async function storing(f: Awaited<ReturnType<typeof fixture>>, n: number) {
    store.s3 = true;
    const operationId = await capture(f);
    await db.inspect.sandboxOperation.update({
      where: { id: operationId },
      data: { state: "ACCEPTED", dispatchAttempt: 1 },
    });
    await hostResult(f, operationId, n);
    expect(await finalizeCapture(operationId)).toEqual({ kind: "waiting" });
    const row = await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
      where: { operationId },
    });
    expect(row.state).toBe("STORING");
    expect(row.capturedAt).not.toBeNull();
    return { operationId, fingerprint: fp(n), capturedAt: row.capturedAt! };
  }

  /** This capture's upload as the begin opens it: artifact, transfer, session. */
  async function upload(
    f: Awaited<ReturnType<typeof fixture>>,
    c: { operationId: string; fingerprint: string },
    transfer: { state?: "OPEN" | "FAILED"; endReason?: string; lastProgressAt?: Date } = {},
  ) {
    const artifact = await db.inspect.sandboxImageArtifact.create({
      data: {
        userId: f.ownerId,
        fingerprint: c.fingerprint,
        architecture: "x86_64",
        sizeBytes: 4096n,
        storeKind: "S3",
        state: "UPLOADING",
        uploadedByHostId: f.host.id,
        lastProgressAt: new Date(),
      },
    });
    const row = await db.inspect.sandboxImageTransfer.create({
      data: {
        userId: f.ownerId,
        fingerprint: c.fingerprint,
        artifactId: artifact.id,
        purpose: "CAPTURE_UPLOAD",
        mode: "S3",
        sourceHostId: f.host.id,
        sourceHostOwnerId: f.ownerId,
        sourceEpoch: 1,
        operationId: c.operationId,
        dispatchAttempt: 1,
        sizeBytes: 4096n,
        partSize: 4096,
        partCount: 1,
        expiresAt: new Date(Date.now() + 24 * 60 * MIN),
        state: transfer.state ?? "OPEN",
        endReason: transfer.endReason ?? null,
        ...(transfer.lastProgressAt ? { lastProgressAt: transfer.lastProgressAt } : {}),
      },
    });
    const session = await db.inspect.sandboxImageUploadSession.create({
      data: {
        transferId: row.id,
        artifactId: artifact.id,
        liveArtifactId: artifact.id,
        userId: f.ownerId,
        hostId: f.host.id,
        hostEpoch: 1,
        dispatchAttempt: 1,
        objectKey: `test/${randomUUID()}`,
        uploadId: `upload-${randomUUID()}`,
        sizeBytes: 4096n,
        storedBytes: 4096n,
        partSize: 4096,
      },
    });
    return { artifact, transfer: row, session };
  }

  const captureRow = (operationId: string) =>
    db.inspect.sandboxTemplateCapture.findUniqueOrThrow({ where: { operationId } });

  it("the incident state (transfer FAILED, session OPEN, artifact UPLOADING, capture STORING) fails in one sweep", async () => {
    const f = await fixture();
    const before = await f.counters();
    const c = await storing(f, 101);
    await upload(f, c, { state: "FAILED", endReason: "io" });
    const outcomes = await sweepCaptures();
    expect(outcomes.find((o) => o.operationId === c.operationId)?.outcome).toMatchObject({
      kind: "failed",
      fingerprint: c.fingerprint,
    });
    expect(await captureRow(c.operationId)).toMatchObject({
      state: "FAILED",
      errorCode: "capture_store_failed",
      errorDetail: "upload_io",
    });
    expect(
      await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: c.operationId } }),
    ).toMatchObject({ state: "FAILED", errorCode: "capture_store_failed" });
    expect(await f.counters()).toEqual(before);
  });

  it("a host-reported detail fails the capture with that detail", async () => {
    const f = await fixture();
    const c = await storing(f, 102);
    await db.inspect.sandboxTemplateCapture.update({
      where: { operationId: c.operationId },
      data: { errorDetail: "upload_refused.image_quota_exceeded" },
    });
    expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
    expect(await captureRow(c.operationId)).toMatchObject({
      errorCode: "capture_store_failed",
      errorDetail: "upload_refused.image_quota_exceeded",
    });
  });

  it("upload_lost fires once no upload began within 15 min + 2 min/GiB, and not before", async () => {
    const f = await fixture();
    const c = await storing(f, 103);
    const lost = uploadLostAfterMs(4096n);
    expect(lost).toBe(17 * MIN);
    expect(uploadLostAfterMs(10n * 1_073_741_824n)).toBe(35 * MIN);
    const at = (ms: number) => new Date(c.capturedAt.getTime() + ms);
    expect(await finalizeCapture(c.operationId, at(lost - MIN))).toEqual({ kind: "waiting" });
    expect(await finalizeCapture(c.operationId, at(lost + MIN))).toMatchObject({
      kind: "failed",
    });
    expect(await captureRow(c.operationId)).toMatchObject({
      state: "FAILED",
      errorDetail: "upload_lost",
    });
  });

  it("an open upload is never lost; one silent past 10 min is stalled and ended on the server", async () => {
    const f = await fixture();
    const c = await storing(f, 104);
    const t0 = new Date();
    const { artifact, transfer, session } = await upload(f, c, { lastProgressAt: t0 });
    const at = (ms: number) => new Date(t0.getTime() + ms);
    // Moving recently: waiting, even far past the lost bound.
    expect(await finalizeCapture(c.operationId, at(UPLOAD_STALL_MS - MIN))).toEqual({
      kind: "waiting",
    });
    const outcome = await finalizeCapture(c.operationId, at(UPLOAD_STALL_MS + MIN));
    expect(outcome).toMatchObject({
      kind: "failed",
      cancels: [{ transferId: transfer.id, hostId: f.host.id, epoch: 1, reason: "upload_stalled" }],
    });
    expect(await captureRow(c.operationId)).toMatchObject({
      state: "FAILED",
      errorDetail: "upload_stalled",
    });
    expect(
      await db.inspect.sandboxImageTransfer.findUniqueOrThrow({ where: { id: transfer.id } }),
    ).toMatchObject({ state: "FAILED", endReason: "upload_stalled" });
    expect(
      await db.inspect.sandboxImageUploadSession.findUniqueOrThrow({ where: { id: session.id } }),
    ).toMatchObject({ state: "ABORTED", liveArtifactId: null, uploadId: null });
    expect(
      await db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artifact.id } }),
    ).toMatchObject({ state: "FAILED", failureDetail: "upload_stalled" });
    expect(store.aborted).toEqual([session.uploadId]);
  });

  it("a stalled upload whose completion claims the session first is not failed: the capture waits", async () => {
    const f = await fixture();
    const c = await storing(f, 106);
    const t0 = new Date(Date.now() - UPLOAD_STALL_MS - 5 * MIN);
    const { artifact, transfer, session } = await upload(f, c, { lastProgressAt: t0 });
    // The completion's claim (session, artifact, transfer) is in flight,
    // parked before its commit.
    const completionCommit = db.pauseAt("completion", { before: "$transaction.commit" });
    const completion = db.run("completion", () =>
      db.prisma.$transaction(async (tx) => {
        await tx.sandboxImageUploadSession.update({
          where: { id: session.id },
          data: { state: "COMPLETE", liveArtifactId: null, endReason: "uploaded" },
        });
        await tx.sandboxImageArtifact.update({
          where: { id: artifact.id },
          data: { state: "VERIFYING" },
        });
        await tx.sandboxImageTransfer.update({
          where: { id: transfer.id },
          data: { state: "COMPLETE", endReason: "uploaded" },
        });
      }),
    );
    await completionCommit.waitReached();
    const finalizing = db.run("finalizer", () => finalizeCapture(c.operationId));
    // The stall rule's claim waits on the session the completion holds.
    const blocked = await db.waitUntilBlocked("finalizer", { by: "completion" });
    expect(blocked.query).toContain("sandbox_image_upload_session");
    completionCommit.release();
    await completion;
    expect(await finalizing).toEqual({ kind: "waiting" });
    expect(await captureRow(c.operationId)).toMatchObject({ state: "STORING", errorDetail: null });
    expect(
      await db.inspect.sandboxImageTransfer.findUniqueOrThrow({ where: { id: transfer.id } }),
    ).toMatchObject({ state: "COMPLETE", endReason: "uploaded" });
    expect(
      await db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artifact.id } }),
    ).toMatchObject({ state: "VERIFYING", failureDetail: null });
    expect(store.aborted).toEqual([]);
  });

  it("a capture that fails storing ends its own open upload with the same cause", async () => {
    const f = await fixture();
    const c = await storing(f, 107);
    const { artifact, transfer, session } = await upload(f, c, { lastProgressAt: new Date() });
    // A host report recorded by operation while the server had an upload open.
    await db.inspect.sandboxTemplateCapture.update({
      where: { operationId: c.operationId },
      data: { errorDetail: "upload_no_grant" },
    });
    expect(await finalizeCapture(c.operationId)).toMatchObject({
      kind: "failed",
      cancels: [{ transferId: transfer.id, reason: "upload_no_grant" }],
    });
    expect(
      await db.inspect.sandboxImageTransfer.findUniqueOrThrow({ where: { id: transfer.id } }),
    ).toMatchObject({ state: "FAILED", endReason: "upload_no_grant" });
    expect(
      await db.inspect.sandboxImageUploadSession.findUniqueOrThrow({ where: { id: session.id } }),
    ).toMatchObject({ state: "ABORTED", endReason: "upload_no_grant", uploadId: null });
    expect(
      await db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artifact.id } }),
    ).toMatchObject({ state: "FAILED", failureDetail: "upload_no_grant" });
    expect(store.aborted).toEqual([session.uploadId]);
  });

  it("the cause precedence: the capture's own cause, else the artifact's, else CORRUPT → store_verify_failed, else store_failed", async () => {
    const rows: Array<{
      artifact: "CORRUPT" | "FAILED" | "DELETED";
      failureDetail: string | null;
      captureDetail: string | null;
      want: string;
    }> = [
      {
        artifact: "FAILED",
        failureDetail: "store_complete_failed",
        captureDetail: "upload_reset",
        want: "upload_reset",
      },
      {
        artifact: "CORRUPT",
        failureDetail: null,
        captureDetail: "upload_reset",
        want: "upload_reset",
      },
      {
        artifact: "FAILED",
        failureDetail: "upload_http_503",
        captureDetail: null,
        want: "upload_http_503",
      },
      {
        artifact: "DELETED",
        failureDetail: "upload_stale",
        captureDetail: null,
        want: "upload_stale",
      },
      {
        artifact: "CORRUPT",
        failureDetail: null,
        captureDetail: null,
        want: "store_verify_failed",
      },
      { artifact: "FAILED", failureDetail: null, captureDetail: null, want: "store_failed" },
      { artifact: "DELETED", failureDetail: null, captureDetail: null, want: "store_failed" },
    ];
    let n = 200;
    for (const row of rows) {
      const f = await fixture();
      const c = await storing(f, n++);
      const { artifact } = await upload(f, c, { lastProgressAt: new Date() });
      await db.inspect.sandboxImageArtifact.update({
        where: { id: artifact.id },
        data: { state: row.artifact, failureDetail: row.failureDetail },
      });
      // Another job's ended upload of the same image is never this capture's cause.
      await db.inspect.sandboxImageTransfer.create({
        data: {
          userId: f.ownerId,
          fingerprint: c.fingerprint,
          artifactId: artifact.id,
          purpose: "PUBLISH",
          mode: "S3",
          sourceHostId: f.host.id,
          sourceHostOwnerId: f.ownerId,
          sourceEpoch: 1,
          sizeBytes: 4096n,
          partSize: 4096,
          partCount: 1,
          expiresAt: new Date(Date.now() + 60 * MIN),
          state: "FAILED",
          endReason: "upload_tls",
        },
      });
      if (row.captureDetail)
        await db.inspect.sandboxTemplateCapture.update({
          where: { operationId: c.operationId },
          data: { errorDetail: row.captureDetail },
        });
      expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
      expect(await captureRow(c.operationId), JSON.stringify(row)).toMatchObject({
        state: "FAILED",
        errorCode: "capture_store_failed",
        errorDetail: row.want,
      });
    }
  });

  it("two concurrent finalizers settle a capture once (the state is re-checked under the locks)", async () => {
    const f = await fixture();
    const operationId = await capture(f);
    await db.inspect.sandboxOperation.update({
      where: { id: operationId },
      data: { state: "ACCEPTED", dispatchAttempt: 1 },
    });
    await hostResult(f, operationId, 108);
    const before = await db.inspect.sandboxTemplateRevision.count({
      where: { templateId: f.revision.templateId },
    });
    // Both finalizers read the capture (CAPTURED) before either locks: a
    // holder of the owner's placement lock parks them both behind it.
    const holderCommit = db.pauseAt("holder", { before: "$transaction.commit" });
    const holder = db.run("holder", () =>
      db.prisma.$transaction((tx) => lockOwnerPlacement(tx, f.ownerId)),
    );
    await holderCommit.waitReached();
    const first = db.run("first", () => finalizeCapture(operationId));
    const second = db.run("second", () => finalizeCapture(operationId));
    await db.waitUntilBlocked("first", { by: "holder" });
    await db.waitUntilBlocked("second", { by: "holder" });
    holderCommit.release();
    await holder;
    const outcomes = await Promise.all([first, second]);
    expect(outcomes.map((o) => o.kind).sort()).toEqual(["finalized", "skipped"]);
    expect(
      await db.inspect.sandboxTemplateRevision.count({
        where: { templateId: f.revision.templateId },
      }),
    ).toBe(before + 1);
  });

  it("the sweep rotates a capture whose finalize throws, and logs it without row data", async () => {
    const f = await fixture();
    const c = await storing(f, 109);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const original = db.prisma.sandboxTemplateCapture.findUnique.bind(
      db.prisma.sandboxTemplateCapture,
    );
    const lookup = vi
      .spyOn(db.prisma.sandboxTemplateCapture, "findUnique")
      .mockImplementation(((args: { where: { operationId?: string } }) =>
        args.where.operationId === c.operationId
          ? Promise.reject(new Error(`boom ${c.fingerprint}`))
          : original(args as never)) as never);
    try {
      // The oldest waiter: first on the sweep's page.
      const before = new Date("2000-01-01T00:00:00Z");
      await db.inspect.sandboxTemplateCapture.update({
        where: { operationId: c.operationId },
        data: { updatedAt: before },
      });
      const now = new Date(Date.now() + MIN);
      const outcomes = await sweepCaptures(now);
      expect(outcomes.find((o) => o.operationId === c.operationId)?.outcome).toEqual({
        kind: "skipped",
      });
      const after = (await captureRow(c.operationId)).updatedAt;
      expect(after.getTime()).toBeGreaterThan(before.getTime());
      const logged = errors.mock.calls.map((call) => String(call[0])).join("\n");
      expect(logged).toContain("capture_finalize_failed");
      expect(logged).toContain(c.operationId);
      expect(logged).not.toContain(c.fingerprint);
    } finally {
      lookup.mockRestore();
      errors.mockRestore();
    }
  });

  it("endTemplateUpload ends only a session it claims: a superseded one never fails the artifact a new upload re-opened", async () => {
    const f = await fixture();
    const c = await storing(f, 110);
    const { artifact, session } = await upload(f, c, { state: "FAILED", endReason: "io" });
    // A begin superseded the dead session and re-opened the artifact.
    await db.inspect.sandboxImageUploadSession.update({
      where: { id: session.id },
      data: { state: "ABORTED", liveArtifactId: null, endReason: "superseded" },
    });
    const fresh = await db.inspect.sandboxImageTransfer.create({
      data: {
        userId: f.ownerId,
        fingerprint: c.fingerprint,
        artifactId: artifact.id,
        purpose: "CAPTURE_UPLOAD",
        mode: "S3",
        sourceHostId: f.host.id,
        sourceHostOwnerId: f.ownerId,
        sourceEpoch: 1,
        operationId: c.operationId,
        dispatchAttempt: 1,
        sizeBytes: 4096n,
        partSize: 4096,
        partCount: 1,
        expiresAt: new Date(Date.now() + 60 * MIN),
      },
    });
    await db.inspect.sandboxImageUploadSession.create({
      data: {
        transferId: fresh.id,
        artifactId: artifact.id,
        liveArtifactId: artifact.id,
        userId: f.ownerId,
        hostId: f.host.id,
        hostEpoch: 1,
        dispatchAttempt: 1,
        objectKey: `test/${randomUUID()}`,
        uploadId: `upload-${randomUUID()}`,
        sizeBytes: 4096n,
        storedBytes: 4096n,
        partSize: 4096,
      },
    });
    // The hourly sweep's stale view of the dead session.
    const end = await db.inspect.$transaction((tx) =>
      endTemplateUpload(tx, { sessionId: session.id }, { detail: "upload_io" }),
    );
    expect(end).toEqual({ aborts: [], cancels: [], ended: [], sessions: [] });
    expect(
      await db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artifact.id } }),
    ).toMatchObject({ state: "UPLOADING", failureDetail: null });
    expect(await captureRow(c.operationId)).toMatchObject({ state: "STORING", errorDetail: null });
  });

  it("endTemplateUpload records evidence only for the capture's current attempt, and never over an earlier cause", async () => {
    const f = await fixture();
    const c = await storing(f, 111);
    const first = await upload(f, c, { lastProgressAt: new Date() });
    await db.inspect.sandboxOperation.update({
      where: { id: c.operationId },
      data: { dispatchAttempt: 2 },
    });
    const stale = await db.inspect.$transaction((tx) =>
      endTemplateUpload(tx, { transferId: first.transfer.id }, { detail: "upload_reset" }),
    );
    // The stale attempt's upload itself ends, the capture records nothing.
    expect(stale.ended).toEqual([first.transfer.id]);
    expect(await captureRow(c.operationId)).toMatchObject({ errorDetail: null });
    await db.inspect.sandboxTemplateCapture.update({
      where: { operationId: c.operationId },
      data: { errorDetail: "upload_export" },
    });
    await db.inspect.$transaction((tx) =>
      endTemplateUpload(tx, { operationId: c.operationId, attempt: 2 }, { detail: "upload_tls" }),
    );
    expect(await captureRow(c.operationId)).toMatchObject({ errorDetail: "upload_export" });
  });

  it("the absolute bound is 24 h (store_deadline), not 2 h", async () => {
    const f = await fixture();
    const c = await storing(f, 105);
    const op = await db.inspect.sandboxOperation.findUniqueOrThrow({
      where: { id: c.operationId },
    });
    const at = (ms: number) => new Date(op.createdAt.getTime() + ms);
    // A live upload keeps progressing (its heartbeat moves lastProgressAt).
    const { transfer } = await upload(f, c, { lastProgressAt: at(3 * 60 * MIN) });
    expect(await finalizeCapture(c.operationId, at(3 * 60 * MIN + MIN))).toEqual({
      kind: "waiting",
    });
    await db.inspect.sandboxImageTransfer.update({
      where: { id: transfer.id },
      data: { lastProgressAt: at(24 * 60 * MIN) },
    });
    expect(await finalizeCapture(c.operationId, at(24 * 60 * MIN - MIN))).toEqual({
      kind: "waiting",
    });
    expect(await finalizeCapture(c.operationId, at(24 * 60 * MIN + MIN))).toMatchObject({
      kind: "failed",
    });
    expect(await captureRow(c.operationId)).toMatchObject({ errorDetail: "store_deadline" });
  });

  /** `count` waiting STORING captures of one sandbox (no upload yet). */
  async function waiters(f: Awaited<ReturnType<typeof fixture>>, count: number, from: number) {
    store.s3 = true;
    const ours: string[] = [];
    for (let i = 0; i < count; i++) {
      const op = await seedAcceptedOperation(db.inspect, {
        data: {
          userId: f.ownerId,
          sandboxId: f.sandbox.id,
          kind: "CAPTURE_TEMPLATE",
          state: "RUNNING",
          generation: 1,
          idempotencyKey: randomUUID(),
          requestBodyHash: "h",
          dispatchedHostId: f.host.id,
          dispatchedConnectionEpoch: 1,
          dispatchAttempt: 1,
        },
      });
      await db.inspect.sandboxTemplateCapture.create({
        data: {
          operationId: op.id,
          userId: f.ownerId,
          sandboxId: f.sandbox.id,
          templateId: f.revision.templateId,
          tag: "rotate",
          hostId: f.host.id,
          hostOwnerId: f.ownerId,
          state: "STORING",
          fingerprint: fp(from + i),
          sizeBytes: 4096n,
          architecture: "x86_64",
          capturedAt: new Date(),
        },
      });
      ours.push(op.id);
    }
    return ours;
  }

  const ACTIVE = {
    state: { in: ["PENDING" as const, "CAPTURED" as const, "STORING" as const] },
  };

  /** Runs ceil(active / 50) sweeps; returns those of `ours` none of them visited. */
  async function sweepRounds(ours: string[], nows: () => Date | undefined) {
    const active = await db.inspect.sandboxTemplateCapture.count({ where: ACTIVE });
    const seen = new Set<string>();
    for (let sweep = 0; sweep < Math.ceil(active / 50); sweep++)
      for (const { operationId, outcome } of await sweepCaptures(nows())) {
        seen.add(operationId);
        if (ours.includes(operationId)) expect(outcome).toEqual({ kind: "waiting" });
      }
    return ours.filter((id) => !seen.has(id));
  }

  it("more than one page of waiting captures is rotated: every one is finalized within the sweeps it needs", async () => {
    const f = await fixture();
    const ours = await waiters(f, 55, 1000);
    expect(await sweepRounds(ours, () => undefined)).toEqual([]);
  });

  it("the sweep's order is total and its stamp outruns every key: rows tied with its clock or written after it are reached, deadlines stay at its clock", async () => {
    const f = await fixture();
    const ours = await waiters(f, 57, 1100);
    // Earlier tests' waiters go last, so the pages start with ours.
    await db.inspect.sandboxTemplateCapture.updateMany({
      where: { ...ACTIVE, operationId: { notIn: ours } },
      data: { updatedAt: new Date("2100-01-01T00:00:00Z") },
    });
    // Sweep k reads its clock at t + k. 52 of ours tie one ms before t; the
    // rest were written in t's millisecond or after it (a write racing the
    // read, a writer whose clock is ahead), the last a day ahead.
    const t = new Date();
    const late = [0, 1, 2, 100, 24 * 60 * MIN];
    for (const [i, operationId] of ours.entries())
      await db.inspect.sandboxTemplateCapture.update({
        where: { operationId },
        data: { updatedAt: new Date(t.getTime() + (i < 52 ? -1 : late[i - 52]!)) },
      });
    // Ties go by operation id (the database's collation decides the order).
    const first = await db.inspect.sandboxTemplateCapture.findMany({
      where: { operationId: { in: ours.slice(0, 52) } },
      select: { operationId: true },
      orderBy: { operationId: "asc" },
      take: 50,
    });
    const active = await db.inspect.sandboxTemplateCapture.count({ where: ACTIVE });
    const seen = new Set<string>();
    for (let sweep = 0; sweep < Math.ceil(active / 50); sweep++) {
      const page = await sweepCaptures(new Date(t.getTime() + sweep));
      if (sweep === 0)
        expect(page.map((o) => o.operationId)).toEqual(first.map((o) => o.operationId));
      for (const { operationId, outcome } of page) {
        seen.add(operationId);
        // Judged at the sweep's clock, not at its stamp (a day ahead here).
        if (ours.includes(operationId)) expect(outcome).toEqual({ kind: "waiting" });
      }
    }
    expect(ours.filter((id) => !seen.has(id))).toEqual([]);
    const keys = await db.inspect.sandboxTemplateCapture.findMany({
      where: { operationId: { in: ours } },
      select: { updatedAt: true },
    });
    // Later than every key the sweeps read: a day ahead alone, 2100 with leftovers.
    const newest = t.getTime() + 24 * 60 * MIN;
    expect(keys.every(({ updatedAt }) => updatedAt.getTime() > newest)).toBe(true);
    const ops = await db.inspect.sandboxOperation.findMany({
      where: { id: { in: ours } },
      select: { progressAt: true },
    });
    const progress = ops.map(({ progressAt }) => progressAt?.getTime() ?? Number.NaN);
    expect(progress.every((at) => at < t.getTime() + MIN)).toBe(true);
  });

  it("only the sweep moves the rotation key: repeated event-driven waits (PENDING, STORING) keep it", async () => {
    const key = new Date("2001-01-01T00:00:00Z");
    const pending = await capture(await fixture());
    const { operationId: stored } = await storing(await fixture(), 112);
    for (const operationId of [pending, stored]) {
      await db.inspect.sandboxTemplateCapture.update({
        where: { operationId },
        data: { updatedAt: key },
      });
      for (let i = 0; i < 3; i++)
        expect(await finalizeCapture(operationId)).toEqual({ kind: "waiting" });
      expect((await captureRow(operationId)).updatedAt).toEqual(key);
    }
    expect((await captureRow(pending)).state).toBe("PENDING");
    expect((await captureRow(stored)).state).toBe("STORING");
  });
});

describe("capture into a new private template", () => {
  afterEach(() => {
    store.s3 = false;
  });

  async function newCapture(f: Awaited<ReturnType<typeof fixture>>, slug = "rollback-owned") {
    const accepted = await captureSandbox(f.owner, {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      newTemplate: { slug, label: slug },
    });
    const row = await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
      where: { operationId: accepted.operationId },
    });
    expect(row.createdTemplate).toBe(true);
    return row;
  }

  async function failPending(operationId: string) {
    await db.inspect.sandboxOperation.update({
      where: { id: operationId },
      data: { state: "FAILED", errorCode: "capture_failed" },
    });
  }

  async function alternateSandbox(f: Awaited<ReturnType<typeof fixture>>) {
    // Capture admission is host-exclusive: a second in-flight capture needs
    // another host, while both templates and admission locks remain owner-scoped.
    const host = await seedLaunchHost(db.inspect, {
      data: {
        userId: f.ownerId,
        slug: "other",
        label: "Other",
        status: "CONNECTED",
        egressEnforcement: true,
        daemonFeatures: FEATURES,
        imageCacheEpoch: 1,
      },
    });
    return seedSandboxInstance(db.inspect, {
      data: {
        userId: f.ownerId,
        templateId: f.revision.id,
        sandboxHostId: host.id,
        originHostId: host.id,
        state: "STOPPED",
        diskGiB: 16,
      },
    });
  }

  it("store refusal archives the unused new template and the same slug can be retried", async () => {
    const f = await fixture();
    const before = await f.counters();
    const c = await newCapture(f);
    store.s3 = true;
    await db.inspect.sandboxOperation.update({
      where: { id: c.operationId },
      data: { state: "ACCEPTED" },
    });
    expect(await hostResult(f, c.operationId, 1401)).toBe(true);
    await db.inspect.sandboxTemplateCapture.update({
      where: { operationId: c.operationId },
      data: { errorDetail: "upload_refused.image_quota_exceeded" },
    });
    expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
    expect(
      await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
    ).toMatchObject({ archivedAt: expect.any(Date) });
    expect(
      await db.inspect.sandboxTemplateRevision.count({ where: { templateId: c.templateId } }),
    ).toBe(0);
    expect(await f.counters()).toEqual(before);
    const retry = await newCapture(f);
    expect(retry.templateId).not.toBe(c.templateId);
    expect(
      await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: retry.templateId } }),
    ).toMatchObject({ archivedAt: null });
  });

  it.each(["FAILED", "CANCELLED", "UNKNOWN_OUTCOME"] as const)(
    "PENDING %s archives the unused template without rewriting the operation outcome",
    async (state) => {
      const f = await fixture();
      const before = await f.counters();
      const c = await newCapture(f);
      await db.inspect.sandboxOperation.update({ where: { id: c.operationId }, data: { state } });
      const now = new Date();
      expect(await finalizeCapture(c.operationId, now)).toMatchObject({ kind: "failed" });
      expect(
        await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
      ).toMatchObject({ archivedAt: now });
      expect(
        await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: c.operationId } }),
      ).toMatchObject({ state });
      expect(await finalizeCapture(c.operationId)).toEqual({ kind: "skipped" });
      expect(await f.counters()).toEqual(before);
    },
  );

  it("another accepted capture adopts the template before its creating capture fails", async () => {
    const f = await fixture();
    const c = await newCapture(f);
    const sandbox = await alternateSandbox(f);
    const second = await captureSandbox(f.owner, {
      id: sandbox.id,
      idempotencyKey: randomUUID(),
      templateId: c.templateId,
    });
    await failPending(c.operationId);
    expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
    expect(
      await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
    ).toMatchObject({ archivedAt: null });
    expect(
      await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
        where: { operationId: second.operationId },
      }),
    ).toMatchObject({ state: "PENDING", createdTemplate: false });
  });

  it.each([false, true])(
    "a finalized template survives a later failed capture (retired=%s)",
    async (retired) => {
      const f = await fixture();
      const c = await newCapture(f);
      await db.inspect.sandboxOperation.update({
        where: { id: c.operationId },
        data: { state: "ACCEPTED" },
      });
      expect(await hostResult(f, c.operationId, 1402)).toBe(true);
      expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "finalized" });
      if (retired) {
        await db.inspect.sandboxTemplateTag.deleteMany({ where: { templateId: c.templateId } });
        await db.inspect.sandboxTemplateRevision.updateMany({
          where: { templateId: c.templateId },
          data: { retiredAt: new Date(), retiredReason: "retention" },
        });
      }
      const later = await captureSandbox(f.owner, {
        id: f.sandbox.id,
        idempotencyKey: randomUUID(),
        templateId: c.templateId,
      });
      await failPending(later.operationId);
      expect(await finalizeCapture(later.operationId)).toMatchObject({ kind: "failed" });
      expect(
        await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
      ).toMatchObject({ archivedAt: null });
    },
  );

  it("a failed capture never archives a preexisting empty registration/build target", async () => {
    const f = await fixture();
    const template = await db.inspect.sandboxTemplate.create({
      data: { userId: f.ownerId, slug: "preexisting", label: "Preexisting" },
    });
    const c = await captureSandbox(f.owner, {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      templateId: template.id,
    });
    expect(
      await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
        where: { operationId: c.operationId },
      }),
    ).toMatchObject({ createdTemplate: false });
    await failPending(c.operationId);
    expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
    expect(
      await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: template.id } }),
    ).toMatchObject({ archivedAt: null });
  });

  it.each([false, true])(
    "any adopted revision protects a creating capture's template (retired=%s)",
    async (retired) => {
      const f = await fixture();
      const c = await newCapture(f);
      await db.inspect.sandboxTemplateRevision.create({
        data: {
          userId: f.ownerId,
          templateId: c.templateId,
          revision: 1,
          incusFingerprint: fp(1403),
          architecture: "x86_64",
          manifestDigest: "a".repeat(64),
          sourceKind: "MANUAL",
          retiredAt: retired ? new Date() : null,
          retiredReason: retired ? "retention" : null,
        },
      });
      // No tag is created: the revision predicate alone must protect it.
      await failPending(c.operationId);
      expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
      expect(
        await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
      ).toMatchObject({ archivedAt: null });
    },
  );

  it.each([false, true])(
    "rollback preserves existing archive/delete timestamps (deleted=%s)",
    async (deleted) => {
      const f = await fixture();
      const c = await newCapture(f);
      const archivedAt = new Date("2026-12-01T00:00:00Z");
      const deletedAt = deleted ? archivedAt : null;
      await db.inspect.sandboxTemplate.update({
        where: { id: c.templateId },
        data: { archivedAt, deletedAt },
      });
      await failPending(c.operationId);
      expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
      expect(
        await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
      ).toMatchObject({ archivedAt, deletedAt });
    },
  );

  it.each(["precheck", "race"])(
    "restricted-key slug visibility matches registration (%s)",
    async (path) => {
      const f = await fixture();
      await newCapture(f, "hidden");
      const principal: ServicePrincipal = {
        kind: "sdkKey",
        credentialKind: "API",
        ownSandboxesOnly: false,
        expiresAt: null,
        ownerId: f.ownerId,
        keyId: "restricted-r2",
        resourceMode: "ALLOWLIST",
        scopes: new Set(["templates:write"]),
        allowedHostIds: new Set([f.host.id]),
        allowedRevisionIds: new Set([f.revision.id]),
        allowedPoolIds: new Set(),
      };
      const check = (slug: string) =>
        path === "precheck"
          ? throwIfSlugCollision(db.prisma, principal, slug)
          : rethrowSlugCollision(
              { code: "P2002", meta: { target: "sandbox_logical_template_active_slug" } },
              principal,
              slug,
            );
      await expect(check("hidden")).rejects.toMatchObject({
        data: { code: "sandbox.template_not_found" },
      });
      await expect(check("base")).rejects.toMatchObject({
        data: { code: "sandbox.template_slug_exists" },
      });
    },
  );

  it.each(ACTIVE_BUILD_STATES)(
    "an adopting %s build keeps the capture-owned template",
    async (state) => {
      const f = await fixture();
      const c = await newCapture(f);
      await db.inspect.sandboxTemplateBuild.create({
        data: {
          userId: f.ownerId,
          templateId: c.templateId,
          tag: "latest",
          principalKind: "session",
          idempotencyKey: randomUUID(),
          requestBodyHash: "hash",
          recipe: { v: 1 },
          recipeDigest: "a".repeat(64),
          buildDigest: "b".repeat(64),
          sourceFormat: "RECIPE",
          baseRevisionId: f.revision.id,
          baseFingerprint: fp(1),
          requestedHostId: f.host.id,
          targetKey: f.host.id,
          principalKey: "s",
          cpuCount: 1,
          memoryMiB: 1024,
          diskGiB: 8,
          defaultDiskGiB: 8,
          timeoutMinutes: 60,
          reservedMinutes: 60,
          chargeMonth: new Date("2026-12-01T00:00:00Z"),
          state,
          ...(state === "CANCELLING" ? { cancelRequestedAt: new Date() } : {}),
        },
      });
      await failPending(c.operationId);
      expect(await finalizeCapture(c.operationId)).toMatchObject({ kind: "failed" });
      expect(
        await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: c.templateId } }),
      ).toMatchObject({ archivedAt: null });
    },
  );

  it.each(["acceptance", "failure"] as const)(
    "template adoption racing rollback: %s commits first",
    async (first) => {
      const f = await fixture();
      const c = await newCapture(f);
      const sandbox = await alternateSandbox(f);
      await failPending(c.operationId);
      const accept = () =>
        captureSandbox(f.owner, {
          id: sandbox.id,
          idempotencyKey: randomUUID(),
          templateId: c.templateId,
        });
      const gate = db.pauseAt(first, { before: "$transaction.commit" });
      const leading = db.run(first, async () => {
        if (first === "acceptance") return accept();
        return finalizeCapture(c.operationId);
      });
      try {
        await gate.waitReached();
        const other = first === "acceptance" ? "failure" : "acceptance";
        // Attach rejection handling immediately: refusal is an expected outcome.
        const following = db
          .run(other, async () => {
            if (first === "acceptance") return finalizeCapture(c.operationId);
            return accept();
          })
          .then(
            (value) => ({ value }),
            (error: unknown) => ({ error }),
          );
        await db.waitUntilBlocked(other, { by: first });
        gate.release();
        await leading;
        const result = await following;
        const template = await db.inspect.sandboxTemplate.findUniqueOrThrow({
          where: { id: c.templateId },
        });
        if (first === "acceptance") {
          expect(result).toMatchObject({ value: { kind: "failed" } });
          expect(template.archivedAt).toBeNull();
          expect(
            await db.inspect.sandboxTemplateCapture.count({
              where: { templateId: c.templateId, state: "PENDING" },
            }),
          ).toBe(1);
        } else {
          expect(result).toMatchObject({ error: { data: { code: "sandbox.template_not_found" } } });
          expect(template.archivedAt).not.toBeNull();
          expect(
            await db.inspect.sandboxTemplateCapture.count({
              where: { templateId: c.templateId, state: "PENDING" },
            }),
          ).toBe(0);
        }
      } finally {
        gate.release();
        await leading;
      }
    },
  );

  it("recognizes the active-slug index from the real PostgreSQL adapter", async () => {
    const f = await fixture();
    try {
      await db.inspect.sandboxTemplate.create({
        data: { userId: f.ownerId, slug: "base", label: "Duplicate" },
      });
      throw new Error("Expected a slug violation");
    } catch (error) {
      expect(isUniqueConstraintViolation(error, "sandbox_logical_template_active_slug")).toBe(true);
      expect(isUniqueConstraintViolation(error, "sandbox_template_tag_templateId_tag_key")).toBe(
        false,
      );
    }
  });

  it("commits the template and acceptance together, rolls both back on refusal, and replays one operation", async () => {
    const f = await fixture();
    const input = {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      newTemplate: { slug: "private-capture", label: "Private capture" },
    };
    // This refusal happens after template insertion and before acceptance.
    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { daemonVcpuBudget: 1, vcpuReserved: 1 },
    });
    await expect(captureSandbox(f.owner, input)).rejects.toMatchObject({
      data: { code: "sandbox.host_capacity" },
    });
    expect(
      await db.inspect.sandboxTemplate.count({
        where: { userId: f.ownerId, slug: input.newTemplate.slug },
      }),
    ).toBe(0);
    expect(await db.inspect.sandboxTemplateCapture.count({ where: { userId: f.ownerId } })).toBe(0);
    expect(
      await db.inspect.sandboxOperation.count({
        where: { userId: f.ownerId, idempotencyKey: input.idempotencyKey },
      }),
    ).toBe(0);

    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { daemonVcpuBudget: f.host.daemonVcpuBudget, vcpuReserved: f.host.vcpuReserved },
    });
    const accepted = await captureSandbox(f.owner, input);
    expect(await captureSandbox(f.owner, input)).toEqual(accepted);
    const template = await db.inspect.sandboxTemplate.findFirstOrThrow({
      where: { userId: f.ownerId, slug: input.newTemplate.slug, archivedAt: null },
    });
    expect(template).toMatchObject({
      userId: f.ownerId,
      communitySource: null,
      archivedAt: null,
      label: "Private capture",
    });
    expect(
      await db.inspect.sandboxTemplate.count({
        where: { userId: f.ownerId, slug: input.newTemplate.slug },
      }),
    ).toBe(1);
    expect(
      await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
        where: { operationId: accepted.operationId },
      }),
    ).toMatchObject({ templateId: template.id, tag: "latest" });
    await expect(
      captureSandbox(f.owner, {
        ...input,
        newTemplate: { ...input.newTemplate, label: "Changed" },
      }),
    ).rejects.toMatchObject({ data: { code: "sandbox.idempotency_conflict" } });

    await db.inspect.sandboxOperation.update({
      where: { id: accepted.operationId },
      data: { state: "ACCEPTED" },
    });
    expect(await hostResult(f, accepted.operationId, 923)).toBe(true);
    expect(await finalizeCapture(accepted.operationId)).toMatchObject({ kind: "finalized" });
    const revision = await db.inspect.sandboxTemplateRevision.findFirstOrThrow({
      where: { templateId: template.id, userId: f.ownerId },
    });
    expect(revision.revision).toBe(1);
    expect(
      await db.inspect.sandboxTemplateTag.findUniqueOrThrow({
        where: { templateId_tag: { templateId: template.id, tag: "latest" } },
      }),
    ).toMatchObject({ revisionId: revision.id });
  });

  it("rolls back the template, operation, capture and holds if the final outbox write fails", async () => {
    const f = await fixture();
    const before = await f.counters();
    const key = randomUUID();
    const enqueue = vi
      .spyOn(outbox, "createSandboxOutboxEvent")
      .mockImplementationOnce(async (tx) => {
        const template = await tx.sandboxTemplate.findFirstOrThrow({
          where: { userId: f.ownerId, slug: "rollback-capture", archivedAt: null },
        });
        const capture = await tx.sandboxTemplateCapture.findFirstOrThrow({
          where: { userId: f.ownerId, templateId: template.id },
        });
        expect(
          await tx.sandboxOperation.findUniqueOrThrow({ where: { id: capture.operationId } }),
        ).toMatchObject({ idempotencyKey: key });
        throw new Error("capture-outbox-refused");
      });
    try {
      // The service masks the injected cause as an internal error; the single
      // outbox call below proves this rejection came from that write.
      await expect(
        captureSandbox(f.owner, {
          id: f.sandbox.id,
          idempotencyKey: key,
          newTemplate: { slug: "rollback-capture", label: "Rollback capture" },
        }),
      ).rejects.toThrow();
      expect(enqueue).toHaveBeenCalledOnce();
    } finally {
      enqueue.mockRestore();
    }
    expect(
      await db.inspect.sandboxTemplate.count({
        where: { userId: f.ownerId, slug: "rollback-capture" },
      }),
    ).toBe(0);
    expect(await db.inspect.sandboxTemplateCapture.count({ where: { userId: f.ownerId } })).toBe(0);
    expect(
      await db.inspect.sandboxOperation.count({
        where: { userId: f.ownerId, idempotencyKey: key },
      }),
    ).toBe(0);
    expect(await f.counters()).toEqual(before);
  });

  it("two concurrent captures of the same owner slug create one template and one conflict", async () => {
    const f = await fixture();
    const results = await Promise.allSettled(
      [0, 1].map(() =>
        captureSandbox(f.owner, {
          id: f.sandbox.id,
          idempotencyKey: randomUUID(),
          newTemplate: { slug: "same-slug", label: "Same" },
        }),
      ),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    const failures = results.filter((result) => result.status === "rejected");
    expect(failures).toHaveLength(1);
    expect(failures[0]?.reason).toMatchObject({
      data: { code: "sandbox.template_slug_exists" },
    });
    expect(
      await db.inspect.sandboxTemplate.count({ where: { userId: f.ownerId, slug: "same-slug" } }),
    ).toBe(1);
    expect(await db.inspect.sandboxTemplateCapture.count({ where: { userId: f.ownerId } })).toBe(1);
    expect(
      await db.inspect.sandboxOperation.count({
        where: { userId: f.ownerId, kind: "CAPTURE_TEMPLATE" },
      }),
    ).toBe(1);
  });

  it("captures into a new template using an archived template's slug", async () => {
    const f = await fixture();
    await db.inspect.sandboxTemplate.update({
      where: { id: f.revision.templateId },
      data: { archivedAt: new Date() },
    });
    const accepted = await captureSandbox(f.owner, {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
      newTemplate: { slug: "base", label: "Base again" },
    });
    const capture = await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
      where: { operationId: accepted.operationId },
      include: { Template: true },
    });
    expect(capture.templateId).not.toBe(f.revision.templateId);
    expect(capture.Template).toMatchObject({ slug: "base", archivedAt: null });
  });
});
