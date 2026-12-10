/**
 * GC and the publish backfill agree on what is referenced (the churn loop):
 * GC deleted an archived template's image, the backfill uploaded it again
 * from a host's AVAILABLE copy, and the reused artifact row kept its past
 * `deleteAfter`, so the next GC deleted it again at once.
 */
import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import type { ServerImageMessage } from "@wssp/sandbox-contracts";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  seedLaunchHost,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "publish-gc-fixture",
    SANDBOX_MAX_TIMEOUT_MS: 86_400_000,
    IMAGE_RELAY_MAX_ACTIVE: 1000,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({
  redisConnection: {},
  imageStoreMaintenanceQueue: { add: vi.fn() },
  ensureRunnableJob: vi.fn(),
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
  consumeImageGrantBudget: async () => {},
}));
vi.mock("../sandbox-relay/session-manager.js", () => ({
  sandboxRelaySessionManager: {
    isHostConnected: vi.fn().mockReturnValue(true),
    dispatchOperation: vi.fn().mockResolvedValue("sent"),
    captureHostDispatchCredential: vi.fn(),
  },
}));
const fakeS3 = vi.hoisted(() => ({
  calls: [] as string[],
  /** Runs inside the next DeleteObject (then cleared): GC is mid-pass. */
  onDelete: null as (() => Promise<void>) | null,
  /** Runs inside the next CompleteMultipartUpload (then cleared). */
  onComplete: null as (() => Promise<void>) | null,
  listPartsResult: [] as Array<{ n: number; etag: string; size: number }>,
}));
vi.mock("@wssp/api/sandbox/image-store/s3", async (importOriginal) => {
  const real = await importOriginal<typeof import("@wssp/api/sandbox/image-store/s3")>();
  const store = {
    settings: { prefix: "test", presignTtlSeconds: 600 },
    createMultipart: async () => "upload-1",
    presignUploadPart: async (_key: string, upload: string, n: number) =>
      `https://s3.example.test/part?upload=${upload}&n=${n}`,
    listParts: async () => fakeS3.listPartsResult,
    completeMultipart: async (key: string) => {
      fakeS3.calls.push(`complete:${key}`);
      const during = fakeS3.onComplete;
      fakeS3.onComplete = null;
      await during?.();
    },
    abortMultipart: async (key: string, uploadId: string) => {
      fakeS3.calls.push(`abort:${key}:${uploadId}`);
    },
    deleteObject: async (key: string) => {
      fakeS3.calls.push(`delete:${key}`);
      const during = fakeS3.onDelete;
      fakeS3.onDelete = null;
      await during?.();
    },
  };
  return { ...real, imageStore: () => store as never, imageMasterKey: () => null };
});
vi.mock("@wssp/api/sandbox/image-store/config", async (importOriginal) => {
  const real = await importOriginal<typeof import("@wssp/api/sandbox/image-store/config")>();
  return { ...real, imageDistributionMode: () => "s3" };
});

const db = await pgTestDatabase();
afterAll(() => db.close());
const { publishBackfill } = await import("./scheduler.js");
const { gcImageArtifacts } = await import("@wssp/api/sandbox/image-store/jobs");
const { imageStore } = await import("@wssp/api/sandbox/image-store/s3");
const { handleImageUploadBegin, handleImageUploadComplete, handleImageUploadParts } = await import(
  "../sandbox-relay/image-handlers.js"
);

const FEATURES = {
  egressPolicy: true,
  terminal: true,
  image: {
    fetch: true,
    serve: true,
    publish: true,
    capture: true,
    acceptForeign: false,
    leaseFromReady: false,
    captureStorageMarkers: [],
  },
};
const fpOf = () => `sha256:${(randomUUID() + randomUUID()).replaceAll("-", "").slice(0, 64)}`;
const PAST = new Date(Date.now() - 3_600_000);

/** An owner whose connected, publish-capable host holds an AVAILABLE copy
 * of a captured revision, and that image's artifact row in `state`. */
async function fixture(input: {
  archived: boolean;
  state: "DELETED" | "STORED" | "FAILED";
  /** The artifact row's id (GC walks rows in id order). */
  id?: string;
}) {
  const ownerId = `pgc-${randomUUID()}`;
  await db.inspect.user.create({
    data: { id: ownerId, name: "O", email: `${ownerId}@example.test`, emailVerified: true },
  });
  const host = await seedLaunchHost(db.inspect, {
    data: {
      userId: ownerId,
      slug: "src",
      label: "src",
      status: "CONNECTED",
      connectionEpoch: 1,
      daemonFeatures: FEATURES,
    },
  });
  const fingerprint = fpOf();
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: ownerId,
      sandboxHostId: host.id,
      slug: "b",
      label: "B",
      incusFingerprint: fingerprint,
    },
  });
  await db.inspect.sandboxTemplateAvailability.updateMany({
    where: { revisionId: revision.id, hostId: host.id },
    data: { sizeBytes: 4096n, imageFormat: "unified" },
  });
  if (input.archived)
    await db.inspect.sandboxTemplate.update({
      where: { id: revision.templateId },
      data: { archivedAt: new Date() },
    });
  // As GC leaves a deleted object (and as the test deploy had them): the
  // grace marks of the object it deleted are still set and in the past.
  const artifact = await db.inspect.sandboxImageArtifact.create({
    data: {
      ...(input.id ? { id: input.id } : {}),
      userId: ownerId,
      fingerprint,
      architecture: "x86_64",
      sizeBytes: 4096n,
      storeKind: "S3",
      state: input.state,
      ...(input.state === "STORED"
        ? {
            objectKey: `test/owners/${ownerId}/${fingerprint.slice(7)}/s1/image.tar`,
            verifiedAt: new Date(),
          }
        : { unreferencedSince: PAST, deleteAfter: PAST }),
    },
  });
  return { ownerId, host, fingerprint, revision, artifact };
}
type F = Awaited<ReturnType<typeof fixture>>;

const sent: Array<{ hostId: string; fingerprint: string }> = [];
const send = (hostId: string, _epoch: number, frame: ServerImageMessage) => {
  sent.push({ hostId, fingerprint: "fingerprint" in frame ? String(frame.fingerprint) : "" });
  return true;
};
const sentFor = (f: F) => sent.filter((s) => s.fingerprint === f.fingerprint);
/** One full GC pass from the start (GC keeps a durable cursor). */
const gcPass = async (now = new Date()) => {
  await db.inspect.appSetting.deleteMany({ where: { key: { startsWith: "image-store." } } });
  return gcImageArtifacts(imageStore(), now);
};
const artifactOf = (f: F) =>
  db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: f.artifact.id } });

async function beginPublish(f: F) {
  const transfer = await db.inspect.sandboxImageTransfer.create({
    data: {
      userId: f.ownerId,
      fingerprint: f.fingerprint,
      purpose: "PUBLISH",
      mode: "S3",
      sourceHostId: f.host.id,
      sourceHostOwnerId: f.ownerId,
      sourceEpoch: 1,
      sizeBytes: 4096n,
      partSize: 4096,
      partCount: 1,
      expiresAt: new Date(Date.now() + 3_600_000),
    },
  });
  const replies: Array<Record<string, unknown>> = [];
  await handleImageUploadBegin(
    {
      sender: { userId: f.ownerId, hostId: f.host.id, connectionEpoch: 1, isCurrent: () => true },
      reply: (frame: unknown) => replies.push(frame as Record<string, unknown>),
      sendTo: () => true,
      isHostCurrent: () => true,
      spool: { dropTransfer: async () => {} } as never,
    } as never,
    {
      type: "image.upload.begin",
      transferId: transfer.id,
      fingerprint: f.fingerprint,
      sizeBytes: 4096,
      format: "unified",
    },
  );
  return { transferId: transfer.id, replies };
}

beforeEach(async () => {
  process.env.IMAGE_GC_GRACE_DAYS = "0";
  sent.length = 0;
  fakeS3.calls.length = 0;
  fakeS3.onDelete = null;
  fakeS3.onComplete = null;
  fakeS3.listPartsResult = [];
  // Each test's owner stands alone: earlier owners' open publishes and
  // candidates never crowd the backfill's page.
  await db.inspect.sandboxImageTransfer.updateMany({
    where: { state: "OPEN" },
    data: { state: "CANCELLED", endReason: "test_reset" },
  });
  await db.inspect.sandboxTemplateAvailability.updateMany({
    where: { status: "AVAILABLE" },
    data: { status: "MISSING" },
  });
});

describe("host image release claim locking", () => {
  it("re-claim waits for the current claim's locked send, then supersedes that sender", async () => {
    const { claimHostImageRelease, sendClaimedHostImageRelease } = await import(
      "@wssp/api/sandbox/image-store/host-release"
    );
    const f = await fixture({ archived: true, state: "DELETED" });
    const input = {
      hostId: f.host.id,
      imageOwnerId: f.ownerId,
      fingerprint: f.fingerprint,
      reason: "gc" as const,
      checkOriginReferenced: true,
    };
    const first = await claimHostImageRelease(input);
    expect(first).not.toBeNull();
    const send = vi.fn();
    const locked = db.pauseAt("release-send", {
      after: /SELECT 1 AS present FROM sandbox_host_image_release_fence.*FOR UPDATE/,
    });
    const sending = db.run("release-send", () =>
      sendClaimedHostImageRelease({
        ...input,
        claimId: first!.claimId,
        send,
      }),
    );
    await locked.waitReached();
    const reclaiming = db.run("release-reclaim", () => claimHostImageRelease(input));
    try {
      await db.waitUntilBlocked("release-reclaim", { by: "release-send" });
      expect(send).not.toHaveBeenCalled();
    } finally {
      locked.release();
    }
    expect(await sending).toBe(true);
    expect(send).toHaveBeenCalledOnce();
    const second = await reclaiming;
    expect(second).not.toBeNull();
    expect(second!.claimId).not.toBe(first!.claimId);
    send.mockClear();
    expect(
      await sendClaimedHostImageRelease({
        ...input,
        claimId: first!.claimId,
        send,
      }),
    ).toBe(false);
    expect(send).not.toHaveBeenCalled();
  });
});

describe("GC and the publish backfill agree on archived templates (churn loop)", () => {
  it("an archived template's deleted image that a host still has AVAILABLE is not uploaded again", async () => {
    const f = await fixture({ archived: true, state: "DELETED" });
    expect(await publishBackfill(send)).toBe(0);
    expect(sentFor(f)).toEqual([]);
  });

  it("control: a live template's deleted image on a host is uploaded again", async () => {
    const f = await fixture({ archived: false, state: "DELETED" });
    expect(await publishBackfill(send)).toBe(1);
    expect(sentFor(f)).toEqual([{ hostId: f.host.id, fingerprint: f.fingerprint }]);
  });

  it("GC, then backfill, then GC over several ticks deletes the archived image once and stays stable", async () => {
    const f = await fixture({ archived: true, state: "STORED" });
    for (let tick = 0; tick < 4; tick++) {
      await gcPass();
      await publishBackfill(send);
    }
    expect((await artifactOf(f)).state).toBe("DELETED");
    expect(fakeS3.calls.filter((c) => c.includes(f.fingerprint.slice(7)))).toHaveLength(1);
    expect(sentFor(f)).toEqual([]);
    expect(
      await db.inspect.sandboxImageTransfer.count({
        where: { userId: f.ownerId, purpose: "PUBLISH" },
      }),
    ).toBe(0);
  });

  it("a retired revision of a live template is not uploaded either (both lifecycle flags count)", async () => {
    const f = await fixture({ archived: false, state: "DELETED" });
    await db.inspect.sandboxTemplateTag.deleteMany({ where: { revisionId: f.revision.id } });
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.revision.id },
      data: { retiredAt: new Date() },
    });
    expect(await publishBackfill(send)).toBe(0);
  });
});

describe("upload begin on a reused artifact row starts a fresh lifecycle", () => {
  it("clears the deleted object's grace marks, so an upload that ends unreferenced gets the full grace", async () => {
    process.env.IMAGE_GC_GRACE_DAYS = "7";
    const f = await fixture({ archived: false, state: "DELETED" });
    const { transferId, replies } = await beginPublish(f);
    expect(replies.at(-1)).toMatchObject({ type: "image.upload.grant" });
    expect(await artifactOf(f)).toMatchObject({
      state: "UPLOADING",
      unreferencedSince: null,
      deleteAfter: null,
    });
    // The template is archived while the publish runs; the upload completes.
    await db.inspect.sandboxTemplate.update({
      where: { id: f.revision.templateId },
      data: { archivedAt: new Date() },
    });
    await db.inspect.sandboxImageArtifact.update({
      where: { id: f.artifact.id },
      data: { state: "STORED", objectKey: "test/k", verifiedAt: new Date(), storedAt: new Date() },
    });
    await db.inspect.sandboxImageTransfer.update({
      where: { id: transferId },
      data: { state: "COMPLETE", endReason: "uploaded" },
    });
    const now = new Date();
    expect(await gcPass(now)).toEqual({ marked: 1, deleted: 0 });
    const marked = await artifactOf(f);
    expect(marked.state).toBe("STORED");
    expect(marked.unreferencedSince).toEqual(now);
    expect(marked.deleteAfter?.getTime()).toBe(now.getTime() + 7 * 86_400_000);
    expect(fakeS3.calls).toEqual([]);
    // And the backfill never uploads it again once GC deletes it.
    process.env.IMAGE_GC_GRACE_DAYS = "0";
    expect(await gcPass(new Date(now.getTime() + 8 * 86_400_000))).toMatchObject({ deleted: 1 });
    expect(await publishBackfill(send)).toBe(0);
  });
  it("a re-upload that lands while a GC pass is under way is not deleted on the deadline that pass read", async () => {
    const run = randomUUID();
    // GC reads one page, then deletes `first` before reaching `second`; the
    // re-upload of `second` happens inside that delete, after the page read.
    const first = await fixture({ archived: true, state: "STORED", id: `gcrace-${run}-a` });
    await db.inspect.sandboxImageArtifact.update({
      where: { id: first.artifact.id },
      data: { unreferencedSince: PAST, deleteAfter: PAST },
    });
    const second = await fixture({ archived: false, state: "FAILED", id: `gcrace-${run}-b` });
    fakeS3.onDelete = async () => {
      const { transferId, replies } = await beginPublish(second);
      expect(replies.at(-1)).toMatchObject({ type: "image.upload.grant" });
      await db.inspect.sandboxTemplate.update({
        where: { id: second.revision.templateId },
        data: { archivedAt: new Date() },
      });
      await db.inspect.sandboxImageArtifact.update({
        where: { id: second.artifact.id },
        data: { state: "STORED", objectKey: "test/new", verifiedAt: new Date() },
      });
      await db.inspect.sandboxImageTransfer.update({
        where: { id: transferId },
        data: { state: "COMPLETE", endReason: "uploaded" },
      });
    };
    process.env.IMAGE_GC_GRACE_DAYS = "7";
    await gcPass();
    expect(fakeS3.onDelete).toBeNull();
    expect(fakeS3.calls).toEqual([`delete:${first.artifact.objectKey}`]);
    expect(await artifactOf(second)).toMatchObject({
      state: "STORED",
      objectKey: "test/new",
      deleteAfter: null,
    });
    // The next pass gives the new object its own grace.
    const now = new Date();
    await gcPass(now);
    expect((await artifactOf(second)).deleteAfter?.getTime()).toBe(now.getTime() + 7 * 86_400_000);
  });

  it("a stale PUBLISH transfer opened before archive/delete is refused and cancelled at image.upload.begin", async () => {
    const f = await fixture({ archived: false, state: "DELETED" });
    await db.inspect.sandboxTemplate.update({
      where: { id: f.revision.templateId },
      data: { archivedAt: new Date() },
    });
    const { transferId, replies } = await beginPublish(f);
    expect(replies.at(-1)).toMatchObject({
      type: "image.job.cancel",
      reason: "stale_transfer",
    });
    const transfer = await db.inspect.sandboxImageTransfer.findUniqueOrThrow({
      where: { id: transferId },
    });
    expect(transfer.state).toBe("CANCELLED");
    expect(transfer.endReason).toBe("stale_transfer");
  });

  it("a PUBLISH archived mid-upload settles its transfer and aborts its multipart session on the next frame", async () => {
    const f = await fixture({ archived: false, state: "DELETED" });
    const { transferId, replies } = await beginPublish(f);
    expect(replies.at(-1)).toMatchObject({ type: "image.upload.grant" });
    await db.inspect.sandboxTemplate.update({
      where: { id: f.revision.templateId },
      data: { archivedAt: new Date() },
    });
    const partReplies: Array<Record<string, unknown>> = [];
    await handleImageUploadParts(
      {
        sender: { userId: f.ownerId, hostId: f.host.id, connectionEpoch: 1, isCurrent: () => true },
        reply: (frame: unknown) => partReplies.push(frame as Record<string, unknown>),
        sendTo: () => true,
        isHostCurrent: () => true,
        spool: { dropTransfer: async () => {} } as never,
      } as never,
      {
        type: "image.upload.parts",
        transferId,
        parts: [{ n: 1, etag: '"etag-1"' }],
      },
    );
    expect(partReplies.at(-1)).toMatchObject({
      type: "image.job.cancel",
      transferId,
      reason: "stale_transfer",
    });
    const transfer = await db.inspect.sandboxImageTransfer.findUniqueOrThrow({
      where: { id: transferId },
    });
    expect(transfer.state).toBe("CANCELLED");
    const session = await db.inspect.sandboxImageUploadSession.findFirstOrThrow({
      where: { transferId },
    });
    expect(session.state).toBe("ABORTED");
    expect(session.uploadId).toBeNull();
    expect(fakeS3.calls.some((c) => c.startsWith("abort:") && c.endsWith(":upload-1"))).toBe(true);
  });

  it("handleImageUploadComplete preserves an already-STORED object and deletes a condemned DELETING object", async () => {
    // Case 1: artifact transitions to STORED at the same objectKey while CompleteMultipartUpload is in flight.
    const fStored = await fixture({ archived: false, state: "DELETED" });
    const begin1 = await beginPublish(fStored);
    expect(begin1.replies.at(-1)).toMatchObject({ type: "image.upload.grant" });
    fakeS3.listPartsResult = [{ n: 1, etag: '"e1"', size: 4096 }];
    fakeS3.onComplete = async () => {
      await db.inspect.sandboxImageArtifact.update({
        where: { id: fStored.artifact.id },
        data: { state: "STORED", verifiedAt: new Date() },
      });
    };
    const enqueued1: string[] = [];
    await handleImageUploadComplete(
      {
        sender: {
          userId: fStored.ownerId,
          hostId: fStored.host.id,
          connectionEpoch: 1,
          isCurrent: () => true,
        },
        reply: () => {},
        sendTo: () => true,
        isHostCurrent: () => true,
        spool: { dropTransfer: async () => {} } as never,
      } as never,
      { type: "image.upload.complete", transferId: begin1.transferId },
      async (id) => {
        enqueued1.push(id);
      },
    );
    expect(fakeS3.calls.filter((c) => c.startsWith("delete:"))).toEqual([]);
    expect(enqueued1).toEqual([]);

    // Case 2: artifact is condemned (DELETING) while CompleteMultipartUpload is in flight -> object deleted.
    fakeS3.calls.length = 0;
    const fDeleting = await fixture({ archived: false, state: "DELETED" });
    const begin2 = await beginPublish(fDeleting);
    expect(begin2.replies.at(-1)).toMatchObject({ type: "image.upload.grant" });
    fakeS3.onComplete = async () => {
      await db.inspect.sandboxImageArtifact.update({
        where: { id: fDeleting.artifact.id },
        data: { state: "DELETING" },
      });
    };
    const enqueued2: string[] = [];
    await handleImageUploadComplete(
      {
        sender: {
          userId: fDeleting.ownerId,
          hostId: fDeleting.host.id,
          connectionEpoch: 1,
          isCurrent: () => true,
        },
        reply: () => {},
        sendTo: () => true,
        isHostCurrent: () => true,
        spool: { dropTransfer: async () => {} } as never,
      } as never,
      { type: "image.upload.complete", transferId: begin2.transferId },
      async (id) => {
        enqueued2.push(id);
      },
    );
    expect(fakeS3.calls.filter((c) => c.startsWith("delete:"))).toHaveLength(1);
    expect(enqueued2).toEqual([]);
  });
});
