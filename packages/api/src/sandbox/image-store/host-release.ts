/**
 * Relay-side destructive host-image release: claim under the host lock, send
 * under the fence lock, and scan for due releases. Imports the relay fence;
 * worker-reachable jobs, references, and access modules must never import this.
 */
import prisma from "@wssp/db";
import { Prisma as PrismaValue } from "@wssp/db/client";
import { hostDatabaseNow, lockCurrentHostEpoch, relayTransaction } from "../relay-fence";
import { foreignAccessLostSql, RELEASE_RETRY_MS } from "./access";
import { lockImageQuota } from "./config";
import { readCursor, writeCursor } from "./maintenance-cursor";
import {
  claimHostImageReleaseInTx,
  type HostImageReleaseReason,
  originImageReferenced,
} from "./references";

const ORIGIN_RELEASE_CURSOR = "image-store.origin-release.cursor";
const PAGE = 200;

/** Send only while this exact claim still holds the durable fence lock. */
export async function sendClaimedHostImageRelease(input: {
  hostId: string;
  fingerprint: string;
  imageOwnerId: string;
  claimId: string;
  send: () => void;
}): Promise<boolean> {
  return prisma.$transaction(async (tx) => {
    const rows = await tx.$queryRaw<{ present: number }[]>`
      SELECT 1 AS present FROM sandbox_host_image_release_fence
      WHERE "hostId" = ${input.hostId}
        AND fingerprint = ${input.fingerprint}
        AND "imageOwnerId" = ${input.imageOwnerId}
        AND "claimId" = ${input.claimId}
      FOR UPDATE`;
    if (rows.length === 0) return false;
    input.send();
    return true;
  });
}

/**
 * Canonical fenced release claim for every destructive `image.release` path
 * (`released`, `access_lost`, `gc`), whether or not a `sandbox_host_image_cache`
 * row exists. Acquires locks in canonical order `placement(31) → host(H) →
 * cache/fence FOR UPDATE`, checks owner and cross-account physical references,
 * persists the durable release fence and bumps `imageReleaseSeq` atomically.
 * Returns `{ hostOwnerId, connectionEpoch, claimId }` only when the fence committed;
 * returns `null` when refused or when the host lock fenced (`RelayFenceRejected`).
 */
export async function claimHostImageRelease(input: {
  hostId: string;
  hostOwnerId?: string;
  imageOwnerId: string;
  fingerprint: string;
  reason: HostImageReleaseReason;
  now?: Date;
  requireConnected?: boolean;
  checkOriginReferenced?: boolean;
  exceptOperationId?: string;
  stampCacheRow?: boolean;
  requireCacheRow?: {
    id: string;
    accessLostAt: "null" | "not_null";
    expectedReleaseSentAt?: Date | null;
  };
  retryOfClaimId?: string;
}): Promise<{ hostOwnerId: string; connectionEpoch: number; claimId: string } | null> {
  return relayTransaction<{ hostOwnerId: string; connectionEpoch: number; claimId: string } | null>(
    async (tx) => {
      await lockImageQuota(tx, input.imageOwnerId);
      const lockedHost = await lockCurrentHostEpoch(tx, input.hostId);
      if (input.hostOwnerId && lockedHost.userId !== input.hostOwnerId) return null;
      const host = await tx.sandboxHost.findFirst({
        where: { id: input.hostId, userId: lockedHost.userId },
        select: { status: true, connectionEpoch: true },
      });
      if (!host || ((input.requireConnected ?? true) && host.status !== "CONNECTED")) return null;
      if (
        input.checkOriginReferenced &&
        (await originImageReferenced(tx, input.imageOwnerId, input.fingerprint, {
          hostId: input.hostId,
          exceptOperationId: input.exceptOperationId,
        }))
      )
        return null;
      const stamp = input.now ?? (await hostDatabaseNow(tx));
      const claimed = await claimHostImageReleaseInTx(tx, {
        hostId: input.hostId,
        hostOwnerId: lockedHost.userId,
        imageOwnerId: input.imageOwnerId,
        fingerprint: input.fingerprint,
        reason: input.reason,
        claimedEpoch: host.connectionEpoch,
        now: stamp,
        stampCacheRow: input.stampCacheRow,
        requireCacheRow: input.requireCacheRow,
        retryOfClaimId: input.retryOfClaimId,
      });
      return claimed
        ? {
            hostOwnerId: lockedHost.userId,
            connectionEpoch: host.connectionEpoch,
            claimId: claimed,
          }
        : null;
    },
    null,
  );
}

/**
 * A host census reported a pinned captured copy for another account that
 * the server has no row for (the census never creates foreign evidence, M4),
 * so the origin-pin GC cannot see it: claim its durable release fence when
 * nothing (owner or another account on this host) references it.
 */
export async function unrecordedForeignCaptureReleasable(input: {
  hostId: string;
  hostOwnerId?: string;
  imageOwnerId: string;
  fingerprint: string;
}): Promise<{ hostOwnerId: string; connectionEpoch: number; claimId: string } | null> {
  const claimed = await claimHostImageRelease({
    hostId: input.hostId,
    hostOwnerId: input.hostOwnerId,
    imageOwnerId: input.imageOwnerId,
    fingerprint: input.fingerprint,
    reason: "gc",
    checkOriginReferenced: true,
    stampCacheRow: false,
  });
  return claimed;
}

/**
 * E2-A-01: a capture result the relay could not record (its operation was
 * superseded, e.g. a cancel's cleanup kill fenced the in-flight capture, or
 * it already ended) never becomes a revision, so nothing would ever release
 * the image the host published and pinned for it. Claims a durable release
 * fence (`image.release` reason `gc`) under the canonical host lock only when
 * the result can never be recorded any more and nothing (owner or another
 * account on this host) references the image; `null` otherwise.
 */
export async function droppedCaptureImageToRelease(input: {
  operationId: string;
  hostId: string;
  fingerprint: unknown;
}): Promise<{ imageOwnerId: string; fingerprint: string; claimId: string } | null> {
  const fingerprint = input.fingerprint;
  if (typeof fingerprint !== "string" || !/^sha256:[0-9a-f]{64}$/.test(fingerprint)) return null;
  const op = await prisma.sandboxOperation.findFirst({
    where: { id: input.operationId, kind: "CAPTURE_TEMPLATE" },
    select: { userId: true, state: true, errorCode: true },
  });
  if (!op) return null;
  // The capture row binds the operation to the host that ran it.
  const capture = await prisma.sandboxTemplateCapture.findFirst({
    where: { operationId: input.operationId, userId: op.userId, hostId: input.hostId },
    select: { state: true, fingerprint: true },
  });
  // A recorded result belongs to the finalizer (revision or failure).
  if (!capture || capture.fingerprint !== null) return null;
  // Only PENDING accepts a result, and only from an operation still fenced
  // for it: superseded authority and a terminal state are both final.
  const unrecordable =
    capture.state !== "PENDING" ||
    op.errorCode === "superseded" ||
    op.state === "CANCELLED" ||
    op.state === "FAILED";
  if (!unrecordable) return null;
  const claimed = await claimHostImageRelease({
    hostId: input.hostId,
    imageOwnerId: op.userId,
    fingerprint,
    reason: "gc",
    checkOriginReferenced: true,
    exceptOperationId: input.operationId,
    stampCacheRow: true,
  });
  return claimed ? { imageOwnerId: op.userId, fingerprint, claimId: claimed.claimId } : null;
}

export type ReleasableHostImage = {
  hostId: string;
  connectionEpoch: number;
  claimId: string;
  imageOwnerId: string;
  fingerprint: string;
};

const HOST_RELEASE_PAGES = 10;

/**
 * Host cache release: EVERY recorded managed copy (`sandbox_host_image_cache`,
 * captured, fetched or replica, pinned or unpinned) that nothing references
 * any more (archived templates, retired revisions, deleted templates; see
 * `originImageReferenced`) is released with reason `released` so the host
 * evicts it unless in use or protected. Foreign copies already marked
 * `accessLostAt` stay on the `access_lost` schedule. Without `hostId`, scans
 * one page per run from a durable rotating cursor (connected hosts only) with
 * `RELEASE_RETRY_MS` throttling; with `hostId` (after that host's census),
 * scans every bounded page of that host and releases due copies at once.
 */
export async function unreferencedHostImagesToRelease(
  now?: Date,
  hostId?: string,
): Promise<ReleasableHostImage[]> {
  const checkNow = now ?? new Date();
  const due: ReleasableHostImage[] = [];
  const scanPage = async (after: string | undefined) =>
    prisma.$queryRaw<
      (Omit<ReleasableHostImage, "claimId"> & {
        id: string;
        hostOwnerId: string;
        releaseSentAt: Date | null;
      })[]
    >`SELECT c.id, c."hostId", c."hostOwnerId", h."connectionEpoch", c."imageOwnerId", c.fingerprint, c."releaseSentAt"
      FROM sandbox_host_image_cache c
      JOIN sandbox_host h ON h.id = c."hostId" AND h."userId" = c."hostOwnerId"
      WHERE c."accessLostAt" IS NULL
        AND h.status = 'CONNECTED'
        AND (${hostId ?? null}::text IS NULL OR c."hostId" = ${hostId ?? null})
        AND c.id > ${after ?? ""}
      ORDER BY c.id
      LIMIT ${PAGE}`;
  const processRows = async (
    rows: (Omit<ReleasableHostImage, "claimId"> & {
      id: string;
      hostOwnerId: string;
      releaseSentAt: Date | null;
    })[],
  ) => {
    for (const row of rows) {
      if (
        !hostId &&
        row.releaseSentAt &&
        checkNow.getTime() - row.releaseSentAt.getTime() < RELEASE_RETRY_MS
      )
        continue;
      // Claim via canonical fenced release (`placement(31) → host(H) → cache &
      // fence FOR UPDATE`), verifying owner and cross-account physical references
      // and persisting the durable fence + `releaseSentAt` + `imageReleaseSeq`.
      const claimed = await claimHostImageRelease({
        hostId: row.hostId,
        hostOwnerId: row.hostOwnerId,
        imageOwnerId: row.imageOwnerId,
        fingerprint: row.fingerprint,
        reason: "released",
        now,
        checkOriginReferenced: true,
        stampCacheRow: true,
        requireCacheRow: {
          id: row.id,
          accessLostAt: "null",
          expectedReleaseSentAt: row.releaseSentAt,
        },
      });
      if (claimed !== null)
        due.push({
          hostId: row.hostId,
          connectionEpoch: claimed.connectionEpoch,
          claimId: claimed.claimId,
          imageOwnerId: row.imageOwnerId,
          fingerprint: row.fingerprint,
        });
    }
  };
  if (hostId) {
    let after: string | undefined;
    for (let page = 0; page < HOST_RELEASE_PAGES; page++) {
      const rows = await scanPage(after);
      await processRows(rows);
      if (rows.length < PAGE) break;
      after = rows.at(-1)?.id;
    }
    return due;
  }
  const cursor = await readCursor(ORIGIN_RELEASE_CURSOR);
  const rows = await scanPage(cursor);
  // A short page ends the pass: the next run starts again from the beginning.
  await writeCursor(ORIGIN_RELEASE_CURSOR, rows.length < PAGE ? undefined : rows.at(-1)?.id);
  await processRows(rows);
  return due;
}

export type ReleasableHostImageFence = ReleasableHostImage & {
  reason: HostImageReleaseReason;
};

/**
 * Retry durable release fences that have no `sandbox_host_image_cache` row
 * (e.g. an unrecorded foreign capture whose first eviction failed or was in
 * use so subsequent censuses report `pinned: false`). Re-validates each fence
 * through `claimHostImageRelease` before re-sending.
 */
export async function unrecordedHostImageFencesToRelease(
  now?: Date,
  hostId?: string,
): Promise<ReleasableHostImageFence[]> {
  const checkNow = now ?? new Date();
  const retryBefore = new Date(checkNow.getTime() - RELEASE_RETRY_MS);
  const rows = await prisma.$queryRaw<
    {
      hostId: string;
      hostOwnerId: string;
      imageOwnerId: string;
      fingerprint: string;
      reason: string;
      claimId: string;
    }[]
  >`
    SELECT f."hostId", f."hostOwnerId", f."imageOwnerId", f.fingerprint, f.reason, f."claimId"
    FROM sandbox_host_image_release_fence f
    JOIN sandbox_host h ON h.id = f."hostId" AND h."userId" = f."hostOwnerId"
    WHERE h.status = 'CONNECTED'
      AND NOT EXISTS (
        SELECT 1 FROM sandbox_host_image_cache c
        WHERE c."hostId" = f."hostId"
          AND c.fingerprint = f.fingerprint
          AND c."imageOwnerId" = f."imageOwnerId"
      )
      AND (${hostId ?? null}::text IS NULL OR f."hostId" = ${hostId ?? null})
      AND f."claimedEpoch" = h."connectionEpoch"
      AND COALESCE(f."checkedAt", f."claimedAt") < ${retryBefore}
    ORDER BY COALESCE(f."checkedAt", f."claimedAt") ASC, f."hostId", f.fingerprint, f."imageOwnerId"
    LIMIT ${PAGE}`;
  const due: ReleasableHostImageFence[] = [];
  for (const row of rows) {
    const reason: HostImageReleaseReason =
      row.reason === "access_lost" || row.reason === "released" ? row.reason : "gc";
    const claimed = await claimHostImageRelease({
      hostId: row.hostId,
      hostOwnerId: row.hostOwnerId,
      imageOwnerId: row.imageOwnerId,
      fingerprint: row.fingerprint,
      reason,
      now,
      checkOriginReferenced: reason !== "access_lost",
      stampCacheRow: false,
      retryOfClaimId: row.claimId,
    });
    if (claimed !== null)
      due.push({
        hostId: row.hostId,
        connectionEpoch: claimed.connectionEpoch,
        claimId: claimed.claimId,
        imageOwnerId: row.imageOwnerId,
        fingerprint: row.fingerprint,
        reason,
      });
    else
      await prisma.sandboxHostImageReleaseFence.updateMany({
        where: {
          hostId: row.hostId,
          fingerprint: row.fingerprint,
          imageOwnerId: row.imageOwnerId,
          claimId: row.claimId,
        },
        data: { checkedAt: checkNow },
      });
  }
  return due;
}

export type LostForeignImage = {
  hostId: string;
  hostOwnerId: string;
  connectionEpoch: number;
  claimId: string;
  imageOwnerId: string;
  fingerprint: string;
};

const BATCH = 200;
const HOST_PAGES = 10;
const CURSOR_KEY = "image-store.access.cursor";

const lostCopies = (hostId: string | null, after: string | null) => PrismaValue.sql`
    SELECT c.id FROM sandbox_host_image_cache c
    JOIN sandbox_host h ON h.id = c."hostId" AND h."userId" = c."hostOwnerId"
    WHERE c."imageOwnerId" <> c."hostOwnerId" AND c."accessLostAt" IS NULL
      AND (${hostId}::text IS NULL OR c."hostId" = ${hostId})
      AND (${after}::text IS NULL OR c.id > ${after})
      AND ${foreignAccessLostSql(PrismaValue.raw(`c."imageOwnerId"`), PrismaValue.raw("c.fingerprint"))}
    ORDER BY c.id LIMIT ${BATCH}`;

/** Mark one page of newly lost copies and invalidate their evidence. */
async function markLost(hostId: string | null, after: string | null): Promise<string[]> {
  const marked = await prisma.$queryRaw<
    { id: string; hostId: string; hostOwnerId: string; imageOwnerId: string; fingerprint: string }[]
  >`
    UPDATE sandbox_host_image_cache SET "accessLostAt" = (clock_timestamp() AT TIME ZONE 'UTC')
    WHERE id IN (${lostCopies(hostId, after)}) AND "accessLostAt" IS NULL
    RETURNING id, "hostId", "hostOwnerId", "imageOwnerId", fingerprint`;
  if (marked.length > 0) {
    const hostIds = [...new Set(marked.map((row) => row.hostId))].sort();
    await prisma.$executeRaw`
      UPDATE sandbox_host SET "imageReleaseSeq" = "imageReleaseSeq" + 1
      WHERE id = ANY(${hostIds}::text[])`;
  }
  // Invalidate at once: the copy no longer satisfies placement anywhere.
  for (const row of marked)
    await prisma.sandboxTemplateAvailability.updateMany({
      where: {
        hostId: row.hostId,
        hostOwnerId: row.hostOwnerId,
        userId: row.imageOwnerId,
        localFingerprint: row.fingerprint,
        status: "AVAILABLE",
      },
      data: { status: "MISSING", observedAt: new Date() },
    });
  return marked.map((row) => row.id).sort();
}

async function readAccessCursor(): Promise<string | null> {
  const row = await prisma.appSetting.findUnique({
    where: { key: CURSOR_KEY },
    select: { value: true },
  });
  return row?.value ? row.value : null;
}

async function writeAccessCursor(value: string | null): Promise<void> {
  await prisma.appSetting.upsert({
    where: { key: CURSOR_KEY },
    create: { key: CURSOR_KEY, value: value ?? "" },
    update: { value: value ?? "" },
  });
}

/**
 * One scan step, then the releases that are due. Without `hostId`: one
 * page from the durable cursor (a short page wraps it), and connected
 * hosts' lost copies whose last release attempt is older than
 * RELEASE_RETRY_MS, least recently attempted first. With `hostId` (after
 * that host's census): every page of that host, and all of its lost copies.
 * Returned copies are stamped as attempted (`releaseSentAt`).
 */
export async function foreignImageAccessLost(hostId?: string): Promise<LostForeignImage[]> {
  if (hostId) {
    let after: string | null = null;
    for (let page = 0; page < HOST_PAGES; page++) {
      const ids = await markLost(hostId, after);
      if (ids.length < BATCH) break;
      after = ids.at(-1) ?? null;
    }
  } else {
    const ids = await markLost(null, await readAccessCursor());
    await writeAccessCursor(ids.length < BATCH ? null : (ids.at(-1) ?? null));
  }
  const retryBefore = PrismaValue.sql`((clock_timestamp() AT TIME ZONE 'UTC') - make_interval(secs => ${RELEASE_RETRY_MS / 1000}))`;
  const candidates = await prisma.$queryRaw<
    {
      id: string;
      hostId: string;
      hostOwnerId: string;
      imageOwnerId: string;
      fingerprint: string;
      releaseSentAt: Date | null;
    }[]
  >`
    SELECT c.id, c."hostId", c."hostOwnerId", c."imageOwnerId", c.fingerprint, c."releaseSentAt"
    FROM sandbox_host_image_cache c
    JOIN sandbox_host h ON h.id = c."hostId" AND h."userId" = c."hostOwnerId"
    WHERE c."accessLostAt" IS NOT NULL
      AND ${
        hostId
          ? PrismaValue.sql`c."hostId" = ${hostId}`
          : PrismaValue.sql`h.status = 'CONNECTED'
              AND (c."releaseSentAt" IS NULL OR c."releaseSentAt" < ${retryBefore})
              AND (c."releaseCheckedAt" IS NULL OR c."releaseCheckedAt" < ${retryBefore})`
      }
    ORDER BY GREATEST(c."releaseSentAt", c."releaseCheckedAt") ASC NULLS FIRST, c.id
    LIMIT ${BATCH}`;
  // Claim each destructive `access_lost` release through the canonical fenced
  // path so cross-account physical image references are preserved while the
  // revoked foreign owner stays marked `accessLostAt` with `MISSING` availability.
  // Refused rows rotate on `releaseCheckedAt` while preserving `releaseSentAt`.
  const due: LostForeignImage[] = [];
  for (const row of candidates) {
    const claimed = await claimHostImageRelease({
      hostId: row.hostId,
      hostOwnerId: row.hostOwnerId,
      imageOwnerId: row.imageOwnerId,
      fingerprint: row.fingerprint,
      reason: "access_lost",
      requireConnected: !hostId,
      checkOriginReferenced: false,
      stampCacheRow: true,
      requireCacheRow: {
        id: row.id,
        accessLostAt: "not_null",
        expectedReleaseSentAt: row.releaseSentAt,
      },
    });
    if (claimed) {
      due.push({
        hostId: row.hostId,
        hostOwnerId: row.hostOwnerId,
        connectionEpoch: claimed.connectionEpoch,
        claimId: claimed.claimId,
        imageOwnerId: row.imageOwnerId,
        fingerprint: row.fingerprint,
      });
    } else {
      await prisma.$executeRaw`
        UPDATE sandbox_host_image_cache
        SET "releaseCheckedAt" = (clock_timestamp() AT TIME ZONE 'UTC')
        WHERE id = ${row.id} AND "accessLostAt" IS NOT NULL`;
    }
  }
  return due;
}
