/**
 * What still references an image (artifact GC and origin-pin GC), and the
 * reference predicates and transactional release claims built on it.
 */
import type { Prisma } from "@wssp/db";
import { Prisma as PrismaValue } from "@wssp/db/client";

export const ACTIVE_OPERATION_STATES = [
  "QUEUED",
  "DISPATCHED",
  "ACCEPTED",
  "RUNNING",
  "CANCEL_REQUESTED",
];

/**
 * The one definition of a live revision: not retired, and its template not
 * archived. `r` is a `sandbox_template_revision` alias and `t` its own
 * `sandbox_logical_template`, joined on id and owner. Archiving keeps the
 * revisions' `retiredAt` unset, so a query that checks only `retiredAt`
 * disagrees with GC (the churn loop: GC deleted an archived template's image
 * and the publish backfill uploaded it again from a host copy).
 */
export function liveRevisionSql(
  r: Prisma.Sql = PrismaValue.raw("r"),
  t: Prisma.Sql = PrismaValue.raw("t"),
): Prisma.Sql {
  return PrismaValue.sql`${r}."retiredAt" IS NULL AND ${t}."archivedAt" IS NULL AND ${t}."deletedAt" IS NULL`;
}

/**
 * Live references keep an artifact: a live revision, an open transfer, an
 * in-flight create, or an unfinished capture (its result or its upload).
 * The SQL boolean GC deletes by. The publish backfill uploads only images
 * this holds for, so GC never deletes what the backfill would upload again.
 * `owner` and `fingerprint` are SQL expressions (a bound value or a column).
 */
export function artifactReferencedSql(owner: Prisma.Sql, fingerprint: Prisma.Sql): Prisma.Sql {
  return PrismaValue.sql`(EXISTS (SELECT 1 FROM sandbox_template_revision r
        JOIN sandbox_logical_template t ON t.id = r."templateId" AND t."userId" = r."userId"
        WHERE r."userId" = ${owner} AND r."incusFingerprint" = ${fingerprint}
          AND ${liveRevisionSql()})
      OR EXISTS (SELECT 1 FROM sandbox_image_transfer x
        WHERE x."userId" = ${owner} AND x.fingerprint = ${fingerprint} AND x.state = 'OPEN')
      OR EXISTS (SELECT 1 FROM sandbox_placement p
        JOIN sandbox_mutation_operation o ON o.id = p."operationId"
        WHERE p."userId" = ${owner} AND p.artifact = ${fingerprint}
          AND o.state::text = ANY(${ACTIVE_OPERATION_STATES}::text[]))
      OR EXISTS (SELECT 1 FROM sandbox_template_capture c
        WHERE c."userId" = ${owner} AND c.fingerprint = ${fingerprint}
          AND c.state::text IN ('PENDING', 'CAPTURED', 'STORING'))
      OR EXISTS (SELECT 1 FROM sandbox_image_transfer x
        JOIN sandbox_template_capture c ON c."operationId" = x."operationId"
        WHERE x."userId" = ${owner} AND x.fingerprint = ${fingerprint}
          AND c.state::text IN ('PENDING', 'CAPTURED', 'STORING')))`;
}

/**
 * A sandbox row (`s`) whose VM may still have its revision's image as base
 * image: any sandbox not DELETED, and a DELETED one whose remnant VM is still
 * charged to its node (`liveResourcesHeld`, destroyed later by
 * `obligeRemnantDestroy`). Releasing the image under such a VM only defers on
 * the host (it stays managed until the VM is gone).
 */
function sandboxHoldsImageSql(): Prisma.Sql {
  return PrismaValue.sql`(s.state::text <> 'DELETED' OR s."liveResourcesHeld")`;
}

/** Whether `artifactReferencedSql` holds for `owner`'s image `fingerprint`. */
export async function artifactReferenced(
  tx: Prisma.TransactionClient,
  ownerId: string,
  fingerprint: string,
): Promise<boolean> {
  const rows = await tx.$queryRaw<{ referenced: boolean }[]>`
    SELECT ${artifactReferencedSql(PrismaValue.sql`${ownerId}`, PrismaValue.sql`${fingerprint}`)} AS referenced`;
  return rows[0]?.referenced === true;
}

/**
 * An origin capture copy is still needed: any artifact reference (a live
 * revision of a live template, an open transfer such as a pending fetch from
 * this origin, an in-flight create, an unfinished capture), or any live
 * sandbox or unfinished build whose revision is this image, retired or not.
 * On a host, a PENDING capture of this owner (other than `exceptOperationId`)
 * also keeps it: its result, not yet recorded, may name exactly this image
 * (a copy the census reported before its capture's result arrived).
 */
export async function originImageReferenced(
  tx: Prisma.TransactionClient,
  ownerId: string,
  fingerprint: string,
  host: { hostId: string; exceptOperationId?: string },
): Promise<boolean> {
  if (await artifactReferenced(tx, ownerId, fingerprint)) return true;
  const rows = await tx.$queryRaw<{ referenced: boolean }[]>`
    SELECT (EXISTS (SELECT 1 FROM sandbox_template_capture c
        WHERE c."userId" = ${ownerId} AND c."hostId" = ${host.hostId}
          AND c.state::text = 'PENDING'
          AND c."operationId" <> ${host.exceptOperationId ?? ""})
      OR EXISTS (SELECT 1 FROM sandbox_instance s
        JOIN sandbox_template_revision r ON r.id = s."templateRevisionId"
        WHERE r."userId" = ${ownerId} AND r."incusFingerprint" = ${fingerprint}
          AND ${sandboxHoldsImageSql()})
      OR EXISTS (SELECT 1 FROM sandbox_template_build b
        JOIN sandbox_template_revision r ON r.id = b."baseRevisionId"
        WHERE r."userId" = ${ownerId} AND r."incusFingerprint" = ${fingerprint}
          AND b.state::text NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED'))) AS referenced`;
  return rows[0]?.referenced === true;
}

/**
 * Whether another account (different from `imageOwnerId`) holds a live
 * reference to the physical image `fingerprint` on `hostId` without its own
 * `sandbox_host_image_cache` entry (for example, the host owner registered
 * the exact fingerprint already present in Incus). When `imageOwnerId` is
 * the daemon's last managed owner for this fingerprint, releasing it would
 * delete the physical image and break that other account's reference.
 */
export async function physicalHostImageReferencedByOther(
  tx: Prisma.TransactionClient,
  input: {
    hostId: string;
    hostOwnerId: string;
    fingerprint: string;
    imageOwnerId: string;
    /** Other accounts that still hold an unreleased managed cache row on this host. */
    excludeOwners?: readonly string[];
  },
): Promise<boolean> {
  const excluded = [input.imageOwnerId, ...(input.excludeOwners ?? [])];
  const rows = await tx.$queryRaw<{ referenced: boolean }[]>`
    SELECT (EXISTS (SELECT 1 FROM sandbox_template_revision r
        JOIN sandbox_logical_template t ON t.id = r."templateId" AND t."userId" = r."userId"
        WHERE NOT (r."userId" = ANY(${excluded}::text[]))
          AND r."incusFingerprint" = ${input.fingerprint}
          AND ${liveRevisionSql()}
          AND (r."userId" = ${input.hostOwnerId}
            OR EXISTS (SELECT 1 FROM sandbox_template_availability a
              WHERE a."revisionId" = r.id AND a."hostId" = ${input.hostId}
                AND a.status IN ('AVAILABLE', 'PENDING'))))
      OR EXISTS (SELECT 1 FROM sandbox_instance s
        JOIN sandbox_template_revision r ON r.id = s."templateRevisionId"
        WHERE NOT (s."userId" = ANY(${excluded}::text[]))
          AND r."incusFingerprint" = ${input.fingerprint}
          AND s."sandboxHostId" = ${input.hostId}
          AND ${sandboxHoldsImageSql()})
      OR EXISTS (SELECT 1 FROM sandbox_placement p
        JOIN sandbox_mutation_operation o ON o.id = p."operationId"
        WHERE NOT (p."userId" = ANY(${excluded}::text[]))
          AND p.artifact = ${input.fingerprint}
          AND p."originHostId" = ${input.hostId}
          AND o.state::text = ANY(${ACTIVE_OPERATION_STATES}::text[]))
      OR EXISTS (SELECT 1 FROM sandbox_image_transfer x
        WHERE NOT (x."userId" = ANY(${excluded}::text[]))
          AND x.fingerprint = ${input.fingerprint}
          AND (x."sourceHostId" = ${input.hostId} OR x."destHostId" = ${input.hostId})
          AND x.state = 'OPEN')
      OR EXISTS (SELECT 1 FROM sandbox_template_capture c
        WHERE NOT (c."userId" = ANY(${excluded}::text[]))
          AND c."hostId" = ${input.hostId}
          AND (c.fingerprint = ${input.fingerprint} OR c.state::text = 'PENDING')
          AND c.state::text IN ('PENDING', 'CAPTURED', 'STORING'))
      OR EXISTS (SELECT 1 FROM sandbox_template_build b
        JOIN sandbox_template_revision r ON r.id = b."baseRevisionId"
        WHERE NOT (b."userId" = ANY(${excluded}::text[]))
          AND r."incusFingerprint" = ${input.fingerprint}
          AND (b."hostId" = ${input.hostId}
            OR b."requestedHostId" = ${input.hostId}
            OR b."userId" = ${input.hostOwnerId})
          AND b.state::text NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED'))) AS referenced`;
  return rows[0]?.referenced === true;
}

/**
 * Whether anything still references a template or any of its revisions,
 * blocking permanent deletion: a non-DELETED sandbox, an active mutation
 * operation on a placement or sandbox of the template, an OPEN image transfer
 * or upload session for any revision's fingerprint, or an unfinished capture
 * or build (targeting the template or based on one of its revisions).
 */
export async function templateReferenced(
  tx: Prisma.TransactionClient,
  ownerId: string,
  templateId: string,
  revisionIds: readonly string[],
  fingerprints: readonly string[],
): Promise<boolean> {
  const revIds = [...revisionIds];
  const fps = [...fingerprints];
  const rows = await tx.$queryRaw<{ referenced: boolean }[]>`
    SELECT (EXISTS (SELECT 1 FROM sandbox_instance s
        WHERE s."userId" = ${ownerId}
          AND (s."templateId" = ${templateId}
            OR s."templateRevisionId" = ANY(${revIds}::text[]))
          AND s.state::text <> 'DELETED')
      OR EXISTS (SELECT 1 FROM sandbox_placement p
        JOIN sandbox_mutation_operation o ON o.id = p."operationId"
        WHERE p."userId" = ${ownerId}
          AND (p."templateId" = ${templateId}
            OR p."templateRevisionId" = ANY(${revIds}::text[]))
          AND o.state::text = ANY(${ACTIVE_OPERATION_STATES}::text[]))
      OR EXISTS (SELECT 1 FROM sandbox_instance s
        JOIN sandbox_mutation_operation o ON o."sandboxId" = s.id
        WHERE s."userId" = ${ownerId}
          AND (s."templateId" = ${templateId}
            OR s."templateRevisionId" = ANY(${revIds}::text[]))
          AND o.state::text = ANY(${ACTIVE_OPERATION_STATES}::text[]))
      OR EXISTS (SELECT 1 FROM sandbox_image_transfer x
        WHERE x."userId" = ${ownerId}
          AND x.fingerprint = ANY(${fps}::text[])
          AND x.state = 'OPEN')
      OR EXISTS (SELECT 1 FROM sandbox_image_upload_session u
        JOIN sandbox_image_artifact a ON a.id = u."artifactId"
        WHERE a."userId" = ${ownerId}
          AND a.fingerprint = ANY(${fps}::text[])
          AND u.state = 'OPEN')
      OR EXISTS (SELECT 1 FROM sandbox_image_artifact a
        WHERE a."userId" = ${ownerId}
          AND a.fingerprint = ANY(${fps}::text[])
          AND a.state::text = 'VERIFYING')
      OR EXISTS (SELECT 1 FROM sandbox_template_capture c
        WHERE c."userId" = ${ownerId}
          AND (c."templateId" = ${templateId}
            OR c.fingerprint = ANY(${fps}::text[]))
          AND c.state::text IN ('PENDING', 'CAPTURED', 'STORING'))
      OR EXISTS (SELECT 1 FROM sandbox_template_build b
        WHERE b."userId" = ${ownerId}
          AND (b."templateId" = ${templateId}
            OR b."baseRevisionId" = ANY(${revIds}::text[]))
          AND b.state::text NOT IN ('SUCCEEDED', 'FAILED', 'CANCELLED'))) AS referenced`;
  return rows[0]?.referenced === true;
}

export type HostImageReleaseReason = "released" | "access_lost" | "gc";

/**
 * Claim a destructive `image.release` inside a transaction that ALREADY holds
 * the canonical host lock (H). Locks `(hostId, fingerprint)` cache and fence
 * rows `FOR UPDATE`, checks `physicalHostImageReferencedByOther` against every
 * account that does not hold an active unreleased cache row, and if safe
 * atomically persists the durable `sandbox_host_image_release_fence` row,
 * optionally stamps `releaseSentAt`, and bumps `sandbox_host.imageReleaseSeq`.
 * Returns `null` if another account needs the physical image on this host.
 */
export async function claimHostImageReleaseInTx(
  tx: Prisma.TransactionClient,
  input: {
    hostId: string;
    hostOwnerId: string;
    imageOwnerId: string;
    fingerprint: string;
    reason: HostImageReleaseReason;
    claimedEpoch: number;
    now: Date;
    stampCacheRow?: boolean;
    requireCacheRow?: {
      id: string;
      accessLostAt: "null" | "not_null";
      expectedReleaseSentAt?: Date | null;
    };
    /** Retry of an existing fence: refuse unless that exact claim still holds it
     * on this connection epoch. A fence from an earlier epoch is settled only by
     * that connection's complete census, never rebound by a retry. */
    retryOfClaimId?: string;
  },
): Promise<string | null> {
  const siblings = await tx.$queryRaw<
    { id: string; imageOwnerId: string; accessLostAt: Date | null; releaseSentAt: Date | null }[]
  >`SELECT id, "imageOwnerId", "accessLostAt", "releaseSentAt"
    FROM sandbox_host_image_cache
    WHERE "hostId" = ${input.hostId} AND fingerprint = ${input.fingerprint}
    ORDER BY id FOR UPDATE`;
  const fences = await tx.$queryRaw<
    { imageOwnerId: string; claimId: string; claimedEpoch: number }[]
  >`SELECT "imageOwnerId", "claimId", "claimedEpoch" FROM sandbox_host_image_release_fence
    WHERE "hostId" = ${input.hostId} AND fingerprint = ${input.fingerprint}
    ORDER BY "imageOwnerId" FOR UPDATE`;
  if (input.retryOfClaimId !== undefined) {
    const own = fences.find((f) => f.imageOwnerId === input.imageOwnerId);
    if (!own || own.claimId !== input.retryOfClaimId || own.claimedEpoch !== input.claimedEpoch)
      return null;
  }
  if (input.requireCacheRow) {
    const current = siblings.find((s) => s.id === input.requireCacheRow?.id);
    if (!current || current.imageOwnerId !== input.imageOwnerId) return null;
    if (
      input.requireCacheRow.accessLostAt === "null"
        ? current.accessLostAt !== null
        : current.accessLostAt === null
    )
      return null;
    if (
      input.requireCacheRow.expectedReleaseSentAt !== undefined &&
      (current.releaseSentAt?.getTime() ?? null) !==
        (input.requireCacheRow.expectedReleaseSentAt?.getTime() ?? null)
    )
      return null;
  }
  const fencedOwners = new Set(fences.map((f) => f.imageOwnerId));
  const activeOtherSiblings = siblings
    .filter(
      (s) =>
        s.imageOwnerId !== input.imageOwnerId &&
        s.releaseSentAt === null &&
        s.accessLostAt === null &&
        !fencedOwners.has(s.imageOwnerId),
    )
    .map((s) => s.imageOwnerId);
  // Older daemons evict any captured image on `gc` regardless of sibling
  // owners: never send `gc` while another account has an active sibling cache
  // row or any physical reference on this host.
  if (input.reason === "gc" && activeOtherSiblings.length > 0) return null;
  const otherUnreleasedOwners = input.reason === "gc" ? [] : activeOtherSiblings;
  if (
    await physicalHostImageReferencedByOther(tx, {
      hostId: input.hostId,
      hostOwnerId: input.hostOwnerId,
      fingerprint: input.fingerprint,
      imageOwnerId: input.imageOwnerId,
      excludeOwners: otherUnreleasedOwners,
    })
  )
    return null;
  // Same cuid2-compatible ID convention as credentials/selection.ts.
  const claimId = `cl${globalThis.crypto.randomUUID().replaceAll("-", "")}`;
  await tx.sandboxHostImageReleaseFence.upsert({
    where: {
      hostId_fingerprint_imageOwnerId: {
        hostId: input.hostId,
        fingerprint: input.fingerprint,
        imageOwnerId: input.imageOwnerId,
      },
    },
    create: {
      hostId: input.hostId,
      hostOwnerId: input.hostOwnerId,
      fingerprint: input.fingerprint,
      imageOwnerId: input.imageOwnerId,
      reason: input.reason,
      claimedAt: input.now,
      claimedEpoch: input.claimedEpoch,
      claimId,
      checkedAt: null,
    },
    update: {
      reason: input.reason,
      claimedAt: input.now,
      claimedEpoch: input.claimedEpoch,
      claimId,
      checkedAt: null,
    },
  });
  if (input.stampCacheRow)
    await tx.sandboxHostImageCache.updateMany({
      where: {
        hostId: input.hostId,
        fingerprint: input.fingerprint,
        imageOwnerId: input.imageOwnerId,
      },
      data: { releaseSentAt: input.now, releaseCheckedAt: null },
    });
  await tx.sandboxHost.update({
    where: { id: input.hostId },
    data: { imageReleaseSeq: { increment: 1 } },
  });
  return claimId;
}
