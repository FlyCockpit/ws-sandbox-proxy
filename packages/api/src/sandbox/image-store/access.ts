import type { Prisma } from "@wssp/db";
import { Prisma as PrismaValue } from "@wssp/db/client";
import { liveRevisionSql } from "./references";

/**
 * Foreign image copies whose access was lost (security review P2-5).
 *
 * A copy of an account's image on another account's host is only allowed
 * while every gate that admitted the fetch still holds: the image owner is
 * active (not banned, not deleting, still exists), the host still accepts
 * other accounts' images, the owner can still use a pool the host is an
 * active member of (own pool or a usable share), and some live revision of
 * the owner pins that image with an effective ANY_NODE placement.
 *
 * The same predicate guards every way such a copy is used: accepting
 * `image.cached` evidence for it (round-2 P1-1), reusing an AVAILABLE copy
 * at placement, and the background scan here.
 *
 * The scan (the server's image scheduler, every 15 s, and after a host's
 * census) walks the cache from a durable rotating cursor (round-2 P2-4), so
 * a page of copies that hosts never evict cannot starve later rows. Each lost
 * copy is marked once (`accessLostAt`) and its evidence invalidated at once
 * (availability MISSING). Releases run on their own schedule: connected
 * hosts' lost copies, least recently attempted first, again every
 * RELEASE_RETRY_MS until the host reports the eviction (or a complete census
 * omits it); a reconnecting host's census releases all of its lost copies.
 * The relay-side scan and release live in the host release module.
 */
export const RELEASE_RETRY_MS = 60_000;

/**
 * True when a copy of `owner`'s image `fingerprint` on host alias `host`
 * (a `sandbox_host` row) is no longer allowed. Only meaningful for a host
 * that `owner` does not own.
 */
export function foreignAccessLostSql(
  owner: Prisma.Sql,
  fingerprint: Prisma.Sql,
  host: Prisma.Sql = PrismaValue.raw("h"),
): Prisma.Sql {
  return PrismaValue.sql`(
      NOT EXISTS (SELECT 1 FROM "user" o WHERE o.id = ${owner}
        AND o."deletionRequestedAt" IS NULL
        AND (o.banned IS NOT TRUE OR (o."banExpires" IS NOT NULL
          AND o."banExpires" <= (clock_timestamp() AT TIME ZONE 'UTC'))))
      OR (${host}."daemonFeatures"->'image'->'acceptForeign') IS DISTINCT FROM 'true'::jsonb
      OR NOT EXISTS (SELECT 1 FROM sandbox_pool_member m
        JOIN sandbox_pool p ON p.id = m."poolId" AND p."deletedAt" IS NULL
        WHERE m."sandboxHostId" = ${host}.id AND m."removedAt" IS NULL
          AND (p."userId" = ${owner} OR EXISTS (SELECT 1 FROM share s
            WHERE s."poolId" = p.id AND s."granteeUserId" = ${owner} AND s."canUse")))
      OR (EXISTS (SELECT 1 FROM sandbox_template_revision r
        JOIN sandbox_logical_template t ON t.id = r."templateId" AND t."userId" = r."userId"
        WHERE r."userId" = ${owner} AND r."incusFingerprint" = ${fingerprint}
          AND ${liveRevisionSql()})
        AND NOT EXISTS (SELECT 1 FROM sandbox_template_revision r
          JOIN sandbox_logical_template t ON t.id = r."templateId" AND t."userId" = r."userId"
          LEFT JOIN account_image_policy ap ON ap."userId" = r."userId"
          WHERE r."userId" = ${owner} AND r."incusFingerprint" = ${fingerprint}
            AND ${liveRevisionSql()}
            AND (t."imagePlacement"::text = 'ANY_NODE' OR (t."imagePlacement"::text = 'INHERIT'
              AND COALESCE(ap."imagePlacement"::text, 'ANY_NODE') = 'ANY_NODE')))))`;
}

/**
 * Placement reuse guard (round-2 P1-1, defense in depth): an AVAILABLE row
 * on host alias `host` may serve `owner`'s placement unless it is a
 * distributed foreign copy (a cache row of that owner on another account's
 * host) that was marked lost or whose access no longer holds.
 */
export function foreignCopyUsableSql(
  owner: string,
  fingerprint: string,
  host: Prisma.Sql = PrismaValue.raw("h"),
): Prisma.Sql {
  return PrismaValue.sql`NOT EXISTS (SELECT 1 FROM sandbox_host_image_cache fc
      WHERE fc."hostId" = ${host}.id AND fc."hostOwnerId" = ${host}."userId"
        AND fc."imageOwnerId" = ${owner} AND fc.fingerprint = ${fingerprint}
        AND fc."hostOwnerId" <> fc."imageOwnerId"
        AND (fc."accessLostAt" IS NOT NULL
          OR ${foreignAccessLostSql(PrismaValue.sql`${owner}`, PrismaValue.sql`${fingerprint}`, host)}))`;
}

/** Whether `owner` may currently hold a copy of `fingerprint` on this host. */
export async function foreignImageAccessHolds(
  tx: Pick<Prisma.TransactionClient, "$queryRaw">,
  input: { hostId: string; hostOwnerId: string; imageOwnerId: string; fingerprint: string },
): Promise<boolean> {
  if (input.hostOwnerId === input.imageOwnerId) return true;
  const rows = await tx.$queryRaw<{ lost: boolean }[]>`
    SELECT ${foreignAccessLostSql(
      PrismaValue.sql`${input.imageOwnerId}`,
      PrismaValue.sql`${input.fingerprint}`,
    )} AS lost
    FROM sandbox_host h WHERE h.id = ${input.hostId} AND h."userId" = ${input.hostOwnerId}`;
  return rows[0]?.lost === false;
}
