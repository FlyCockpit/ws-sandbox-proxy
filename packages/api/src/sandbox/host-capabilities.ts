import type { Prisma } from "@wssp/db";
import { Prisma as PrismaValue } from "@wssp/db/client";
import { HOST_CAPABILITIES, type HostCapability } from "@wssp/sandbox-contracts";

/**
 * Host capabilities a template revision can require (`HOST_CAPABILITIES`;
 * the DB CHECK `sandbox_revision_capabilities` allows exactly these).
 *
 * `image.bootIdentity` (v1): the daemon's readiness gives a sandbox created
 * from a wssp-published image (no Incus templates, cloud-init disabled) its
 * own hostname and SSH host keys. Daemons that predate it boot such an image
 * with the capture source's hostname and no host keys.
 *
 * Invariant (imgcap I3): no sandbox is CREATED (workload, build VM, verify
 * VM) from a revision on a host whose current admitted epoch lacks a
 * capability that revision requires. Restores and starts are out of scope
 * (I3a): they boot the sandbox's own disk, whose first boot set its identity,
 * and the runtime skips the identity step for them. Every gate reads the
 * rule through `missingHostCapability` (TS) or `hostCapabilitiesSql` (SQL);
 * the relay launch gates (`dispatch-gates.ts` `launchCapabilityVerdict`) are
 * the backstop for all placements.
 */
export { HOST_CAPABILITIES, type HostCapability };

/** Admitted (`host.admission`) and hello-stash feature keys, minimum version. */
const FEATURES: Record<HostCapability, { admitted: string; hello: string; version: number }> = {
  "image.bootIdentity": { admitted: "bootIdentity", hello: "helloBootIdentity", version: 1 },
};

function known(capability: string): capability is HostCapability {
  return (HOST_CAPABILITIES as readonly string[]).includes(capability);
}

function featureVersion(features: Prisma.JsonValue | null | undefined, key: string): number {
  if (features == null || typeof features !== "object" || Array.isArray(features)) return 0;
  const value = (features as Prisma.JsonObject)[key];
  return typeof value === "number" && Number.isSafeInteger(value) ? value : 0;
}

/**
 * The first required capability these admitted daemon features lack, or
 * null when they have all of them. The caller proves the features belong to
 * the host's current admitted epoch. An unknown requirement is never
 * satisfied (fail closed).
 */
export function missingHostCapability(
  features: Prisma.JsonValue | null | undefined,
  required: readonly string[],
): string | null {
  for (const capability of required) {
    if (!known(capability)) return capability;
    const feature = FEATURES[capability];
    if (featureVersion(features, feature.admitted) < feature.version) return capability;
  }
  return null;
}

/**
 * SQL form of `missingHostCapability(...) === null` over `h."daemonFeatures"`
 * (TRUE when nothing is required). With `pending`, a host whose CURRENT
 * connection's hello carries the capability while its admission is still
 * pending also passes (an upgraded host that is reconnecting keeps a request
 * waitable, like nested virtualization); `online` still requires admission.
 */
export function hostCapabilitiesSql(
  required: readonly string[],
  options: { pending?: boolean } = {},
): Prisma.Sql {
  if (required.length === 0) return PrismaValue.sql`TRUE`;
  const parts = required.map((capability) => {
    if (!known(capability)) return PrismaValue.sql`FALSE`;
    const feature = FEATURES[capability];
    // Keys are the constants above, never request data.
    const has = (key: string) => {
      const literal = PrismaValue.raw(`'${key}'`);
      // CASE orders the cast after the type check; integers only, like TS.
      return PrismaValue.sql`(CASE WHEN jsonb_typeof(h."daemonFeatures"->${literal}) = 'number'
          AND (h."daemonFeatures"->>${literal}) ~ '^[0-9]{1,9}$'
        THEN (h."daemonFeatures"->>${literal})::int >= ${feature.version} ELSE false END)`;
    };
    if (!options.pending) return has(feature.admitted);
    return PrismaValue.sql`(${has(feature.admitted)} OR (h.status = 'CONNECTED'
        AND h."admissionEpoch" IS DISTINCT FROM h."connectionEpoch"
        AND h."daemonRuntime" IN ('FAKE', 'INCUS_KVM') AND h."egressEnforcement" = true
        AND ${has(feature.hello)}))`;
  });
  return PrismaValue.sql`COALESCE((${PrismaValue.join(parts, " AND ")}), false)`;
}

/**
 * Static capability check of a build target (imgcap I3): could some host of
 * the target (the owner's direct host, or an enabled member of the pool)
 * create a sandbox from an image that requires `required`? A host between
 * hello and admission counts by its hello; a direct host with no admitted
 * features yet never refuses. Placement still enforces every other rule.
 * This is the OUTPUT obligation of build acceptance (`requireBuildTarget`
 * `outputRequires`: a community verify VM, or the creates a rebuild serves);
 * the base obligation is checked there on a builder. Community refresh calls
 * it directly: its base is an UPSTREAM pin that requires nothing. Authorizes
 * nothing.
 */
export async function targetHasCapabilities(
  tx: Prisma.TransactionClient,
  ownerId: string,
  target: { poolId: string | null; requestedHostId: string | null },
  required: readonly string[],
): Promise<boolean> {
  if (required.length === 0) return true;
  if (target.poolId === null) {
    const host = await tx.sandboxHost.findFirst({
      where: { id: target.requestedHostId ?? "", userId: ownerId, deletionRequestedAt: null },
      select: { daemonFeatures: true, admissionRuntime: true },
    });
    // A missing host is refused by the target's own checks.
    if (!host || host.admissionRuntime === null) return true;
    return missingHostCapability(host.daemonFeatures, required) === null;
  }
  const rows = await tx.$queryRaw<{ ok: number }[]>`
    SELECT 1 AS ok FROM sandbox_pool_member m JOIN sandbox_host h
      ON h.id = m."sandboxHostId" AND h."userId" = m."hostOwnerId"
    WHERE m."poolId" = ${target.poolId} AND m."removedAt" IS NULL AND m.enabled
      AND h."deletionRequestedAt" IS NULL
      AND ((h."admissionRuntime" IS NULL AND h.status <> 'CONNECTED')
        OR ${hostCapabilitiesSql(required, { pending: true })})
    LIMIT 1`;
  return rows.length > 0;
}

/** The capabilities these admitted daemon features satisfy (host views). */
export function admittedHostCapabilities(
  features: Prisma.JsonValue | null | undefined,
): HostCapability[] {
  return HOST_CAPABILITIES.filter((capability) => !missingHostCapability(features, [capability]));
}

/** Known capabilities of a stored requirement (the CHECK allows no others). */
export function knownHostCapabilities(required: readonly string[]): HostCapability[] {
  return required.filter(known);
}

/**
 * What every revision wssp publishes from a guest (capture or build)
 * requires (imgcap I1). Fail closed: since 1.5 every daemon publishes images
 * without Incus templates and with cloud-init off, and no hello or version a
 * daemon reports can tell those builds from older ones (main kept the 1.4.1
 * version after the format changed). Over-requiring only keeps such a
 * revision off hosts that have not been updated.
 */
export function publishedImageCapabilities(): HostCapability[] {
  return ["image.bootIdentity"];
}
