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

/**
 * The first release whose daemon implements `image.bootIdentity` (1.5.0:
 * published images carry no Incus templates and readiness sets the
 * hostname, /etc/hosts and SSH host keys) but predates the hello
 * advertisement. Development builds between the format change and the 1.5.0
 * version bump reported 1.4.1, so the version alone stays fail-closed for them.
 */
const BOOT_IDENTITY_FIRST_RELEASE = [1, 5, 0] as const;

/**
 * Whether a daemon's hello proves `image.bootIdentity`: it advertises the
 * capability (daemons built after the 1.5.0 release), or it reports a final
 * release version (`MAJOR.MINOR.PATCH`, no pre-release or build suffix) at or
 * above 1.5.0. Anything else, including a missing, malformed or pre-release
 * version, is not capable (fail closed).
 * Stricter than `compareHostVersions` (host-update-rules.ts), which orders
 * pre-releases: here a pre-release never counts.
 * The one hello-side rule: the hello stash (`helloBootIdentity`, admitted as
 * `bootIdentity`) and the relay session's launch backstop both read it; the
 * runtime check stays with them. Every gate downstream reads the admitted
 * feature (`missingHostCapability` / `hostCapabilitiesSql`).
 */
export function helloHasBootIdentity(daemon: {
  version?: string | null;
  capabilities: { bootIdentity?: number };
}): boolean {
  if (daemon.capabilities.bootIdentity === 1) return true;
  const match = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.exec(daemon.version ?? "");
  if (!match) return false;
  for (let i = 0; i < 3; i++) {
    const part = Number(match[i + 1]);
    const floor = BOOT_IDENTITY_FIRST_RELEASE[i] ?? 0;
    if (part !== floor) return part > floor;
  }
  return true;
}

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

/**
 * The daemon features with every capability's admitted and hello keys
 * removed. Capability evidence belongs to one connection epoch: a writer that
 * advances the epoch without a full hello (the frozen update channel) drops it,
 * so no reader sees the previous daemon's capability on the new connection.
 */
export function withoutHostCapabilityEvidence(
  features: Prisma.JsonValue | null | undefined,
): Prisma.JsonObject {
  if (features == null || typeof features !== "object" || Array.isArray(features)) return {};
  const keys = new Set(
    Object.values(FEATURES).flatMap((feature) => [feature.admitted, feature.hello]),
  );
  return Object.fromEntries(Object.entries(features).filter(([key]) => !keys.has(key)));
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
 * requires (imgcap I1). Fail closed on the publishing side: since 1.5 every
 * daemon publishes images without Incus templates and with cloud-init off,
 * and a 1.4.1-versioned development build of that format cannot be told from
 * a real 1.4.1, so every published revision requires it. Over-requiring only
 * keeps such a revision off hosts older than 1.5.0
 * (`helloHasBootIdentity`).
 */
export function publishedImageCapabilities(): HostCapability[] {
  return ["image.bootIdentity"];
}
