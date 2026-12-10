import { ORPCError } from "@orpc/server";
import { HOST_HEARTBEAT_STALE_AFTER_MS } from "@wssp/config/host-status";
import type { Prisma } from "@wssp/db";
import { Prisma as PrismaValue } from "@wssp/db/client";
import {
  type EgressMode,
  isRetryableRefusalCode,
  resolveVmSize,
  type TemplateBuildHostReason,
  type TemplateBuildPlacementDto,
  VM_SIZE_LIMITS,
  type VmSize,
  type VmSizeOverrides,
  vmLiveMemoryChargeMiB,
  vmRootChargeGiB,
} from "@wssp/sandbox-contracts";
import { credentialError } from "../credentials/errors";
import {
  type CredentialPlacementContext,
  credentialCapabilitySql,
  credentialOwnerSql,
} from "../credentials/placement";
import { requestInputRefusal } from "../lib/request-input";
import {
  type BuildPlacement,
  builderSql,
  buildPlacementOf,
  requireBuildPlacement,
} from "../template-builds/placement";
import { rebuildOnMissLocked, rebuildRefusal } from "../template-builds/rebuild";
import type { Principal } from "./contracts";
import { lockOwnerPlacement, resolveDirectPlacement } from "./direct-placement";
import {
  type BuildSkipped,
  buildNoBuilder,
  type CapacityBlocker,
  egressRefused,
  hostCapabilityMissing,
  hostNotFound,
  leaseExceedsPolicy,
  memberQuota,
  poolFull,
  poolNoCompatibleHost,
  poolUnavailable,
  templateImageMissing,
  templateUnavailable,
  tunnelRefused,
  unsupportedCapability,
  vmSizeUnsupported,
  waitableBlocker,
  withRetryable,
} from "./errors";
import { STORAGE_HEALTH_STALE_MS } from "./host-admission";
import {
  hostCapabilitiesSql,
  missingHostCapability,
  targetHasCapabilities,
} from "./host-capabilities";
import { requestDigestMetadata } from "./idempotency";
import {
  fetchableCurrentSql,
  fetchableStaticSql,
  hasCurrentImageSql,
  type ImageFetchPlan,
  imageFetchPlan,
  lockImageFetchSuffix,
  STATEMENT_NOW,
} from "./image-placement";
import { foreignCopyUsableSql } from "./image-store/access";
import { hostImageFeatures } from "./image-store/config";
import { LEASE_DEFAULT_MS } from "./lease-limits";
import {
  deploymentFiniteMaxMs,
  deploymentLeaseMaxMs,
  deploymentPathLimit,
  effectiveLeaseLimit,
  type LeaseRequest,
  leaseFitsSql,
  leaseRequestOf,
  pathLimitSql,
  requireLeaseWithinPolicy,
} from "./lease-policy";
import { resolveNestedVirt } from "./nested-virt";
import { lockPoolGraph, MAX_ACTIVE_POOL_MEMBERSHIPS } from "./pool-locks";
import { type PlacementViewer, viewerOf } from "./principal-kinds";
import { hostDatabaseNow } from "./relay-fence";
import { requirePlacementPrincipals } from "./sharing-authority";
import { requirePoolMemberAcquisition, requirePoolShareAcquisition } from "./sharing-quota";
import { resolveTemplateRevision } from "./template-resolution";
import { assertDiskFitsImage } from "./vm-size-input";

export { type CapacityBlocker, isEgressGuardRefusal, waitableBlocker } from "./errors";

export class PlacementChanged extends Error {}

/** Only selected-host admission failures trigger pool reselection. Other
 * errors (authorization, revision ownership, DB faults) retain their meaning. */
export async function poolHostRecheck<T>(
  poolId: string | null,
  work: () => Promise<T>,
): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (
      poolId &&
      error instanceof ORPCError &&
      ([
        "sandbox.host_capacity",
        "sandbox.vm_size_unsupported",
        "sandbox.host_unavailable",
        "sandbox.host_draining",
        "sandbox.template_image_rejected",
        "sandbox.template_image_missing",
        "sandbox.template_image_unavailable",
        "sandbox.unsupported_capability",
        "sandbox.host_capability_missing",
      ].includes(error.data?.code) ||
        (error.data?.code === "UNSUPPORTED_CAPABILITY" && error.data?.capability === "egress"))
    )
      throw new PlacementChanged();
    throw error;
  }
}

/** Each retry starts AFTER rollback, so no H survives into another selection. */
export async function retryPlacement<T>(work: () => Promise<T>): Promise<T> {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await work();
    } catch (error) {
      if (!(error instanceof PlacementChanged)) throw error;
    }
  }
  throw new ORPCError("SERVICE_UNAVAILABLE", {
    message: "Placement changed. Retry the same request.",
  });
}

type Revision = Pick<
  Awaited<ReturnType<typeof resolveTemplateRevision>>,
  "id" | "incusFingerprint" | "architecture" | "manifestDigest" | "requiredCapabilities"
>;

/**
 * Named placement predicates, in cascade order. Every consumer composes these
 * same fragments (selection, the refusal cascade, static feasibility, queue
 * head eligibility and the capacity view), so the predicates cannot drift.
 * `visible` (pool, share, host owner, key host filter) always applies.
 */
export const PLACEMENT_STAGES = [
  "enabled",
  "compatible",
  // Template builds only (TRUE otherwise): a builder node for this owner (§4).
  "builder",
  // Nesting capability and owner consent. Actual placement also needs `online`.
  "nestedVirt",
  // Revisions with a start command only (TRUE otherwise): `templateStartup`.
  "startup",
  // Creates with declared tunnel ports only (TRUE otherwise): a verified
  // tunnel client the host owner lets this owner use.
  "tunnel",
  // CLI logins (§8, TRUE without logins): hosts the logins' owner policy admits.
  "credentialOwner",
  // Host capabilities the revision's image needs to be created from
  // (`host-capabilities.ts`, TRUE when none). A hello that carries them while
  // admission is pending passes, so an upgraded host that is reconnecting
  // keeps a request waitable. After builder/credential stages, so those keep
  // their own refusals.
  "hostCapability",
  "templateKnown",
  "online",
  "guard",
  "credentialCapability",
  "templateCurrent",
  "lease",
  "perVm",
  "storagePresent",
  "ram",
  "ceiling",
  "vcpu",
  "disk",
  "memberMemory",
  "memberVcpu",
] as const;
export type PlacementStage = (typeof PLACEMENT_STAGES)[number];

function stagesThrough(stage: PlacementStage | null): readonly PlacementStage[] {
  return stage === null ? [] : PLACEMENT_STAGES.slice(0, PLACEMENT_STAGES.indexOf(stage) + 1);
}

/** Static feasibility: could this request ever fit a visible host, ignoring
 * current load and connectivity (`fitsEmpty` adds the member-cap check). */
export const STATIC_STAGES: readonly PlacementStage[] = [
  "enabled",
  "compatible",
  "builder",
  "nestedVirt",
  "startup",
  "tunnel",
  "credentialOwner",
  "hostCapability",
  "templateKnown",
  "lease",
  "perVm",
];

/** Who the predicates are evaluated for (`viewerOf`: session or SDK key host filter). */
export type { PlacementViewer } from "./principal-kinds";

export type PlacementQuery = {
  viewer: PlacementViewer;
  poolId: string;
  revision: Revision;
  size: VmSize;
  now: Date;
  lease?: LeaseRequest;
  selectedId?: string | null;
  /** Queue gate: hosts reserved for an older waiting request (§4.3). */
  excludedHostIds?: readonly string[];
  /** Image distribution: the owner's fetch plan for this revision (null: none). */
  plan?: ImageFetchPlan | null;
  /** Template build create: activates the `builder` stage (null/absent: not a build). */
  build?: BuildPlacement | null;
  /** The launch carries start/ready commands (`revisionNeedsStartup`):
   * activates the `startup` stage. */
  startup?: boolean;
  nestedVirt?: boolean;
  /** CLI logins (§8): what the attached logins need from a host (null: none). */
  credential?: CredentialPlacementContext | null;
  /** The requested egress mode: `open` ranks hosts that would grant it first. */
  egressMode?: EgressMode;
  /** Preview tunnels: activates the `tunnel` stage. */
  tunnel?: boolean;
};

/**
 * B9: a launch of this revision carries start/ready commands, so it may be
 * placed only on hosts whose daemon admitted `templateStartup` on the current
 * connection (the `startup` stage). A build VM never runs them: it boots its
 * base revision only to run recipe steps. The outbox keeps refusing such a
 * launch on an unsupported daemon as a backstop (`templateStartupHostUnsupported`).
 */
export async function revisionNeedsStartup(
  tx: Prisma.TransactionClient,
  ownerId: string,
  revisionId: string,
  buildId: string | null | undefined,
): Promise<boolean> {
  if (buildId) return false;
  const row = await tx.sandboxTemplateRevision.findFirst({
    where: { id: revisionId, userId: ownerId },
    select: { startCmd: true },
  });
  return row?.startCmd != null;
}

/** The daemon admitted `templateStartup` on its current connection (host
 * admission writes it per epoch; the `startup` stage's SQL in TS). */
function hostAdmitsTemplateStartup(features: Prisma.JsonValue | null): boolean {
  return (
    features != null &&
    typeof features === "object" &&
    !Array.isArray(features) &&
    features.templateStartup === true
  );
}

const AND = (parts: Prisma.Sql[]) =>
  parts.length === 0 ? PrismaValue.sql`TRUE` : PrismaValue.join(parts, " AND ");

/** FROM clause (aliases m, h, pool, host_owner, storage, usage) and fragments. */
export function placementSql(q: PlacementQuery) {
  const { viewer: owner, poolId, revision, size, now } = q;
  const lease = q.lease ?? { kind: "deadline" as const, ms: LEASE_DEFAULT_MS };
  const allHosts = owner.allowedHostIds === "allOwned";
  const hostIds = owner.allowedHostIds === "allOwned" ? [] : [...owner.allowedHostIds];
  const oldest = new Date(now.getTime() - HOST_HEARTBEAT_STALE_AFTER_MS);
  const storageOldest = new Date(now.getTime() - STORAGE_HEALTH_STALE_MS);
  const keyId = requestDigestMetadata().requestDigestKeyId;
  const deployment = deploymentLeaseMaxMs();
  const charge = vmLiveMemoryChargeMiB(size.memoryMiB);
  const root = vmRootChargeGiB(size.diskGiB);
  const excluded = [...(q.excludedHostIds ?? [])];
  const builder = q.build ? builderSql(owner.ownerId, q.build) : null;
  const from = PrismaValue.sql`
    FROM sandbox_pool_member m JOIN sandbox_host h
      ON h.id = m."sandboxHostId" AND h."userId" = m."hostOwnerId"
    JOIN sandbox_pool pool ON pool.id = m."poolId" AND pool."userId" = m."userId"
    JOIN "user" host_owner ON host_owner.id = h."userId"
    LEFT JOIN LATERAL (
      SELECT p.id, p."capacityGiB" - p."diskReservedGiB" AS free,
        p."capacityGiB" AS capacity, p."diskReservedGiB" AS reserved
      FROM sandbox_host_storage_pool p
      WHERE p."sandboxHostId" = h.id AND p."userId" = h."userId"
        AND p."connectionEpoch" = h."connectionEpoch" AND p."newRootsAllowed"
        AND p.health = 'healthy' AND NOT p.draining
        AND p."reportedAt" BETWEEN ${storageOldest} AND ${STATEMENT_NOW}
      ORDER BY p."capacityGiB" - p."diskReservedGiB" DESC, p.marker ASC LIMIT 1
    ) storage ON true
    LEFT JOIN LATERAL (
      SELECT COALESCE(sum(p."chargedMemoryMiB"::bigint), 0)::bigint AS memory,
        COALESCE(sum(p."chargedVcpu"::bigint), 0)::bigint AS vcpu,
        count(*) FILTER (WHERE p.id IS NULL OR p."chargedMemoryMiB" IS NULL OR p."chargedVcpu" IS NULL)::int AS incomplete
      FROM sandbox_instance s LEFT JOIN sandbox_placement p
        ON p.id = s."currentPlacementId" AND p."sandboxId" = s.id AND p."userId" = s."userId"
      WHERE s."sandboxHostId" = h.id AND s."usagePoolId" = pool.id AND s."liveResourcesHeld"
    ) usage ON true`;
  const visible = PrismaValue.sql`m."poolId" = ${poolId} AND pool."deletedAt" IS NULL
      AND (pool."userId" = ${owner.ownerId} OR EXISTS (
        SELECT 1 FROM share sh WHERE sh."poolId" = pool.id AND sh."granteeUserId" = ${owner.ownerId} AND sh."canUse"))
      AND host_owner."deletionRequestedAt" IS NULL
      AND (host_owner.banned IS NOT TRUE OR host_owner."banExpires" <= ${now})
      AND m."removedAt" IS NULL
      AND (${allHosts} OR h.id = ANY(${hostIds}::text[]) OR h."userId" <> ${owner.ownerId})
      AND (${q.selectedId ?? null}::text IS NULL OR h.id = ${q.selectedId ?? null})
      AND NOT (h.id = ANY(${excluded}::text[]))`;
  // A new hello can keep an opted-in request waitable while this connection
  // is admitting. The online stage still requires current admission and census.
  const pendingNestedVirt = q.nestedVirt
    ? PrismaValue.sql`(h.status = 'CONNECTED'
        AND h."admissionEpoch" IS DISTINCT FROM h."connectionEpoch"
        AND h."daemonRuntime" = 'INCUS_KVM' AND h."egressEnforcement" = true
        AND (h."daemonFeatures"->'helloNestedVirt') = 'true'::jsonb
        AND (h."userId" = ${owner.ownerId}
          OR (h."daemonFeatures"->'helloNestedVirtForOthers') = 'true'::jsonb))`
    : PrismaValue.sql`FALSE`;
  const requiredCapabilities = revision.requiredCapabilities;
  // Mirrors `pendingNestedVirt` for `compatible`: an upgraded host's first
  // hello (admission pending) carries every required capability.
  const pendingCapabilities =
    requiredCapabilities.length > 0
      ? PrismaValue.sql`(h.status = 'CONNECTED'
        AND h."admissionEpoch" IS DISTINCT FROM h."connectionEpoch"
        AND h."daemonRuntime" IN ('FAKE', 'INCUS_KVM') AND h."egressEnforcement" = true
        AND ${hostCapabilitiesSql(requiredCapabilities, { pending: true })})`
      : PrismaValue.sql`FALSE`;
  const stages: Record<PlacementStage, Prisma.Sql> = {
    enabled: PrismaValue.sql`m.enabled = true`,
    compatible: PrismaValue.sql`((h."admissionRuntime" IN ('FAKE', 'INCUS_KVM')
        AND h."egressEnforcement" = true AND (h."daemonFeatures"->'egressPolicy') = 'true'::jsonb)
        OR ${pendingNestedVirt} OR ${pendingCapabilities})`,
    builder: builder ? builder.admits : PrismaValue.sql`TRUE`,
    nestedVirt: q.nestedVirt
      ? PrismaValue.sql`COALESCE(((h."daemonFeatures"->'nestedVirt') = 'true'::jsonb
          AND (h."userId" = ${owner.ownerId}
            OR (h."daemonFeatures"->'nestedVirtForOthers') = 'true'::jsonb))
          OR ${pendingNestedVirt}, false)`
      : PrismaValue.sql`TRUE`,
    hostCapability: hostCapabilitiesSql(requiredCapabilities, { pending: true }),
    startup: q.startup
      ? PrismaValue.sql`COALESCE((h."daemonFeatures"->'templateStartup') = 'true'::jsonb, false)`
      : PrismaValue.sql`TRUE`,
    tunnel: q.tunnel
      ? PrismaValue.sql`(h."daemonTunnelPorts" AND h."daemonTunnel" IS NOT NULL AND (h."userId" = ${owner.ownerId}
          OR COALESCE((h."daemonTunnel"->'allowForOthers') = 'true'::jsonb, false)))`
      : PrismaValue.sql`TRUE`,
    credentialOwner: credentialOwnerSql(q.credential, owner.ownerId),
    // Extended (image distribution): known here, OR fetchable to this host.
    templateKnown: PrismaValue.sql`(EXISTS (SELECT 1 FROM sandbox_template_availability a
          WHERE a."hostId" = h.id AND a."userId" = ${owner.ownerId}
            AND a."revisionId" = ${revision.id}
            AND a."localFingerprint" = ${revision.incusFingerprint}
            AND a.architecture = ${revision.architecture}
            AND a."manifestDigest" = ${revision.manifestDigest})
          OR ${fetchableStaticSql(q.plan ?? null, owner.ownerId)})`,
    online: PrismaValue.sql`(h.status = 'CONNECTED' AND h."lastHeartbeatAt" BETWEEN ${oldest} AND ${STATEMENT_NOW}
        AND h.draining = false AND h."deletionRequestedAt" IS NULL AND h."quarantinedAt" IS NULL
        AND h."relayUpdateOnly" = false
        AND h."daemonSchedulable" = true AND h."daemonVcpuBudget" IS NOT NULL
        AND h."daemonMemoryBudgetMiB" IS NOT NULL AND h."daemonMaxCpuCount" IS NOT NULL
        AND h."admissionEpoch" = h."connectionEpoch"
        AND h."inventoryAcknowledgedEpoch" = h."connectionEpoch"
        AND h."journalKeyVersion" = 1 AND h."journalKeyId" = ${keyId}
        AND h."journalKeyAcknowledgedEpoch" = h."connectionEpoch")`,
    // M11/M18: an active egress guard lease (server clock), both modes;
    // `egressGuardLeased` (egress-guard.ts) is the same predicate.
    guard: PrismaValue.sql`(h."daemonEgressGuardOk" = true
        AND h."daemonEgressGuardEpoch" = h."connectionEpoch"
        AND h."daemonEgressGuardLeaseUntil" > ${now})`,
    credentialCapability: credentialCapabilitySql(q.credential),
    // Extended: verified on this connection, OR a fetch is admissible now.
    // A distributed foreign copy is reused only while its access holds (round-2 P1-1).
    templateCurrent: PrismaValue.sql`((EXISTS (SELECT 1 FROM sandbox_template_availability a
          WHERE a."hostId" = h.id AND a."userId" = ${owner.ownerId}
            AND a."revisionId" = ${revision.id} AND a.status = 'AVAILABLE'
            AND a."verifiedConnectionEpoch" = h."connectionEpoch")
            AND ${foreignCopyUsableSql(owner.ownerId, revision.incusFingerprint)})
          OR ${fetchableCurrentSql(q.plan ?? null, owner.ownerId, now, PrismaValue.raw("h"), PrismaValue.sql`pool."userId"`, PrismaValue.sql`pool."memberImageCacheMaxGiB"`)})`,
    lease: leaseFitsSql(lease, owner.ownerId, deployment),
    perVm: PrismaValue.sql`(${size.cpuCount} <= h."daemonMaxCpuCount"
        AND ${size.memoryMiB} <= LEAST(${VM_SIZE_LIMITS.memoryMiBMax}, h."daemonMemoryBudgetMiB" - ${VM_SIZE_LIMITS.vmHostOverheadMiB})
        AND EXISTS (SELECT 1 FROM sandbox_host_storage_pool p
          WHERE p."sandboxHostId" = h.id AND p."userId" = h."userId"
            AND p."connectionEpoch" = h."connectionEpoch"
            AND p."capacityGiB" >= ${root}))`,
    storagePresent: PrismaValue.sql`storage.id IS NOT NULL`,
    ram: PrismaValue.sql`h."memoryReservedMiB"::bigint + ${charge}::bigint <= h."daemonMemoryBudgetMiB"`,
    ceiling: PrismaValue.sql`h."rootCount" < ${VM_SIZE_LIMITS.hostManagedSandboxCeiling}`,
    vcpu: PrismaValue.sql`h."vcpuReserved" + ${size.cpuCount} <= h."daemonVcpuBudget"`,
    disk: PrismaValue.sql`storage.free >= ${root}`,
    memberMemory: PrismaValue.sql`(usage.incomplete = 0 AND (h."userId" = pool."userId" OR m."memoryCapPercent" IS NULL
        OR usage.memory + ${charge}::bigint <= (h."daemonMemoryBudgetMiB"::bigint * m."memoryCapPercent" / 100)))`,
    memberVcpu: PrismaValue.sql`(h."userId" = pool."userId" OR m."vcpuCapPercent" IS NULL
        OR usage.vcpu + ${size.cpuCount}::bigint <= (h."daemonVcpuBudget"::bigint * m."vcpuCapPercent" / 100))`,
  };
  /** The request fits an EMPTY host within its member caps (static). */
  const fitsEmpty = PrismaValue.sql`(${charge}::bigint <= h."daemonMemoryBudgetMiB"
        AND ${size.cpuCount} <= h."daemonVcpuBudget"
        AND (h."userId" = pool."userId" OR m."memoryCapPercent" IS NULL
          OR ${charge}::bigint <= (h."daemonMemoryBudgetMiB"::bigint * m."memoryCapPercent" / 100))
        AND (h."userId" = pool."userId" OR m."vcpuCapPercent" IS NULL
          OR ${size.cpuCount}::bigint <= (h."daemonVcpuBudget"::bigint * m."vcpuCapPercent" / 100)))`;
  /** Dominant resource share after this request (memory, vCPU, the storage
   * pool the root is charged to); `capacity-view.ts` mirrors it in TS. */
  const dominantShare = PrismaValue.sql`GREATEST(
      (h."memoryReservedMiB"::float8 + ${charge}) / NULLIF(h."daemonMemoryBudgetMiB", 0),
      (h."vcpuReserved"::float8 + ${size.cpuCount}) / NULLIF(h."daemonVcpuBudget", 0),
      (storage.reserved::float8 + ${root}) / NULLIF(storage.capacity, 0))`;
  const where = (include: readonly PlacementStage[]) =>
    AND([visible, ...include.map((stage) => PrismaValue.sql`(${stages[stage]})`)]);
  /** The host would grant this viewer open egress (§1.3): a soft rank only,
   * never a filter. Own capable hosts always satisfy it. NULL-safe: a host
   * without the feature key is simply not open-capable. */
  const egressOpenOk = PrismaValue.sql`COALESCE((h."daemonFeatures"->'egressOpen') = 'true'::jsonb
      AND (h."userId" = ${owner.ownerId} OR h."daemonOpenEgressForOthers"), false)`;
  return {
    from,
    visible,
    stages,
    fitsEmpty,
    dominantShare,
    egressOpenOk,
    where,
    charge,
    root,
    builder,
  };
}

/** First-failing stage of every visible pool member, from the placement fragments.
 * Foreign identities follow the member view: only a pool owner sees them.
 * No host identity is disclosed to a key lacking both relevant read scopes. */
export async function explainBuildPlacement(
  tx: Prisma.TransactionClient,
  query: PlacementQuery,
  disclosure: { hostRead: boolean; poolRead: boolean },
): Promise<Pick<TemplateBuildPlacementDto, "hosts" | "otherHostReasons">> {
  const sql = placementSql({ ...query, excludedHostIds: [] });
  const reasons: Record<PlacementStage, TemplateBuildHostReason> = {
    enabled: "disabled",
    compatible: "incompatible",
    builder: "not_builder",
    nestedVirt: "incompatible",
    hostCapability: "host_capability_missing",
    startup: "startup_unsupported",
    tunnel: "incompatible",
    credentialOwner: "credential",
    templateKnown: "image_unknown",
    online: "offline",
    guard: "egress_guard",
    credentialCapability: "credential",
    templateCurrent: "image_not_current",
    lease: "lease",
    perVm: "too_small",
    storagePresent: "no_storage",
    ram: "memory",
    ceiling: "ceiling",
    vcpu: "vcpu",
    disk: "disk",
    memberMemory: "member_memory",
    memberVcpu: "member_vcpu",
  };
  const builderReason = sql.builder
    ? PrismaValue.sql`CASE
    WHEN NOT COALESCE((${sql.builder.capable}), false) THEN 'not_builder'
    WHEN NOT COALESCE((${sql.builder.policy}), false) THEN 'foreign_builds_off'
    ELSE 'failed_attempt' END`
    : PrismaValue.sql`'not_builder'`;
  const failures = PLACEMENT_STAGES.map(
    (stage) => PrismaValue.sql`
    WHEN NOT COALESCE((${sql.stages[stage]}), false) THEN ${stage === "builder" ? builderReason : PrismaValue.sql`${reasons[stage]}::text`}`,
  );
  const visibleIdentity = PrismaValue.sql`((h."userId" = ${query.viewer.ownerId} AND ${disclosure.hostRead})
    OR (pool."userId" = ${query.viewer.ownerId} AND ${disclosure.poolRead} AND ${disclosure.hostRead}))`;
  const rows = await tx.$queryRaw<
    {
      hostId: string | null;
      label: string | null;
      reason: TemplateBuildHostReason | null;
    }[]
  >`SELECT CASE WHEN ${visibleIdentity} THEN h.id ELSE NULL END AS "hostId",
    CASE WHEN ${visibleIdentity} THEN h.label ELSE NULL END AS label,
    CASE ${PrismaValue.join(failures, " ")}
      WHEN h.id = ANY(${[...(query.excludedHostIds ?? [])]}::text[]) THEN 'reserved'
      ELSE NULL END AS reason
    ${sql.from} WHERE ${sql.visible}
      AND h."deletionRequestedAt" IS NULL
      AND (m."hostOwnerId" = pool."userId" OR (m."contributeWitness" AND NOT m."ownHostsOnlyWitness"))
    ORDER BY h.id LIMIT ${MAX_ACTIVE_POOL_MEMBERSHIPS}`;
  return {
    hosts: rows.flatMap(({ hostId, label, reason }) =>
      hostId === null || label === null
        ? []
        : [
            {
              hostId,
              label,
              status: reason === null ? ("eligible" as const) : ("skipped" as const),
              ...(reason ? { reason } : {}),
            },
          ],
    ),
    // Foreign members contribute flags only, never rows, counts or host ordering.
    otherHostReasons: [
      ...new Set(
        rows
          .filter((host) => host.hostId === null)
          .flatMap((host) => (host.reason ? [host.reason] : [])),
      ),
    ].sort(),
  };
}

/** Best host: own-hosts tier (pool preference), then (open requests only)
 * hosts that would grant open egress, then hosts that already have
 * the image on their current connection, then the lowest dominant
 * share after placement, then memory share, then host id. `lastPlacedAt` is
 * observability only. The WHERE stages exclude zero budgets and missing
 * storage, so the NULLIF guards never change a selected host's rank. */
function selectCandidate(tx: Prisma.TransactionClient, q: PlacementQuery) {
  return selectPoolTarget(tx, q);
}

export type PoolTargetCandidate = { id: string; memberId: string; hostOwnerId: string };

/** Candidates one page of a filtered selection reads (restore admission). */
const FILTERED_CANDIDATES_PAGE = 16;

/**
 * Authorization-neutral pool target selection:
 * the best member host of `q.poolId` that passes `stages` (every stage by
 * default) under the viewer's visibility and host filter, ranked as
 * placement ranks. With `admit`, candidates are read in ranked pages of
 * `FILTERED_CANDIDATES_PAGE` and the first one `admit` accepts is returned
 * (restore applies `restoreHostEligibility` and the requester's destination
 * grants there): an ineligible head of the ranking never hides an eligible
 * host behind it. The scan is bounded by the pool membership bound
 * (`MAX_ACTIVE_POOL_MEMBERSHIPS`); `where` narrows candidates in SQL first.
 * Takes no lock and authorizes nothing: create calls it through
 * `resolvePlacement`, which authorizes the pool and host first.
 */
export async function selectPoolTarget(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
  options: {
    stages?: readonly PlacementStage[];
    admit?: (candidate: PoolTargetCandidate) => Promise<boolean>;
    where?: Prisma.Sql;
  } = {},
): Promise<PoolTargetCandidate | undefined> {
  const sql = placementSql(q);
  const limit = options.admit ? FILTERED_CANDIDATES_PAGE : 1;
  const extra = options.where ?? PrismaValue.sql`TRUE`;
  for (let offset = 0; offset < MAX_ACTIVE_POOL_MEMBERSHIPS; offset += limit) {
    const rows = await tx.$queryRaw<PoolTargetCandidate[]>`
      SELECT h.id, m.id AS "memberId", h."userId" AS "hostOwnerId" ${sql.from}
      WHERE ${sql.where(options.stages ?? PLACEMENT_STAGES)} AND ${extra}
      ORDER BY (CASE WHEN (pool."preferOwnHosts" OR ${q.credential?.hasCreds === true})
          AND h."userId" = ${q.viewer.ownerId} THEN 0 ELSE 1 END),
        (CASE WHEN ${q.egressMode === "open"} AND NOT ${sql.egressOpenOk} THEN 1 ELSE 0 END),
        ${hasCurrentImageSql(q.viewer.ownerId, q.revision.id)} ASC,
        ${sql.dominantShare} ASC NULLS LAST,
        (h."memoryReservedMiB"::float8 + ${sql.charge}) / NULLIF(h."daemonMemoryBudgetMiB", 0) ASC NULLS LAST,
        h.id ASC LIMIT ${limit} OFFSET ${offset}`;
    if (!options.admit) return rows[0];
    for (const row of rows) if (await options.admit(row)) return row;
    if (rows.length < limit) return undefined;
  }
  return undefined;
}

async function candidateExists(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
  include: readonly PlacementStage[],
): Promise<boolean> {
  const sql = placementSql(q);
  const rows = await tx.$queryRaw<{ ok: number }[]>`
    SELECT 1 AS ok ${sql.from} WHERE ${sql.where(include)} LIMIT 1`;
  return rows.length > 0;
}

/** Largest finite lease over the hosts passing `include` (never the lease
 * stage), with the same visibility and key predicates as selection. */
async function maxPathLimit(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
  include: readonly PlacementStage[],
): Promise<number> {
  const sql = placementSql(q);
  const rows = await tx.$queryRaw<{ max: number | null }[]>`
    SELECT max(${pathLimitSql(deploymentLeaseMaxMs())}) AS max ${sql.from} WHERE ${sql.where(include)}`;
  const value = rows[0]?.max;
  return value == null ? deploymentFiniteMaxMs() : Number(value);
}

const SKIPPED_REASONS = [
  "template_startup",
  "template_unavailable",
  "lease_policy",
  "vm_size",
  "credential_policy",
] as const;
export type SkippedReason = (typeof SKIPPED_REASONS)[number];

/** Static exclusions among hosts the caller can see (stage-0 visibility,
 * including the key host filter): booleans only, never counts, and never
 * online status (no connectivity predicate is evaluated). */
async function skippedReasons(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
): Promise<SkippedReason[]> {
  const sql = placementSql({ ...q, selectedId: null, excludedHostIds: [] });
  const startup = PrismaValue.sql`COALESCE((${sql.stages.startup}), false)`;
  const known = PrismaValue.sql`COALESCE((${sql.stages.templateKnown}), false)`;
  const lease = PrismaValue.sql`COALESCE((${sql.stages.lease}), false)`;
  const perVm = PrismaValue.sql`COALESCE((${sql.stages.perVm}), false)`;
  const credential = PrismaValue.sql`COALESCE((${sql.stages.credentialOwner}), false)`;
  const rows = await tx.$queryRaw<
    {
      startup: boolean | null;
      template: boolean | null;
      lease: boolean | null;
      vm: boolean | null;
      credential: boolean | null;
    }[]
  >`SELECT bool_or(NOT ${startup}) AS startup, bool_or(${startup} AND NOT ${known}) AS template,
      bool_or(${startup} AND ${known} AND NOT ${lease}) AS lease,
      bool_or(${startup} AND ${known} AND ${lease} AND NOT ${perVm}) AS vm,
      bool_or(NOT ${credential}) AS credential
    ${sql.from} WHERE ${sql.where(["enabled", "compatible", "builder"])}`;
  const row = rows[0];
  return [
    ...(row?.startup ? (["template_startup"] as const) : []),
    ...(row?.template ? (["template_unavailable"] as const) : []),
    ...(row?.lease ? (["lease_policy"] as const) : []),
    ...(row?.vm ? (["vm_size"] as const) : []),
    ...(row?.credential ? (["credential_policy"] as const) : []),
  ];
}

/** Build refusal hints (§3.3) over visible, enabled, compatible hosts: some
 * host does not offer builds, is ruled out by the capture policy, or has a
 * lease too short. Booleans only, never counts (the `skippedReasons` rule). */
async function buildSkipped(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
): Promise<BuildSkipped> {
  const sql = placementSql({ ...q, selectedId: null, excludedHostIds: [] });
  if (!sql.builder)
    return { builder: false, capture_policy: false, failed_attempt: false, lease: false };
  const offers = PrismaValue.sql`COALESCE((${sql.builder.offers}), false)`;
  const admits = PrismaValue.sql`COALESCE((${sql.builder.policy}), false)`;
  const notFailed = sql.builder.notFailed;
  const lease = PrismaValue.sql`COALESCE((${sql.stages.lease}), false)`;
  const rows = await tx.$queryRaw<
    {
      builder: boolean | null;
      policy: boolean | null;
      failed: boolean | null;
      lease: boolean | null;
    }[]
  >`SELECT bool_or(NOT ${offers}) AS builder,
      bool_or(${offers} AND NOT ${admits}) AS policy,
      bool_or(${admits} AND NOT ${notFailed}) AS failed,
      bool_or(${admits} AND ${notFailed} AND NOT ${lease}) AS lease
    ${sql.from} WHERE ${sql.where(["enabled", "compatible"])}`;
  const row = rows[0];
  return {
    builder: row?.builder === true,
    capture_policy: row?.policy === true,
    failed_attempt: row?.failed === true,
    lease: row?.lease === true,
  };
}

/** Could this request ever place in the pool (§4.1 waitable vs not)? */
async function staticallyFeasible(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
): Promise<boolean> {
  const sql = placementSql({ ...q, selectedId: null, excludedHostIds: [] });
  const rows = await tx.$queryRaw<{ ok: number }[]>`
    SELECT 1 AS ok ${sql.from} WHERE ${sql.where(STATIC_STAGES)} AND ${sql.fitsEmpty} LIMIT 1`;
  return rows.length > 0;
}

/** Hosts the caller sees that pass `include` (bounded by pool membership). */
export async function eligibleHostIds(
  tx: Prisma.TransactionClient,
  q: PlacementQuery,
  include: readonly PlacementStage[],
  extra: Prisma.Sql = PrismaValue.sql`TRUE`,
): Promise<string[]> {
  const sql = placementSql(q);
  const rows = await tx.$queryRaw<{ id: string }[]>`
    SELECT h.id ${sql.from} WHERE ${sql.where(include)} AND ${extra}
    ORDER BY h.id LIMIT ${MAX_ACTIVE_POOL_MEMBERSHIPS}`;
  return rows.map((row) => row.id);
}

/** Thrown for a waitable refusal when the gate held back the only fitting hosts. */
export function poolReserved(skipped: readonly SkippedReason[] = []) {
  // A fitting host exists and is held for an older head: retryable.
  return poolFull("reserved", true, skipped);
}

type PlacementInput = {
  sandboxHostId?: string;
  poolId?: string;
  template: string;
  nestedVirt?: boolean;
  /** CLI logins (§8): computed by the caller from rows read in this transaction. */
  credential?: CredentialPlacementContext | null;
} & VmSizeOverrides & {
    diskGiB?: number;
    expectedDisconnectGraceSeconds?: number;
    timeoutMs?: number;
    /** Requested egress mode (ranking only; the effective mode is resolved at materialization). */
    egressMode?: EgressMode;
    /** Preview tunnels: the create declares tunnel ports (the `tunnel` stage). */
    tunnel?: boolean;
  };

/** Pool context resolved under User → G, before any host is chosen. */
export type PoolPlacementContext = {
  poolId: string;
  pool: { userId: string; disconnectGraceSeconds: number };
  shareId: string | null;
  revision: Awaited<ReturnType<typeof resolveTemplateRevision>>;
  size: VmSize;
  added: { memoryMiB: bigint; vcpu: bigint; diskGiB: bigint };
  leaseRequest: LeaseRequest;
  sampledAt: Date;
};

/** The queue gate (§4.3), evaluated under G for this request. */
export type PlacementGate = (
  tx: Prisma.TransactionClient,
  context: PoolPlacementContext,
) => Promise<{
  excludedHostIds: readonly string[];
  /** Under H of the chosen host: charge bypasses or throw PlacementChanged. */
  accept(hostId: string): Promise<void>;
}>;

export type WaitablePlacement = {
  kind: "waitable";
  refusal: ORPCError<string, unknown>;
  blocker: CapacityBlocker;
  context: PoolPlacementContext;
};

/** Refusals a waiting request can never outwait (not waitable, or
 * statically infeasible): the queue ends the wait instead of retrying. */
const staticRefusals = new WeakSet<object>();
export function isStaticRefusal(error: unknown): boolean {
  return typeof error === "object" && error !== null && staticRefusals.has(error);
}

/** A share cap smaller than the request can never be satisfied by waiting. */
function exceedsShareCaps(
  share: { maxMemoryMiB: number | null; maxVcpu: number | null; maxDiskGiB: number | null } | null,
  added: PoolPlacementContext["added"],
) {
  return Boolean(
    share &&
      ((share.maxMemoryMiB !== null && added.memoryMiB > BigInt(share.maxMemoryMiB)) ||
        (share.maxVcpu !== null && added.vcpu > BigInt(share.maxVcpu)) ||
        (share.maxDiskGiB !== null && added.diskGiB > BigInt(share.maxDiskGiB))),
  );
}

export type PlacedResult = Awaited<ReturnType<typeof resolveDirectPlacement>> & {
  hostId: string;
  poolId: string | null;
  memberId: string | null;
  poolOwnerId: string | null;
  originShareId: string | null;
  acceptedGraceSeconds: number;
};

export async function resolvePlacement(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: PlacementInput,
  options?: {
    inputSource?: "request" | "stored";
    gate?: PlacementGate;
    allowWait?: false;
    buildId?: string | null;
  },
): Promise<PlacedResult>;
/** `rebuildOnMiss` (a new waiting create only): a tag whose context-free
 * BUILD revision is gone everywhere starts or joins its rebuild and waits
 * with blocker `image_rebuilding` (template-builds §3.9). */
export async function resolvePlacement(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: PlacementInput,
  options: {
    inputSource?: "request" | "stored";
    gate?: PlacementGate;
    allowWait: true;
    buildId?: string | null;
    rebuildOnMiss?: boolean;
  },
): Promise<PlacedResult | WaitablePlacement>;
export async function resolvePlacement(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: PlacementInput,
  options: {
    inputSource?: "request" | "stored";
    gate?: PlacementGate;
    allowWait?: boolean;
    buildId?: string | null;
    rebuildOnMiss?: boolean;
  } = {},
): Promise<PlacedResult | WaitablePlacement> {
  if ((input.poolId === undefined) === (input.sandboxHostId === undefined))
    throw requestInputRefusal(
      [],
      "Choose exactly one placement target.",
      {
        message: "Choose exactly one placement target.",
      },
      options.inputSource ?? "request",
    );
  const leaseRequest = leaseRequestOf(input.timeoutMs ?? LEASE_DEFAULT_MS);
  // The deployment layer needs no row: refuse before taking any lock.
  requireLeaseWithinPolicy(leaseRequest, deploymentPathLimit());
  if (input.sandboxHostId !== undefined) {
    const resolved = await resolveDirectPlacement(
      tx,
      owner,
      input.sandboxHostId,
      input.template,
      null,
      undefined,
      inputSizeOverrides(input),
      undefined,
      input.credential ?? null,
      input.nestedVirt,
      options.inputSource ?? "request",
    );
    // A direct target is always an own host: only `image.build` matters.
    // Owner placement and H are held, so the build inputs and the host's
    // features cannot change before commit.
    if (options.buildId) {
      await requireBuildPlacement(tx, owner.ownerId, options.buildId);
      const host = await tx.sandboxHost.findFirst({
        where: { id: input.sandboxHostId, userId: owner.ownerId },
        select: { daemonFeatures: true },
      });
      if (hostImageFeatures(host?.daemonFeatures ?? null)?.build !== true)
        throw buildNoBuilder({ builder: true, capture_policy: false, lease: false });
    }
    // The `startup` stage on a direct target. H is held and the host's
    // admission is current (resolveDirectPlacement), so its features are
    // positive current-epoch evidence and cannot change before commit.
    if (await revisionNeedsStartup(tx, owner.ownerId, resolved.revision.id, options.buildId)) {
      const host = await tx.sandboxHost.findFirst({
        where: { id: input.sandboxHostId, userId: owner.ownerId },
        select: { daemonFeatures: true },
      });
      if (!hostAdmitsTemplateStartup(host?.daemonFeatures ?? null))
        throw unsupportedCapability("template_startup");
    }
    // Preview tunnels on a direct (own) target: a verified client.
    if (input.tunnel === true) {
      const host = await tx.sandboxHost.findFirst({
        where: { id: input.sandboxHostId, userId: owner.ownerId },
        select: { daemonTunnel: true, daemonTunnelPorts: true },
      });
      if (!host?.daemonTunnel || !host.daemonTunnelPorts)
        throw tunnelRefused("tunnel_host_unsupported");
    }
    // H is held (resolveDirectPlacement → lockAdmissionHost): the host
    // ceiling cannot change before commit. No pool path on a direct target.
    const limit = effectiveLeaseLimit({
      deployment: deploymentLeaseMaxMs(),
      host: resolved.hostMaxLeaseMs,
      pool: null,
      memberMaxLeaseMs: null,
      requesterId: owner.ownerId,
    });
    if (options.buildId) {
      try {
        requireLeaseWithinPolicy(leaseRequest, limit);
      } catch {
        throw buildNoBuilder({ builder: false, capture_policy: false, lease: true });
      }
    } else requireLeaseWithinPolicy(leaseRequest, limit);
    return {
      ...resolved,
      hostId: input.sandboxHostId,
      poolId: null,
      memberId: null,
      poolOwnerId: null,
      originShareId: null,
      acceptedGraceSeconds: 0,
    };
  }
  const poolId = input.poolId;
  if (!poolId)
    throw requestInputRefusal(
      ["poolId"],
      "Choose exactly one placement target.",
      {
        message: "Bad Request",
      },
      options.inputSource ?? "request",
    );
  await lockOwnerPlacement(tx, owner.ownerId);
  await lockPoolGraph(tx, [poolId]);
  const context = await requirePoolShareAcquisition(tx, owner, poolId, {
    memoryMiB: 0n,
    vcpu: 0n,
    diskGiB: 0n,
  });
  if (
    input.expectedDisconnectGraceSeconds !== undefined &&
    context.pool.disconnectGraceSeconds < input.expectedDisconnectGraceSeconds
  )
    throw new ORPCError("CONFLICT", {
      data: { code: "sandbox.pool_policy_changed" },
      message: "Pool grace decreased. Review the policy before retrying.",
    });
  const query = await poolPlacementQuery(
    tx,
    owner,
    { ...input, poolId },
    options.buildId,
    options.inputSource ?? "request",
  );
  const { revision, size, now: sampledAt } = query;
  const added = {
    memoryMiB: BigInt(vmLiveMemoryChargeMiB(size.memoryMiB)),
    vcpu: BigInt(size.cpuCount),
    diskGiB: BigInt(vmRootChargeGiB(size.diskGiB)),
  };
  const placementContext: PoolPlacementContext = {
    poolId,
    pool: context.pool,
    shareId: context.share?.id ?? null,
    revision,
    size,
    added,
    leaseRequest,
    sampledAt,
  };
  let feasible: Promise<boolean> | undefined;
  /** Static feasibility (§4.1), read at most once per placement attempt. */
  const isFeasible = () => (feasible ??= staticallyFeasible(tx, query));
  /**
   * A refusal becomes a wait only when the request could ever place (§4.1).
   * The same classification is the public `retryable` flag of every
   * capacity/quota/pool refusal, waiting requested or not.
   */
  const refuse = async (raw: unknown): Promise<WaitablePlacement> => {
    if (!(raw instanceof ORPCError)) throw raw;
    const code = (raw.data as { code?: unknown } | undefined)?.code;
    const classified = typeof code === "string" && isRetryableRefusalCode(code);
    if (!options.allowWait && !classified) throw raw;
    const blocker = waitableBlocker(raw);
    const permanent = !blocker || exceedsShareCaps(context.share, added) || !(await isFeasible());
    const error = classified ? withRetryable(raw, !permanent) : raw;
    if (!options.allowWait) throw error;
    if (permanent) {
      staticRefusals.add(error);
      throw error;
    }
    return { kind: "waitable", refusal: error, blocker, context: placementContext };
  };
  if (options.allowWait && options.rebuildOnMiss) {
    // Owner admission (the create's User lock) and owner placement are held.
    const rebuild = await rebuildOnMissLocked(tx, owner, input.template, revision, {
      retryFailed: true,
      now: sampledAt,
      capabilities: buildTargetCapabilities,
    });
    // The tag moved past a finished rebuild: resolve it again.
    if (rebuild.kind === "rebuilt") throw new PlacementChanged();
    if (rebuild.kind === "refused") throw rebuildRefusal(rebuild);
    if (rebuild.kind === "rebuilding")
      return {
        kind: "waitable",
        refusal: rebuildRefusal(rebuild),
        blocker: "image_rebuilding",
        context: placementContext,
      };
  }
  try {
    await requirePoolShareAcquisition(tx, owner, poolId, added);
  } catch (error) {
    return refuse(error);
  }
  const gate = options.gate ? await options.gate(tx, placementContext) : null;
  const excludedHostIds = gate?.excludedHostIds ?? [];
  const selected = await selectCandidate(tx, { ...query, excludedHostIds });
  if (!selected) {
    try {
      if (excludedHostIds.length > 0 && (await selectCandidate(tx, query)))
        throw poolReserved(await skippedReasons(tx, query));
      await placementCascade(tx, query, isFeasible);
    } catch (error) {
      return refuse(error);
    }
    throw new PlacementChanged();
  }
  requirePlacementPrincipals(tx, [owner.ownerId, context.pool.userId, selected.hostOwnerId]);
  // Owner was proven in the candidate JOIN, before taking exactly one H.
  const locked = await tx.$queryRaw<
    { id: string }[]
  >`SELECT id FROM sandbox_host WHERE id = ${selected.id} AND "userId" = ${selected.hostOwnerId} FOR UPDATE`;
  const observedAt = await hostDatabaseNow(tx);
  if (
    !locked[0] ||
    !(await candidateExists(
      tx,
      { ...query, now: observedAt, selectedId: selected.id, excludedHostIds },
      PLACEMENT_STAGES,
    ))
  )
    throw new PlacementChanged();
  await requirePoolMemberAcquisition(
    tx,
    {
      poolId,
      memberId: selected.memberId,
      hostId: selected.id,
      hostOwnerId: selected.hostOwnerId,
      newRoot: true,
    },
    added,
  );
  try {
    await gate?.accept(selected.id);
  } catch (error) {
    // The chosen host is reserved for an older head: a waitable refusal.
    if (waitableBlocker(error) === "reserved") return refuse(error);
    throw error;
  }
  // Reuse 3E's exact launch admission and parent locks, with pooled authority.
  const pinned = await poolHostRecheck(poolId, () =>
    resolveDirectPlacement(
      tx,
      owner,
      selected.id,
      `revision/${revision.id}`,
      poolId,
      observedAt,
      inputSizeOverrides(input),
      { revision, size },
      input.credential ?? null,
      query.nestedVirt,
    ),
  );
  return {
    ...pinned,
    hostId: selected.id,
    poolId,
    memberId: selected.memberId,
    poolOwnerId: context.pool.userId,
    originShareId: context.share?.id ?? null,
    acceptedGraceSeconds: context.pool.disconnectGraceSeconds,
  };
}

/** Shared create/read construction, after the caller has established pool visibility. */
export async function poolPlacementQuery(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: PlacementInput & { poolId: string },
  buildId?: string | null,
  inputSource: "request" | "stored" = "request",
) {
  const revision = await resolveTemplateRevision(tx, owner, input.template, inputSource);
  const size = resolveVmSize(
    {
      cpuCount: revision.cpuCount,
      memoryMiB: revision.memoryMiB,
      diskGiB: revision.defaultDiskGiB,
    },
    inputSizeOverrides(input),
  );
  assertDiskFitsImage(revision, size.diskGiB);
  return {
    viewer: viewerOf(owner),
    poolId: input.poolId,
    revision,
    size,
    now: await hostDatabaseNow(tx),
    lease: leaseRequestOf(input.timeoutMs ?? LEASE_DEFAULT_MS),
    plan: await imageFetchPlan(tx, owner.ownerId, revision),
    build: buildId ? await requireBuildPlacement(tx, owner.ownerId, buildId) : null,
    nestedVirt: resolveNestedVirt(input.nestedVirt, revision.nestedVirt),
    startup: await revisionNeedsStartup(tx, owner.ownerId, revision.id, buildId),
    credential: input.credential ?? null,
    egressMode: input.egressMode,
    tunnel: input.tunnel === true,
  } satisfies PlacementQuery;
}

/** The static stages a build's placement refuses with `template.build_no_builder`. */
const BUILD_TARGET_STAGES: readonly PlacementStage[] = [
  "enabled",
  "compatible",
  "builder",
  "lease",
];

/** The inputs of build acceptance (`requireBuildTarget`, `buildTargetCapabilities`). */
export type BuildTargetInput = {
  templateId: string;
  baseRevisionId: string;
  size: VmSize;
  timeoutMs: number;
  /** Capabilities a VM of the build's OUTPUT needs on the same target
   * (a community build's verify VM, or the creates a rebuild serves:
   * `publishedImageCapabilities()`). */
  outputRequires?: readonly string[];
};

/** The base revision acceptance reads (placement's revision shape). */
async function buildBase(tx: Prisma.TransactionClient, ownerId: string, baseRevisionId: string) {
  return tx.sandboxTemplateRevision.findFirst({
    where: { id: baseRevisionId, userId: ownerId },
    select: {
      id: true,
      incusFingerprint: true,
      architecture: true,
      manifestDigest: true,
      requiredCapabilities: true,
    },
  });
}

/** The static pool query build acceptance evaluates (one snapshot each). */
async function buildTargetSql(
  tx: Prisma.TransactionClient,
  owner: Principal,
  poolId: string,
  revision: NonNullable<Awaited<ReturnType<typeof buildBase>>>,
  build: BuildTargetInput,
) {
  const query: PlacementQuery = {
    viewer: viewerOf(owner),
    poolId,
    revision,
    size: build.size,
    now: await hostDatabaseNow(tx),
    lease: leaseRequestOf(build.timeoutMs),
    build: await buildPlacementOf(tx, owner.ownerId, build.templateId),
  };
  const sql = placementSql(query);
  // A host between hello and admission (`admissionRuntime` cleared by every
  // hello, set again by `host.admission`) has no admitted features yet.
  const pending = PrismaValue.sql`(${sql.stages.enabled}) AND h."admissionRuntime" IS NULL`;
  const builders = AND(BUILD_TARGET_STAGES.map((stage) => PrismaValue.sql`(${sql.stages[stage]})`));
  return { query, sql, pending, builders };
}

/**
 * The capability verdict of build acceptance (imgcap I3), computed on its
 * own so no other refusal can stand in for it: the capability the target
 * lacks, or null when both obligations hold.
 * - Base: some candidate that passes the canonical build-target stages
 *   (builder for this owner, compatible, lease) can create from the base.
 *   Unknown never refuses: a member (or the direct host) with no hello on
 *   this connection counts; a connected one between hello and admission
 *   counts by its hello. With no eligible builder at all a requirement is
 *   not met.
 * - Output: some enabled member of the target can create from the output
 *   (`targetHasCapabilities`; no builder needed, e.g. a verify VM).
 * Every new build insertion uses it: `requireBuildTarget` (user and community
 * builds) after its ordinary checks, and system rebuild-on-miss directly
 * (rebuild.ts), which refuses on any non-null verdict.
 */
export async function buildTargetCapabilities(
  tx: Prisma.TransactionClient,
  owner: Principal,
  target: { poolId: string | null; requestedHostId: string | null },
  build: BuildTargetInput,
): Promise<string | null> {
  const base = await buildBase(tx, owner.ownerId, build.baseRevisionId);
  const required = base?.requiredCapabilities ?? [];
  if (required.length > 0) {
    if (target.poolId === null) {
      const host = await tx.sandboxHost.findFirst({
        where: {
          id: target.requestedHostId ?? "",
          userId: owner.ownerId,
          deletionRequestedAt: null,
        },
        select: { daemonFeatures: true, admissionRuntime: true },
      });
      if (host && host.admissionRuntime !== null) {
        if (hostImageFeatures(host.daemonFeatures)?.build !== true) return required[0] ?? null;
        const missing = missingHostCapability(host.daemonFeatures, required);
        if (missing) return missing;
      }
    } else if (base) {
      const { sql, pending, builders } = await buildTargetSql(
        tx,
        owner,
        target.poolId,
        base,
        build,
      );
      const capable = await tx.$queryRaw<{ ok: number }[]>`
        SELECT 1 AS ok ${sql.from} WHERE ${sql.where([])}
          AND (((${builders}) AND (${sql.stages.hostCapability}))
            OR ((${pending}) AND (h.status <> 'CONNECTED' OR (${sql.stages.hostCapability}))))
        LIMIT 1`;
      if (capable.length === 0) return required[0] ?? null;
    }
  }
  const output = build.outputRequires ?? [];
  if (output.length > 0 && !(await targetHasCapabilities(tx, owner.ownerId, target, output)))
    return output[0] ?? null;
  return null;
}

/**
 * Build acceptance (plan template-builds §4): refuse up front, with the same
 * `template.build_no_builder` and hints, a build whose VM no host could ever
 * take, instead of accepting it and failing it at placement
 * (`build_placement_failed`). In a pool that is a visible, enabled,
 * compatible member that builds for this owner (own, or a consenting foreign
 * builder under the owner's opt-in) and whose lease path holds the build
 * lease; on a direct target, the own host's `image.build` and lease ceiling.
 * Static only: no connectivity, load or image availability is read. A host
 * between hello and admission (`admissionRuntime` cleared by every hello,
 * set again by `host.admission`) has no admitted features yet, so it counts
 * as a possible builder: unknown never refuses. The caller holds owner
 * placement (the build inputs' writers take it); placement re-checks it all.
 */
export async function requireBuildTarget(
  tx: Prisma.TransactionClient,
  owner: Principal,
  target: { poolId: string | null; requestedHostId: string | null },
  build: BuildTargetInput,
): Promise<void> {
  const lease = leaseRequestOf(build.timeoutMs);
  // imgcap I3: after the ordinary builder/lease checks, the same capability
  // verdict a system rebuild uses (`buildTargetCapabilities`).
  const capabilities = async () => {
    const missing = await buildTargetCapabilities(tx, owner, target, build);
    if (missing) throw hostCapabilityMissing(missing);
  };
  if (target.poolId === null) {
    const host = await tx.sandboxHost.findFirst({
      where: { id: target.requestedHostId ?? "", userId: owner.ownerId, deletionRequestedAt: null },
      select: { daemonFeatures: true, admissionRuntime: true, daemonMaxLeaseMs: true },
    });
    // A retry reuses its last target without re-resolving it: a host deleted
    // since is gone for good.
    if (!host) throw hostNotFound();
    if (host.admissionRuntime === null) return;
    if (hostImageFeatures(host.daemonFeatures)?.build !== true)
      throw buildNoBuilder({ builder: true, capture_policy: false, lease: false });
    await capabilities();
    // The direct path's limit, as resolvePlacement applies it to a build.
    const limit = effectiveLeaseLimit({
      deployment: deploymentLeaseMaxMs(),
      host: host.daemonMaxLeaseMs,
      pool: null,
      memberMaxLeaseMs: null,
      requesterId: owner.ownerId,
    });
    try {
      requireLeaseWithinPolicy(lease, limit);
    } catch {
      throw buildNoBuilder({ builder: false, capture_policy: false, lease: true });
    }
    return;
  }
  const revision = await buildBase(tx, owner.ownerId, build.baseRevisionId);
  if (!revision) throw new ORPCError("NOT_FOUND");
  // One statement, one snapshot: an admission committing mid-check cannot
  // make a host look neither pending nor admitted.
  const { query, sql, pending, builders } = await buildTargetSql(
    tx,
    owner,
    target.poolId,
    revision,
    build,
  );
  const rows = await tx.$queryRaw<{ ok: number }[]>`
    SELECT 1 AS ok ${sql.from} WHERE ${sql.where([])}
      AND ((${builders}) OR (${pending}))
    LIMIT 1`;
  if (rows.length === 0) throw buildNoBuilder(await buildSkipped(tx, query));
  await capabilities();
}

/** Diagnose why no host passes every stage; always throws. Capacity refusals
 * carry the static `skipped` hints (§3), computed over visible hosts only. */
async function placementCascade(
  tx: Prisma.TransactionClient,
  query: PlacementQuery,
  feasible: () => Promise<boolean>,
) {
  const passes = (stage: PlacementStage | null) => candidateExists(tx, query, stagesThrough(stage));
  const skipped = () => skippedReasons(tx, query);
  if (!(await passes(null))) throw new ORPCError("FORBIDDEN");
  // Every visible member is disabled: configuration, never outwaited.
  if (!(await passes("enabled"))) throw poolUnavailable(false);
  if (!(await passes("compatible"))) throw poolNoCompatibleHost();
  if (!(await passes("builder"))) throw buildNoBuilder(await buildSkipped(tx, query));
  if (!(await passes("nestedVirt"))) throw unsupportedCapability("nested_virt");
  // No visible host runs start/ready commands: static, like `compatible`.
  if (!(await passes("startup"))) throw poolNoCompatibleHost();
  // No visible host runs tunnels for this owner: typed, never a wait.
  if (!(await passes("tunnel"))) throw tunnelRefused("tunnel_no_host");
  if (!(await passes("credentialOwner"))) throw credentialError("credential.host_forbidden");
  // No visible host can create from this image with its own identity:
  // static (a host update lifts it), never a wait.
  if (!(await passes("hostCapability")))
    throw hostCapabilityMissing(query.revision.requiredCapabilities[0] ?? "unknown");
  if (!(await passes("templateKnown"))) throw templateUnavailable();
  if (!(await passes("online"))) throw poolUnavailable(await feasible(), await skipped());
  // Online members exist but none holds an active egress guard lease. A
  // fresh create refuses (admitCapacityWait never queues it); a waiting
  // create keeps waiting (`unavailable`).
  if (!(await passes("guard"))) throw egressRefused("egress_guard_unavailable");
  // Waitable: a daemon upgrade can bring the capability.
  if (!(await passes("credentialCapability")))
    throw poolUnavailable(await feasible(), await skipped());
  if (!(await passes("templateCurrent"))) throw templateImageMissing();
  if (!(await passes("lease")))
    throw query.build
      ? buildNoBuilder(await buildSkipped(tx, query))
      : leaseExceedsPolicy(await maxPathLimit(tx, query, stagesThrough("templateCurrent")));
  if (!(await passes("perVm"))) throw vmSizeUnsupported();
  for (const [stage, reason] of [
    ["storagePresent", "storage"],
    ["ram", "ram"],
    ["ceiling", "ceiling"],
    ["vcpu", "vcpu"],
    ["disk", "disk"],
  ] as const)
    if (!(await passes(stage))) throw poolFull(reason, await feasible(), await skipped());
  for (const [stage, resource] of [
    ["memberMemory", "memory"],
    ["memberVcpu", "vcpu"],
  ] as const)
    if (!(await passes(stage))) throw memberQuota(resource, await feasible(), await skipped());
}

/** Final suffix, after outbox. G held through commit protects membership;
 * H protects availability. Recheck both predicates
 * rather than relying on SELECT FOR SHARE to re-evaluate a prior query (B-2). */
export async function lockPlacementSuffix(
  tx: Prisma.TransactionClient,
  owner: Principal,
  placement: PlacedResult,
) {
  const revision = placement.revision;
  if (placement.imageFetch) {
    // The placement relies on a fetch: lock the stored artifact (S3) or
    // re-check an owned current source (peer) at the availability position.
    if (
      !(await lockImageFetchSuffix(
        tx,
        owner.ownerId,
        placement.imageFetch,
        placement.hostId,
        await hostDatabaseNow(tx),
      ))
    )
      throw new PlacementChanged();
  }
  const availability = placement.imageFetch
    ? [{ id: "image-fetch" }]
    : await tx.$queryRaw<{ id: string }[]>`
    SELECT a.id FROM sandbox_template_availability a JOIN sandbox_host h ON h.id = a."hostId"
    WHERE a."revisionId" = ${revision.id} AND a."hostId" = ${placement.hostId}
      AND a."userId" = ${owner.ownerId} AND a."hostOwnerId" = ${placement.hostOwnerId} AND a.status = 'AVAILABLE'
      AND a."localFingerprint" = ${revision.incusFingerprint}
      AND a.architecture = ${revision.architecture} AND a."manifestDigest" = ${revision.manifestDigest}
      AND a."verifiedConnectionEpoch" = h."connectionEpoch"
      AND ${foreignCopyUsableSql(owner.ownerId, revision.incusFingerprint)} FOR SHARE OF a`;
  if (!availability[0]) throw new PlacementChanged();
  if (placement.memberId) {
    const member = await tx.$queryRaw<{ id: string }[]>`SELECT id FROM sandbox_pool_member
      WHERE id = ${placement.memberId} AND "userId" = ${placement.poolOwnerId}
        AND "hostOwnerId" = ${placement.hostOwnerId}
        AND "poolId" = ${placement.poolId} AND "sandboxHostId" = ${placement.hostId}
        AND enabled = true AND "removedAt" IS NULL FOR SHARE`;
    if (!member[0]) throw new PlacementChanged();
  }
}

function inputSizeOverrides(input: VmSizeOverrides & { diskGiB?: number }) {
  return { cpuCount: input.cpuCount, memoryMiB: input.memoryMiB, diskGiB: input.diskGiB };
}
