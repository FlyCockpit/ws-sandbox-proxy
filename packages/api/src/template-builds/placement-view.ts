import prisma, { type Prisma } from "@wssp/db";
import type { TemplateBuildPlacementDto } from "@wssp/sandbox-contracts";
import { reservedHostIds } from "../sandbox/capacity-queue";
import type { Principal } from "../sandbox/contracts";
import { explainBuildPlacement, poolPlacementQuery } from "../sandbox/pool-placement";
import { grantOf, viewerOf } from "../sandbox/principal-kinds";
import { readableMembers } from "../sandbox/services/sharing";
import { templateBuildsConfig } from "./config";
import { buildCreateInput } from "./create-input";
import { MAX_BUILD_PLACEMENT_ATTEMPTS, placementFailuresOf } from "./decide";
import { loadBuildPrincipal } from "./principal";

/** Detail-only diagnostics. The public/list projection carries no placement inputs. */
export async function buildPlacementView(
  viewer: Principal,
  buildId: string,
): Promise<TemplateBuildPlacementDto | undefined> {
  return prisma.$transaction(async (tx) => {
    // Diagnostics only: plain reads, never the owner placement lock (a polled
    // detail view must not serialize with this owner's creates).
    const build = await tx.sandboxTemplateBuild.findFirst({
      where: { id: buildId, userId: viewer.ownerId },
      select: {
        id: true,
        state: true,
        poolId: true,
        requestedHostId: true,
        placementAttempt: true,
        placementFailures: true,
        baseRevisionId: true,
        cpuCount: true,
        memoryMiB: true,
        diskGiB: true,
        timeoutMinutes: true,
        waitForCapacityMs: true,
        egressRequest: true,
        cancelRequestedAt: true,
      } satisfies Prisma.SandboxTemplateBuildSelect,
    });
    if (!build) return undefined;
    const grants = grantOf(viewer);
    const filter = viewerOf(viewer);
    const poolAllowed =
      build.poolId !== null &&
      (filter.allowedPoolIds === "allUsable" || filter.allowedPoolIds.has(build.poolId));
    const pool = poolAllowed
      ? await tx.sandboxPool.findFirst({
          where: {
            id: build.poolId ?? "",
            deletedAt: null,
            OR: [
              { userId: viewer.ownerId },
              { Shares: { some: { granteeUserId: viewer.ownerId, canUse: true } } },
            ],
          },
          select: { userId: true },
        })
      : null;
    const failures = placementFailuresOf(build.placementFailures);
    // The immutable pair is authoritative even before create's outcome transaction links it.
    const sandbox = await tx.sandbox.findFirst({
      where: { userId: viewer.ownerId, buildId, buildAttempt: build.placementAttempt },
      select: { id: true, sandboxHostId: true, state: true },
    });
    const ids = [
      ...new Set([
        ...failures.map((failure) => failure.hostId),
        ...(sandbox?.sandboxHostId ? [sandbox.sandboxHostId] : []),
      ]),
    ];
    // Mirror host/capacity and owner member reads. Shared-pool grantees get no foreign identity.
    // Both identity paths need hosts:read; without one there is no lookup at all
    // (an empty OR must never decide disclosure).
    const identity: Prisma.SandboxHostWhereInput[] = grants.has("hosts:read")
      ? [
          { userId: viewer.ownerId },
          ...(pool?.userId === viewer.ownerId && grants.has("pools:read")
            ? [
                {
                  PoolMemberships: {
                    some: readableMembers(viewer, build.poolId ?? "", viewer.ownerId),
                  },
                },
              ]
            : []),
        ]
      : [];
    const labels =
      ids.length && identity.length
        ? await tx.sandboxHost.findMany({
            where: {
              id: { in: ids },
              deletionRequestedAt: null,
              User: {
                deletionRequestedAt: null,
                OR: [
                  { banned: { not: true } },
                  { banned: null },
                  { banExpires: { lte: new Date() } },
                ],
              },
              AND: [
                { OR: identity },
                ...(filter.allowedHostIds === "allOwned"
                  ? []
                  : [
                      {
                        OR: [
                          { userId: { not: viewer.ownerId } },
                          { id: { in: [...filter.allowedHostIds] } },
                        ],
                      },
                    ]),
              ],
            },
            select: { id: true, label: true },
            take: MAX_BUILD_PLACEMENT_ATTEMPTS + 1,
          })
        : [];
    const names = new Map(labels.map((host) => [host.id, host.label]));
    const explainHosts = async (): Promise<Pick<
      TemplateBuildPlacementDto,
      "hosts" | "otherHostReasons"
    > | null> => {
      const principal = await loadBuildPrincipal(tx, buildId, viewer.ownerId);
      if (!principal || (principal.keyId !== null && principal.key === null)) return null;
      const input = buildCreateInput(
        build,
        "placement-view",
        templateBuildsConfig().captureWindowMinutes,
      );
      const query = await poolPlacementQuery(
        tx,
        principal,
        { ...input, poolId: build.poolId ?? "", egressMode: input.egress?.mode ?? "open" },
        buildId,
        "stored",
      );
      // The create's host allowlist intersected with the viewer's visibility.
      if (filter.allowedHostIds !== "allOwned") {
        const original = query.viewer.allowedHostIds;
        query.viewer = {
          ...query.viewer,
          allowedHostIds: new Set(
            [...filter.allowedHostIds].filter((id) => original === "allOwned" || original.has(id)),
          ),
        };
      }
      const wait =
        sandbox?.state === "WAITING_FOR_CAPACITY"
          ? await tx.sandboxCapacityWait.findUnique({
              where: { sandboxId: sandbox.id },
              select: { seq: true },
            })
          : null;
      const excludedHostIds = await reservedHostIds(tx, query.poolId, wait?.seq ?? null);
      return await explainBuildPlacement(
        tx,
        { ...query, excludedHostIds },
        {
          hostRead: grants.has("hosts:read"),
          poolRead: grants.has("pools:read"),
        },
      );
    };
    let hosts: TemplateBuildPlacementDto["hosts"] = null;
    let otherHostReasons: TemplateBuildPlacementDto["otherHostReasons"] = [];
    if (
      pool &&
      grants.has("pools:read") &&
      !build.cancelRequestedAt &&
      (build.state === "QUEUED" || build.state === "PLACING") &&
      (!sandbox?.sandboxHostId || sandbox.state === "WAITING_FOR_CAPACITY")
    ) {
      const explanation = await explainHosts().catch(() => null);
      hosts = explanation?.hosts ?? null;
      otherHostReasons = explanation?.otherHostReasons ?? [];
    }

    return {
      attempt: build.placementAttempt,
      maxAttempts: MAX_BUILD_PLACEMENT_ATTEMPTS,
      failures: failures.map((failure) => ({
        ...failure,
        hostId: names.has(failure.hostId) ? failure.hostId : null,
        hostLabel: names.get(failure.hostId) ?? null,
      })),
      host: sandbox?.sandboxHostId
        ? {
            id: names.has(sandbox.sandboxHostId) ? sandbox.sandboxHostId : null,
            label: names.get(sandbox.sandboxHostId) ?? null,
          }
        : null,
      waiting: sandbox?.state === "WAITING_FOR_CAPACITY",
      hosts,
      otherHostReasons,
    };
  });
}
