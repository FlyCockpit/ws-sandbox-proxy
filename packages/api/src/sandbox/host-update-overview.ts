import prisma, { type Prisma } from "@wssp/db";
import { helloUpdateSchema, RELEASE_GUARD_VERSION } from "@wssp/sandbox-contracts";
import { cursorPage, pageTake, withCursor } from "../lib/pagination";
import {
  compareHostVersions,
  hostUpdateBadge,
  hostUpdateBlockedReason,
  hostUpdateManualReason,
} from "./host-update-rules";
import { hostUpdateHostSelect, hostUpdateSelect, hostUpdates } from "./host-updates";

// Browser disclosure boundary: initiating session and owner stay server-side.
const batchViewSelect = {
  id: true,
  hostIds: true,
  position: true,
  targetVersion: true,
  state: true,
  stopReason: true,
  createdAt: true,
  updatedAt: true,
  endedAt: true,
} satisfies Prisma.SandboxHostUpdateBatchSelect;

export async function hostUpdateOverview(
  userId: string,
  input: { limit: number; cursor?: string },
) {
  const port = hostUpdates();
  const release = await port.release();
  const rows = await prisma.sandboxHost.findMany({
    where: withCursor({ userId, deletionRequestedAt: null }, "createdAt", input.cursor, "desc"),
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: pageTake(input.limit),
    select: {
      ...hostUpdateHostSelect,
      createdAt: true,
      Updates: {
        where: { endedAt: null },
        orderBy: { createdAt: "desc" },
        take: 1,
        select: hostUpdateSelect,
      },
    },
  });
  const hosts = await Promise.all(
    rows.map(async (host) => {
      const active = host.Updates.find((update) => !update.endedAt) ?? null;
      const lastEnded = await prisma.sandboxHostUpdate.findFirst({
        where: { hostId: host.id, userId, endedAt: { not: null } },
        orderBy: { createdAt: "desc" },
        select: hostUpdateSelect,
      });
      const parsed = helloUpdateSchema.safeParse(host.daemonUpdate);
      const update = parsed.success ? parsed.data : null;
      const blockedReason = hostUpdateBlockedReason(
        host,
        port.live(host.id, userId),
        release,
        !!active,
      );
      const updateAvailable =
        release.available &&
        !!host.daemonVersion &&
        compareHostVersions(host.daemonVersion, release.version) === -1;
      const badge = updateAvailable
        ? hostUpdateBadge(update, host.remoteUpdatePolicy, release)
        : null;
      return {
        id: host.id,
        createdAt: host.createdAt,
        hostId: host.id,
        label: host.label,
        version: host.daemonVersion,
        updateOnly: host.relayUpdateOnly,
        remote: update?.remote ?? null,
        policy: host.remoteUpdatePolicy,
        method: update?.method ?? null,
        underService: update?.underService ?? false,
        eligible: blockedReason === null,
        blockedReason,
        updateAvailable,
        badge,
        active,
        lastEnded,
        pendingAction: update?.pendingAction ?? null,
        guardVersion: update?.guardVersion ?? null,
        requiredGuardVersion: RELEASE_GUARD_VERSION,
        manualUpdate: hostUpdateManualReason(update) !== null,
        disabledReason: update?.disabledReason ?? null,
      };
    }),
  );
  const batch = await prisma.sandboxHostUpdateBatch.findFirst({
    where: { userId },
    orderBy: { createdAt: "desc" },
    select: batchViewSelect,
  });
  const page = cursorPage(hosts, input.limit, "createdAt");
  return {
    hosts: page.items,
    nextCursor: page.nextCursor,
    release: { version: release.version, available: release.available },
    batch,
  };
}
