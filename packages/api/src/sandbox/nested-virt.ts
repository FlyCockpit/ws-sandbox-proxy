import { HOST_HEARTBEAT_STALE_AFTER_MS } from "@wssp/config/host-status";
import type { Prisma } from "@wssp/db";
import { hostUnavailable, unsupportedCapability } from "./errors";

/** Only admitted daemon facts can grant nesting. Foreign hosts need both flags. */
export function hostAdmitsNestedVirt(features: Prisma.JsonValue | null, foreign: boolean): boolean {
  return (
    features !== null &&
    typeof features === "object" &&
    !Array.isArray(features) &&
    features.nestedVirt === true &&
    (!foreign || features.nestedVirtForOthers === true)
  );
}

export function resolveNestedVirt(requested: boolean | undefined, revision: boolean): boolean {
  return requested ?? revision;
}

/** Reopen/cold reconnect retains the immutable requirement and rechecks consent under H. */
export async function requireNestedVirtHost(
  tx: Prisma.TransactionClient,
  ownerId: string,
  hostId: string,
) {
  const host = await tx.sandboxHost.findUnique({
    where: { id: hostId },
    select: {
      userId: true,
      status: true,
      connectionEpoch: true,
      admissionEpoch: true,
      inventoryAcknowledgedEpoch: true,
      lastHeartbeatAt: true,
      daemonFeatures: true,
    },
  });
  const now = (
    await tx.$queryRaw<{ now: Date }[]>`
    SELECT (clock_timestamp() AT TIME ZONE 'UTC')::timestamp(3) AS now
  `
  )[0]!.now;
  if (
    host?.status !== "CONNECTED" ||
    host.admissionEpoch !== host.connectionEpoch ||
    host.inventoryAcknowledgedEpoch !== host.connectionEpoch ||
    !host.lastHeartbeatAt ||
    now.getTime() - host.lastHeartbeatAt.getTime() < 0 ||
    now.getTime() - host.lastHeartbeatAt.getTime() > HOST_HEARTBEAT_STALE_AFTER_MS
  )
    throw hostUnavailable("Host has no current launch admission evidence.");
  if (!hostAdmitsNestedVirt(host.daemonFeatures, host.userId !== ownerId))
    throw unsupportedCapability("nested_virt");
}
