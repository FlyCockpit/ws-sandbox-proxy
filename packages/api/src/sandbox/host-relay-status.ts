import { isHostHeartbeatFresh } from "@wssp/config/host-status";
import type { Prisma } from "@wssp/db";
import type { HostDto } from "@wssp/sandbox-contracts";
import { hostJournalKeyAcknowledged } from "./idempotency";

export const hostRelayStatusSelect = {
  id: true,
  status: true,
  lastHeartbeatAt: true,
  connectionEpoch: true,
  inventoryAcknowledgedEpoch: true,
  journalKeyAcknowledgedEpoch: true,
  journalKeyVersion: true,
  journalKeyId: true,
  quarantinedAt: true,
  deletionRequestedAt: true,
  relayUpdateOnly: true,
} satisfies Prisma.SandboxHostSelect;

let localReconciled: ((hostId: string, epoch: number) => boolean) | undefined;

export function bindHostRelayStatus(read: NonNullable<typeof localReconciled>) {
  localReconciled = read;
}

/** A read-only observation. Per-operation dispatch can require more checks. */
export function hostRelayStatus(
  host: Prisma.SandboxHostGetPayload<{ select: typeof hostRelayStatusSelect }>,
  now = new Date(),
): NonNullable<HostDto["relayStatus"]> {
  if (host.deletionRequestedAt) return "deleting";
  if (host.status === "REVOKED") return "revoked";
  if (host.quarantinedAt) return "quarantined";
  if (host.status === "DISCONNECTED") return "offline";
  if (host.status === "STALE" || !isHostHeartbeatFresh(host.lastHeartbeatAt ?? null, now))
    return "stale";
  if (host.relayUpdateOnly) return "update_only";
  // Inventory can be ACKed before reconcile.complete, and the live socket
  // can be removed before the recorded connection changes.
  return localReconciled?.(host.id, host.connectionEpoch) &&
    host.inventoryAcknowledgedEpoch === host.connectionEpoch &&
    hostJournalKeyAcknowledged(host)
    ? "ready"
    : "reconciling";
}
