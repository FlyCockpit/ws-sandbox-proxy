import type { Prisma } from "@wssp/db";
import { CAPACITY_WAIT_MAX_MS } from "@wssp/sandbox-contracts";
import { templateBuildLeaseMs } from "./config";

/** The same frozen create input drives dispatch and the placement explanation. */
export function buildCreateInput(
  build: {
    baseRevisionId: string;
    poolId: string | null;
    requestedHostId: string | null;
    cpuCount: number;
    memoryMiB: number;
    diskGiB: number;
    egressRequest: Prisma.JsonValue | null;
    timeoutMinutes: number;
    waitForCapacityMs: number | null;
  },
  key: string,
  captureWindowMinutes: number,
) {
  const egress = build.egressRequest as {
    mode?: string;
    domains?: string[];
    cidrs?: string[];
  } | null;
  return {
    template: `revision/${build.baseRevisionId}`,
    ...(build.poolId
      ? { poolId: build.poolId }
      : { sandboxHostId: build.requestedHostId ?? undefined }),
    cpuCount: build.cpuCount,
    memoryMiB: build.memoryMiB,
    diskGiB: build.diskGiB,
    idempotencyKey: key,
    timeoutMs: templateBuildLeaseMs(build.timeoutMinutes, captureWindowMinutes),
    lifecycle: { onTimeout: "kill" as const },
    guestSudo: false,
    nestedVirt: false,
    ...(build.waitForCapacityMs !== null
      ? { waitForCapacityMs: Math.min(build.waitForCapacityMs, CAPACITY_WAIT_MAX_MS) }
      : {}),
    ...(egress
      ? {
          egress: {
            mode: egress.mode === "open" ? ("open" as const) : ("allowlist" as const),
            domains: egress.domains ?? [],
            cidrs: egress.cidrs ?? [],
          },
        }
      : {}),
  };
}
