import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { isCapacityWaitingOperation } from "@wssp/api/sandbox/capacity-queue";
import { withOperationWait } from "@wssp/api/sandbox/operation-waiters";
import { sdkGetOperation } from "@wssp/api/sandbox/sdk-reads";

/** GET /v1/operations/{id} and MCP operation_get: one operation read that
 * holds a pending read up to `waitMs` (long-poll). */
export async function readOperation(
  principal: ServicePrincipal,
  operationId: string,
  waitMs: number | undefined,
  signal?: AbortSignal,
  includeStatus = false,
) {
  return (
    await withOperationWait({
      ownerId: principal.ownerId,
      operationId,
      waitMs,
      signal,
      read: async () => {
        const operation = await sdkGetOperation(principal, operationId, includeStatus);
        // A create waiting for capacity can wait hours: answer at once
        // (no held waiter slot); the SDK polls it slowly with jitter.
        const waiting =
          operation.outcome === "pending" &&
          operation.kind === "CREATE_SANDBOX" &&
          (await isCapacityWaitingOperation(principal.ownerId, operationId));
        return { operation, waiting };
      },
      ready: ({ operation, waiting }) => waiting || operation.outcome !== "pending",
    })
  ).operation;
}
