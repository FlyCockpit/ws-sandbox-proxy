import type { Prisma } from "@wssp/db";

/**
 * The owner placement lock (advisory, transaction-scoped). A leaf module: the
 * worker's maintenance jobs take it too and must not import the server-env
 * placement graph (`apps/worker/src/worker-env-boundary.test.ts`).
 */
export async function lockOwnerPlacement(tx: Prisma.TransactionClient, ownerId: string) {
  await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${ownerId}, 31))`;
}
