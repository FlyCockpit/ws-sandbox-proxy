import prisma, { type Prisma } from "@wssp/db";
import { forEachPage, keysetWhere } from "../lib/pagination";
/** Bounded reaping on the existing cleanup schedule; predicates rechecked at delete. */
export async function sweepHostAccessRetention(now = new Date(), batch = 500) {
  const limit = Math.min(1000, Math.max(1, batch));
  await prisma.hostQueuedCommand.updateMany({
    where: { state: "QUEUED", expiresAt: { lte: now } },
    data: { state: "EXPIRED", decidedAt: now },
  });
  const decidedBefore = new Date(now.getTime() - 7 * 86400000);
  const queuedWhere: Prisma.HostQueuedCommandWhereInput = {
    state: { not: "QUEUED" },
    OR: [{ decidedAt: { lt: decidedBefore } }, { expiresAt: { lt: decidedBefore } }],
  };
  const queued = await prisma.hostQueuedCommand.findMany({
    where: queuedWhere,
    orderBy: { id: "asc" },
    take: limit,
    select: { id: true },
  });
  const queuedDeleted = queued.length
    ? (
        await prisma.hostQueuedCommand.deleteMany({
          where: { AND: [queuedWhere, { id: { in: queued.map((r) => r.id) } }] },
        })
      ).count
    : 0;
  const auditWhere = { createdAt: { lt: new Date(now.getTime() - 90 * 86400000) } };
  const audit = await prisma.hostAuditEvent.findMany({
    where: auditWhere,
    orderBy: { id: "asc" },
    take: limit,
    select: { id: true },
  });
  const auditDeleted = audit.length
    ? (
        await prisma.hostAuditEvent.deleteMany({
          where: { ...auditWhere, id: { in: audit.map((r) => r.id) } },
        })
      ).count
    : 0;
  // Expired idempotency receipts: host file receipts (7 days after creation)
  // and MCP setup receipts (24 hours). Keyset batches that delete as they go;
  // the expiry predicate is rechecked at delete time.
  const fileReceipts = await sweepExpiredReceipts(prisma.hostFileReceipt, now, limit);
  const setupReceipts = await sweepExpiredReceipts(prisma.mcpSetupReceipt, now, limit);
  const endedBefore = new Date(now.getTime() - 30 * 86400000);
  const updates = await prisma.sandboxHostUpdate.findMany({
    where: { endedAt: { lt: endedBefore } },
    orderBy: { id: "asc" },
    take: limit,
    select: { id: true },
  });
  if (updates.length)
    await prisma.sandboxHostUpdate.deleteMany({
      where: { id: { in: updates.map((row) => row.id) }, endedAt: { lt: endedBefore } },
    });
  const batches = await prisma.sandboxHostUpdateBatch.findMany({
    where: { endedAt: { lt: endedBefore } },
    orderBy: { id: "asc" },
    take: limit,
    select: { id: true },
  });
  if (batches.length)
    await prisma.sandboxHostUpdateBatch.deleteMany({
      where: { id: { in: batches.map((row) => row.id) }, endedAt: { lt: endedBefore } },
    });
  return { queued: queuedDeleted, audit: auditDeleted, fileReceipts, setupReceipts };
}

type ExpiringReceipts = {
  findMany(args: {
    where: { expiresAt: { lte: Date }; id?: { gt: string } };
    orderBy: { id: "asc" };
    take: number;
    select: { id: true };
  }): Promise<{ id: string }[]>;
  deleteMany(args: {
    where: { expiresAt: { lte: Date }; id: { in: string[] } };
  }): Promise<{ count: number }>;
};

async function sweepExpiredReceipts(model: ExpiringReceipts, now: Date, limit: number) {
  let deleted = 0;
  const where = { expiresAt: { lte: now } };
  await forEachPage(
    ({ take, afterId }) =>
      model.findMany({
        where: { ...where, ...keysetWhere(afterId) },
        orderBy: { id: "asc" },
        take,
        select: { id: true },
      }),
    limit,
    async (rows) => {
      deleted += (
        await model.deleteMany({ where: { ...where, id: { in: rows.map((r) => r.id) } } })
      ).count;
    },
  );
  return deleted;
}
