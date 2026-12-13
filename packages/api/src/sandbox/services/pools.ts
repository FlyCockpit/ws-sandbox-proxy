import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { lockOwnerForAdmission, poolGrantHolderIds } from "@wssp/db/account-deletion";
import { type AuthorityChangeHold, holdAuthorityChange } from "@wssp/db/authority";
import type { z } from "zod";
import { cursorPage, pageTake, withCursor } from "../../lib/pagination";
import { isPrismaUniqueViolation } from "../../lib/prisma-errors";
import {
  lockServiceCredential,
  lockServiceWritePolicy,
  renewServiceTicketAfterOwnChange,
  serviceProcedure,
  serviceResourceFilter,
} from "../../lib/sdk-key-access";
import type { ServiceAction } from "../../lib/service-scopes";
import { consumeSandboxWriteBudget } from "../budgets";
import { publicCapacityBlocker } from "../capacity-queue";
import type { Principal } from "../contracts";
import { lockOwnerPlacement } from "../direct-placement";
import { hostNotFound, poolNotFound } from "../errors";
import { lockHostForSandboxOperation } from "../host-admission";
import {
  deploymentLeaseMaxMs,
  leasePathJoinSql,
  pathLimitSql,
  poolLeaseViews,
  pullInDeadlineSql,
} from "../lease-policy";
import type {
  addPoolMemberInput,
  createPoolInput,
  listPoolMembersInput,
  listPoolQueueInput,
  listPoolsInput,
  poolIdInput,
  poolMemberInput,
  previewLeaseLoweringInput,
  updatePoolInput,
  updatePoolMemberInput,
} from "../pool-input";
import { lockPoolGraph, MAX_ACTIVE_POOL_MEMBERSHIPS } from "../pool-locks";
import { poolSelect, visiblePool } from "../pool-visibility";
import { isApiPoolWriteActor, setupActorOf, viewerOf } from "../principal-kinds";
import { lockCurrentHostEpoch, RelayFenceRejected, requireRelayFence } from "../relay-fence";
import {
  type SetupOutcome,
  type SetupReceiptRequest,
  type SetupWriteOptions,
  withSetupReceipt,
} from "../setup-receipts";
import { notifySharingAccessChanged } from "../sharing-access";
import { lockSharingPrincipals, withSharingAuthorityChange } from "../sharing-authority";
import { consumeLeasePreview } from "../sharing-budgets";

export const listPools = serviceProcedure(
  { action: "pools.list" },
  async (owner: Principal, input: z.infer<typeof listPoolsInput>) => {
    const rows = await prisma.sandboxPool.findMany({
      where: withCursor(
        { ...serviceResourceFilter(owner, "pool"), deletedAt: null },
        "createdAt",
        input.cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
      select: poolSelect,
    });
    return cursorPage(rows, input.limit, "createdAt");
  },
);

export type PoolCardSummary = {
  /** Active member hosts, and how many of them take new sandboxes. */
  hosts: { total: number; enabled: number; connected: number };
  /** People the pool is shared with. */
  people: number;
  /** Summed host budgets of enabled members (member caps applied to contributed hosts). */
  capacity: { memoryMiB: number; vcpu: number };
  /** The longest lifetime any path through this pool allows (the create path's own answer). */
  lease: { maxTimeoutMs: number; timeoutZero: boolean };
};

/**
 * The owner's pool cards: counts and aggregates for one page of their own
 * pools, in a constant number of queries. Aggregates only (no per-host or
 * per-person detail), the same numbers the pool's Hosts, People and Capacity
 * views already show the owner. Session plane only (the dashboard list).
 */
export async function poolCardSummaries(
  owner: Principal,
  pools: readonly { id: string; maxLeaseMs: number | null }[],
): Promise<Map<string, PoolCardSummary>> {
  const result = new Map<string, PoolCardSummary>();
  if (pools.length === 0) return result;
  const ids = pools.map((pool) => pool.id);
  const [members, shares, budgets, leases] = await Promise.all([
    prisma.sandboxPoolMember.groupBy({
      by: ["poolId", "enabled"],
      where: { poolId: { in: ids }, userId: owner.ownerId, removedAt: null },
      _count: { _all: true },
    }),
    prisma.share.groupBy({
      by: ["poolId"],
      where: { poolId: { in: ids }, ownerUserId: owner.ownerId },
      _count: { _all: true },
    }),
    prisma.$queryRaw<
      {
        poolId: string;
        memory: bigint | number | null;
        vcpu: bigint | number | null;
        connected: number;
      }[]
    >`
      SELECT m."poolId",
        sum(CASE WHEN m."hostOwnerId" = m."userId" OR m."memoryCapPercent" IS NULL
          THEN h."daemonMemoryBudgetMiB"
          ELSE h."daemonMemoryBudgetMiB"::bigint * m."memoryCapPercent" / 100 END)::bigint AS memory,
        sum(CASE WHEN m."hostOwnerId" = m."userId" OR m."vcpuCapPercent" IS NULL
          THEN h."daemonVcpuBudget"
          ELSE h."daemonVcpuBudget"::bigint * m."vcpuCapPercent" / 100 END)::bigint AS vcpu,
        (count(*) FILTER (WHERE h.status = 'CONNECTED'))::int AS connected
      FROM sandbox_pool_member m
      JOIN sandbox_host h ON h.id = m."sandboxHostId" AND h."userId" = m."hostOwnerId"
        AND h."deletionRequestedAt" IS NULL
      WHERE m."poolId" = ANY(${ids}::text[]) AND m."userId" = ${owner.ownerId}
        AND m."removedAt" IS NULL AND m.enabled
      GROUP BY m."poolId"
      LIMIT ${ids.length}`,
    poolLeaseViews(prisma, viewerOf(owner), pools),
  ]);
  for (const id of ids) {
    const count = (enabled: boolean) =>
      members.find((row) => row.poolId === id && row.enabled === enabled)?._count._all ?? 0;
    const budget = budgets.find((row) => row.poolId === id);
    result.set(id, {
      hosts: {
        total: count(true) + count(false),
        enabled: count(true),
        connected: budget?.connected ?? 0,
      },
      people: shares.find((row) => row.poolId === id)?._count._all ?? 0,
      capacity: { memoryMiB: Number(budget?.memory ?? 0), vcpu: Number(budget?.vcpu ?? 0) },
      lease: leases.get(id) ?? { maxTimeoutMs: 0, timeoutZero: false },
    });
  }
  return result;
}

export const getPool = serviceProcedure(
  { action: "pools.get", target: (input: z.infer<typeof poolIdInput>) => ({ poolId: input.id }) },
  async (owner: Principal, input) => {
    const pool = await visiblePool(prisma, owner, input.id);
    // Counts use exactly the member-page host/pool visibility, before paging.
    const memberCount = await prisma.sandboxPoolMember.count({
      where: { ...serviceResourceFilter(owner, "member"), poolId: pool.id, removedAt: null },
    });
    return { ...pool, memberCount };
  },
);

const memberSelect = {
  id: true,
  userId: true,
  poolId: true,
  sandboxHostId: true,
  enabled: true,
  removedAt: true,
  hostOwnerId: true,
  memoryCapPercent: true,
  vcpuCapPercent: true,
  maxLeaseMs: true,
  createdAt: true,
  updatedAt: true,
  Host: {
    select: {
      id: true,
      slug: true,
      label: true,
      draining: true,
      status: true,
      User: { select: { name: true } },
    },
  },
} satisfies Prisma.SandboxPoolMemberSelect;

export const listPoolMembers = serviceProcedure(
  {
    action: "pools.members",
    target: (input: z.infer<typeof listPoolMembersInput>) => ({ poolId: input.poolId }),
  },
  async (owner: Principal, input) => {
    await visiblePool(prisma, owner, input.poolId);
    const rows = await prisma.sandboxPoolMember.findMany({
      where: withCursor(
        { ...serviceResourceFilter(owner, "member"), poolId: input.poolId, removedAt: null },
        "createdAt",
        input.cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
      select: memberSelect,
    });
    return cursorPage(
      rows.map((row) => {
        if (!row.Host) throw poolNotFound();
        return { ...row, Host: row.Host };
      }),
      input.limit,
      "createdAt",
    );
  },
);

/**
 * `withSharingAuthorityChange` for a service body. The write itself is
 * authorized inside its transaction (`lockServiceCredential` under the key
 * lock, then the target under the body's locks). Its own hold moves the
 * owner's authority revision (also when the change fails), which the
 * request's read ticket would take for a concurrent revocation; so once the
 * hold settles the credential is re-authorized and the ticket renewed.
 */
async function ownSharingAuthorityChange<T>(
  ids: readonly string[],
  change: (holds: readonly AuthorityChangeHold[]) => Promise<T>,
  deletedPoolId?: () => string | undefined,
): Promise<T> {
  try {
    return await withSharingAuthorityChange(ids, change);
  } finally {
    await renewServiceTicketAfterOwnChange(deletedPoolId?.());
  }
}

/**
 * An MCP setup write's receipt (`setup-receipts.ts`): claimed after the
 * transaction's credential check and lock waits, inserted after the write,
 * both in the write's own transaction.
 */
type WriteReceipt<T> = {
  request: SetupReceiptRequest | undefined;
  outcome: (result: T) => SetupOutcome;
};
function receipted<T>(
  tx: Prisma.TransactionClient,
  owner: Principal,
  receipt: WriteReceipt<T> | undefined,
  stillAuthorized: () => void,
  work: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  return withSetupReceipt(
    tx,
    owner,
    receipt?.request,
    (result) => receipt?.outcome(result) ?? {},
    () => work(tx),
    stillAuthorized,
  );
}

async function poolWrite<T>(
  owner: Principal,
  action: ServiceAction,
  work: (tx: Prisma.TransactionClient) => Promise<T>,
  poolId?: string,
  receipt?: WriteReceipt<T>,
  onCommittedPoolDelete?: (poolId: string) => void,
) {
  await consumeSandboxWriteBudget(owner.ownerId, "pool");
  try {
    let deletedPoolId: string | undefined;
    return await ownSharingAuthorityChange(
      [owner.ownerId],
      async (holds) => {
        // A delete cascades the selected grants other owners hold to this
        // pool (read under the graph lock): hold those owners too, until this
        // transaction settles.
        const granteeHolds: AuthorityChangeHold[] = [];
        let committed = false;
        let result: T;
        try {
          result = await prisma.$transaction(async (tx) => {
            // Lock order: policy(shared) → owner → credential key → placement(31) → pool graph.
            await lockServiceWritePolicy(owner, tx);
            await lockOwnerForAdmission(tx, owner.ownerId);
            const stillAuthorized = await lockServiceCredential(owner, action, tx, holds);
            await lockOwnerPlacement(tx, owner.ownerId);
            // The target's graph lock is the body's last wait: take it before the
            // final credential check (the body re-takes it, a no-op in this tx).
            if (poolId) await lockPoolGraph(tx, [poolId]);
            const deleting =
              poolId !== undefined &&
              (action === "pools.delete" || action === "pools.deleteFromApi");
            const holders = deleting ? await poolGrantHolderIds(tx, { poolId }) : [];
            const written = await receipted(tx, owner, receipt, stillAuthorized, work);
            // The delete passed its own checks; its trigger removed these grants.
            for (const id of holders) granteeHolds.push(holdAuthorityChange({ ownerId: id }));
            return written;
          });
          committed = true;
        } finally {
          for (const hold of granteeHolds) hold.settle(committed);
        }
        if (poolId) {
          // The SQL transaction and setup receipt committed. Report the exact
          // subtraction before settling the request's authority hold.
          const pools = viewerOf(owner).allowedPoolIds;
          if (action === "pools.delete" && pools !== "allUsable" && pools.has(poolId)) {
            deletedPoolId = poolId;
            onCommittedPoolDelete?.(poolId);
          }
          notifySharingAccessChanged(poolId);
        }
        return result;
      },
      () => deletedPoolId,
    );
  } catch (error) {
    if (isPrismaUniqueViolation(error))
      throw new ORPCError("CONFLICT", { message: "Pool slug is already reserved." });
    throw error;
  }
}

/**
 * Pool setup is a browser-session or MCP-agent action (`setup:write`); API
 * keys and builds never reach it. True when the caller is an agent credential.
 */
function requireSetupActor(owner: Principal): boolean {
  const actor = setupActorOf(owner);
  if (actor === null)
    throw new ORPCError("FORBIDDEN", {
      message: "A browser session or an MCP credential with setup:write is required.",
    });
  return actor === "agent";
}

/** The sharing lifetime policy (`unlimitedLeaseForShares`) stays with people. */
function refuseNonBrowserSharingPolicy(
  nonBrowser: boolean,
  input: { unlimitedLeaseForShares?: unknown },
) {
  if (nonBrowser && input.unlimitedLeaseForShares !== undefined)
    throw new ORPCError("FORBIDDEN", {
      message: "Only the pool owner, in the dashboard, can change the sharing lifetime policy.",
    });
}

type CreatePoolFields = z.infer<typeof createPoolInput>;
type UpdatePoolFields = { id: string } & Partial<Omit<z.infer<typeof updatePoolInput>, "id">>;

function insertPool(tx: Prisma.TransactionClient, owner: Principal, input: CreatePoolFields) {
  return tx.sandboxPool.create({ data: { ...input, userId: owner.ownerId }, select: poolSelect });
}

async function changePool(tx: Prisma.TransactionClient, owner: Principal, input: UpdatePoolFields) {
  // poolWrite holds the graph lock; sharing can allow use without ownership.
  await visiblePool(tx, owner, input.id);
  return tx.sandboxPool.update({
    where: { id: input.id, userId: owner.ownerId },
    data: {
      slug: input.slug,
      label: input.label,
      ownHostsOnly: input.ownHostsOnly,
      preferOwnHosts: input.preferOwnHosts,
      capacityWaitMaxMs: input.capacityWaitMaxMs,
      capacityQueuePerKeyMax: input.capacityQueuePerKeyMax,
      capacityQueuePerOwnerMax: input.capacityQueuePerOwnerMax,
      disconnectGraceSeconds: input.disconnectGraceSeconds,
      // The graph lock serializes lease-policy reads; poolWrite wakes the pull-in sweep.
      maxLeaseMs: input.maxLeaseMs,
      unlimitedLeaseForShares: input.unlimitedLeaseForShares,
      memberImageCacheMaxGiB: input.memberImageCacheMaxGiB,
    },
    select: poolSelect,
  });
}

async function markPoolDeleted(tx: Prisma.TransactionClient, owner: Principal, id: string) {
  await visiblePool(tx, owner, id);
  // The DB trigger clears future grants/invites; accepted work retains immutable origin.
  return tx.sandboxPool.update({
    where: { id, userId: owner.ownerId },
    data: { deletedAt: new Date() },
    select: poolSelect,
  });
}

export const createPool = serviceProcedure(
  { action: "pools.create" },
  async (owner: Principal, input: CreatePoolFields, options?: SetupWriteOptions) => {
    const agent = requireSetupActor(owner);
    refuseNonBrowserSharingPolicy(agent, input);
    if (agent && viewerOf(owner).allowedPoolIds !== "allUsable")
      throw new ORPCError("FORBIDDEN", {
        message:
          "This credential is limited to selected pools; creating pools needs access to all usable pools.",
      });
    return poolWrite(owner, "pools.create", (tx) => insertPool(tx, owner, input), undefined, {
      request: options?.receipt,
      outcome: (pool) => ({ poolId: pool.id }),
    });
  },
);

export const updatePool = serviceProcedure(
  {
    action: "pools.update",
    target: (input: z.infer<typeof updatePoolInput>) => ({ poolId: input.id }),
  },
  async (owner: Principal, input: z.infer<typeof updatePoolInput>, options?: SetupWriteOptions) => {
    refuseNonBrowserSharingPolicy(requireSetupActor(owner), input);
    // Owned and allowlisted before any budget or authority hold.
    await visiblePool(prisma, owner, input.id);
    return poolWrite(owner, "pools.update", (tx) => changePool(tx, owner, input), input.id, {
      request: options?.receipt,
      outcome: () => ({ poolId: input.id }),
    });
  },
);

export const deletePool = serviceProcedure(
  {
    action: "pools.delete",
    target: (input: z.infer<typeof poolIdInput>) => ({ poolId: input.id }),
  },
  async (
    owner: Principal,
    input: z.infer<typeof poolIdInput>,
    options?: SetupWriteOptions & { onCommittedPoolDelete?: (poolId: string) => void },
  ) => {
    requireSetupActor(owner);
    await visiblePool(prisma, owner, input.id);
    return poolWrite(
      owner,
      "pools.delete",
      (tx) => markPoolDeleted(tx, owner, input.id),
      input.id,
      {
        request: options?.receipt,
        outcome: () => ({ poolId: input.id }),
      },
      options?.onCommittedPoolDelete,
    );
  },
);

function requireApiPoolWriter(owner: Principal) {
  // An all-usable grant has no selected pool entry that deletion can remove.
  // poolWrite revalidates this same grant under the credential lock.
  if (!isApiPoolWriteActor(owner) || viewerOf(owner).allowedPoolIds !== "allUsable")
    throw new ORPCError("FORBIDDEN", {
      message: "Pool writes require an API key with access to all usable pools.",
    });
}

async function withPoolLease(
  tx: Prisma.TransactionClient,
  owner: Principal,
  pool: Awaited<ReturnType<typeof insertPool>>,
) {
  const leases = await poolLeaseViews(tx, viewerOf(owner), [pool]);
  return { ...pool, lease: leases.get(pool.id)! };
}

export const createPoolFromApi = serviceProcedure(
  { action: "pools.createFromApi" },
  async (
    owner: Principal,
    input: Omit<CreatePoolFields, "unlimitedLeaseForShares"> & {
      unlimitedLeaseForShares?: unknown;
    },
  ) => {
    requireApiPoolWriter(owner);
    refuseNonBrowserSharingPolicy(true, input);
    const { unlimitedLeaseForShares: _reserved, ...fields } = input;
    return poolWrite(owner, "pools.createFromApi", async (tx) =>
      withPoolLease(tx, owner, await insertPool(tx, owner, fields)),
    );
  },
);

export const updatePoolFromApi = serviceProcedure(
  {
    action: "pools.updateFromApi",
    target: (input: { id: string }) => ({ poolId: input.id }),
  },
  async (
    owner: Principal,
    input: Omit<UpdatePoolFields, "unlimitedLeaseForShares"> & {
      unlimitedLeaseForShares?: unknown;
    },
  ) => {
    requireApiPoolWriter(owner);
    refuseNonBrowserSharingPolicy(true, input);
    const { unlimitedLeaseForShares: _reserved, ...fields } = input;
    await visiblePool(prisma, owner, input.id);
    return poolWrite(
      owner,
      "pools.updateFromApi",
      async (tx) => withPoolLease(tx, owner, await changePool(tx, owner, fields)),
      input.id,
    );
  },
);

export const deletePoolFromApi = serviceProcedure(
  {
    action: "pools.deleteFromApi",
    target: (input: { id: string }) => ({ poolId: input.id }),
  },
  async (owner: Principal, input: { id: string }) => {
    requireApiPoolWriter(owner);
    await visiblePool(prisma, owner, input.id);
    return poolWrite(
      owner,
      "pools.deleteFromApi",
      async (tx) => {
        await markPoolDeleted(tx, owner, input.id);
        return { id: input.id, deleted: true as const };
      },
      input.id,
    );
  },
);

/**
 * An agent credential touches only its owner's pools and its own allowlisted
 * hosts: a shared-with-me pool is `poolNotFound` exactly like a missing one
 * (checked first, so the host answer never tells them apart), and a foreign
 * host, another account's host contributed to the pool, a host outside the
 * allowlist and a missing host are all `hostNotFound`. Disabling or removing
 * (`removingAuthority`) also reaches a host whose deletion was requested, as
 * for sessions. Pool owners keep contributed-host control in the dashboard.
 */
async function requireAgentMemberTarget(
  owner: Principal,
  input: z.infer<typeof poolMemberInput>,
  client: Prisma.TransactionClient,
  removingAuthority: boolean,
) {
  await visiblePool(client, owner, input.poolId);
  const host = await client.sandboxHost.findFirst({
    where: {
      AND: [
        serviceResourceFilter(owner, "host"),
        {
          id: input.sandboxHostId,
          ...(removingAuthority ? {} : { deletionRequestedAt: null }),
        },
      ],
    },
    select: { id: true },
  });
  if (!host) throw hostNotFound();
}

async function memberWrite<T>(
  owner: Principal,
  action: ServiceAction,
  input: z.infer<typeof poolMemberInput>,
  work: (tx: Prisma.TransactionClient) => Promise<T>,
  removingAuthority: boolean,
  receipt: WriteReceipt<T>,
) {
  const agent = requireSetupActor(owner);
  // Owned (and, for agents, allowlisted) targets before any budget or hold;
  // repeated under the locks below.
  if (agent) await requireAgentMemberTarget(owner, input, prisma, removingAuthority);
  else await visiblePool(prisma, owner, input.poolId);
  await consumeSandboxWriteBudget(owner.ownerId, "pool");
  // Owner may disable/remove a contributed host, but never alter its caps.
  const discovered = await prisma.sandboxHost.findUnique({
    where: { id: input.sandboxHostId },
    select: { userId: true },
  });
  if (!discovered) throw hostNotFound();
  const result = await ownSharingAuthorityChange([owner.ownerId], (holds) =>
    prisma.$transaction(async (tx) => {
      // Lock order: policy(shared) → owners → credential key → placement(31) → pool graph → host.
      await lockServiceWritePolicy(owner, tx);
      await lockSharingPrincipals(
        tx,
        [owner.ownerId, discovered.userId],
        removingAuthority ? [owner.ownerId] : [owner.ownerId, discovered.userId],
      );
      const stillAuthorized = await lockServiceCredential(owner, action, tx, holds);
      await lockOwnerPlacement(tx, owner.ownerId);
      await lockPoolGraph(tx, [input.poolId]);
      await visiblePool(tx, owner, input.poolId);
      if (
        discovered.userId !== owner.ownerId &&
        !(await tx.sandboxPoolMember.findFirst({
          where: {
            poolId: input.poolId,
            sandboxHostId: input.sandboxHostId,
            userId: owner.ownerId,
            hostOwnerId: discovered.userId,
            removedAt: null,
          },
          select: { id: true },
        }))
      )
        throw hostNotFound();
      try {
        if (removingAuthority) {
          const host = await lockCurrentHostEpoch(tx, input.sandboxHostId);
          requireRelayFence(host.userId === discovered.userId);
        } else await lockHostForSandboxOperation(tx, input.sandboxHostId, discovered.userId);
      } catch (error) {
        if (error instanceof RelayFenceRejected) {
          if (
            !(await tx.sandboxHost.findFirst({
              where: {
                id: input.sandboxHostId,
                userId: discovered.userId,
                ...(removingAuthority ? {} : { deletionRequestedAt: null }),
              },
              select: { id: true },
            }))
          )
            throw hostNotFound();
        }
        throw error;
      }
      if (agent) await requireAgentMemberTarget(owner, input, tx, removingAuthority);
      if (!removingAuthority) {
        const active = await tx.sandboxHost.findFirst({
          where: { id: input.sandboxHostId, userId: discovered.userId, deletionRequestedAt: null },
          select: { id: true },
        });
        if (!active) throw hostNotFound();
      }
      return receipted(tx, owner, receipt, stillAuthorized, work);
    }),
  );
  notifySharingAccessChanged(input.poolId);
  return result;
}

export const addPoolMember = serviceProcedure(
  {
    action: "pools.addMember",
    target: (input: z.infer<typeof addPoolMemberInput>) => ({ poolId: input.poolId }),
  },
  async (
    owner: Principal,
    input: z.infer<typeof addPoolMemberInput>,
    options?: SetupWriteOptions,
  ) => {
    if (requireSetupActor(owner)) await requireAgentMemberTarget(owner, input, prisma, false);
    if (
      !(await prisma.sandboxHost.findFirst({
        where: { id: input.sandboxHostId, userId: owner.ownerId, deletionRequestedAt: null },
        select: { id: true },
      }))
    )
      throw hostNotFound();
    return memberWrite(
      owner,
      "pools.addMember",
      input,
      async (tx) => {
        if (
          !(await tx.sandboxHost.findFirst({
            where: { id: input.sandboxHostId, userId: owner.ownerId },
            select: { id: true },
          }))
        )
          throw hostNotFound();
        const existing = await tx.sandboxPoolMember.findUnique({
          where: {
            poolId_sandboxHostId: { poolId: input.poolId, sandboxHostId: input.sandboxHostId },
          },
          select: { removedAt: true },
        });
        // N4: a re-activated membership never inherits a stale lease limit.
        const reactivating = existing?.removedAt != null;
        if (!existing || existing.removedAt !== null) {
          const poolCount = await tx.sandboxPoolMember.count({
            where: { poolId: input.poolId, removedAt: null },
          });
          const hostCount = await tx.sandboxPoolMember.count({
            where: { sandboxHostId: input.sandboxHostId, removedAt: null },
          });
          if (poolCount >= MAX_ACTIVE_POOL_MEMBERSHIPS || hostCount >= MAX_ACTIVE_POOL_MEMBERSHIPS)
            throw new ORPCError("CONFLICT", {
              message: "Membership limit reached. Remove pool memberships before retrying.",
            });
        }
        return tx.sandboxPoolMember.upsert({
          where: {
            poolId_sandboxHostId: { poolId: input.poolId, sandboxHostId: input.sandboxHostId },
          },
          create: { ...input, userId: owner.ownerId, hostOwnerId: owner.ownerId },
          update: {
            enabled: input.enabled,
            removedAt: null,
            maxLeaseMs: reactivating ? (input.maxLeaseMs ?? null) : input.maxLeaseMs,
          },
          select: memberSelect,
        });
      },
      false,
      {
        request: options?.receipt,
        outcome: () => ({
          poolId: input.poolId,
          hostId: input.sandboxHostId,
          enabled: input.enabled,
        }),
      },
    );
  },
);
export const updatePoolMember = serviceProcedure(
  {
    action: "pools.updateMember",
    target: (input: z.infer<typeof updatePoolMemberInput>) => ({ poolId: input.poolId }),
  },
  async (
    owner: Principal,
    input: z.infer<typeof updatePoolMemberInput>,
    options?: SetupWriteOptions,
  ) =>
    memberWrite(
      owner,
      "pools.updateMember",
      input,
      async (tx) => {
        const member = await tx.sandboxPoolMember.findFirst({
          where: {
            poolId: input.poolId,
            sandboxHostId: input.sandboxHostId,
            userId: owner.ownerId,
            removedAt: null,
          },
          select: { id: true, hostOwnerId: true },
        });
        if (!member) throw poolNotFound();
        // N2: a membership's lease limit belongs to the host owner. The pool
        // owner may disable or remove a contributed host, never set its limit
        // (the contributor uses contributePoolHost, which gates raises).
        if (input.maxLeaseMs !== undefined && member.hostOwnerId !== owner.ownerId)
          throw new ORPCError("FORBIDDEN", {
            message: "Only the host owner can set this membership's lifetime limit.",
          });
        return tx.sandboxPoolMember.update({
          where: { id: member.id },
          data: { enabled: input.enabled, maxLeaseMs: input.maxLeaseMs },
          select: memberSelect,
        });
      },
      input.enabled === false,
      {
        request: options?.receipt,
        outcome: () => ({
          poolId: input.poolId,
          hostId: input.sandboxHostId,
          enabled: input.enabled,
        }),
      },
    ),
);
export const removePoolMember = serviceProcedure(
  {
    action: "pools.removeMember",
    target: (input: z.infer<typeof poolMemberInput>) => ({ poolId: input.poolId }),
  },
  async (owner: Principal, input: z.infer<typeof poolMemberInput>, options?: SetupWriteOptions) =>
    memberWrite(
      owner,
      "pools.removeMember",
      input,
      async (tx) => {
        const result = await tx.sandboxPoolMember.updateMany({
          where: { ...input, userId: owner.ownerId, removedAt: null },
          data: { removedAt: new Date(), enabled: false },
        });
        if (result.count !== 1) throw poolNotFound();
        return { ok: true as const };
      },
      true,
      {
        request: options?.receipt,
        outcome: () => ({ poolId: input.poolId, hostId: input.sandboxHostId }),
      },
    ),
);

/** At most this many affected sandboxes are counted for a lowering preview. */
const LEASE_PREVIEW_CAP = 250;

/**
 * How many READY sandboxes a lowering would shorten: their lease path (§3.1)
 * is in scope and the deadline the host enforces lies beyond now plus the new
 * limit. Pool scope: the pool owner only. Member scope: the host owner only
 * (own-host member or a contribution). Read-only and bounded.
 */
export const previewLeaseLowering = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: z.infer<typeof previewLeaseLoweringInput>) => {
    // Owner-scoped procedure budget before any query (review #3).
    await consumeLeasePreview(owner.ownerId);
    const pool = await prisma.sandboxPool.findFirst({
      where: { id: input.poolId, deletedAt: null },
      select: { id: true, userId: true },
    });
    if (!pool) throw poolNotFound();
    if (input.scope === "pool" && pool.userId !== owner.ownerId) throw poolNotFound();
    if (input.scope === "member") {
      const member = await prisma.sandboxPoolMember.findFirst({
        where: {
          poolId: pool.id,
          sandboxHostId: input.sandboxHostId,
          hostOwnerId: owner.ownerId,
          removedAt: null,
        },
        select: { id: true },
      });
      if (!member) throw poolNotFound();
    }
    const now = new Date();
    const deployment = deploymentLeaseMaxMs();
    const rows = await prisma.$queryRaw<{ id: string }[]>`
      SELECT s.id FROM sandbox_instance s
      LEFT JOIN sandbox_host h ON h.id = s."sandboxHostId" AND h."userId" = s."hostOwnerId"
      ${leasePathJoinSql}
      WHERE s.state = 'READY' AND s."leaseExpiresAt" IS NOT NULL AND pool.id = ${pool.id}
        AND (${input.sandboxHostId ?? null}::text IS NULL OR m."sandboxHostId" = ${input.sandboxHostId ?? null})
        AND ${pullInDeadlineSql}
          - (LEAST(${pathLimitSql(deployment)}, ${input.maxLeaseMs}::int) * interval '1 millisecond') > ${now}
      ORDER BY s.id LIMIT ${LEASE_PREVIEW_CAP + 1}`;
    return {
      affected: Math.min(rows.length, LEASE_PREVIEW_CAP),
      more: rows.length > LEASE_PREVIEW_CAP,
      earliestEnd: rows.length > 0 ? new Date(now.getTime() + input.maxLeaseMs) : null,
    };
  },
);

const queueSelect = {
  id: true,
  seq: true,
  enqueuedAt: true,
  deadlineAt: true,
  lastBlocker: true,
  cpuCount: true,
  memoryMiB: true,
  diskGiB: true,
  User: { select: { name: true } },
} satisfies Prisma.SandboxCapacityWaitSelect;

/**
 * The pool owner's queue list (session only, owned pools only): requester
 * display name, size, waited since, deadline and blocker. Never the request
 * intent, env or key. Owners see but cannot cancel grantees' entries;
 * revoking the share fails them.
 */
export const listPoolQueue = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: z.infer<typeof listPoolQueueInput>) => {
    const pool = await visiblePool(prisma, owner, input.poolId);
    const rows = await prisma.sandboxCapacityWait.findMany({
      where: withCursor(
        { poolId: pool.id, poolOwnerId: owner.ownerId, state: "WAITING" as const },
        "enqueuedAt",
        input.cursor,
        "asc",
      ),
      orderBy: [{ enqueuedAt: "asc" }, { id: "asc" }],
      take: pageTake(input.limit),
      select: queueSelect,
    });
    const positions = rows.length
      ? await prisma.$queryRaw<{ id: string; position: number }[]>`
          SELECT w.id, (SELECT count(*) FROM sandbox_capacity_wait o
            WHERE o."poolId" = w."poolId" AND o.state = 'WAITING' AND o.seq <= w.seq)::int AS position
          FROM sandbox_capacity_wait w WHERE w.id = ANY(${rows.map((row) => row.id)}::text[])`
      : [];
    const page = cursorPage(rows, input.limit, "enqueuedAt");
    return {
      items: page.items.map((row) => ({
        id: row.id,
        requester: row.User.name,
        cpuCount: row.cpuCount,
        memoryMiB: row.memoryMiB,
        diskGiB: row.diskGiB,
        enqueuedAt: row.enqueuedAt,
        deadlineAt: row.deadlineAt,
        blocker: publicCapacityBlocker(row.lastBlocker),
        position: positions.find((entry) => entry.id === row.id)?.position ?? null,
      })),
      nextCursor: page.nextCursor,
    };
  },
);
