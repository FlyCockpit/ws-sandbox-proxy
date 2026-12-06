import { randomBytes } from "node:crypto";
import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { lockOwnerForAdmission } from "@wssp/db/account-deletion";
import {
  type HelloUpdate,
  type HostUpdateOffer,
  type HostUpdateProgress,
  helloUpdateSchema,
  RELEASE_GUARD_VERSION,
} from "@wssp/sandbox-contracts";
import {
  cleanHostUpdateDetail,
  HOST_UPDATE_FINAL,
  type HostUpdateLive,
  type HostUpdateRelease,
  hostUpdateBlockedReason,
  hostUpdateDeadline,
  hostUpdatePhase,
  hostUpdateProgressAllowed,
} from "./host-update-rules";
import { lockHostByEpoch, requireRelayFence } from "./relay-fence";
import { requireCredentialMintSession } from "./sdk-key-mint";

export type HostUpdatePort = {
  release(): Promise<HostUpdateRelease>;
  /** Cache-only read that also starts a background refresh. */
  cachedRelease?(): HostUpdateRelease | null;
  live(hostId: string, userId: string): HostUpdateLive | null;
  send(hostId: string, userId: string, epoch: number, offer: HostUpdateOffer): boolean;
};
type RelaySender = {
  hostId: string;
  userId: string;
  connectionEpoch: number;
  isCurrent?: () => boolean;
};

let bridge: HostUpdatePort | undefined;
export function bindHostUpdates(port: HostUpdatePort) {
  bridge = port;
}
export function hostUpdates(): HostUpdatePort {
  if (!bridge) throw new ORPCError("SERVICE_UNAVAILABLE");
  return bridge;
}
export const hostUpdateHostSelect = {
  id: true,
  userId: true,
  label: true,
  status: true,
  lastHeartbeatAt: true,
  deletionRequestedAt: true,
  connectionEpoch: true,
  daemonVersion: true,
  daemonUpdate: true,
  remoteUpdatePolicy: true,
  relayUpdateOnly: true,
  liveCount: true,
} satisfies Prisma.SandboxHostSelect;
export const hostUpdateSelect = {
  id: true,
  hostId: true,
  fromVersion: true,
  toVersion: true,
  phase: true,
  reason: true,
  detail: true,
  createdAt: true,
  endedAt: true,
  deadlineAt: true,
} satisfies Prisma.SandboxHostUpdateSelect;

type BatchStepLink = {
  batchId: string;
  position: number;
  previousState: "PENDING" | "RETRYING_BUSY";
};

/**
 * Single lock-order rule for every path that reads or writes a host-update
 * batch or step:
 *
 *   advisory(wssp:host-update-batches:<userId>)
 *     -> owner row FOR SHARE (`lockOwnerForAdmission`)
 *       -> `sandbox_host_update_batch` row(s) FOR UPDATE (`ORDER BY id`)
 *         -> `sandbox_host` row FOR UPDATE (`lockHostByEpoch` / `SELECT ... FOR UPDATE`)
 *           -> `session` row FOR SHARE (`requireCredentialMintSession`, when sending)
 *             -> `sandbox_host_update_batch_step` row(s)
 *
 * Every entry point — `startAllHostUpdates`, `startHostUpdate`,
 * `sendClaimedHostUpdate` (including its failure and `UNAUTHORIZED` cleanup),
 * `applyHostUpdateProgress`, `advanceHostUpdateBatch` (including its post-send
 * transaction), `stopAllHostUpdates`, and the sweep (`expireHostUpdates` /
 * `advanceHostUpdateBatches`) — MUST call `lockOwnerUpdateBatches(tx, userId)`
 * first inside its transaction before taking any batch, host, session, or step
 * lock, and MUST lock `sandbox_host` before mutating any step row for that host
 * when the transaction also locks the host or updates `step.updateId` (because
 * `deleteHost` cascades `sandbox_host -> sandbox_host_update ->
 * sandbox_host_update_batch_step` outside the batch advisory lock). Taking the
 * per-owner transaction-scoped advisory lock first serializes batch creation,
 * stop, advancement, external claims, progress settlement, expiry, and failure
 * cleanup even when no `RUNNING` batch row exists yet, preventing `host -> batch`
 * and `step -> host` lock-order inversions and unlocked cleanup races.
 */
export async function lockOwnerUpdateBatches(tx: Prisma.TransactionClient, userId: string) {
  await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${`wssp:host-update-batches:${userId}`}, 0))`;
  await lockOwnerForAdmission(tx, userId);
}

async function lockOwnerRunningBatches(
  tx: Prisma.TransactionClient,
  userId: string,
  batchId?: string,
) {
  if (batchId)
    await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE "userId" = ${userId} AND (state = 'RUNNING' OR id = ${batchId}) ORDER BY id FOR UPDATE`;
  else
    await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE "userId" = ${userId} AND state = 'RUNNING' ORDER BY id FOR UPDATE`;
}

/** Caller holds `lockOwnerUpdateBatches` and `lockOwnerRunningBatches`, then takes H. */
export async function claimHostUpdate(
  tx: Prisma.TransactionClient,
  port: HostUpdatePort,
  input: {
    userId: string;
    sessionId: string;
    hostId: string;
    release: HostUpdateRelease;
    batchId?: string;
    batchStep?: BatchStepLink;
    now: Date;
  },
) {
  const locked = await tx.$queryRaw<
    { id: string }[]
  >`SELECT id FROM sandbox_host WHERE id = ${input.hostId} AND "userId" = ${input.userId} FOR UPDATE`;
  if (locked.length !== 1) throw new ORPCError("NOT_FOUND");
  const row = await tx.sandboxHost.findFirst({
    where: { id: input.hostId, userId: input.userId },
    select: hostUpdateHostSelect,
  });
  if (!row) throw new ORPCError("NOT_FOUND");
  const active = await tx.sandboxHostUpdate.findFirst({
    where: { hostId: row.id, endedAt: null },
    select: { id: true },
  });
  const live = port.live(row.id, input.userId);
  const blocked = hostUpdateBlockedReason(row, live, input.release, !!active, input.now);
  if (blocked || !live)
    throw new ORPCError("CONFLICT", { data: { code: blocked ?? "host_offline" } });
  const update = helloUpdateSchema.parse(row.daemonUpdate);
  const id = randomBytes(16).toString("base64url");
  const sha256 = input.release.artifacts[update.target]!;
  await tx.sandboxHostUpdate.create({
    data: {
      id,
      hostId: row.id,
      userId: input.userId,
      fromVersion: row.daemonVersion,
      toVersion: input.release.version,
      artifactSha256: sha256,
      rollbackAfterSecs: 180,
      deadlineAt: hostUpdateDeadline("REQUESTED", 180, input.now),
      batchId: input.batchId,
    },
    select: { id: true },
  });
  let linkedStep: BatchStepLink | undefined = input.batchStep;
  if (linkedStep) {
    await tx.sandboxHostUpdateBatchStep.updateMany({
      where: {
        batchId: linkedStep.batchId,
        position: linkedStep.position,
        userId: input.userId,
      },
      data: { state: "AWAITING_UPDATE", updateId: id },
    });
  } else if (!input.batchId) {
    // External single-host update rule: if the owner has a RUNNING batch with a
    // pending or busy-retrying step for this host, link that step directly to
    // this update row so batch advancement never infers outcomes from timestamps.
    const runningBatch = await tx.sandboxHostUpdateBatch.findFirst({
      where: { userId: input.userId, state: "RUNNING" },
      select: { id: true, position: true },
    });
    if (runningBatch) {
      const step = await tx.sandboxHostUpdateBatchStep.findFirst({
        where: {
          batchId: runningBatch.id,
          hostId: row.id,
          userId: input.userId,
          position: { gte: runningBatch.position },
          state: { in: ["PENDING", "RETRYING_BUSY"] },
        },
        select: { batchId: true, position: true, state: true },
      });
      if (step && (step.state === "PENDING" || step.state === "RETRYING_BUSY")) {
        linkedStep = { batchId: step.batchId, position: step.position, previousState: step.state };
        await tx.sandboxHostUpdateBatchStep.updateMany({
          where: { batchId: step.batchId, position: step.position, userId: input.userId },
          data: { state: "AWAITING_UPDATE", updateId: id },
        });
        if (step.position === runningBatch.position)
          await tx.sandboxHostUpdateBatch.updateMany({
            where: { id: runningBatch.id, userId: input.userId, state: "RUNNING" },
            data: { unavailableSince: null },
          });
      }
    }
  }
  return {
    id,
    hostId: row.id,
    userId: input.userId,
    sessionId: input.sessionId,
    epoch: live.connectionEpoch,
    batchId: input.batchId,
    linkedStep,
    offer: {
      type: "host.update.offer",
      updateId: id,
      version: input.release.version,
      sha256,
      requiredGuardVersion: RELEASE_GUARD_VERSION,
      rollbackAfterSecs: 180,
    } satisfies HostUpdateOffer,
  };
}
export type ClaimedHostUpdate = Awaited<ReturnType<typeof claimHostUpdate>>;

async function unlinkUnsentBatchStep(tx: Prisma.TransactionClient, claim: ClaimedHostUpdate) {
  if (claim.linkedStep)
    await tx.sandboxHostUpdateBatchStep.updateMany({
      where: {
        batchId: claim.linkedStep.batchId,
        position: claim.linkedStep.position,
        userId: claim.userId,
        updateId: claim.id,
        state: "AWAITING_UPDATE",
      },
      data: { state: claim.linkedStep.previousState, updateId: null },
    });
  // Also unlink any step linked after claimHostUpdate (e.g. without claim.linkedStep)
  // so deleting the unsent update row never strands AWAITING_UPDATE(updateId: null).
  await tx.sandboxHostUpdateBatchStep.updateMany({
    where: {
      userId: claim.userId,
      updateId: claim.id,
      state: "AWAITING_UPDATE",
    },
    data: { state: "PENDING", updateId: null },
  });
}

/** Lock order: `lockOwnerUpdateBatches` -> batch -> host -> initiating session -> step.
 * All failure and `UNAUTHORIZED` cleanup runs inside a locked transaction. */
export async function sendClaimedHostUpdate(
  port: HostUpdatePort,
  claim: ClaimedHostUpdate,
  release: HostUpdateRelease,
) {
  let sent = false;
  let unauthorizedError: unknown;
  const lockBatchId = claim.batchId ?? claim.linkedStep?.batchId;
  try {
    const result = await prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, claim.userId);
      await lockOwnerRunningBatches(tx, claim.userId, lockBatchId);
      const batch = claim.batchId
        ? await tx.sandboxHostUpdateBatch.findFirst({
            where: { id: claim.batchId, userId: claim.userId, state: "RUNNING" },
            select: { sessionId: true },
          })
        : null;
      const batchLive = !claim.batchId || (!!batch && batch.sessionId === claim.sessionId);
      const locked = await tx.$queryRaw<
        { id: string }[]
      >`SELECT id FROM sandbox_host WHERE id = ${claim.hostId} AND "userId" = ${claim.userId} FOR UPDATE`;
      const row =
        locked.length === 1
          ? await tx.sandboxHost.findFirst({
              where: { id: claim.hostId, userId: claim.userId },
              select: hostUpdateHostSelect,
            })
          : null;
      const active = await tx.sandboxHostUpdate.findFirst({
        where: {
          id: claim.id,
          hostId: claim.hostId,
          userId: claim.userId,
          phase: "REQUESTED",
          endedAt: null,
        },
        select: { id: true },
      });
      const live = port.live(claim.hostId, claim.userId);
      if (
        batchLive &&
        row &&
        active &&
        live?.connectionEpoch === claim.epoch &&
        !hostUpdateBlockedReason(row, live, release, false)
      ) {
        try {
          // Last blocking work before the effect. Use the shared durable-session
          // gate and database clock, retaining its SHARE lock through send.
          await requireCredentialMintSession(tx, claim.userId, claim.sessionId);
        } catch (error) {
          if (!(error instanceof ORPCError) || error.code !== "UNAUTHORIZED") throw error;
          await unlinkUnsentBatchStep(tx, claim);
          if (claim.batchId) {
            await tx.sandboxHostUpdateBatch.updateMany({
              where: { id: claim.batchId, userId: claim.userId, state: "RUNNING" },
              data: { state: "STOPPED", stopReason: "session_ended", endedAt: new Date() },
            });
            await tx.sandboxHostUpdateBatchStep.updateMany({
              where: {
                batchId: claim.batchId,
                userId: claim.userId,
                state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
              },
              data: { state: "STOPPED" },
            });
          } else {
            unauthorizedError = error;
          }
          await tx.sandboxHostUpdate.deleteMany({ where: { id: claim.id, phase: "REQUESTED" } });
          return false;
        }
        sent = port.send(claim.hostId, claim.userId, claim.epoch, claim.offer);
      }
      if (!sent) {
        await unlinkUnsentBatchStep(tx, claim);
        await tx.sandboxHostUpdate.deleteMany({ where: { id: claim.id, phase: "REQUESTED" } });
      } else
        await tx.hostAuditEvent.create({
          data: {
            userId: claim.userId,
            sandboxHostId: claim.hostId,
            actor: "PERSON",
            kind: "HOST_UPDATE_START",
            reason: claim.id,
          },
          select: { id: true },
        });
      return sent;
    });
    if (unauthorizedError) throw unauthorizedError;
    return result;
  } catch (error) {
    // The socket accepted the offer: retain its durable claim even if audit commit failed.
    if (sent) return true;
    if (error !== unauthorizedError) {
      await prisma.$transaction(async (tx) => {
        await lockOwnerUpdateBatches(tx, claim.userId);
        await lockOwnerRunningBatches(tx, claim.userId, lockBatchId);
        await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${claim.hostId} AND "userId" = ${claim.userId} FOR UPDATE`;
        await unlinkUnsentBatchStep(tx, claim);
        await tx.sandboxHostUpdate.deleteMany({ where: { id: claim.id, phase: "REQUESTED" } });
      });
    }
    throw error;
  }
}
export async function startHostUpdate(
  userId: string,
  hostId: string,
  sessionId: string,
  expectedVersion: string,
  port = hostUpdates(),
  now = new Date(),
) {
  const release = await port.release();
  if (release.available && release.version !== expectedVersion)
    throw new ORPCError("CONFLICT", { data: { code: "release_changed" } });
  const claim = await prisma.$transaction(async (tx) => {
    await lockOwnerUpdateBatches(tx, userId);
    await lockOwnerRunningBatches(tx, userId);
    return claimHostUpdate(tx, port, { userId, sessionId, hostId, release, now });
  });
  if (!(await sendClaimedHostUpdate(port, claim, release)))
    throw new ORPCError("CONFLICT", { data: { code: "host_offline" } });
  return { updateId: claim.id };
}

export async function storeHostUpdateState(sender: RelaySender, update: HelloUpdate) {
  return prisma.$transaction(async (tx) => {
    await lockOwnerForAdmission(tx, sender.userId);
    await lockHostByEpoch(tx, sender.hostId, sender.connectionEpoch, sender.userId);
    requireRelayFence(sender.isCurrent?.() !== false);
    const changed = await tx.sandboxHost.updateMany({
      where: { id: sender.hostId, userId: sender.userId, connectionEpoch: sender.connectionEpoch },
      data: { daemonUpdate: helloUpdateSchema.parse(update) },
    });
    return changed.count === 1;
  });
}

/** Resolves only after commit; the caller may ack a settled report then. */
export async function applyHostUpdateProgress(
  sender: RelaySender,
  frame: HostUpdateProgress,
  now = new Date(),
) {
  const nextPhase = hostUpdatePhase(frame.phase);
  const mayLinkBatchStep =
    nextPhase === "CONFIRMED" || nextPhase === "ROLLED_BACK" || nextPhase === "FAILED";
  return prisma.$transaction(async (tx) => {
    await lockOwnerUpdateBatches(tx, sender.userId);
    if (mayLinkBatchStep) await lockOwnerRunningBatches(tx, sender.userId);
    await lockHostByEpoch(tx, sender.hostId, sender.connectionEpoch, sender.userId);
    requireRelayFence(sender.isCurrent?.() !== false);
    for (let attempt = 0; attempt < 5; attempt++) {
      const row = await tx.sandboxHostUpdate.findFirst({
        where: { id: frame.updateId, hostId: sender.hostId, userId: sender.userId },
        select: {
          phase: true,
          toVersion: true,
          rollbackAfterSecs: true,
          deadlineAt: true,
          endedAt: true,
        },
      });
      if (!row) return { applied: false, settled: true };
      const phase = nextPhase;
      if (!hostUpdateProgressAllowed(row.phase, phase, row.endedAt, now))
        return { applied: false, settled: HOST_UPDATE_FINAL.has(row.phase) };
      const ended = HOST_UPDATE_FINAL.has(phase);
      const detail = frame.detail === undefined ? undefined : cleanHostUpdateDetail(frame.detail);
      const written = await tx.sandboxHostUpdate.updateMany({
        where: {
          id: frame.updateId,
          hostId: sender.hostId,
          userId: sender.userId,
          phase: row.phase,
        },
        data: {
          phase,
          reason: frame.reason ?? null,
          detail,
          // Download + verification share one budget; progress must not renew it.
          deadlineAt:
            row.phase === "DOWNLOADING" && phase === "VERIFYING"
              ? row.deadlineAt
              : hostUpdateDeadline(phase, row.rollbackAfterSecs, now),
          endedAt: ended ? now : null,
        },
      });
      if (written.count !== 1) continue;
      if (ended)
        await tx.hostAuditEvent.create({
          data: {
            userId: sender.userId,
            sandboxHostId: sender.hostId,
            actor: "AGENT",
            kind: "HOST_UPDATE_RESULT",
            state: frame.phase,
            reason: frame.reason ?? frame.phase,
          },
          select: { id: true },
        });
      if (mayLinkBatchStep) {
        // Explicit step linkage for a pre-existing (e.g. TIMED_OUT) update that
        // settles for the running batch's target version while the step is unlinked
        // or still on an unaccepted/busy-refused batch offer.
        const runningBatch = await tx.sandboxHostUpdateBatch.findFirst({
          where: { userId: sender.userId, state: "RUNNING" },
          select: { id: true, position: true, targetVersion: true },
        });
        if (runningBatch && runningBatch.targetVersion === row.toVersion) {
          const step = await tx.sandboxHostUpdateBatchStep.findFirst({
            where: {
              batchId: runningBatch.id,
              hostId: sender.hostId,
              userId: sender.userId,
              position: { gte: runningBatch.position },
              state: { in: ["PENDING", "RETRYING_BUSY", "AWAITING_UPDATE"] },
            },
            select: {
              position: true,
              state: true,
              updateId: true,
              Update: { select: { phase: true, reason: true } },
            },
          });
          const replaceable =
            step &&
            step.updateId !== frame.updateId &&
            (step.state === "PENDING" ||
              step.state === "RETRYING_BUSY" ||
              (step.state === "AWAITING_UPDATE" &&
                (step.Update?.phase === "REQUESTED" ||
                  (step.Update?.phase === "REFUSED" && step.Update.reason === "in_progress"))));
          if (replaceable)
            await tx.sandboxHostUpdateBatchStep.updateMany({
              where: { batchId: runningBatch.id, position: step.position, userId: sender.userId },
              data: { state: "AWAITING_UPDATE", updateId: frame.updateId },
            });
        }
      }
      return { applied: true, settled: ended };
    }
    return { applied: false, settled: false };
  });
}

export async function expireHostUpdates(now = new Date()) {
  const due = await prisma.sandboxHostUpdate.findMany({
    where: { endedAt: null, deadlineAt: { lte: now } },
    select: { id: true, phase: true, hostId: true, userId: true },
    orderBy: { deadlineAt: "asc" },
    take: 200,
  });
  let count = 0;
  for (const row of due)
    count += await prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, row.userId);
      const locked = await tx.$queryRaw<
        { id: string }[]
      >`SELECT id FROM sandbox_host WHERE id = ${row.hostId} AND "userId" = ${row.userId} FOR UPDATE`;
      if (locked.length !== 1) return 0;
      const written = await tx.sandboxHostUpdate.updateMany({
        where: { id: row.id, phase: row.phase, endedAt: null, deadlineAt: { lte: now } },
        data: {
          phase: "TIMED_OUT",
          reason: row.phase.toLowerCase(),
          endedAt: now,
          deadlineAt: null,
        },
      });
      if (written.count)
        await tx.hostAuditEvent.create({
          data: {
            userId: row.userId,
            sandboxHostId: row.hostId,
            actor: "AGENT",
            kind: "HOST_UPDATE_RESULT",
            state: "timed_out",
            reason: row.phase.toLowerCase(),
          },
          select: { id: true },
        });
      return written.count;
    });
  return count;
}

export async function setHostUpdatePolicy(
  userId: string,
  hostId: string,
  policy: "ALLOWED" | "OFF",
) {
  await prisma.$transaction(async (tx) => {
    await lockOwnerForAdmission(tx, userId);
    const locked = await tx.$queryRaw<
      { id: string }[]
    >`SELECT id FROM sandbox_host WHERE id = ${hostId} AND "userId" = ${userId} FOR UPDATE`;
    if (locked.length !== 1) throw new ORPCError("NOT_FOUND");
    const changed = await tx.sandboxHost.updateMany({
      where: { id: hostId, userId, deletionRequestedAt: null },
      data: { remoteUpdatePolicy: policy },
    });
    if (!changed.count) throw new ORPCError("NOT_FOUND");
  });
  return { ok: true as const };
}

export function hostUpdateCachedRelease(): HostUpdateRelease | null {
  if (!bridge) return null;
  if (!bridge.cachedRelease) {
    void bridge.release().catch(() => undefined);
    return null;
  }
  const release = bridge.cachedRelease();
  return release?.available ? release : null;
}
