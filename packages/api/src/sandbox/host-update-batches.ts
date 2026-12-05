import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { forEachPage, keysetWhere } from "../lib/pagination";
import { isPrismaUniqueViolation } from "../lib/prisma-errors";
import {
  type HostUpdateRelease,
  hostUpdateBlockedReason,
  orderHostUpdateBatch,
} from "./host-update-rules";
import {
  claimHostUpdate,
  type HostUpdatePort,
  hostUpdateHostSelect,
  hostUpdates,
  lockOwnerUpdateBatches,
  sendClaimedHostUpdate,
} from "./host-updates";

/**
 * Update-all batch step state machine (`SandboxHostUpdateBatchStep`).
 *
 * Each host in a batch owns an explicit step row `(batchId, position, hostId)`
 * linked by `updateId` to the exact `SandboxHostUpdate` row it is waiting on.
 * Advancement never orders or filters historical update rows by timestamp.
 *
 * | Step state       | Linked `updateId` | Observation / Trigger                                                        | Next step state   | Next `updateId` | Batch effect                                  |
 * |------------------|-------------------|------------------------------------------------------------------------------|-------------------|-----------------|-----------------------------------------------|
 * | PENDING          | null              | Batch claims & sends offer `U`                                               | AWAITING_UPDATE   | `U.id`          | Clear `unavailableSince`; wait                |
 * | PENDING / RETRY  | null              | External `startHostUpdate` creates `U` for a host at `pos >= batch.position` | AWAITING_UPDATE   | `U.id`          | Clear `unavailableSince` if current; wait     |
 * | PENDING / RETRY  | null              | Active (`endedAt == null`) update `A` found for host (`in_progress`)         | AWAITING_UPDATE   | `A.id`          | Wait if deadline future, else STOP `timed_out`|
 * | PENDING / RETRY  | null              | Host deleted or tombstoned (`NOT_FOUND` / `host_deleted`)                    | DONE              | null            | Advance `position += 1` (or DONE)             |
 * | PENDING / RETRY  | null              | `already_current` with active row `A`                                        | AWAITING_UPDATE   | `A.id`          | Wait (or STOP `timed_out` if expired)         |
 * | PENDING / RETRY  | null              | `already_current` with unresolved `TIMED_OUT` row `T` for `targetVersion`    | STOPPED           | `T.id`          | STOP `timed_out` (never skip unconfirmed)     |
 * | PENDING / RETRY  | null              | `already_current` with no active or `TIMED_OUT` row for `targetVersion`      | DONE              | null            | Advance `position += 1` (or DONE)             |
 * | PENDING / RETRY  | null              | Transient `host_offline` / `release_unavailable` (or unsent claim)           | unchanged         | null            | Wait up to 10 min, else STOP `<reason>_timeout`|
 * | PENDING / RETRY  | null              | Other refusal (`opted_out`, `disabled`, `downgrade`, etc.)                   | STOPPED           | null            | STOP `refused`                                |
 * | PENDING / RETRY* | null / req / busy | `applyHostUpdateProgress` commits `CONFIRMED`/`ROLLED_BACK`/`FAILED` for `V` | AWAITING_UPDATE   | `U.id`          | Next tick evaluates `U` directly by PK        |
 * | AWAITING_UPDATE  | `U.id`            | `U` active (`endedAt == null`), `deadlineAt > now`                           | AWAITING_UPDATE   | `U.id`          | Clear `unavailableSince` once accepted; wait  |
 * | AWAITING_UPDATE  | `U.id`            | `U` active (`endedAt == null`), `!deadlineAt || deadlineAt <= now`           | STOPPED           | `U.id`          | STOP `timed_out`                              |
 * | AWAITING_UPDATE  | `U.id`            | `U.phase == CONFIRMED` and `U.toVersion == targetVersion`                    | DONE              | `U.id`          | Advance `position += 1` (or DONE)             |
 * | AWAITING_UPDATE  | `U.id`            | `U.phase == CONFIRMED` and `U.toVersion != targetVersion`                    | PENDING           | null            | Stay on step; claim `targetVersion`           |
 * | AWAITING_UPDATE  | `U.id`            | `U.phase in {TIMED_OUT, FAILED, ROLLED_BACK}`                                | STOPPED           | `U.id`          | STOP `U.phase.toLowerCase()`                  |
 * | AWAITING_UPDATE  | `U.id`            | `U` is `REFUSED / in_progress` and active row `A` exists                     | AWAITING_UPDATE   | `A.id`          | Relink to `A`; clear `unavailableSince`; wait |
 * | AWAITING_UPDATE  | `U.id`            | `U` is `REFUSED / in_progress`, no active row, `< 10 min`                    | RETRYING_BUSY     | null            | Unlink `U`, preserve `since`, retry claim     |
 * | AWAITING_UPDATE  | `U.id`            | `U` is `REFUSED / in_progress`, no active row, `>= 10 min`                   | STOPPED           | `U.id`          | STOP `timed_out`                              |
 * | AWAITING_UPDATE  | `U.id`            | `U` is `REFUSED / already_current`                                           | see `already_current` rules above | | Wait / STOP `timed_out` / Advance             |
 * | AWAITING_UPDATE  | `U.id`            | `U` is `REFUSED` (other reason)                                              | STOPPED           | `U.id`          | STOP `refused`                                |
 * | AWAITING_UPDATE  | null / missing    | Host deleted/tombstoned -> DONE (advance); host exists -> STOPPED            | DONE / STOPPED    | null            | Advance / STOP `timed_out`                    |
 * | Any non-terminal | any               | `session_ended` / `release_changed` / `stopAllHostUpdates`                   | STOPPED           | preserved       | STOP `<reason>`                               |
 *
 * Total lock order across all writers: `advisory(batches:userId) -> owner -> batch -> host -> session -> step`.
 */
export const hostUpdateBatchSelect = {
  id: true,
  userId: true,
  sessionId: true,
  unavailableSince: true,
  hostIds: true,
  position: true,
  targetVersion: true,
  targetSha256Digest: true,
  state: true,
  stopReason: true,
  createdAt: true,
  updatedAt: true,
  endedAt: true,
} satisfies Prisma.SandboxHostUpdateBatchSelect;

const hostUpdateBatchStepSelect = {
  batchId: true,
  position: true,
  hostId: true,
  userId: true,
  state: true,
  updateId: true,
} satisfies Prisma.SandboxHostUpdateBatchStepSelect;

async function eligibleBatchHosts(
  tx: Prisma.TransactionClient,
  userId: string,
  port: HostUpdatePort,
  release: HostUpdateRelease,
) {
  const candidates: { id: string; label: string; liveCount: number }[] = [];
  await forEachPage(
    ({ take, afterId }) =>
      tx.sandboxHost.findMany({
        where: { userId, deletionRequestedAt: null, ...keysetWhere(afterId) },
        take,
        orderBy: { id: "asc" },
        select: {
          ...hostUpdateHostSelect,
          Updates: { where: { endedAt: null }, take: 1, select: { id: true } },
        },
      }),
    100,
    async (rows) => {
      for (const host of rows)
        if (
          !hostUpdateBlockedReason(
            host,
            port.live(host.id, userId),
            release,
            host.Updates.length > 0,
          )
        )
          candidates.push(host);
    },
  );
  return orderHostUpdateBatch(candidates);
}

export async function startAllHostUpdates(
  userId: string,
  sessionId: string,
  expectedVersion: string,
  port = hostUpdates(),
  now = new Date(),
) {
  const release = await port.release();
  if (!release.available || !release.digest)
    throw new ORPCError("CONFLICT", { data: { code: "release_unavailable" } });
  if (release.version !== expectedVersion)
    throw new ORPCError("CONFLICT", { data: { code: "release_changed" } });
  const batch = await prisma
    .$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, userId);
      if (
        await tx.sandboxHostUpdateBatch.findFirst({
          where: { userId, state: "RUNNING" },
          select: { id: true },
        })
      )
        throw new ORPCError("CONFLICT", { data: { code: "batch_in_progress" } });
      const hostIds = await eligibleBatchHosts(tx, userId, port, release);
      if (!hostIds.length || !release.digest)
        throw new ORPCError("CONFLICT", { data: { code: "no_eligible_hosts" } });
      return tx.sandboxHostUpdateBatch.create({
        data: {
          userId,
          sessionId,
          hostIds,
          targetVersion: release.version,
          targetSha256Digest: release.digest,
          Steps: {
            create: hostIds.map((hostId, position) => ({
              position,
              hostId,
              userId,
              state: "PENDING",
            })),
          },
        },
        select: { id: true },
      });
    })
    .catch((error: unknown) => {
      if (isPrismaUniqueViolation(error))
        throw new ORPCError("CONFLICT", { data: { code: "batch_in_progress" } });
      throw error;
    });
  await advanceHostUpdateBatch(batch.id, userId, port, now);
  return { batchId: batch.id };
}

/** Single lock-order rule: `lockOwnerUpdateBatches` -> batch -> host -> session -> step. */
export async function advanceHostUpdateBatch(
  id: string,
  userId: string,
  port = hostUpdates(),
  now = new Date(),
) {
  const release = await port.release();
  const result = await prisma.$transaction(async (tx) => {
    await lockOwnerUpdateBatches(tx, userId);
    await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE id = ${id} AND "userId" = ${userId} FOR UPDATE`;
    const batch = await tx.sandboxHostUpdateBatch.findFirst({
      where: { id, userId, state: "RUNNING" },
      select: hostUpdateBatchSelect,
    });
    if (!batch) return null;

    const markStep = async (
      state: "PENDING" | "AWAITING_UPDATE" | "RETRYING_BUSY" | "DONE" | "STOPPED",
      updateId?: string | null,
    ) => {
      await tx.sandboxHostUpdateBatchStep.updateMany({
        where: { batchId: id, position: batch.position, userId },
        data: updateId === undefined ? { state } : { state, updateId },
      });
    };

    const stop = async (stopReason: string, updateId?: string | null) => {
      if (batch.position < batch.hostIds.length) await markStep("STOPPED", updateId);
      await tx.sandboxHostUpdateBatchStep.updateMany({
        where: {
          batchId: id,
          userId,
          position: { gt: batch.position },
          state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
        },
        data: { state: "STOPPED" },
      });
      await tx.sandboxHostUpdateBatch.updateMany({
        where: { id, userId, state: "RUNNING" },
        data: { state: "STOPPED", stopReason, endedAt: now },
      });
      return null;
    };

    if (
      !batch.sessionId ||
      !(await tx.session.findFirst({
        where: { id: batch.sessionId, userId, expiresAt: { gt: now }, impersonatedBy: null },
        select: { id: true },
      }))
    )
      return stop("session_ended");

    let unavailableSince = batch.unavailableSince;
    const wait = async (reason: "host_offline" | "release_unavailable") => {
      if (unavailableSince && now.getTime() - unavailableSince.getTime() >= 10 * 60_000)
        return stop(`${reason}_timeout`);
      if (!unavailableSince) {
        unavailableSince = now;
        await tx.sandboxHostUpdateBatch.updateMany({
          where: { id, userId, state: "RUNNING" },
          data: { unavailableSince: now },
        });
      }
      return null;
    };

    if (!release.available || !release.digest) return wait("release_unavailable");
    if (release.version !== batch.targetVersion || release.digest !== batch.targetSha256Digest)
      return stop("release_changed");

    const hostId = batch.hostIds[batch.position];
    if (!hostId) {
      await tx.sandboxHostUpdateBatch.updateMany({
        where: { id, userId, state: "RUNNING" },
        data: { state: "DONE", endedAt: now },
      });
      return null;
    }

    // Acquire the owner-scoped host lock before reading or mutating this host's
    // step row so concurrent deleteHost FK cascades (host -> update -> step)
    // never invert lock order with step -> host (40P01).
    const lockedHost = await tx.$queryRaw<
      { id: string }[]
    >`SELECT id FROM sandbox_host WHERE id = ${hostId} AND "userId" = ${userId} FOR UPDATE`;
    const hostPresent = lockedHost.length === 1;

    const step = await tx.sandboxHostUpdateBatchStep.findFirst({
      where: { batchId: id, position: batch.position, userId },
      select: hostUpdateBatchStepSelect,
    });
    if (!step || step.hostId !== hostId) return stop("timed_out");

    const advance = async (updateId?: string | null) => {
      await markStep("DONE", updateId);
      const position = batch.position + 1;
      await tx.sandboxHostUpdateBatch.updateMany({
        where: { id, userId, state: "RUNNING", position: batch.position },
        data: {
          position,
          unavailableSince: null,
          ...(position === batch.hostIds.length ? { state: "DONE" as const, endedAt: now } : {}),
        },
      });
      return null;
    };

    const linkActiveUpdate = async (
      knownActive?: { id: string; deadlineAt: Date | null } | null,
    ) => {
      const active =
        knownActive === undefined
          ? await tx.sandboxHostUpdate.findFirst({
              where: { hostId, userId, endedAt: null },
              select: { id: true, deadlineAt: true },
            })
          : knownActive;
      if (!active?.deadlineAt || active.deadlineAt <= now)
        return stop("timed_out", active?.id ?? null);
      await markStep("AWAITING_UPDATE", active.id);
      if (unavailableSince) {
        unavailableSince = null;
        await tx.sandboxHostUpdateBatch.updateMany({
          where: { id, userId, state: "RUNNING" },
          data: { unavailableSince: null },
        });
      }
      return null;
    };

    // Never advance past an active or unresolved TIMED_OUT update for targetVersion.
    const resolveAlreadyCurrent = async (doneUpdateId: string | null = null) => {
      const active = await tx.sandboxHostUpdate.findFirst({
        where: { hostId, userId, endedAt: null },
        select: { id: true, deadlineAt: true },
      });
      if (active) return linkActiveUpdate(active);
      const unresolvedTimeout = await tx.sandboxHostUpdate.findFirst({
        where: { hostId, userId, toVersion: batch.targetVersion, phase: "TIMED_OUT" },
        select: { id: true },
      });
      if (unresolvedTimeout) return stop("timed_out", unresolvedTimeout.id);
      return advance(doneUpdateId);
    };

    let stepState: "PENDING" | "RETRYING_BUSY" =
      step.state === "RETRYING_BUSY" ? "RETRYING_BUSY" : "PENDING";
    let retrySince: Date | null = step.state === "RETRYING_BUSY" ? unavailableSince : null;

    if (step.state === "DONE") return advance();
    if (step.state === "STOPPED") return stop("timed_out");
    if (!hostPresent) return advance(null);

    if (step.state === "AWAITING_UPDATE") {
      const linked = step.updateId
        ? await tx.sandboxHostUpdate.findFirst({
            where: { id: step.updateId, hostId, userId },
            select: {
              id: true,
              batchId: true,
              phase: true,
              reason: true,
              toVersion: true,
              createdAt: true,
              endedAt: true,
              deadlineAt: true,
            },
          })
        : null;
      if (!linked) {
        const host = await tx.sandboxHost.findFirst({
          where: { id: hostId, userId, deletionRequestedAt: null },
          select: { id: true },
        });
        if (!host) return advance(null);
        return stop("timed_out", null);
      }
      if (!linked.endedAt) {
        if (!linked.deadlineAt || linked.deadlineAt <= now) return stop("timed_out", linked.id);
        // A recovered manifest/busy outage clears once an offer is accepted or external.
        if (unavailableSince && (linked.phase !== "REQUESTED" || linked.batchId !== id)) {
          unavailableSince = null;
          await tx.sandboxHostUpdateBatch.updateMany({
            where: { id, userId, state: "RUNNING" },
            data: { unavailableSince: null },
          });
        }
        return null;
      }
      if (linked.phase === "CONFIRMED") {
        if (linked.toVersion === batch.targetVersion) return advance(linked.id);
        await markStep("PENDING", null);
        stepState = "PENDING";
      } else if (linked.phase === "REFUSED" && linked.reason === "in_progress") {
        const active = await tx.sandboxHostUpdate.findFirst({
          where: { hostId, userId, endedAt: null },
          select: { id: true, deadlineAt: true },
        });
        if (active) return linkActiveUpdate(active);
        const since = unavailableSince ?? linked.endedAt ?? linked.createdAt;
        if (now.getTime() - since.getTime() >= 10 * 60_000) return stop("timed_out", linked.id);
        unavailableSince = since;
        retrySince = since;
        stepState = "RETRYING_BUSY";
        await markStep("RETRYING_BUSY", null);
        if (!batch.unavailableSince)
          await tx.sandboxHostUpdateBatch.updateMany({
            where: { id, userId, state: "RUNNING" },
            data: { unavailableSince: since },
          });
      } else if (linked.phase === "REFUSED" && linked.reason === "already_current") {
        return resolveAlreadyCurrent(linked.id);
      } else {
        return stop(linked.phase.toLowerCase(), linked.id);
      }
    }

    if (stepState === "RETRYING_BUSY") {
      const active = await tx.sandboxHostUpdate.findFirst({
        where: { hostId, userId, endedAt: null },
        select: { id: true, deadlineAt: true },
      });
      if (active) return linkActiveUpdate(active);
      if (unavailableSince && now.getTime() - unavailableSince.getTime() >= 10 * 60_000)
        return stop("timed_out", null);
    }

    // Eligibility refusal has no side effects before claim insertion. Catch only that
    // refusal; database errors abort the transaction, then the next tick retries.
    try {
      const claim = await claimHostUpdate(tx, port, {
        userId,
        sessionId: batch.sessionId,
        hostId,
        release,
        batchId: id,
        batchStep: { batchId: id, position: batch.position, previousState: stepState },
        now,
      });
      return { claim, position: batch.position, retrySince };
    } catch (error) {
      if (error instanceof ORPCError && (error.code === "CONFLICT" || error.code === "NOT_FOUND")) {
        if (error.code === "NOT_FOUND") return advance(null);
        const code: unknown = error.data?.code;
        if (code === "host_deleted") return advance(null);
        if (code === "already_current") return resolveAlreadyCurrent(null);
        if (code === "in_progress") return linkActiveUpdate();
        if (code === "host_offline" || code === "release_unavailable") return wait(code);
        return stop("refused", null);
      }
      throw error;
    }
  });
  // A disappearing socket is transient. The unsent claim is removed and the step
  // unlinked; retry on the next tick within the bounded unavailability window.
  if (result) {
    const { claim, position, retrySince } = result;
    const sent = await sendClaimedHostUpdate(port, claim, release);
    await prisma.$transaction(async (tx) => {
      await lockOwnerUpdateBatches(tx, userId);
      await tx.$queryRaw`SELECT id FROM sandbox_host_update_batch WHERE id = ${id} AND "userId" = ${userId} FOR UPDATE`;
      const batch = await tx.sandboxHostUpdateBatch.findFirst({
        where: { id, userId, state: "RUNNING" },
        select: { position: true, unavailableSince: true },
      });
      if (!batch || batch.position !== position) return;
      const step = await tx.sandboxHostUpdateBatchStep.findFirst({
        where: { batchId: id, position, userId },
        select: {
          state: true,
          updateId: true,
          Update: { select: { phase: true } },
        },
      });
      if (sent) {
        if (
          step?.state !== "AWAITING_UPDATE" ||
          step.updateId !== claim.id ||
          step.Update?.phase !== "REQUESTED"
        )
          return;
        await tx.sandboxHostUpdateBatch.updateMany({
          where: { id, userId, state: "RUNNING", position },
          data: { unavailableSince: retrySince },
        });
        return;
      }
      if (
        !step ||
        (step.state !== "PENDING" && step.state !== "RETRYING_BUSY") ||
        step.updateId !== null
      )
        return;
      const since = batch.unavailableSince ?? retrySince ?? now;
      const expired = now.getTime() - since.getTime() >= 10 * 60_000;
      if (expired) {
        await tx.sandboxHostUpdateBatchStep.updateMany({
          where: { batchId: id, position, userId },
          data: { state: "STOPPED", updateId: null },
        });
        await tx.sandboxHostUpdateBatchStep.updateMany({
          where: {
            batchId: id,
            userId,
            position: { gt: position },
            state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
          },
          data: { state: "STOPPED" },
        });
      }
      await tx.sandboxHostUpdateBatch.updateMany({
        where: { id, userId, state: "RUNNING", position },
        data: expired
          ? { state: "STOPPED", stopReason: "host_offline_timeout", endedAt: now }
          : { unavailableSince: since },
      });
    });
  }
}

export async function advanceHostUpdateBatches(port = hostUpdates(), now = new Date()) {
  await forEachPage(
    ({ take, afterId }) =>
      prisma.sandboxHostUpdateBatch.findMany({
        where: { state: "RUNNING", ...keysetWhere(afterId) },
        select: { id: true, userId: true },
        orderBy: { id: "asc" },
        take,
      }),
    100,
    async (rows) => {
      for (const batch of rows) await advanceHostUpdateBatch(batch.id, batch.userId, port, now);
    },
  );
}

export async function stopAllHostUpdates(userId: string, now = new Date()) {
  await prisma.$transaction(async (tx) => {
    await lockOwnerUpdateBatches(tx, userId);
    const running = await tx.$queryRaw<
      { id: string }[]
    >`SELECT id FROM sandbox_host_update_batch WHERE "userId" = ${userId} AND state = 'RUNNING' ORDER BY id FOR UPDATE`;
    await tx.sandboxHostUpdateBatch.updateMany({
      where: { userId, state: "RUNNING" },
      data: { state: "STOPPED", stopReason: "stopped", endedAt: now },
    });
    if (running.length)
      await tx.sandboxHostUpdateBatchStep.updateMany({
        where: {
          batchId: { in: running.map((row) => row.id) },
          userId,
          state: { in: ["PENDING", "AWAITING_UPDATE", "RETRYING_BUSY"] },
        },
        data: { state: "STOPPED" },
      });
  });
  return { ok: true as const };
}
