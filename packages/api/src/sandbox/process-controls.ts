import { ORPCError } from "@orpc/server";
import prisma, { type OperationState, type Prisma } from "@wssp/db";
import {
  type ProcessRef,
  processRefSchema,
  resourceIdSchema,
  SDK_ERRORS,
  type SdkErrorCode,
  STDIN_CHUNK_MAX_BYTES,
  stdinBase64Schema,
} from "@wssp/sandbox-contracts";
import { parseRequestInput, requestInputRefusal } from "../lib/request-input";
import {
  authorizeServiceAction,
  authorizeServiceIntent,
  readSandboxCustody,
  requireTransactionalAuthority,
  type ServiceAction,
  serviceProcedure,
} from "../lib/sdk-key-access";
import { fsProcessBudgetFamily } from "../lib/service-scopes";
import { consumeSandboxWriteBudget } from "./budgets";
import { cancelCapacityWaitIfWaiting } from "./capacity-queue";
import { idempotencyKey, type Principal } from "./contracts";
import { ACTION_DIGEST_DOMAIN, digestContextSnapshot, parseDigestContext } from "./digest-context";
import { cancelRestoreWaitIfWaiting } from "./disk-offload/restore-admit";
import {
  idempotencyConflict,
  operationNotFound,
  PlacementChanged,
  retryPlacement,
  sandboxStateConflict,
} from "./errors";
import { lockHostForSandboxOperation } from "./host-admission";
import { requireFsProcessHost } from "./host-protocol";
import {
  hashRequestBody,
  reconcileIdempotency,
  requestDigestMetadata,
  requestTransportIdentity,
} from "./idempotency";
import { leaseNow, leaseTransactionNow } from "./lease";
import { ownerKeyTransaction, requireReplayPrincipal } from "./operation-transaction";
import { createSandboxOutboxEvent } from "./outbox";
import { lockPoolGraphShared } from "./pool-locks";
import {
  attributionOf,
  budgetSubjectOf,
  isBrowserSession,
  recordedKeyIdOf,
} from "./principal-kinds";
import { cancelQueuedOperation, operationActiveFenceWhere, requireRelayFence } from "./relay-fence";
import { CANCELLABLE_OPERATION_KINDS } from "./state-transitions";

export type ControlTarget =
  | { operationId: string; process?: never }
  | { process: ProcessRef; operationId?: never };
type ControlInput = ControlTarget & { idempotencyKey: string };
type StdinInput = ControlInput & { contentBase64: string; eof?: boolean };

const controlSelect = {
  id: true,
  sandboxId: true,
  kind: true,
  generation: true,
  state: true,
  dispatchAttempt: true,
  dispatchedHostId: true,
  dispatchedConnectionEpoch: true,
  digestContext: true,
  processId: true,
  processPid: true,
  processBootId: true,
  processStartTicks: true,
  resultVersion: true,
  nextStdinSequence: true,
  stdinClosed: true,
} satisfies Prisma.SandboxOperationSelect;

function processError(code: Extract<SdkErrorCode, `sandbox.process_${string}`>): never {
  throw new ORPCError(code === "sandbox.process_not_found" ? "NOT_FOUND" : "CONFLICT", {
    data: { code },
    message: SDK_ERRORS[code][1],
  });
}

/** Locate only owned immutable metadata. Caller PID is never start evidence. */
export async function locateControlTarget(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: ControlTarget,
  inputSource: "request" | "stored" = "request",
) {
  if (input.process !== undefined) {
    if (input.operationId !== undefined)
      throw requestInputRefusal(
        [],
        "Choose exactly one process or operation target.",
        {
          message: "Bad Request",
        },
        inputSource,
      );
    parseRequestInput(processRefSchema, input.process, "Bad Request", ["process"], inputSource);
    const row = await tx.sandboxOperation.findFirst({
      where: {
        userId: owner.ownerId,
        sandboxId: input.process.sandboxId,
        processId: input.process.processId,
        kind: "RUN_COMMAND",
        Sandbox: { userId: owner.ownerId },
      },
      select: controlSelect,
    });
    if (!row) return processError("sandbox.process_not_found");
    return row;
  }
  parseRequestInput(
    resourceIdSchema,
    input.operationId,
    "Bad Request",
    ["operationId"],
    inputSource,
  );
  const row = await tx.sandboxOperation.findFirst({
    where: { id: input.operationId, userId: owner.ownerId, Sandbox: { userId: owner.ownerId } },
    select: controlSelect,
  });
  if (!row) throw operationNotFound();
  return row;
}

export function validateControlRef(
  row: {
    generation: number;
    dispatchAttempt: number;
    processPid: number | null;
    processBootId: string | null;
    processStartTicks: string | null;
    resultVersion: number | null;
  },
  ref: ProcessRef,
) {
  parseRequestInput(processRefSchema, ref, "Bad Request", ["process"]);
  if (
    row.generation !== ref.generation ||
    (row.dispatchAttempt > 0 && row.dispatchAttempt !== ref.attempt) ||
    (row.processPid !== null && row.processPid !== ref.pid)
  )
    processError("sandbox.process_not_found");
  if (row.resultVersion !== 1)
    throw new ORPCError("BAD_REQUEST", { data: { code: "UNSUPPORTED_CAPABILITY" } });
  if (
    row.processPid === null ||
    row.processBootId === null ||
    row.processStartTicks === null ||
    row.dispatchAttempt === 0
  )
    processError("sandbox.process_not_started");
}

function terminalCommandCancel(
  action: ServiceAction,
  row: { kind: string; state: OperationState },
) {
  return (
    action === "operations.cancel" &&
    row.kind === "RUN_COMMAND" &&
    (row.state === "SUCCEEDED" || row.state === "FAILED" || row.state === "CANCELLED")
  );
}

/** Locate before G/H/S/O. Write authority uses the locked reread. Connect
 * keeps its read authorization and runs without the write-policy prefix. */
export async function resolveLockedControl(
  tx: Prisma.TransactionClient,
  owner: Principal,
  action: ServiceAction,
  input: ControlTarget,
) {
  const located = await locateControlTarget(tx, owner, input);
  const reading = action === "processes.connect";
  if (reading) await authorizeServiceAction(owner, action, { operationId: located.id }, tx);
  if (input.process) validateControlRef(located, input.process);
  const retained = terminalCommandCancel(action, located);
  // A terminal browser receipt uses the locked target and session alone.
  const pinCustody = !reading && !(retained && isBrowserSession(owner));
  const placement = await tx.sandbox.findFirst({
    where: { id: located.sandboxId, userId: owner.ownerId },
    select: { sandboxHostId: true, hostOwnerId: true, originPoolId: true },
  });
  if (!placement) throw operationNotFound();
  const custody = pinCustody
    ? await readSandboxCustody(tx, owner.ownerId, located.sandboxId)
    : null;
  if (pinCustody)
    await lockPoolGraphShared(
      tx,
      [custody?.poolId, placement.originPoolId].filter((id): id is string => id != null),
    );
  if (!retained && placement.sandboxHostId) {
    await lockHostForSandboxOperation(
      tx,
      placement.sandboxHostId,
      owner.ownerId,
      located.sandboxId,
    );
    if (action === "processes.signal" && placement.hostOwnerId)
      await requireFsProcessHost(tx, placement.hostOwnerId, placement.sandboxHostId);
  } else if (custody?.hostId) {
    await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${custody.hostId} FOR SHARE`;
  }
  await tx.$queryRaw`SELECT id FROM sandbox_instance WHERE id=${located.sandboxId} AND "userId"=${owner.ownerId} FOR NO KEY UPDATE`;
  await tx.$queryRaw`SELECT id FROM sandbox_mutation_operation WHERE id=${located.id} AND "userId"=${owner.ownerId} FOR UPDATE`;
  const row = await locateControlTarget(tx, owner, input);
  if (input.process) validateControlRef(row, input.process);
  const sandbox = await tx.sandbox.findFirst({
    where: { id: row.sandboxId, userId: owner.ownerId },
    select: {
      id: true,
      generation: true,
      state: true,
      sandboxHostId: true,
      originHostId: true,
      templateRevisionId: true,
      originPoolId: true,
    },
  });
  if (!sandbox) throw sandboxStateConflict();
  const lockedRetained = terminalCommandCancel(action, row);
  // A live reread needs the live lock set in a fresh transaction.
  if (retained && !lockedRetained) throw new PlacementChanged();
  if (pinCustody) {
    const locked = await readSandboxCustody(tx, owner.ownerId, row.sandboxId);
    if (
      sandbox.sandboxHostId !== placement.sandboxHostId ||
      sandbox.originPoolId !== placement.originPoolId ||
      locked?.hostId !== custody?.hostId ||
      locked?.poolId !== custody?.poolId
    )
      throw new PlacementChanged();
  } else if (reading) {
    await authorizeServiceAction(owner, action, { operationId: row.id }, tx);
  }
  const now = await leaseTransactionNow(tx, leaseNow);
  if (lockedRetained) {
    const snapshot = row.digestContext;
    const retainedHostId =
      snapshot &&
      typeof snapshot === "object" &&
      !Array.isArray(snapshot) &&
      typeof snapshot.hostId === "string"
        ? snapshot.hostId
        : (row.dispatchedHostId ?? sandbox.originHostId ?? "");
    const retainedHostOwnerId =
      snapshot &&
      typeof snapshot === "object" &&
      !Array.isArray(snapshot) &&
      typeof snapshot.hostOwnerId === "string"
        ? snapshot.hostOwnerId
        : "";
    return { row, sandbox: { ...sandbox, originHostId: retainedHostId }, now, retainedHostOwnerId };
  }
  if (sandbox.sandboxHostId !== placement.sandboxHostId) throw sandboxStateConflict();
  if (action === "processes.signal" && (!placement.sandboxHostId || !placement.hostOwnerId))
    throw new ORPCError("BAD_REQUEST", {
      data: { code: "UNSUPPORTED_CAPABILITY" },
      message: "Capability is unsupported.",
    });
  // A never-placed (capacity-waiting) sandbox has no process to control.
  // Offload §8.10 / §5a: the control's transport is the CURRENT host (a
  // restore moves it; `Sandbox.originHostId` stays the first host's).
  const originHostId = sandbox.sandboxHostId ?? sandbox.originHostId;
  if (originHostId === null) throw sandboxStateConflict();
  if (row.generation !== sandbox.generation) {
    if (row.kind === "RUN_COMMAND") processError("sandbox.process_stale");
    throw sandboxStateConflict();
  }
  return { row, sandbox: { ...sandbox, originHostId }, now };
}

export async function requireLiveControl(
  tx: Prisma.TransactionClient,
  owner: Principal,
  resolved: Awaited<ReturnType<typeof resolveLockedControl>>,
) {
  const { row, sandbox } = resolved;
  if (row.kind !== "RUN_COMMAND") throw sandboxStateConflict();
  if (row.state === "UNKNOWN_OUTCOME") processError("sandbox.process_unknown_outcome");
  if (["SUCCEEDED", "FAILED", "CANCELLED"].includes(row.state))
    processError("sandbox.process_exited");
  if (row.state === "CANCEL_REQUESTED") processError("sandbox.process_cancel_pending");
  const host = row.dispatchedHostId
    ? await tx.sandboxHost.findFirst({ where: { id: row.dispatchedHostId, userId: owner.ownerId } })
    : null;
  if (row.dispatchAttempt > 0 && (!host || host.connectionEpoch !== row.dispatchedConnectionEpoch))
    processError("sandbox.process_unknown_outcome");
  if (
    row.dispatchAttempt === 0 ||
    (row.resultVersion === 1 && (!row.processPid || !row.processBootId || !row.processStartTicks))
  )
    processError("sandbox.process_not_started");
  if (
    host?.status !== "CONNECTED" ||
    sandbox.sandboxHostId !== row.dispatchedHostId ||
    sandbox.state !== "READY"
  )
    processError("sandbox.process_unavailable");
}

function intentHash(
  owner: Principal,
  action: string,
  targetOperationId: string,
  hostId: string,
  hostOwnerId: string,
  input: StdinInput | ControlInput,
) {
  const stdin = action === "commands.writeStdin" ? (input as StdinInput) : null;
  const body = {
    action,
    targetOperationId,
    ...(stdin ? { contentBase64: stdin.contentBase64, eof: stdin.eof === true } : {}),
  };
  const context = {
    ownerId: owner.ownerId,
    hostId,
    hostOwnerId,
    authorizingKeyId: recordedKeyIdOf(owner),
  };
  return hashRequestBody(body, { ...context, domain: ACTION_DIGEST_DOMAIN });
}

type ControlReceipt = { operationId: string; state: OperationState };
function controlReceipt(
  action: "commands.writeStdin",
): (owner: Principal, input: StdinInput) => Promise<ControlReceipt>;
function controlReceipt(
  action: "operations.cancel",
): (owner: Principal, input: ControlInput) => Promise<ControlReceipt>;
function controlReceipt(action: "commands.writeStdin" | "operations.cancel") {
  return serviceProcedure(
    { action, intentOnly: true },
    async (owner: Principal, input: StdinInput | ControlInput) => {
      parseRequestInput(idempotencyKey, input.idempotencyKey, "Bad Request", ["idempotencyKey"]);
      if (action === "commands.writeStdin") {
        const stdin = input as StdinInput;
        parseRequestInput(stdinBase64Schema, stdin.contentBase64, "Bad Request", ["contentBase64"]);
        if (
          Buffer.from(stdin.contentBase64, "base64").byteLength > STDIN_CHUNK_MAX_BYTES ||
          (stdin.contentBase64 === "" && stdin.eof !== true)
        )
          throw requestInputRefusal(["contentBase64"], "invalid stdin content or EOF", {
            message: "Bad Request",
          });
      }
      const lookup = async (tx: Prisma.TransactionClient) => {
        if (tx === prisma) await authorizeServiceIntent(owner, action, tx);
        const prior = await tx.sandboxActionReceipt.findUnique({
          where: {
            userId_idempotencyKey: { userId: owner.ownerId, idempotencyKey: input.idempotencyKey },
          },
        });
        if (!prior) {
          if (
            await tx.sandboxOperation.findUnique({
              where: {
                userId_idempotencyKey: {
                  userId: owner.ownerId,
                  idempotencyKey: input.idempotencyKey,
                },
              },
              select: { id: true },
            })
          )
            throw idempotencyConflict();
          return null;
        }
        if (tx !== prisma) await authorizeServiceIntent(owner, action, tx);
        requireReplayPrincipal(prior.authorizingKeyId, owner);
        if (!prior.targetOperationId) throw idempotencyConflict();
        // A cancel replay is the same key's history (recorded key checked
        // above), like every other receipt replay; stdin keeps custody.
        await authorizeServiceAction(
          owner,
          action,
          action === "operations.cancel"
            ? { operationId: prior.targetOperationId, retainedReplay: true }
            : { operationId: prior.targetOperationId },
          tx,
        );
        // Resolve the already-authorized identity, never inspect a different
        // target's qualifiers/state to decide a same-key conflict.
        const target = await locateControlTarget(
          tx,
          owner,
          {
            operationId: prior.targetOperationId,
          },
          "stored",
        );
        if (
          prior.action !== action ||
          (input.process
            ? input.operationId !== undefined ||
              input.process.sandboxId !== target.sandboxId ||
              input.process.processId !== target.processId
            : input.operationId !== target.id)
        )
          throw idempotencyConflict();
        if (input.process) validateControlRef(target, input.process);
        const binding = parseDigestContext(prior.digestContext);
        if (binding.domain !== ACTION_DIGEST_DOMAIN) throw idempotencyConflict();
        reconcileIdempotency(prior, () =>
          intentHash(owner, action, target.id, binding.hostId, binding.hostOwnerId, input),
        );
        return {
          value: { operationId: prior.id, state: prior.state },
        };
      };
      const preflight = async (tx: Prisma.TransactionClient) => {
        if (await lookup(tx)) return null;
        const target = await locateControlTarget(tx, owner, input);
        await authorizeServiceAction(owner, action, { operationId: target.id }, tx);
        if (input.process) validateControlRef(target, input.process);
        if (
          action === "operations.cancel" &&
          !CANCELLABLE_OPERATION_KINDS.has(target.kind) &&
          // A CREATE may be cancelled ONLY while it waits for capacity, and
          // a restore RECONNECT only while it waits.
          !(target.kind === "CREATE_SANDBOX" && (await waitingCreate(tx, owner, target.id))) &&
          !(target.kind === "RECONNECT_SANDBOX" && (await waitingRestore(tx, owner, target.id)))
        )
          throw sandboxStateConflict("lifecycle operations cannot be cancelled; use kill");
        return fsProcessBudgetFamily(action, target.kind);
      };
      const admission = await preflight(prisma);
      const budgetOwner = budgetSubjectOf(owner)?.ownerId;
      if (admission && budgetOwner) await consumeSandboxWriteBudget(budgetOwner, admission);
      const accept = () =>
        ownerKeyTransaction(
          owner,
          input.idempotencyKey,
          lookup,
          async (tx) => {
            if (!admission) throw idempotencyConflict();
            if (action === "operations.cancel") {
              const target = await locateControlTarget(tx, owner, input);
              if (target.kind === "CREATE_SANDBOX")
                return cancelWaitingCreate(tx, owner, input as ControlInput, target);
              if (target.kind === "RECONNECT_SANDBOX")
                return cancelWaitingRestore(tx, owner, input as ControlInput, target);
            }
            const resolved = await resolveLockedControl(tx, owner, action, input);
            const { row, sandbox, now } = resolved;
            const authority = {
              action,
              target: { operationId: row.id },
              session: "liveOwner",
            } as const;
            let state: OperationState = "SUCCEEDED";
            if (action === "commands.writeStdin") {
              const stdin = input as StdinInput;
              await requireLiveControl(tx, owner, resolved);
              if (row.stdinClosed) processError("sandbox.process_stdin_closed");
              // Preserve max as the exhausted next-sequence sentinel.
              if (row.nextStdinSequence >= 2_147_483_647) throw sandboxStateConflict();
              await requireTransactionalAuthority(tx, owner, authority);
              await tx.sandboxOperation.update({
                where: { id: row.id },
                data: {
                  nextStdinSequence: row.nextStdinSequence + 1,
                  stdinClosed: stdin.eof === true,
                },
              });
              await createSandboxOutboxEvent(tx, {
                userId: owner.ownerId,
                aggregateId: row.sandboxId,
                eventType: "sandbox.stdin_requested",
                authorizingPrincipal: attributionOf(owner),
                payload: {
                  sandboxId: row.sandboxId,
                  sandboxHostId: row.dispatchedHostId,
                  operationId: row.id,
                  kind: "process.stdin",
                  generation: row.generation,
                  dispatchAttempt: row.dispatchAttempt,
                  connectionEpoch: row.dispatchedConnectionEpoch,
                  stdinSequence: row.nextStdinSequence,
                  stdinBase64: stdin.contentBase64,
                  eof: stdin.eof === true,
                },
              });
            } else {
              if (!CANCELLABLE_OPERATION_KINDS.has(row.kind))
                throw sandboxStateConflict("lifecycle operations cannot be cancelled; use kill");
              state = row.state;
              const fence = {
                operationId: row.id,
                sandboxId: row.sandboxId,
                userId: owner.ownerId,
                generation: row.generation,
                attempt: row.dispatchAttempt,
                hostId: row.dispatchedHostId,
                kind: row.kind,
              };
              await requireTransactionalAuthority(tx, owner, authority);
              if (row.state === "QUEUED") {
                await cancelQueuedOperation(tx, fence, now);
                state = "CANCELLED";
              }
              const firstCancel = ["DISPATCHED", "ACCEPTED", "RUNNING"].includes(row.state);
              if (firstCancel) {
                const changed = await tx.sandboxOperation.updateMany({
                  where: { ...operationActiveFenceWhere(fence), state: row.state },
                  data: { state: "CANCEL_REQUESTED" },
                });
                requireRelayFence(changed.count === 1);
                state = "CANCEL_REQUESTED";
              }
              // O serializes fresh cancels. The daemon handles repeated cancellation
              // of the same attempt, and a pending control already owns delivery.
              if (
                firstCancel ||
                (row.state === "CANCEL_REQUESTED" &&
                  !(await tx.outboxEvent.findFirst({
                    where: {
                      userId: owner.ownerId,
                      aggregateType: "sandbox",
                      aggregateId: row.sandboxId,
                      operationId: row.id,
                      eventType: "sandbox.operation_cancel_requested",
                      processedAt: null,
                      payload: { path: ["dispatchAttempt"], equals: row.dispatchAttempt },
                    },
                    select: { id: true },
                  })))
              ) {
                await createSandboxOutboxEvent(tx, {
                  userId: owner.ownerId,
                  aggregateId: row.sandboxId,
                  eventType: "sandbox.operation_cancel_requested",
                  authorizingPrincipal: attributionOf(owner, true),
                  payload: {
                    sandboxId: row.sandboxId,
                    sandboxHostId: row.dispatchedHostId ?? sandbox.sandboxHostId,
                    operationId: row.id,
                    kind: "operation.cancel",
                    generation: row.generation,
                    dispatchAttempt: row.dispatchAttempt,
                    connectionEpoch: row.dispatchedConnectionEpoch,
                  },
                });
              }
            }
            // Receipt, stream counter/state and outbox share this commit. No public
            // receipt can survive a rollback at ANY of these statements.
            const hostOwnerId =
              resolved.retainedHostOwnerId ??
              (await requestTransportIdentity(tx, owner.ownerId, sandbox.originHostId, sandbox.id))
                .hostOwnerId;
            const receipt = await tx.sandboxActionReceipt.create({
              data: {
                userId: owner.ownerId,
                idempotencyKey: input.idempotencyKey,
                authorizingKeyId: recordedKeyIdOf(owner),
                requestBodyHash: intentHash(
                  owner,
                  action,
                  row.id,
                  sandbox.originHostId,
                  hostOwnerId,
                  input,
                ),
                digestContext: digestContextSnapshot(
                  { domain: ACTION_DIGEST_DOMAIN, hostId: sandbox.originHostId, hostOwnerId },
                  { generation: row.generation },
                ),
                ...requestDigestMetadata(),
                action,
                sandboxId: sandbox.id,
                hostId: sandbox.originHostId,
                templateRevisionId: sandbox.templateRevisionId,
                originPoolId: sandbox.originPoolId,
                targetOperationId: row.id,
                generation: row.generation,
                state,
                createdAt: now,
              },
            });
            return { operationId: receipt.id, state: receipt.state };
          },
          "operation",
          undefined,
          true,
        );
      return retryPlacement(accept);
    },
  );
}

async function waitingCreate(
  client: Prisma.TransactionClient,
  owner: Principal,
  operationId: string,
) {
  return (
    (await client.sandboxCapacityWait.findFirst({
      where: { operationId, userId: owner.ownerId, state: "WAITING" },
      select: { id: true },
    })) != null
  );
}

async function waitingRestore(
  client: Prisma.TransactionClient,
  owner: Principal,
  operationId: string,
) {
  return (
    (await client.sandboxRestoreWait.findFirst({
      where: { operationId, userId: owner.ownerId, state: "WAITING" },
      select: { operationId: true },
    })) != null
  );
}

/** `POST /v1/operations/{id}/cancel` on a restore RECONNECT still waiting
 * for an allowed host (§8.3c): the wait ends CANCELLED and the operation
 * `cancelled`; the sandbox stays OFFLOADED. The receipt binds no host. */
async function cancelWaitingRestore(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: ControlInput,
  target: { id: string; sandboxId: string; generation: number },
) {
  if (!(await waitingRestore(tx, owner, target.id)))
    throw sandboxStateConflict("lifecycle operations cannot be cancelled; use kill");
  const custody = await readSandboxCustody(tx, owner.ownerId, target.sandboxId);
  await lockPoolGraphShared(tx, custody?.poolId ? [custody.poolId] : []);
  if (custody?.hostId)
    await tx.$queryRaw`SELECT id FROM sandbox_host WHERE id = ${custody.hostId} FOR SHARE`;
  await tx.$queryRaw`SELECT id FROM sandbox_instance WHERE id = ${target.sandboxId} AND "userId" = ${owner.ownerId} FOR NO KEY UPDATE`;
  const sandbox = await tx.sandbox.findFirstOrThrow({
    where: { id: target.sandboxId, userId: owner.ownerId },
    select: {
      templateRevisionId: true,
      originPoolId: true,
      state: true,
      generation: true,
      sandboxHostId: true,
    },
  });
  const locked = await readSandboxCustody(tx, owner.ownerId, target.sandboxId);
  if (
    sandbox.state !== "OFFLOADED" ||
    sandbox.sandboxHostId !== null ||
    sandbox.generation !== target.generation ||
    locked?.hostId !== custody?.hostId ||
    locked?.poolId !== custody?.poolId
  )
    throw new PlacementChanged();
  await cancelRestoreWaitIfWaiting(
    tx,
    owner,
    { sandboxId: target.sandboxId, operationId: target.id, generation: target.generation },
    "operations.cancel",
  );
  const receipt = await tx.sandboxActionReceipt.create({
    data: {
      userId: owner.ownerId,
      idempotencyKey: input.idempotencyKey,
      authorizingKeyId: recordedKeyIdOf(owner),
      requestBodyHash: intentHash(owner, "operations.cancel", target.id, "", "", input),
      digestContext: digestContextSnapshot(
        { domain: ACTION_DIGEST_DOMAIN },
        { generation: target.generation },
      ),
      ...requestDigestMetadata(),
      action: "operations.cancel",
      sandboxId: target.sandboxId,
      hostId: "",
      templateRevisionId: sandbox.templateRevisionId,
      originPoolId: sandbox.originPoolId,
      targetOperationId: target.id,
      generation: target.generation,
      state: "CANCELLED",
      createdAt: await leaseTransactionNow(tx, leaseNow),
    },
  });
  return { operationId: receipt.id, state: receipt.state };
}

/** `POST /v1/operations/{id}/cancel` on a CREATE that is still waiting for
 * capacity (the only cancellable CREATE): it ends CANCELLED, the sandbox
 * DELETED, under User → K → G. The receipt binds no host (none was bound). */
async function cancelWaitingCreate(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: ControlInput,
  target: { id: string; sandboxId: string; generation: number },
) {
  const cancelled = await cancelCapacityWaitIfWaiting(
    tx,
    owner,
    { sandboxId: target.sandboxId, operationId: target.id },
    "operations.cancel",
  );
  if (!cancelled) throw sandboxStateConflict("lifecycle operations cannot be cancelled; use kill");
  const sandbox = await tx.sandbox.findFirstOrThrow({
    where: { id: target.sandboxId, userId: owner.ownerId },
    select: { templateRevisionId: true, originPoolId: true },
  });
  const receipt = await tx.sandboxActionReceipt.create({
    data: {
      userId: owner.ownerId,
      idempotencyKey: input.idempotencyKey,
      authorizingKeyId: recordedKeyIdOf(owner),
      requestBodyHash: intentHash(owner, "operations.cancel", target.id, "", "", input),
      digestContext: digestContextSnapshot(
        { domain: ACTION_DIGEST_DOMAIN },
        { generation: target.generation },
      ),
      ...requestDigestMetadata(),
      action: "operations.cancel",
      sandboxId: target.sandboxId,
      hostId: "",
      templateRevisionId: sandbox.templateRevisionId,
      originPoolId: sandbox.originPoolId,
      targetOperationId: target.id,
      generation: target.generation,
      state: "CANCELLED",
      createdAt: await leaseTransactionNow(tx, leaseNow),
    },
  });
  return { operationId: receipt.id, state: receipt.state };
}

export const writeStdinAction = controlReceipt("commands.writeStdin");
export const cancelAction = controlReceipt("operations.cancel");
