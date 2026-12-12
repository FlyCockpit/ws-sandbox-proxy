import prisma, { type OperationState, type Prisma } from "@wssp/db";
import {
  type CommandHistoryPage,
  encodedJsonBytes,
  OPERATION_STATES,
  publicOperationErrorCode,
} from "@wssp/sandbox-contracts";
import type { z } from "zod";
import { findOwnedOrThrow } from "../../lib/ownership";
import { cursorPage, cursorPageInput, pageTake, withCursor } from "../../lib/pagination";
import { parseRequestInput } from "../../lib/request-input";
import { authorizeServiceAction, serviceProcedure } from "../../lib/sdk-key-access";
import {
  type ListOperationsInput,
  type OperationIdInput,
  type Principal,
  sandboxIdInput,
} from "../contracts";
import { sandboxNotFound } from "../errors";
import { captureErrorDetail } from "../public-dto";
import {
  guestOperationFailureDetail,
  operationFailureOf,
  operationReadiness,
  readinessFailureDetail,
} from "../readiness-detail";
import { safeOperationError } from "../sensitive-errors";
import { ACTIVE_OPERATION_STATES } from "../state-transitions";

/**
 * The dashboard's owner projection of operations (C48), session only.
 *
 * Rows are status metadata: kind, state, generation, timestamps, the stable
 * public error code and — for commands — the exit code. They never carry the
 * request (command text, argv, env, stdin, guest paths), the stored `result`
 * JSON (file sizes/digests/transfer IDs, directory listings), the idempotency
 * key or request hash, or output bytes. The exit code is projected out of a
 * RUN_COMMAND result by a second, kind-restricted read, so the list never even
 * loads another kind's result. The detail adds only catalog error text and the
 * sandbox/host summary the page needs to show a deleted sandbox or an offline host truthfully.
 *
 * The SDK plane has its own operation and command history projections.
 */

/** Every state that is not in flight (UNKNOWN_OUTCOME included: it never resolves on its own). */
const SETTLED_STATES: OperationState[] = OPERATION_STATES.filter(
  (state) => !ACTIVE_OPERATION_STATES.has(state),
);

// An explicit allowlist: adding a column to SandboxOperation never widens it.
const operationRowSelect = {
  id: true,
  sandboxId: true,
  kind: true,
  state: true,
  generation: true,
  errorCode: true,
  failure: true,
  createdAt: true,
  updatedAt: true,
  dispatchedAt: true,
  completedAt: true,
  progressPhase: true,
  progressBytesDone: true,
  progressBytesTotal: true,
  // The owner's own sandbox name (session only; the /v1 operation DTO has none).
  Sandbox: { select: { state: true, name: true } },
  Capture: { select: { revisionId: true, errorDetail: true, shrinkWarning: true } },
} satisfies Prisma.SandboxOperationSelect;

type OperationRow = Prisma.SandboxOperationGetPayload<{ select: typeof operationRowSelect }>;

function exitCodeOf(result: unknown): number | null {
  if (result === null || typeof result !== "object" || Array.isArray(result)) return null;
  const code = (result as { exitCode?: unknown }).exitCode;
  return typeof code === "number" && Number.isSafeInteger(code) ? code : null;
}

/** Host-reported phase of an image fetch or capture (no paths, no names). */
function progressFields(row: {
  progressPhase?: string | null;
  progressBytesDone?: bigint | null;
  progressBytesTotal?: bigint | null;
  Capture?: { revisionId: string | null; shrinkWarning?: string | null } | null;
}) {
  return {
    progress:
      row.progressPhase == null
        ? null
        : {
            phase: row.progressPhase,
            bytesDone: row.progressBytesDone == null ? null : Number(row.progressBytesDone),
            bytesTotal: row.progressBytesTotal == null ? null : Number(row.progressBytesTotal),
          },
    capturedRevisionId: row.Capture?.revisionId ?? null,
    ...(row.Capture?.revisionId && row.Capture.shrinkWarning === "published_unshrunk"
      ? { shrinkWarning: "published_unshrunk" as const }
      : {}),
  };
}

function toOperationRow(
  {
    Sandbox,
    Capture,
    errorCode,
    progressPhase,
    progressBytesDone,
    progressBytesTotal,
    ...row
  }: OperationRow,
  exitCode: number | null,
) {
  return {
    ...row,
    ...progressFields({ progressPhase, progressBytesDone, progressBytesTotal, Capture }),
    ...operationReadiness(errorCode, row.failure),
    failure: operationFailureOf(row.failure) ?? null,
    errorCode: publicOperationErrorCode(errorCode),
    captureDetail: captureErrorDetail({ kind: row.kind, errorCode, Capture }),
    exitCode,
    sandboxState: Sandbox.state,
    sandboxName: Sandbox.name,
  };
}

function ownerWhere(ownerId: string) {
  return { userId: ownerId, Sandbox: { userId: ownerId } };
}

function stateWhere(state: ListOperationsInput["state"]): Prisma.SandboxOperationWhereInput {
  if (state === undefined) return {};
  if (state === "active") return { state: { in: [...ACTIVE_OPERATION_STATES] } };
  if (state === "settled") return { state: { in: SETTLED_STATES } };
  return { state };
}

/** Exit codes of the page's RUN_COMMAND rows; no other kind's result is read. */
async function commandExitCodes(ownerId: string, ids: string[]) {
  if (ids.length === 0) return new Map<string, number | null>();
  // pagination:audited — `id in ids`: at most one already-bounded page of rows.
  const rows = await prisma.sandboxOperation.findMany({
    where: { id: { in: ids }, kind: "RUN_COMMAND", ...ownerWhere(ownerId) },
    select: { id: true, result: true },
  });
  return new Map(rows.map((row) => [row.id, exitCodeOf(row.result)]));
}

export const listOperationViews = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: ListOperationsInput) => {
    const rows = await prisma.sandboxOperation.findMany({
      where: withCursor(
        {
          ...ownerWhere(owner.ownerId),
          ...(input.sandboxId === undefined ? {} : { sandboxId: input.sandboxId }),
          ...(input.kind === undefined ? {} : { kind: input.kind }),
          ...stateWhere(input.state),
        },
        "createdAt",
        input.cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
      select: operationRowSelect,
    });
    const page = cursorPage(rows, input.limit, "createdAt");
    const exitCodes = await commandExitCodes(
      owner.ownerId,
      page.items.filter((row) => row.kind === "RUN_COMMAND").map((row) => row.id),
    );
    return {
      items: page.items.map((row) => toOperationRow(row, exitCodes.get(row.id) ?? null)),
      nextCursor: page.nextCursor,
    };
  },
);

const operationDetailSelect = {
  ...operationRowSelect,
  Sandbox: {
    select: {
      id: true,
      name: true,
      state: true,
      generation: true,
      hostOwnerId: true,
      SandboxHost: {
        select: {
          id: true,
          slug: true,
          label: true,
          status: true,
          lastConnectedAt: true,
          lastHeartbeatAt: true,
          deletionRequestedAt: true,
        },
      },
    },
  },
} satisfies Prisma.SandboxOperationSelect;

/** One owned operation; another owner's ID is indistinguishable from a missing one (404). */
export const getOperationView = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: OperationIdInput) => {
    const {
      Sandbox,
      errorCode,
      Capture,
      progressPhase,
      progressBytesDone,
      progressBytesTotal,
      ...row
    } = await findOwnedOrThrow({
      find: (args) => prisma.sandboxOperation.findFirst(args),
      args: {
        where: { id: input.operationId, Sandbox: { userId: owner.ownerId } },
        select: operationDetailSelect,
      },
      owner: { field: "userId", id: owner.ownerId },
      notFound: "Operation not found",
    });
    const exitCode =
      row.kind === "RUN_COMMAND"
        ? ((await commandExitCodes(owner.ownerId, [row.id])).get(row.id) ?? null)
        : null;
    const { SandboxHost, hostOwnerId, ...sandbox } = Sandbox;
    // `slug vN` for a captured revision, owner-scoped like the operation.
    const captured = Capture?.revisionId
      ? await prisma.sandboxTemplateRevision.findFirst({
          where: { id: Capture.revisionId, Template: { userId: owner.ownerId } },
          select: {
            revision: true,
            Template: { select: { slug: true } },
          } satisfies Prisma.SandboxTemplateRevisionSelect,
        })
      : null;
    const error =
      errorCode == null && row.state !== "FAILED" && row.state !== "UNKNOWN_OUTCOME"
        ? null
        : safeOperationError(publicOperationErrorCode(errorCode));
    const readiness = operationReadiness(errorCode, row.failure);
    return {
      ...row,
      ...progressFields({ progressPhase, progressBytesDone, progressBytesTotal, Capture }),
      capturedRevision: captured
        ? { slug: captured.Template.slug, revision: captured.revision }
        : null,
      failure: operationFailureOf(row.failure) ?? null,
      ...readiness,
      errorCode: error?.code ?? null,
      errorMessage: readiness.readinessReason
        ? row.kind === "CREATE_SANDBOX" || row.kind === "RECONNECT_SANDBOX"
          ? readinessFailureDetail(readiness.readinessReason, readiness.readinessCheck)
          : guestOperationFailureDetail(readiness.readinessReason, readiness.readinessCheck)
        : (error?.message ?? null),
      captureDetail: captureErrorDetail({ kind: row.kind, errorCode, Capture }),
      exitCode,
      sandboxState: sandbox.state,
      sandbox: { ...sandbox, host: hostOwnerId === owner.ownerId ? SandboxHost : null },
      outputExpiresAt: null,
    };
  },
);

/** The accepted request description shared by dispatch and retained history. */
export function acceptedCommandDescription(payload: Record<string, unknown>) {
  const script = typeof payload.script === "string";
  const argv = Array.isArray(payload.argv)
    ? payload.argv.filter((v): v is string => typeof v === "string")
    : [];
  const cmd = script ? "/bin/bash" : argv[0];
  const cwd =
    typeof payload.cwd === "string"
      ? payload.cwd
      : typeof payload.guestHome === "string"
        ? payload.guestHome
        : "/";
  if (
    !cmd ||
    cmd.length > 512 ||
    cmd.includes("\0") ||
    !cwd.startsWith("/") ||
    Buffer.byteLength(cwd) > 4096 ||
    cwd.includes("\0")
  )
    return undefined;
  const args: string[] = [];
  let argsTruncated = script;
  // Match CommandDescription::from_request, including its conservative extra
  // comma byte. The ingress label check can then compare the stored prefix.
  let argsBytes = 2;
  for (const arg of script ? [] : argv.slice(1)) {
    const bytes = encodedJsonBytes(arg) + 1;
    if (args.length === 256 || arg.length > 512 || arg.includes("\0") || argsBytes + bytes > 4096) {
      argsTruncated = true;
      break;
    }
    argsBytes += bytes;
    args.push(arg);
  }
  const description = { cmd, args, argsTruncated, cwd };
  return encodedJsonBytes(description) <= 12288 ? description : undefined;
}

const listCommandsInput = sandboxIdInput.extend(cursorPageInput.shape);
type ListCommandsInput = z.input<typeof listCommandsInput>;

export const listCommands = serviceProcedure(
  {
    action: "operations.listCommands",
    target: (input: ListCommandsInput) => ({ sandboxId: input.id }),
  },
  async (owner: Principal, input: ListCommandsInput): Promise<CommandHistoryPage> => {
    const { id, limit, cursor } = parseRequestInput(listCommandsInput, input, "Bad Request");
    return prisma.$transaction(
      async (tx) => {
        await authorizeServiceAction(owner, "operations.listCommands", { sandboxId: id }, tx);
        const sandbox = await tx.sandbox.findFirst({
          where: { id, userId: owner.ownerId, state: { not: "DELETED" } },
          select: { id: true },
        });
        if (!sandbox) throw sandboxNotFound();
        const rows = await tx.sandboxOperation.findMany({
          where: withCursor(
            { userId: owner.ownerId, sandboxId: id, kind: "RUN_COMMAND" },
            "createdAt",
            cursor,
            "desc",
          ),
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          take: pageTake(limit),
          select: {
            id: true,
            createdAt: true,
            state: true,
            completedAt: true,
            processStartedAt: true,
            result: true,
          },
        });
        const { items, nextCursor } = cursorPage(rows, limit, "createdAt");
        if (items.length === 0) return { items: [], nextCursor };
        // Read only the canonical request for an already-bounded page of owned commands.
        const events = await tx.outboxEvent.findMany({
          where: {
            userId: owner.ownerId,
            aggregateType: "sandbox",
            aggregateId: id,
            eventType: "sandbox.command_requested",
            operationId: { in: items.map((row) => row.id) },
          },
          orderBy: [{ createdAt: "asc" }, { id: "asc" }],
          take: items.length,
          select: { operationId: true, payload: true },
        });
        const requests = new Map(events.map(({ operationId, payload }) => [operationId, payload]));
        return {
          items: items.map((row) => {
            const payload = requests.get(row.id);
            const request =
              payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
            const description = acceptedCommandDescription(request);
            return {
              operationId: row.id,
              argv: description ? [description.cmd, ...description.args] : [],
              argsTruncated: description?.argsTruncated ?? false,
              runningSince: row.processStartedAt?.toISOString() ?? null,
              // After UNKNOWN, completedAt still reflects the first recorded outcome.
              endedAt:
                row.state === "SUCCEEDED" || row.state === "FAILED" || row.state === "CANCELLED"
                  ? (row.completedAt?.toISOString() ?? null)
                  : null,
              state: row.state,
              exitCode: exitCodeOf(row.result),
              detached: typeof request.detached === "boolean" ? request.detached : null,
            };
          }),
          nextCursor,
        };
      },
      { isolationLevel: "RepeatableRead" },
    );
  },
);
