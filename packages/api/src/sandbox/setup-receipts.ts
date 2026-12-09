import { createHash } from "node:crypto";
import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { isPrismaUniqueViolation } from "../lib/prisma-errors";
import type { Principal } from "./contracts";
import { agentKeyIdOf } from "./principal-kinds";

/**
 * Idempotency receipts for MCP setup writes that have no native action
 * receipt (pool and pool-host changes, template retirement). The receipt row
 * is inserted inside the write's own transaction, so it commits exactly when
 * the change does: a lost commit acknowledgment, a crash or a refusal after
 * commit can never leave a committed change without its receipt, nor a
 * receipt without its change. It holds hashes of the idempotency key and the
 * arguments and the ids the write touched; never names, settings or other data.
 */
const SETUP_RECEIPT_TOOLS = [
  "pool_create",
  "pool_update",
  "pool_delete",
  "pool_host_add",
  "pool_host_update",
  "pool_host_remove",
  "template_retire",
  "template_delete",
] as const;
export type SetupReceiptTool = (typeof SETUP_RECEIPT_TOOLS)[number];
/** A receipt answers replays for this long; an expired key may be reused. */
export const SETUP_RECEIPT_TTL_MS = 86_400_000;

export type SetupOutcome = {
  poolId?: string;
  hostId?: string;
  enabled?: boolean;
  templateId?: string;
};

/**
 * The receipt a setup write records. Supplied only by MCP dispatch, as a
 * separate argument next to the service input, never inside it.
 */
export type SetupReceiptRequest = {
  readonly tool: SetupReceiptTool;
  readonly idempotencyKeyHash: string;
  readonly argsHash: string;
};
/** Service options of a setup write. */
export type SetupWriteOptions = { receipt?: SetupReceiptRequest };

function sha256(value: string) {
  return createHash("sha256").update(value).digest("hex");
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .filter((key) => (value as Record<string, unknown>)[key] !== undefined)
        .map((key) => [key, canonical((value as Record<string, unknown>)[key])]),
    );
  return value;
}
/** SHA-256 of the canonical JSON of the parsed input without its idempotency key. */
export function setupArgsHash(input: Record<string, unknown>) {
  const { idempotencyKey: _key, ...args } = input;
  return sha256(JSON.stringify(canonical(args)));
}
export function setupReceiptRequest(
  tool: SetupReceiptTool,
  input: Record<string, unknown> & { idempotencyKey: string },
): SetupReceiptRequest {
  return { tool, idempotencyKeyHash: sha256(input.idempotencyKey), argsHash: setupArgsHash(input) };
}

/**
 * Another request with the same credential, tool and key holds (or committed)
 * the receipt. Thrown inside the write transaction, so this request's write
 * rolls back; the MCP layer answers from the winner's receipt.
 */
export class SetupReceiptTaken extends ORPCError<
  "CONFLICT",
  { retryable: true; retryAfterSeconds: number }
> {
  constructor() {
    super("CONFLICT", {
      message: "A request with this idempotency key is still in progress.",
      data: { retryable: true, retryAfterSeconds: 2 },
    });
  }
}

function receiptKeyId(owner: Principal): string {
  // Defense in depth: only agent credentials (MCP) carry receipts.
  const keyId = agentKeyIdOf(owner);
  if (keyId === null)
    throw new ORPCError("FORBIDDEN", { message: "Setup receipts belong to MCP credentials." });
  return keyId;
}
function receiptWhere(owner: Principal, request: SetupReceiptRequest) {
  return {
    sdkKeyId_tool_idempotencyKeyHash: {
      sdkKeyId: receiptKeyId(owner),
      tool: request.tool,
      idempotencyKeyHash: request.idempotencyKeyHash,
    },
  } satisfies Prisma.McpSetupReceiptWhereUniqueInput;
}

const receiptSelect = {
  userId: true,
  argsHash: true,
  outcome: true,
  expiresAt: true,
} satisfies Prisma.McpSetupReceiptSelect;

function outcomeOf(value: unknown): SetupOutcome {
  const source = value && typeof value === "object" ? (value as Record<string, unknown>) : {};
  const outcome: SetupOutcome = {};
  if (typeof source.poolId === "string") outcome.poolId = source.poolId;
  if (typeof source.hostId === "string") outcome.hostId = source.hostId;
  if (typeof source.enabled === "boolean") outcome.enabled = source.enabled;
  if (typeof source.templateId === "string") outcome.templateId = source.templateId;
  return outcome;
}

/** The credential's live (unexpired) receipt for this tool and key, if any. */
export async function findSetupReceipt(
  owner: Principal,
  request: SetupReceiptRequest,
  now = new Date(),
): Promise<{ argsHash: string; outcome: SetupOutcome } | null> {
  const row = await prisma.mcpSetupReceipt.findUnique({
    where: receiptWhere(owner, request),
    select: receiptSelect,
  });
  if (!row || row.expiresAt <= now || row.userId !== owner.ownerId) return null;
  return { argsHash: row.argsHash, outcome: outcomeOf(row.outcome) };
}

/**
 * Inside the write transaction, after its serializing locks and before the
 * write: drop this key's expired receipt (the key may be reused) and refuse
 * when a live one exists, so a same-key request that waited on the locks
 * writes nothing.
 */
export async function claimSetupReceipt(
  tx: Prisma.TransactionClient,
  owner: Principal,
  request: SetupReceiptRequest | undefined,
  now = new Date(),
): Promise<void> {
  if (!request) return;
  const where = receiptWhere(owner, request).sdkKeyId_tool_idempotencyKeyHash;
  await tx.mcpSetupReceipt.deleteMany({ where: { ...where, expiresAt: { lte: now } } });
  if (await tx.mcpSetupReceipt.findFirst({ where, select: { id: true } }))
    throw new SetupReceiptTaken();
}

/**
 * Inside the write transaction, after the write: insert the receipt. A unique
 * violation means a concurrent same-key request committed first; this
 * transaction then rolls back with no effect.
 */
export async function recordSetupReceipt(
  tx: Prisma.TransactionClient,
  owner: Principal,
  request: SetupReceiptRequest | undefined,
  outcome: SetupOutcome,
  now = new Date(),
): Promise<void> {
  if (!request) return;
  try {
    await tx.mcpSetupReceipt.create({
      data: {
        userId: owner.ownerId,
        sdkKeyId: receiptKeyId(owner),
        tool: request.tool,
        idempotencyKeyHash: request.idempotencyKeyHash,
        argsHash: request.argsHash,
        outcome: outcomeOf(outcome),
        expiresAt: new Date(now.getTime() + SETUP_RECEIPT_TTL_MS),
      },
      select: { id: true },
    });
  } catch (error) {
    if (isPrismaUniqueViolation(error)) throw new SetupReceiptTaken();
    throw error;
  }
}

/**
 * Runs `work` inside the caller's write transaction between the receipt claim
 * and the receipt insert: after the transaction's credential re-authorization
 * and serializing locks, before and with the write. `beforeWork` (the
 * caller's last authority check) runs after the claim, so a same-key request
 * that waited on the locks is answered as a replay, not as a changed
 * authority. Without a request (every dashboard call, every non-receipt
 * caller) it is just `beforeWork(); work()`.
 */
export async function withSetupReceipt<T>(
  tx: Prisma.TransactionClient,
  owner: Principal,
  request: SetupReceiptRequest | undefined,
  outcome: (result: T) => SetupOutcome,
  work: () => Promise<T>,
  beforeWork: () => void = () => {},
): Promise<T> {
  if (!request) {
    beforeWork();
    return work();
  }
  await claimSetupReceipt(tx, owner, request);
  beforeWork();
  const result = await work();
  await recordSetupReceipt(tx, owner, request, outcome(result));
  return result;
}
