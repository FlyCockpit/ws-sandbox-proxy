import { requestInputRefusal } from "@wssp/api/lib/request-input";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import type { ServiceAction } from "@wssp/api/lib/service-scopes";
import { idempotencyConflict } from "@wssp/api/sandbox/errors";
import type { sdkGetPool } from "@wssp/api/sandbox/sdk-reads";
import type {
  SetupOutcome,
  SetupReceiptRequest,
  SetupReceiptTool,
} from "@wssp/api/sandbox/setup-receipts";

/**
 * Idempotent replay for MCP setup writes that have no native action receipt.
 * The receipt is a PostgreSQL row the service inserts inside the write's own
 * transaction (`@wssp/api/sandbox/setup-receipts`), so a committed change
 * always has its receipt and a rolled-back one never does: a retry with the
 * same key either replays or runs a write that never happened. A replay
 * re-authorizes and renders from a fresh read, never from stored data.
 */
const REPLAY_ACTIONS = {
  pool_create: "pools.create",
  pool_update: "pools.update",
  pool_delete: "pools.delete",
  pool_host_add: "pools.addMember",
  pool_host_update: "pools.updateMember",
  pool_host_remove: "pools.removeMember",
  template_retire: "templates.retire",
  template_delete: "templates.deleteFromAgent",
} as const satisfies Record<SetupReceiptTool, ServiceAction>;
/** Tools whose reply is a fresh pool read; the rest acknowledge the touched ids. */
const POOL_READ_TOOLS: readonly SetupReceiptTool[] = [
  "pool_create",
  "pool_update",
  "pool_host_add",
  "pool_host_update",
];

export function isSetupReplayTool(name: string): name is SetupReceiptTool {
  return Object.hasOwn(REPLAY_ACTIONS, name);
}

async function readPool(principal: ServicePrincipal, poolId: string) {
  return (await import("@wssp/api/sandbox/sdk-reads")).sdkGetPool(principal, poolId);
}
// Loaded on first use so importing the MCP tool layer opens no database client.
const receipts = () => import("@wssp/api/sandbox/setup-receipts");
async function authorizeIntent(principal: ServicePrincipal, action: ServiceAction) {
  return (await import("@wssp/api/lib/sdk-key-access")).authorizeServiceIntent(principal, action);
}

export type SetupReplayDeps = {
  findReceipt?: (
    principal: ServicePrincipal,
    request: SetupReceiptRequest,
  ) => Promise<{ argsHash: string; outcome: SetupOutcome } | null>;
  readPool?: typeof sdkGetPool;
  authorize?: (principal: ServicePrincipal, action: ServiceAction) => Promise<unknown>;
};

async function render(
  principal: ServicePrincipal,
  tool: SetupReceiptTool,
  outcome: SetupOutcome,
  replayed: boolean,
  deps: SetupReplayDeps,
) {
  const flag = replayed ? { replayed: true } : {};
  if (POOL_READ_TOOLS.includes(tool) && outcome.poolId) {
    const pool = await (deps.readPool ?? readPool)(principal, outcome.poolId);
    return { ...flag, ...outcome, pool };
  }
  return { ...flag, ...outcome, ok: true as const };
}

/** Same arguments replay (after fresh authorization); different arguments conflict. */
async function replay(
  principal: ServicePrincipal,
  tool: SetupReceiptTool,
  request: SetupReceiptRequest,
  receipt: { argsHash: string; outcome: SetupOutcome },
  deps: SetupReplayDeps,
) {
  if (receipt.argsHash !== request.argsHash) throw idempotencyConflict();
  // A replay is a new request: the credential must still hold the intent.
  await (deps.authorize ?? authorizeIntent)(principal, REPLAY_ACTIONS[tool]);
  return render(principal, tool, receipt.outcome, true, deps);
}

/**
 * Look up → run → render. `run` receives the receipt request the service
 * records inside its write transaction. A concurrent same-key request that
 * committed first makes this one roll back (`SetupReceiptTaken`); it
 * then answers from the winner's receipt.
 */
export async function withSetupReplay(
  principal: ServicePrincipal,
  tool: SetupReceiptTool,
  input: Record<string, unknown> & { idempotencyKey?: string },
  run: (receipt: SetupReceiptRequest) => Promise<SetupOutcome>,
  deps: SetupReplayDeps = {},
): Promise<unknown> {
  const { idempotencyKey } = input;
  if (!idempotencyKey)
    throw requestInputRefusal(["idempotencyKey"], "invalid idempotency key", {
      message: "Bad Request",
    });
  const { findSetupReceipt, SetupReceiptTaken, setupReceiptRequest } = await receipts();
  const request = setupReceiptRequest(tool, { ...input, idempotencyKey });
  const find = deps.findReceipt ?? findSetupReceipt;
  const prior = await find(principal, request);
  if (prior) return replay(principal, tool, request, prior, deps);
  let outcome: SetupOutcome;
  try {
    outcome = await run(request);
  } catch (error) {
    if (!(error instanceof SetupReceiptTaken)) throw error;
    const winner = await find(principal, request);
    // Gone again (expired or its credential deleted): the retryable conflict.
    if (!winner) throw error;
    return replay(principal, tool, request, winner, deps);
  }
  return render(principal, tool, outcome, false, deps);
}
