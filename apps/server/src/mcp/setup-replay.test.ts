import { ORPCError } from "@orpc/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import type {
  SetupOutcome,
  SetupReceiptRequest,
  SetupReceiptTool,
} from "@wssp/api/sandbox/setup-receipts";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", () => ({ default: {} }));

const { SetupReceiptTaken, setupArgsHash, setupReceiptRequest } = await import(
  "@wssp/api/sandbox/setup-receipts"
);
const { isSetupReplayTool, withSetupReplay } = await import("./setup-replay");

const p: ServicePrincipal = {
  kind: "sdkKey",
  credentialKind: "AGENT_TOKEN",
  keyId: "key",
  ownerId: "owner",
  expiresAt: null,
  resourceMode: "ALL_OWNED",
  ownSandboxesOnly: true,
  scopes: new Set(["pools:read", "hosts:read", "setup:write"]),
  allowedHostIds: "allOwned",
  allowedRevisionIds: "allOwned",
  allowedPoolIds: "allUsable",
};

/**
 * The receipt table as the services use it: a receipt exists only once the
 * write that inserted it "committed" (the fake run resolved).
 */
function receiptTable() {
  const rows = new Map<string, { argsHash: string; outcome: SetupOutcome }>();
  const key = (principal: ServicePrincipal, request: SetupReceiptRequest) =>
    `${principal.keyId}:${request.tool}:${request.idempotencyKeyHash}`;
  return {
    rows,
    find: vi.fn(async (principal: ServicePrincipal, request: SetupReceiptRequest) => {
      const row = rows.get(key(principal, request as SetupReceiptRequest));
      return row ? { ...row } : null;
    }),
    /** A service write: one effect and its receipt commit together, or neither. */
    write(principal: ServicePrincipal, effect: () => SetupOutcome) {
      return vi.fn(async (request: SetupReceiptRequest) => {
        if (rows.has(key(principal, request))) throw new SetupReceiptTaken();
        const outcome = effect();
        rows.set(key(principal, request), { argsHash: request.argsHash, outcome });
        return outcome;
      });
    },
  };
}

const readPool = vi.fn();
const authorize = vi.fn();
let table: ReturnType<typeof receiptTable>;
const deps = () => ({ findReceipt: table.find, readPool, authorize });
const add = { poolId: "pool", hostId: "host", enabled: true, idempotencyKey: "retry-1" };
const addOutcome = { poolId: "pool", hostId: "host", enabled: true };

beforeEach(() => {
  table = receiptTable();
  readPool.mockReset().mockResolvedValue({ id: "pool", slug: "fresh" });
  authorize.mockReset().mockResolvedValue({});
});

it("covers exactly the pool writes, template_retire and template_delete, never template_create", () => {
  for (const name of [
    "pool_create",
    "pool_update",
    "pool_delete",
    "pool_host_add",
    "pool_host_update",
    "pool_host_remove",
    "template_retire",
    "template_delete",
  ])
    expect(isSetupReplayTool(name)).toBe(true);
  for (const name of ["template_create", "pool_get", "sandbox_create", "toString"])
    expect(isSetupReplayTool(name)).toBe(false);
});

it("hashes the retry key and ignores it in the argument hash", () => {
  const request = setupReceiptRequest("pool_create", { slug: "s", idempotencyKey: "secret-key" });
  expect(request.tool).toBe("pool_create");
  expect(request.idempotencyKeyHash).toMatch(/^[a-f0-9]{64}$/);
  expect(JSON.stringify(request)).not.toContain("secret-key");
  expect(setupArgsHash({ b: 1, a: { d: 2, c: 3 }, idempotencyKey: "x" })).toBe(
    setupArgsHash({ a: { c: 3, d: 2 }, b: 1, idempotencyKey: "y" }),
  );
  expect(setupArgsHash({ a: 1 })).not.toBe(setupArgsHash({ a: 2 }));
});

describe("withSetupReplay", () => {
  it("hands the service the receipt request and replays from a fresh authorized read", async () => {
    const effect = vi.fn(() => addOutcome);
    const run = table.write(p, effect);
    expect(await withSetupReplay(p, "pool_host_add", add, run, deps())).toEqual({
      ...addOutcome,
      pool: { id: "pool", slug: "fresh" },
    });
    expect(run).toHaveBeenCalledWith(setupReceiptRequest("pool_host_add", add));

    readPool.mockResolvedValue({ id: "pool", slug: "renamed" });
    expect(await withSetupReplay(p, "pool_host_add", add, run, deps())).toEqual({
      replayed: true,
      ...addOutcome,
      pool: { id: "pool", slug: "renamed" },
    });
    expect(run).toHaveBeenCalledOnce();
    expect(effect).toHaveBeenCalledOnce();
    expect(authorize).toHaveBeenCalledWith(p, "pools.addMember");
    expect(readPool).toHaveBeenLastCalledWith(p, "pool");
  });

  it("replays id-only outcomes after re-checking the action intent", async () => {
    const input = { poolId: "pool", confirm: "DELETE", idempotencyKey: "del" };
    const run = table.write(p, () => ({ poolId: "pool" }));
    expect(await withSetupReplay(p, "pool_delete", input, run, deps())).toEqual({
      poolId: "pool",
      ok: true,
    });
    expect(await withSetupReplay(p, "pool_delete", input, run, deps())).toEqual({
      replayed: true,
      poolId: "pool",
      ok: true,
    });
    expect(run).toHaveBeenCalledOnce();
    expect(authorize).toHaveBeenCalledWith(p, "pools.delete");
    expect(readPool).not.toHaveBeenCalled();
  });

  it("a replay refused by re-authorization runs nothing and returns the refusal", async () => {
    const input = { templateId: "tpl", idempotencyKey: "r" };
    const run = table.write(p, () => ({ templateId: "tpl" }));
    await withSetupReplay(p, "template_retire", input, run, deps());
    authorize.mockRejectedValueOnce(new ORPCError("FORBIDDEN"));
    await expect(withSetupReplay(p, "template_retire", input, run, deps())).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    expect(run).toHaveBeenCalledOnce();
  });

  it("rejects the same key with different arguments as the /v1 idempotency conflict", async () => {
    const run = table.write(p, () => addOutcome);
    await withSetupReplay(p, "pool_host_add", add, run, deps());
    await expect(
      withSetupReplay(p, "pool_host_add", { ...add, enabled: false }, run, deps()),
    ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "sandbox.idempotency_conflict" } });
    expect(run).toHaveBeenCalledOnce();
    expect(authorize).not.toHaveBeenCalled();
  });

  it("scopes receipts by credential and tool", async () => {
    const run = table.write(p, () => addOutcome);
    const other = { ...p, keyId: "other" };
    const runOther = table.write(other, () => addOutcome);
    await withSetupReplay(p, "pool_host_add", add, run, deps());
    await withSetupReplay(other, "pool_host_add", add, runOther, deps());
    await withSetupReplay(p, "pool_host_update", add, run, deps());
    expect(run).toHaveBeenCalledTimes(2);
    expect(runOther).toHaveBeenCalledOnce();
  });

  it("concurrent same-key requests: one effect, one receipt; the loser answers from the winner's receipt", async () => {
    const effect = vi.fn(() => addOutcome);
    const write = table.write(p, effect);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    // Both pass the lookup, then wait inside their write transactions.
    const run = vi.fn(async (request: SetupReceiptRequest) => {
      await gate;
      return write(request);
    });
    const first = withSetupReplay(p, "pool_host_add", add, run, deps());
    const second = withSetupReplay(p, "pool_host_add", add, run, deps());
    await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    release();
    const results = await Promise.all([first, second]);
    expect(results.filter((result) => (result as { replayed?: true }).replayed)).toHaveLength(1);
    for (const result of results) expect(result).toMatchObject(addOutcome);
    expect(effect).toHaveBeenCalledOnce();
    expect(table.rows.size).toBe(1);
  });

  it("a lost race with different arguments is the idempotency conflict", async () => {
    await withSetupReplay(
      p,
      "pool_host_add",
      add,
      table.write(p, () => addOutcome),
      deps(),
    );
    const taken = vi.fn(async (_: SetupReceiptRequest): Promise<SetupOutcome> => {
      throw new SetupReceiptTaken();
    });
    await expect(
      withSetupReplay(p, "pool_host_add", { ...add, enabled: false }, taken, {
        ...deps(),
        findReceipt: vi.fn().mockResolvedValueOnce(null).mockImplementation(table.find),
      }),
    ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "sandbox.idempotency_conflict" } });
  });

  it("a taken receipt that is gone again stays the retryable conflict", async () => {
    const taken = new SetupReceiptTaken();
    await expect(
      withSetupReplay(
        p,
        "pool_delete",
        { poolId: "pool", idempotencyKey: "k" },
        async () => {
          throw taken;
        },
        deps(),
      ),
    ).rejects.toBe(taken);
    expect(taken).toMatchObject({ code: "CONFLICT", data: { retryable: true } });
  });

  it("any other failure (nothing committed, no receipt) propagates; the same key runs again", async () => {
    let attempt = 0;
    const run = table.write(p, () => {
      attempt += 1;
      if (attempt === 1)
        throw new ORPCError("CONFLICT", { message: "Pool slug is already reserved." });
      return { poolId: "pool" };
    });
    const input = { slug: "s", label: "S", idempotencyKey: "c" };
    await expect(withSetupReplay(p, "pool_create", input, run, deps())).rejects.toMatchObject({
      message: "Pool slug is already reserved.",
    });
    expect(await withSetupReplay(p, "pool_create", input, run, deps())).toMatchObject({
      poolId: "pool",
    });
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("requires an idempotency key", async () => {
    const run = vi.fn();
    await expect(
      withSetupReplay(p, "pool_delete" as SetupReceiptTool, { poolId: "pool" }, run, deps()),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    expect(run).not.toHaveBeenCalled();
  });
});
