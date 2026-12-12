import { randomUUID } from "node:crypto";
import { withGlobalAuthorityChange } from "@wssp/db/authority";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "mcp-entry-race-pg-fixture-secret",
    BETTER_AUTH_URL: "http://localhost:3000",
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    CAPACITY_RETRY_AFTER_SECONDS: 5,
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
// Only Valkey budgets are replaced. Authentication, principal re-checks,
// transport, tool dispatch, services, transactions and receipts remain real.
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCredentialQuota: async () => {},
  consumeMcpCreateQuota: async () => {},
  consumeMcpHostCommandQuota: async () => {},
  consumeMcpSetupQuota: async () => {},
}));
vi.mock("@wssp/api/lib/procedure-budget", () => ({
  createProcedureBudget: () => async () => {},
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));

const db = await pgTestDatabase();
const crypto = await import("@wssp/db/credential-security");
const { sessionPrincipal } = await import("@wssp/api/sandbox/contracts");
const { revokeAgentToken } = await import(
  "../../../../packages/api/src/sandbox/services/agent-tokens"
);
const { createMcpAuthenticator } = await import("./auth");
const { createMcpTransport } = await import("./handler");
afterAll(() => db.close());

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const observe = <T>(pending: Promise<T>) =>
  pending.then(
    (value) => ({ ok: true as const, value }),
    (error: unknown) => ({ ok: false as const, error }),
  );

async function person() {
  const id = randomUUID();
  await db.inspect.user.create({
    data: { id, name: "Owner", email: `${id}@example.test`, twoFactorEnabled: true },
  });
  return id;
}

async function mint(userId: string) {
  const secret = crypto.generateProductCredentialSecret("agentToken");
  const key = await db.inspect.sdkKey.create({
    data: {
      id: randomUUID(),
      userId,
      kind: "AGENT_TOKEN",
      name: "MCP entry race",
      lookupPrefix: crypto.credentialLookupPrefix(secret),
      secretDigest: crypto.hmacDigestForProductPurpose({
        purpose: "agentToken",
        value: secret.raw,
      }),
      scopes: ["pools:read", "setup:write"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      ownSandboxesOnly: false,
      expiresAt: new Date(Date.now() + 86_400_000),
    },
  });
  return { id: key.id, raw: secret.raw };
}

async function fixture() {
  const userId = await person();
  const adminId = await person();
  const pool = await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId, slug: randomUUID(), label: "Visible pool" },
  });
  const token = await mint(userId);
  const transport = createMcpTransport({ keepAliveMs: 0 });
  const authenticate = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport,
    // Deliberately use the production authenticateAgent and recheckPrincipal defaults.
  });
  return { userId, adminId, pool, token, transport, authenticate };
}

function request(
  raw: string,
  id: string,
  name = "pool_list",
  args: Record<string, unknown> = { limit: 10 },
) {
  return new Request("http://localhost:3000/mcp", {
    method: "POST",
    headers: {
      host: "localhost:3000",
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${raw}`,
      "mcp-protocol-version": "2025-06-18",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name, arguments: args },
    }),
  });
}

/** Guard a broken abort listener without depending on a race-winning delay. */
async function bodyText(response: Response) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      response.text(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("MCP body did not terminate")), 5000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** The legacy (2025-06-18) transport answers one SSE `message` event; JSON
 * otherwise. Parsing proves a complete result, including its original
 * JSON-RPC id, rather than a partial/aborted body.
 */
async function rpc(response: Response) {
  expect(response.status).toBe(200);
  const text = await bodyText(response);
  const data = text.startsWith("event:")
    ? text
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim())
        .at(-1)
    : text;
  if (data === undefined) throw new Error(`No JSON-RPC message in ${text.slice(0, 200)}`);
  return JSON.parse(data) as {
    jsonrpc: string;
    id: string;
    result: { isError?: boolean; structuredContent?: Record<string, unknown> };
  };
}

async function globalWrite(adminId: string) {
  const actor = randomUUID();
  const gate = db.pauseAt(actor, { after: "user.update" });
  const outcome = observe(
    db.run(actor, () =>
      withGlobalAuthorityChange(() =>
        db.prisma.$transaction(async (tx) => {
          await tx.user.update({ where: { id: adminId }, data: { name: randomUUID() } });
          await tx.$queryRaw`SELECT 1 AS slept FROM pg_sleep(0.04)`;
        }),
      ),
    ),
  );
  try {
    await gate.waitReached();
  } catch (error) {
    gate.release();
    await outcome;
    throw error;
  }
  return async () => {
    gate.release();
    expect(await outcome).toMatchObject({ ok: true });
  };
}

it("25 rounds: a global commit during a real pool_list returns a complete retryable tool result, and the retry succeeds", async () => {
  const f = await fixture();
  try {
    for (let round = 0; round < 25; round++) {
      const actor = randomUUID();
      const id = randomUUID();
      // This is the service BODY's real SELECT, after entry and its read ticket.
      const gate = db.pauseAt(actor, { after: "sandboxPool.findMany" });
      const response = db.run(actor, () => f.authenticate(request(f.token.raw, id)));
      try {
        await gate.waitReached();
        const settle = await globalWrite(f.adminId);
        await settle();
      } finally {
        gate.release();
      }
      const moved = await rpc(await response);
      expect(moved).toMatchObject({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          structuredContent: {
            error: { code: "key.authority_changed", retryable: true, retryAfterSeconds: 1 },
          },
        },
      });
      const retry = await rpc(await f.authenticate(request(f.token.raw, id)));
      expect(retry.id).toBe(id);
      expect(retry.result.isError).not.toBe(true);
      expect(retry.result.structuredContent).toMatchObject({
        result: { items: [{ id: f.pool.id }] },
      });
    }
  } finally {
    await f.transport.close();
  }
});

it("25 rounds: dashboard revocation aborts a real in-flight tool before its paused SELECT returns", async () => {
  const f = await fixture();
  try {
    for (let round = 0; round < 25; round++) {
      const token = round === 0 ? f.token : await mint(f.userId);
      const actor = randomUUID();
      const gate = db.pauseAt(actor, { after: "sandboxPool.findMany" });
      const response = db.run(actor, () => f.authenticate(request(token.raw, randomUUID())));
      try {
        await gate.waitReached();
        const live = await response;
        expect(live.status).toBe(200);
        // Start consuming while the body is held, attaching rejection handling
        // before the real revoke commits and the principal listener fires.
        const reading = observe(bodyText(live));
        await revokeAgentToken(sessionPrincipal(f.userId), { id: token.id });
        const ended = await reading;
        expect(ended).toMatchObject({ ok: false });
        if (!ended.ok) expect(ended.error).not.toEqual(new Error("MCP body did not terminate"));
        expect(
          (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: token.id } })).revokedAt,
        ).not.toBeNull();
      } finally {
        gate.release();
      }
    }
  } finally {
    await f.transport.close();
  }
});

it("entry returns 503 and Retry-After for a valid token during a global change held over 2.5 s", async () => {
  const f = await fixture();
  const settle = await globalWrite(f.adminId);
  try {
    const [response] = await Promise.all([
      f.authenticate(request(f.token.raw, randomUUID())),
      sleep(2600),
    ]);
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("1");
    expect(await response.json()).toMatchObject({
      jsonrpc: "2.0",
      error: { data: { code: "key.authority_changed", retryable: true, retryAfterSeconds: 1 } },
    });
  } finally {
    await settle();
    await f.transport.close();
  }
});

it("25 rounds: entry admits a valid agent after a short overlapping global write", async () => {
  const f = await fixture();
  try {
    for (let round = 0; round < 25; round++) {
      const actor = randomUUID();
      // The authentication ticket was sampled before lastUsedAt is written.
      const gate = db.pauseAt(actor, { after: "sdkKey.updateMany" });
      const settle = await globalWrite(f.adminId);
      const id = randomUUID();
      const response = db.run(actor, () => f.authenticate(request(f.token.raw, id)));
      try {
        await gate.waitReached();
      } finally {
        gate.release();
        await settle();
      }
      const admitted = await rpc(await response);
      expect(admitted.id).toBe(id);
      expect(admitted.result.isError).not.toBe(true);
      expect(admitted.result.structuredContent).toMatchObject({
        result: { items: [{ id: f.pool.id }] },
      });
    }
  } finally {
    await f.transport.close();
  }
});

it("a real revoke during global entry authentication, and an already-revoked token, both return 401 without Retry-After", async () => {
  const f = await fixture();
  const actor = randomUUID();
  const gate = db.pauseAt(actor, { after: "sdkKey.updateMany" });
  const settle = await globalWrite(f.adminId);
  const response = db.run(actor, () => f.authenticate(request(f.token.raw, randomUUID())));
  try {
    await gate.waitReached();
    await revokeAgentToken(sessionPrincipal(f.userId), { id: f.token.id });
    gate.release();
    // Leave global authority moving: durable revocation alone decides 401.
    for (const refused of [
      await response,
      await f.authenticate(request(f.token.raw, randomUUID())),
    ]) {
      expect(refused.status).toBe(401);
      expect(refused.headers.get("retry-after")).toBeNull();
      expect(await refused.json()).toMatchObject({ error: { message: "Unauthorized" } });
    }
  } finally {
    gate.release();
    await settle();
    await f.transport.close();
  }
});

it("a pool_create committed while global authority moves returns a retryable error; the same idempotency key replays that single committed pool", async () => {
  const f = await fixture();
  const actor = randomUUID();
  const id = randomUUID();
  const args = { slug: randomUUID(), label: "Committed pool", idempotencyKey: randomUUID() };
  // Every write and the receipt have run, but neither has committed yet.
  const gate = db.pauseAt(actor, { before: "$transaction.commit" });
  const response = db.run(actor, () =>
    f.authenticate(request(f.token.raw, id, "pool_create", args)),
  );
  let settle: (() => Promise<void>) | undefined;
  try {
    // A call that ends before its commit (a refusal) must fail with its body.
    const early = response.then(async (r) => {
      throw new Error(`pool_create ended before commit: ${r.status} ${await r.clone().text()}`);
    });
    early.catch(() => undefined);
    await Promise.race([gate.waitReached(), early]);
    expect(
      await db.inspect.sandboxPool.count({ where: { userId: f.userId, slug: args.slug } }),
    ).toBe(0);
    settle = await globalWrite(f.adminId);
    gate.release();
    // Keep the unrelated change open through the service's post-commit
    // credential re-check. The committed write must not be executed again.
    const moved = await rpc(await response);
    expect(moved).toMatchObject({
      id,
      result: {
        isError: true,
        structuredContent: {
          error: { code: "key.authority_changed", retryable: true, retryAfterSeconds: 1 },
        },
      },
    });
    const pool = await db.inspect.sandboxPool.findFirstOrThrow({
      where: { userId: f.userId, slug: args.slug },
    });
    expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);
    await settle();
    const retry = await rpc(await f.authenticate(request(f.token.raw, id, "pool_create", args)));
    expect(retry.id).toBe(id);
    expect(retry.result.isError).not.toBe(true);
    expect(retry.result.structuredContent).toMatchObject({
      result: { replayed: true, poolId: pool.id, pool: { id: pool.id, label: args.label } },
      idempotencyKey: args.idempotencyKey,
    });
    expect(
      await db.inspect.sandboxPool.count({ where: { userId: f.userId, slug: args.slug } }),
    ).toBe(1);
    expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);
  } finally {
    gate.release();
    await settle?.();
    await f.transport.close();
  }
});

it("withholds an in-flight MCP result when an unenrolled admin's 2FA grace expires mid-request", async () => {
  const { TWO_FACTOR_ENROLLMENT_GRACE_MS } = await import("@wssp/auth/two-factor-policy");
  const { invalidateForceTwoFactorSettingsCache } = await import("@wssp/api/lib/two-factor-policy");
  invalidateForceTwoFactorSettingsCache();
  const userId = randomUUID();
  // Admin defaults to forced 2FA; createdAt puts the 24h grace deadline an
  // hour ahead, so admission is inside the grace however slow the host is.
  const graceEndsAt = Date.now() + 60 * 60_000;
  await db.inspect.user.create({
    data: {
      id: userId,
      name: "Graced Admin",
      email: `${userId}@example.test`,
      role: "admin",
      twoFactorEnabled: false,
      createdAt: new Date(graceEndsAt - TWO_FACTOR_ENROLLMENT_GRACE_MS),
    },
  });
  await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId, slug: randomUUID(), label: "Admin pool" },
  });
  const token = await mint(userId);
  const transport = createMcpTransport({ keepAliveMs: 0 });
  const authenticate = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport,
  });
  const actor = randomUUID();
  const gate = db.pauseAt(actor, { after: "sandboxPool.findMany" });
  const response = db.run(actor, () => authenticate(request(token.raw, randomUUID())));
  try {
    await gate.waitReached();
    const live = await response;
    expect(live.status).toBe(200);
    const reading = observe(bodyText(live));
    // Only after the admission is acknowledged does the clock pass the 2FA
    // grace deadline, with zero authority writes (timers stay real).
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(graceEndsAt + 1);
    gate.release();
    const ended = await reading;
    expect(ended).toMatchObject({ ok: false });
    if (!ended.ok) expect(ended.error).not.toEqual(new Error("MCP body did not terminate"));
    // Follow-up request after grace expiry is refused with 401.
    expect((await authenticate(request(token.raw, randomUUID()))).status).toBe(401);
  } finally {
    vi.useRealTimers();
    gate.release();
    await transport.close();
  }
});

it.each(["two grants", "last grant", "unrelated loss"] as const)(
  "selected pool delete commit and acknowledgement (%s)",
  async (scenario) => {
    const lastGrant = scenario === "last grant";
    const f = await fixture();
    const other = await db.inspect.sandboxPool.create({
      data: { userId: f.userId, slug: randomUUID(), label: "Other pool" },
    });
    try {
      await db.inspect.sdkKey.update({
        where: { id: f.token.id },
        data: { poolMode: "SELECTED" },
      });
      for (const poolId of lastGrant ? [f.pool.id] : [f.pool.id, other.id]) {
        await db.inspect.sdkKeyPoolAllowlist.create({
          data: { userId: f.userId, sdkKeyId: f.token.id, poolId, poolOwnerId: f.userId },
        });
      }
      const args = { poolId: f.pool.id, confirm: "DELETE", idempotencyKey: randomUUID() };
      const call = async (name: string, input: Record<string, unknown>) => {
        const id = randomUUID();
        const response = await rpc(await f.authenticate(request(f.token.raw, id, name, input)));
        expect(response.id).toBe(id);
        return response.result;
      };
      const rolledBack = randomUUID();
      const gate = db.pauseAt(rolledBack, { before: "$transaction.commit" });
      const failed = db.run(rolledBack, () => call("pool_delete", args));
      await gate.waitReached();
      gate.fail(new Error("setup delete rolled back"));
      expect(await failed).toMatchObject({ isError: true });
      expect(
        await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: f.pool.id } }),
      ).toMatchObject({ deletedAt: null });
      expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(0);

      if (scenario === "unrelated loss") {
        const actor = randomUUID();
        const deleting = db.pauseAt(actor, { before: "$transaction.commit" });
        const response = db.run(actor, () =>
          f.authenticate(request(f.token.raw, randomUUID(), "pool_delete", args)),
        );
        try {
          await deleting.waitReached();
          await db.inspect.sdkKeyPoolAllowlist.deleteMany({
            where: { sdkKeyId: f.token.id, poolId: other.id },
          });
        } finally {
          deleting.release();
        }
        const delivery = await response;
        if (delivery.status === 200) {
          const body = await observe(bodyText(delivery));
          expect(body.ok, "the acknowledgement must be withheld").toBe(false);
          if (!body.ok) expect(body.error).not.toEqual(new Error("MCP body did not terminate"));
        } else {
          expect(delivery.status).toBe(499);
        }
        expect(
          await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: f.pool.id } }),
        ).toMatchObject({ deletedAt: expect.any(Date) });
        expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);
        return;
      }
      expect(await call("pool_delete", args)).toMatchObject({
        structuredContent: { result: { poolId: f.pool.id, ok: true } },
      });
      expect(
        await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: f.pool.id } }),
      ).toMatchObject({ deletedAt: expect.any(Date) });
      expect(
        await db.inspect.sdkKeyPoolAllowlist.findMany({
          where: { sdkKeyId: f.token.id },
          select: { poolId: true },
          take: 2,
        }),
      ).toEqual(lastGrant ? [] : [{ poolId: other.id }]);
      expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);
      expect(await call("pool_delete", args)).toMatchObject({
        structuredContent: { result: { poolId: f.pool.id, ok: true, replayed: true } },
      });
      expect(await call("pool_delete", { ...args, poolId: other.id })).toMatchObject({
        isError: true,
        structuredContent: { error: { code: "sandbox.idempotency_conflict" } },
      });
      expect(await call("pool_get", { poolId: f.pool.id })).toMatchObject({ isError: true });
      expect(await call("pool_delete", { ...args, idempotencyKey: randomUUID() })).toMatchObject({
        isError: true,
      });
      expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);

      await revokeAgentToken(sessionPrincipal(f.userId), { id: f.token.id });
      expect(
        (await f.authenticate(request(f.token.raw, randomUUID(), "pool_delete", args))).status,
      ).toBe(401);
    } finally {
      await f.transport.close();
    }
  },
);

it("a contending HTTP pool delete replays the winner's receipt", async () => {
  const f = await fixture();
  // An all-usable grant remains stable across the winner's delete, so the
  // competing request can reach the receipt claim with its original grant.
  const args = { poolId: f.pool.id, confirm: "DELETE", idempotencyKey: randomUUID() };
  const contenderId = randomUUID();
  const receiptMiss = db.pauseAt("contender", { after: "mcpSetupReceipt.findUnique" });
  const targetCheck = db.pauseAt("contender", { after: "sandboxPool.findFirst" });
  const claim = db.pauseAt("contender", { after: "mcpSetupReceipt.findFirst" });
  const contender = db.run("contender", () =>
    f.authenticate(request(f.token.raw, contenderId, "pool_delete", args)),
  );
  let visible: ReturnType<typeof db.pauseAt> | undefined;
  try {
    await receiptMiss.waitReached();
    expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(0);
    receiptMiss.release();
    await targetCheck.waitReached();
    visible = db.pauseAt("contender", { after: "sandboxPool.findFirst" });
    targetCheck.release();
    await visible.waitReached();

    const winnerId = randomUUID();
    expect(
      await rpc(await f.authenticate(request(f.token.raw, winnerId, "pool_delete", args))),
    ).toMatchObject({
      id: winnerId,
      result: { structuredContent: { result: { poolId: f.pool.id, ok: true } } },
    });
    const tombstone = await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: f.pool.id } });
    expect(tombstone.deletedAt).toEqual(expect.any(Date));
    visible.release();
    await claim.waitReached();
    claim.release();
    expect(await rpc(await contender)).toMatchObject({
      id: contenderId,
      result: { structuredContent: { result: { poolId: f.pool.id, ok: true, replayed: true } } },
    });
    expect(await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: f.pool.id } })).toEqual(
      tombstone,
    );
    expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: f.token.id } })).toBe(1);
  } finally {
    receiptMiss.release();
    targetCheck.release();
    visible?.release();
    claim.release();
    await f.transport.close();
  }
});
