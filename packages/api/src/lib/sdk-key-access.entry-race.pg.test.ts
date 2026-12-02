import { randomUUID } from "node:crypto";
import { withAuthorityChange, withGlobalAuthorityChange } from "@wssp/db/authority";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "entry-authority-pg-fixture-secret",
    BETTER_AUTH_URL: "http://localhost:3000",
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
// Valkey is outside these PostgreSQL proofs; service bodies and authority are real.
vi.mock("../sandbox/budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
  consumeImageGrantBudget: async () => {},
}));

const db = await pgTestDatabase();
const access = await import("./sdk-key-access");
const crypto = await import("@wssp/db/credential-security");
const { sessionPrincipal } = await import("../sandbox/contracts");
const { createPool, listPools } = await import("../sandbox/services/pools");
const { revokeSdkKey } = await import("../sandbox/services/sdk-keys");
const { revokeAgentToken } = await import("../sandbox/services/agent-tokens");
const { setupReceiptRequest } = await import("../sandbox/setup-receipts");
afterAll(() => db.close());

const MOVED = {
  code: "SERVICE_UNAVAILABLE",
  status: 503,
  data: { code: "key.authority_changed" },
};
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

async function credential(userId: string, kind: "API" | "AGENT_TOKEN") {
  const purpose = kind === "API" ? "sdkKey" : "agentToken";
  const secret = crypto.generateProductCredentialSecret(purpose);
  const row = await db.inspect.sdkKey.create({
    data: {
      id: randomUUID(),
      userId,
      kind,
      name: "Entry race",
      lookupPrefix: crypto.credentialLookupPrefix(secret),
      secretDigest: crypto.hmacDigestForProductPurpose({ purpose, value: secret.raw }),
      scopes: kind === "API" ? ["pools:read", "sandboxes:read"] : ["pools:read", "setup:write"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      expiresAt: new Date(Date.now() + 86_400_000),
    },
  });
  const principal = await access.revalidateSdkKey(row.id, userId);
  if (!principal) throw new Error("Fixture credential inactive");
  return { id: row.id, raw: secret.raw, principal };
}

async function grant(userId: string) {
  const key = await db.inspect.sdkKey.create({
    data: {
      id: randomUUID(),
      userId,
      kind: "OAUTH_GRANT",
      name: "OAuth entry race",
      scopes: ["pools:read"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
    },
  });
  const row = await db.inspect.mcpGrant.create({
    data: {
      id: randomUUID(),
      userId,
      clientId: randomUUID(),
      referenceId: randomUUID(),
      sdkKeyId: key.id,
    },
  });
  return { ...row, principal: await access.principalForMcpGrant(row.id, userId, row.clientId) };
}

it("an OAuth grant is stamped as used, at most once per window, and never when refused", async () => {
  const userId = await person();
  const oauth = await grant(userId);
  const key = () => db.inspect.sdkKey.findUniqueOrThrow({ where: { id: oauth.sdkKeyId } });
  const authenticate = (clientId = oauth.clientId, owner = userId) =>
    access.principalForMcpGrant(oauth.id, owner, clientId);
  const setUsed = (lastUsedAt: Date | null) =>
    db.inspect.sdkKey.update({ where: { id: oauth.sdkKeyId }, data: { lastUsedAt } });

  // The fixture authenticated once.
  expect((await key()).lastUsedAt).toBeInstanceOf(Date);
  const recent = new Date(Date.now() - access.SDK_KEY_LAST_USED_PRECISION_MS / 2);
  await setUsed(recent);
  await expect(authenticate()).resolves.toMatchObject({ mcpGrantId: oauth.id });
  expect((await key()).lastUsedAt).toEqual(recent);
  const old = new Date(Date.now() - 2 * access.SDK_KEY_LAST_USED_PRECISION_MS);
  await setUsed(old);
  await expect(authenticate()).resolves.toMatchObject({ mcpGrantId: oauth.id });
  expect((await key()).lastUsedAt!.getTime()).toBeGreaterThan(old.getTime());
  const { listMcpGrants } = await import("../sandbox/services/mcp-grants");
  const page = await listMcpGrants(sessionPrincipal(userId), { limit: 10, includeRevoked: false });
  expect(page.items).toMatchObject([
    { id: oauth.id, clientName: null, SdkKey: { lastUsedAt: (await key()).lastUsedAt } },
  ]);

  await setUsed(null);
  await expect(authenticate(randomUUID())).resolves.toBeNull();
  await expect(authenticate(oauth.clientId, await person())).resolves.toBeNull();
  await db.inspect.sdkKey.update({
    where: { id: oauth.sdkKeyId },
    data: { expiresAt: new Date(Date.now() - 1000) },
  });
  await expect(authenticate()).resolves.toBeNull();
  await db.inspect.sdkKey.update({
    where: { id: oauth.sdkKeyId },
    data: { expiresAt: null, revokedAt: new Date() },
  });
  await expect(authenticate()).resolves.toBeNull();
  expect((await key()).lastUsedAt).toBeNull();
});

it.each(["revoked", "rotated", "owner archived", "expired"] as const)(
  "grant change (%s) right before its stamp: neither authenticated nor stamped as used",
  async (change) => {
    const userId = await person();
    const oauth = await grant(userId);
    const where = { id: oauth.sdkKeyId };
    await db.inspect.sdkKey.update({ where, data: { lastUsedAt: null } });
    const actor = randomUUID();
    const pause = db.pauseAt(actor, { before: /FOR NO KEY UPDATE SKIP LOCKED/ });
    const authenticating = observe(
      db.run(actor, () => access.principalForMcpGrant(oauth.id, userId, oauth.clientId)),
    );
    await pause.waitReached();
    try {
      if (change === "revoked") {
        const { revokeMcpGrant } = await import("../sandbox/services/mcp-grants");
        await revokeMcpGrant(sessionPrincipal(userId), { id: oauth.id });
      } else if (change === "owner archived") {
        await withAuthorityChange({ ownerId: userId }, () =>
          db.inspect.user.update({ where: { id: userId }, data: { banned: true } }),
        );
      } else if (change === "expired") {
        await withAuthorityChange({ ownerId: userId }, () =>
          db.inspect.sdkKey.update({ where, data: { expiresAt: new Date(Date.now() - 1000) } }),
        );
      } else {
        // As a consent rotates it: a new generation on the same key.
        await db.inspect.mcpGrant.update({
          where: { id: oauth.id },
          data: { id: randomUUID(), referenceId: randomUUID() },
        });
      }
    } finally {
      pause.release();
    }
    expect(await authenticating).toEqual({ ok: true, value: null });
    expect((await db.inspect.sdkKey.findUniqueOrThrow({ where })).lastUsedAt).toBeNull();
  },
);

it("a grant whose key another transaction holds authenticates without waiting to be stamped", async () => {
  const userId = await person();
  const oauth = await grant(userId);
  const where = { id: oauth.sdkKeyId };
  await db.inspect.sdkKey.update({ where, data: { lastUsedAt: null } });
  await db.inspect.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${oauth.sdkKeyId} FOR NO KEY UPDATE`;
    await expect(
      access.principalForMcpGrant(oauth.id, userId, oauth.clientId),
    ).resolves.toMatchObject({ mcpGrantId: oauth.id });
  });
  expect((await db.inspect.sdkKey.findUniqueOrThrow({ where })).lastUsedAt).toBeNull();
  await access.principalForMcpGrant(oauth.id, userId, oauth.clientId);
  expect((await db.inspect.sdkKey.findUniqueOrThrow({ where })).lastUsedAt).toBeInstanceOf(Date);
});

/** A real DB write under the global fence, held on a different owner's row.
 * Releasing the barrier also runs a 40 ms PostgreSQL statement in the change.
 * Entry barriers, rather than that delay, establish the overlapping tickets.
 */
async function globalWrite(adminId: string) {
  const actor = randomUUID();
  const gate = db.pauseAt(actor, { after: "user.update" });
  const done = db.run(actor, () =>
    withGlobalAuthorityChange(() =>
      db.prisma.$transaction(async (tx) => {
        await tx.user.update({ where: { id: adminId }, data: { name: randomUUID() } });
        await tx.$queryRaw`SELECT 1 AS slept FROM pg_sleep(0.04)`;
      }),
    ),
  );
  // Attach before waiting at a barrier, so failures cannot become unhandled.
  const outcome = observe(done);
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

it("25 rounds: a real SDK read and SDK, agent and OAuth authentication settle an overlapping admin write", async () => {
  const userId = await person();
  const adminId = await person();
  const sdk = await credential(userId, "API");
  const agent = await credential(userId, "AGENT_TOKEN");
  const oauth = await grant(userId);
  const pool = await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId, slug: randomUUID(), label: "Visible pool" },
  });
  for (let round = 0; round < 25; round++) {
    const settle = await globalWrite(adminId);
    const actors = [randomUUID(), randomUUID(), randomUUID(), randomUUID()];
    const gates = actors.map((actor, index) =>
      db.pauseAt(actor, {
        after: index === 1 || index === 2 ? "sdkKey.updateMany" : "sdkKey.findUnique",
      }),
    );
    const calls = [
      observe(db.run(actors[0]!, () => listPools(sdk.principal, { limit: 10 }))),
      observe(db.run(actors[1]!, () => access.authenticateSdkKeySecret(sdk.raw))),
      observe(db.run(actors[2]!, () => access.authenticateAgentTokenSecret(agent.raw))),
      observe(
        db.run(actors[3]!, () => access.principalForMcpGrant(oauth.id, userId, oauth.clientId)),
      ),
    ];
    try {
      await Promise.all(gates.map((gate) => gate.waitReached()));
    } finally {
      for (const gate of gates) gate.release();
      await settle();
    }
    const [read, sdkAuth, agentAuth, oauthAuth] = await Promise.all(calls);
    expect(read).toMatchObject({ ok: true, value: { items: [{ id: pool.id }] } });
    expect(sdkAuth).toMatchObject({ ok: true, value: { keyId: sdk.id } });
    expect(agentAuth).toMatchObject({ ok: true, value: { keyId: agent.id } });
    expect(oauthAuth).toMatchObject({
      ok: true,
      value: { keyId: oauth.sdkKeyId, mcpGrantId: oauth.id },
    });
  }
});

it("an admin write held over 2.5 s yields retryable entry failures, writes nothing, and permits the same request after settling", async () => {
  const userId = await person();
  const sdk = await credential(userId, "API");
  const agent = await credential(userId, "AGENT_TOKEN");
  const oauth = await grant(userId);
  const input = { slug: randomUUID(), label: "Settled write" };
  const receipt = setupReceiptRequest("pool_create", { ...input, idempotencyKey: randomUUID() });
  const settle = await globalWrite(await person());
  try {
    const calls = [
      listPools(sdk.principal, { limit: 10 }),
      createPool(agent.principal, input, { receipt }),
      access.authenticateSdkKeySecret(sdk.raw),
      access.authenticateAgentTokenSecret(agent.raw),
      access.principalForMcpGrant(oauth.id, userId, oauth.clientId),
    ].map((call) => observe<unknown>(call));
    // The in-flight listener's re-read reads committed rows; it never waits.
    await expect(access.recheckServicePrincipal(sdk.principal)).resolves.toMatchObject({
      verdict: "same",
    });
    const [outcomes] = await Promise.all([Promise.all(calls), sleep(2600)]);
    for (const outcome of outcomes) expect(outcome).toMatchObject({ ok: false, error: MOVED });
    expect(await db.inspect.sandboxPool.count({ where: { userId, slug: input.slug } })).toBe(0);
    expect(await db.inspect.mcpSetupReceipt.count({ where: { sdkKeyId: agent.id } })).toBe(0);
  } finally {
    await settle();
  }
  await expect(listPools(sdk.principal, { limit: 10 })).resolves.toMatchObject({ items: [] });
  await expect(access.authenticateSdkKeySecret(sdk.raw)).resolves.toMatchObject({ keyId: sdk.id });
  await expect(access.authenticateAgentTokenSecret(agent.raw)).resolves.toMatchObject({
    keyId: agent.id,
  });
  await expect(
    access.principalForMcpGrant(oauth.id, userId, oauth.clientId),
  ).resolves.toMatchObject({ mcpGrantId: oauth.id });
  const created = await createPool(agent.principal, input, { receipt });
  expect(await db.inspect.sandboxPool.count({ where: { userId, slug: input.slug } })).toBe(1);
  expect(
    await db.inspect.mcpSetupReceipt.findFirst({ where: { sdkKeyId: agent.id } }),
  ).toMatchObject({ outcome: { poolId: created.id } });
  // Post-commit replay is exercised through the real MCP replay adapter in
  // apps/server/src/mcp/entry-race.pg.test.ts; createPool alone claims receipts.
});

it.each(["API", "AGENT_TOKEN"] as const)(
  "25 rounds: real %s revocation wins at entry, with no write or authentication",
  async (kind) => {
    const userId = await person();
    const adminId = await person();
    for (let round = 0; round < 25; round++) {
      const key = await credential(userId, kind);
      const input = { slug: randomUUID(), label: "Must not commit" };
      const serviceActor = randomUUID();
      const authActor = randomUUID();
      const serviceGate = db.pauseAt(serviceActor, { after: "sdkKey.findUnique" });
      const authGate = db.pauseAt(authActor, { after: "sdkKey.updateMany" });
      const settle = await globalWrite(adminId);
      const service = observe(
        db.run<unknown>(serviceActor, () =>
          kind === "API"
            ? listPools(key.principal, { limit: 10 })
            : createPool(key.principal, input),
        ),
      );
      const authenticate = () =>
        kind === "API"
          ? access.authenticateSdkKeySecret(key.raw)
          : access.authenticateAgentTokenSecret(key.raw);
      const authenticating = observe(db.run(authActor, authenticate));
      try {
        await Promise.all([serviceGate.waitReached(), authGate.waitReached()]);
        await (kind === "API" ? revokeSdkKey : revokeAgentToken)(sessionPrincipal(userId), {
          id: key.id,
        });
        // Commit both changes while the callers are still at entry, before
        // allowing their already-read rows to be classified and re-checked.
        await settle();
      } finally {
        serviceGate.release();
        authGate.release();
        await settle();
      }
      expect(await service).toMatchObject({ ok: false, error: { code: "FORBIDDEN", status: 403 } });
      expect(await authenticating).toEqual({ ok: true, value: null });
      expect(await db.inspect.sandboxPool.count({ where: { userId, slug: input.slug } })).toBe(0);

      const finish = await globalWrite(adminId);
      try {
        // The global change remains held until AFTER these refusals. No
        // settling it is needed to classify an already-revoked durable row.
        await expect(listPools(key.principal, { limit: 10 })).rejects.toMatchObject({
          code: "FORBIDDEN",
        });
        await expect(authenticate()).resolves.toBeNull();
      } finally {
        await finish();
      }
    }
  },
);

it("recheckServicePrincipal reads same, narrowed and revoked real SDK rows", async () => {
  const userId = await person();
  const key = await credential(userId, "API");
  await expect(access.recheckServicePrincipal(key.principal)).resolves.toMatchObject({
    verdict: "same",
  });
  await db.inspect.sdkKey.update({ where: { id: key.id }, data: { scopes: ["pools:read"] } });
  await expect(access.recheckServicePrincipal(key.principal)).resolves.toMatchObject({
    verdict: "changed",
  });
  await revokeSdkKey(sessionPrincipal(userId), { id: key.id });
  await expect(access.recheckServicePrincipal(key.principal)).resolves.toMatchObject({
    verdict: "inactive",
  });
});

it("a no-expiry agent policy refusal is never answered as retryable, even while authority moves", async () => {
  const userId = await person();
  const key = await credential(userId, "AGENT_TOKEN");
  await db.inspect.sdkKey.update({ where: { id: key.id }, data: { expiresAt: null } });
  const { env } = (await import("@wssp/env/server")) as unknown as {
    env: { WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: boolean };
  };
  const settle = await globalWrite(await person());
  let settled = false;
  env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
  try {
    // While the change is in flight the policy verdict is not reported, but
    // the token is still refused (401), never 503 key.authority_changed.
    await expect(access.authenticateAgentTokenSecret(key.raw)).resolves.toBeNull();
    settled = true;
    await settle();
    await expect(access.authenticateAgentTokenSecret(key.raw)).rejects.toMatchObject({
      code: "agent_token.no_expiry_blocked",
    });
  } finally {
    env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
    if (!settled) await settle();
  }
});

it.each(["revoked", "rotated"] as const)(
  "recheckServicePrincipal refuses a %s OAuth grant even though its backing key stays active",
  async (change) => {
    const userId = await person();
    const oauth = await grant(userId);
    if (!oauth.principal) throw new Error("Fixture OAuth grant inactive");
    await expect(access.recheckServicePrincipal(oauth.principal)).resolves.toMatchObject({
      verdict: "same",
    });
    await db.inspect.mcpGrant.update({
      where: { id: oauth.id },
      data: change === "revoked" ? { revokedAt: new Date() } : { id: randomUUID() },
    });
    await expect(access.revalidateSdkKey(oauth.sdkKeyId, userId)).resolves.toMatchObject({
      keyId: oauth.sdkKeyId,
    });
    await expect(access.recheckServicePrincipal(oauth.principal)).resolves.toMatchObject({
      verdict: "inactive",
    });
  },
);
