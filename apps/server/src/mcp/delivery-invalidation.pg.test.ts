import { randomBytes, randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "mcp-delivery-invalidation-pg-fixture-secret",
    BETTER_AUTH_URL: "http://localhost:3000",
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    CAPACITY_RETRY_AFTER_SECONDS: 5,
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: { NODE_ENV: "test" } }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
// Only Valkey budgets are replaced. Authentication, the durable principal
// re-read, the delivery gate and the removing services remain real.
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

/**
 * B5: a grant writer invalidates the scopes the MCP delivery gate checks. Each
 * case admits a selected credential (the durable comparison read), pauses the
 * tool result before delivery, removes part of that grant through the real
 * writer, then requires the paused result to be withheld.
 */
const db = await pgTestDatabase();
const crypto = await import("@wssp/db/credential-security");
const credentials = await import("../../../../packages/api/src/credentials/service");
const { createMcpAuthenticator } = await import("./auth");
const { createMcpTransport } = await import("./handler");
afterAll(() => db.close());

const savedKey = process.env.DATA_ENCRYPTION_KEY;
const savedEnabled = process.env.CREDENTIALS_ENABLED;
beforeAll(() => {
  process.env.DATA_ENCRYPTION_KEY = randomBytes(32).toString("hex");
  process.env.CREDENTIALS_ENABLED = "true";
});
afterAll(() => {
  if (savedKey === undefined) delete process.env.DATA_ENCRYPTION_KEY;
  else process.env.DATA_ENCRYPTION_KEY = savedKey;
  if (savedEnabled === undefined) delete process.env.CREDENTIALS_ENABLED;
  else process.env.CREDENTIALS_ENABLED = savedEnabled;
});

async function person() {
  const id = randomUUID();
  await db.inspect.user.create({
    data: { id, name: "Owner", email: `${id}@example.test`, twoFactorEnabled: true },
  });
  return id;
}

async function agentToken(
  userId: string,
  grant: Partial<{
    scopes: string[];
    resourceMode: "ALL_OWNED" | "ALLOWLIST";
    poolMode: "ALL_USABLE" | "SELECTED";
    credentialMode: "SELECTED";
  }> = {},
) {
  const secret = crypto.generateProductCredentialSecret("agentToken");
  const key = await db.inspect.sdkKey.create({
    data: {
      id: randomUUID(),
      userId,
      kind: "AGENT_TOKEN",
      name: "MCP delivery invalidation",
      lookupPrefix: crypto.credentialLookupPrefix(secret),
      secretDigest: crypto.hmacDigestForProductPurpose({
        purpose: "agentToken",
        value: secret.raw,
      }),
      scopes: grant.scopes ?? ["pools:read"],
      resourceMode: grant.resourceMode ?? "ALL_OWNED",
      poolMode: grant.poolMode ?? "ALL_USABLE",
      credentialMode: grant.credentialMode ?? null,
      ownSandboxesOnly: false,
      expiresAt: new Date(Date.now() + 86_400_000),
    },
  });
  return { id: key.id, raw: secret.raw };
}

function request(raw: string, name: string, args: Record<string, unknown>) {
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
      id: randomUUID(),
      method: "tools/call",
      params: { name, arguments: args },
    }),
  });
}

/** A hung body resolves this sentinel, so it never passes as withheld. */
async function bodyText(response: Response) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      response.text(),
      new Promise<string>((resolve) => {
        timer = setTimeout(() => resolve("MCP body did not terminate"), 5000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Admits `raw` with the production authenticator and re-read; the tool
 * result is produced, then held until `remove` (run outside the request)
 * has completed. A failing `remove` fails the test itself. `body` resolves
 * the delivered result, or rejects when it was withheld.
 */
async function deliveredAfter(raw: string, remove: () => Promise<unknown>) {
  let reached!: () => void;
  const atTool = new Promise<void>((resolve) => {
    reached = resolve;
  });
  let release!: () => void;
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  const authenticate = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: {
      fetch: async () => {
        // After the admission read; the result exists before the removal.
        reached();
        await released;
        return new Response("result-produced-under-the-old-grant");
      },
    },
  });
  const response = authenticate(request(raw, "pool_list", { limit: 10 }));
  // Admission must reach the tool; an early answer (401, 503) fails here.
  // Neither branch reads the body: the delivery assertion owns it.
  const early = await Promise.race([atTool.then(() => null), response]);
  if (early !== null) throw new Error(`answered before the tool ran: ${early.status}`);
  try {
    await remove();
  } finally {
    release();
  }
  const body = response.then(bodyText);
  body.catch(() => undefined);
  return { body };
}

it("(a) another owner's shared-pool delete withholds a grantee's paused result", async () => {
  const owner = await person();
  const grantee = await person();
  const shared = await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId: owner, slug: randomUUID(), label: "Shared pool" },
  });
  const unrelated = await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId: owner, slug: randomUUID(), label: "Unshared pool" },
  });
  const share = await db.inspect.share.create({
    data: { poolId: shared.id, ownerUserId: owner, granteeUserId: grantee, canContribute: false },
  });
  const selected = await agentToken(grantee, { poolMode: "SELECTED" });
  await db.inspect.sdkKeyPoolAllowlist.create({
    data: {
      userId: grantee,
      poolOwnerId: owner,
      sdkKeyId: selected.id,
      poolId: shared.id,
      shareId: share.id,
      useWitness: true,
    },
  });
  const ownerToken = await agentToken(owner, { scopes: ["pools:read", "setup:write"] });
  const transport = createMcpTransport({ keepAliveMs: 0 });
  const ownerMcp = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport,
  });
  const poolDelete = async (poolId: string) => {
    const response = await ownerMcp(
      request(ownerToken.raw, "pool_delete", {
        poolId,
        confirm: "DELETE",
        idempotencyKey: randomUUID(),
      }),
    );
    expect(await bodyText(response)).toContain(poolId);
    expect(
      (await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: poolId } })).deletedAt,
    ).toEqual(expect.any(Date));
  };
  try {
    // Control: a delete that removes nothing of the grantee's grant delivers.
    const control = await deliveredAfter(selected.raw, () => poolDelete(unrelated.id));
    await expect(control.body).resolves.toBe("result-produced-under-the-old-grant");
    const removed = await deliveredAfter(selected.raw, () => poolDelete(shared.id));
    await expect(removed.body).rejects.toThrow();
    expect(await db.inspect.sdkKeyPoolAllowlist.count({ where: { sdkKeyId: selected.id } })).toBe(
      0,
    );
  } finally {
    await transport.close();
  }
});

it("(a) the pool owner's account deletion withholds a grantee's paused result", async () => {
  const { requestAccountDeletion } = await import("@wssp/db/account-deletion");
  const owner = await person();
  const grantee = await person();
  const pool = await db.inspect.sandboxPool.create({
    data: { id: randomUUID(), userId: owner, slug: randomUUID(), label: "Shared pool" },
  });
  const share = await db.inspect.share.create({
    data: { poolId: pool.id, ownerUserId: owner, granteeUserId: grantee, canContribute: false },
  });
  const selected = await agentToken(grantee, { poolMode: "SELECTED" });
  await db.inspect.sdkKeyPoolAllowlist.create({
    data: {
      userId: grantee,
      poolOwnerId: owner,
      sdkKeyId: selected.id,
      poolId: pool.id,
      shareId: share.id,
      useWitness: true,
    },
  });
  const withheld = await deliveredAfter(selected.raw, async () => {
    expect(await requestAccountDeletion(owner)).toBe(true);
  });
  await expect(withheld.body).rejects.toThrow();
  expect(await db.inspect.sandboxPool.count({ where: { id: pool.id } })).toBe(0);
});

it("(c) deleting a selected login withholds the selecting credential's paused result", async () => {
  const owner = await person();
  const session = { kind: "session", ownerId: owner } as const;
  const definition = await credentials.createDefinition(session, {
    document: {
      schemaVersion: 1,
      id: "tool",
      displayName: "Tool",
      login: { command: "tool login", method: "device-code" },
      credentials: {
        files: { required: [".config/tool"], optional: [], exclude: [] },
        env: [],
      },
    },
  });
  const kept = await credentials.createLogin(session, {
    name: "kept",
    definitionId: definition.id,
  });
  const removed = await credentials.createLogin(session, {
    name: "removed",
    definitionId: definition.id,
  });
  const unselected = await credentials.createLogin(session, {
    name: "unselected",
    definitionId: definition.id,
  });
  const selected = await agentToken(owner, {
    resourceMode: "ALLOWLIST",
    poolMode: "SELECTED",
    credentialMode: "SELECTED",
  });
  await db.inspect.sdkKeyCredentialAllowlist.createMany({
    data: [kept.id, removed.id].map((credentialId) => ({
      userId: owner,
      sdkKeyId: selected.id,
      credentialId,
    })),
  });
  // Control: deleting a login the credential does not select delivers.
  const control = await deliveredAfter(selected.raw, () =>
    credentials.deleteLogin(session, { id: unselected.id }),
  );
  await expect(control.body).resolves.toBe("result-produced-under-the-old-grant");
  const withheld = await deliveredAfter(selected.raw, () =>
    credentials.deleteLogin(session, { id: removed.id }),
  );
  await expect(withheld.body).rejects.toThrow();
  expect(
    await db.inspect.sdkKeyCredentialAllowlist.findMany({
      where: { sdkKeyId: selected.id },
      select: { credentialId: true },
      take: 10,
    }),
  ).toEqual([{ credentialId: kept.id }]);
});
