import { randomBytes, randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";
import { seedLaunchHost, seedMintSession, seedTemplateRevision } from "./testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "setup-receipt-test-credential-secret-long-enough",
    SANDBOX_REQUEST_HMAC_SECRET: "a".repeat(64),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("./budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("../lib/procedure-budget", () => ({ createProcedureBudget: () => async () => {} }));

import { authenticateAgentTokenSecret, principalForMcpGrant } from "../lib/sdk-key-access";
import type { ServiceScope } from "../lib/service-scopes";
import { lockOwnerPlacement } from "./direct-placement";
import { sweepHostAccessRetention } from "./host-retention";
import { createAgentToken } from "./services/agent-tokens";
import { recordMcpConsent } from "./services/mcp-consent";
import { addPoolMember, createPool, updatePool } from "./services/pools";
import { retireTemplate } from "./services/templates";
import {
  findSetupReceipt,
  SETUP_RECEIPT_TTL_MS,
  SetupReceiptTaken,
  setupReceiptRequest,
  withSetupReceipt,
} from "./setup-receipts";

const db = await pgTestDatabase();
afterAll(() => db.close());

const SETUP: ServiceScope[] = ["pools:read", "hosts:read", "templates:write", "setup:write"];
const session = (ownerId: string) => ({
  kind: "session" as const,
  ownerId,
  sessionId: `mint:${ownerId}`,
});
const settle = (promise: Promise<unknown>) =>
  promise.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
const RECEIPT_INSERT = "mcpSetupReceipt.create";

async function owner() {
  const id = randomUUID();
  await db.inspect.user.create({
    data: {
      id,
      name: "Person",
      email: `${id}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
      createdAt: new Date(0),
    },
  });
  await seedMintSession(db.inspect, { ownerId: id });
  const pool = await db.inspect.sandboxPool.create({
    data: { userId: id, slug: randomUUID(), label: "Original" },
  });
  const host = await seedLaunchHost(db.inspect, {
    data: { userId: id, slug: randomUUID(), label: "Own" },
  });
  return { id, pool, host };
}

async function agent(ownerId: string) {
  const token = await createAgentToken(session(ownerId), {
    name: "Setup agent",
    scopes: SETUP,
    resourceMode: "ALL_OWNED",
    expiresAt: new Date(Date.now() + 86_400_000),
  });
  const principal = await authenticateAgentTokenSecret(token.secret);
  if (!principal) throw new Error("Fixture agent token inactive");
  return principal;
}

const receiptsOf = (sdkKeyId: string) =>
  db.inspect.mcpSetupReceipt.findMany({
    where: { sdkKeyId },
    select: { tool: true, argsHash: true, outcome: true, expiresAt: true, createdAt: true },
  });
const label = async (poolId: string) =>
  (
    await db.inspect.sandboxPool.findUniqueOrThrow({
      where: { id: poolId },
      select: { label: true },
    })
  ).label;

it("concurrent same-key creates through the service, then a retry: one pool and one receipt", async () => {
  const o = await owner();
  const p = await agent(o.id);
  const input = { slug: randomUUID(), label: "Agent pool" };
  const receipt = setupReceiptRequest("pool_create", { ...input, idempotencyKey: "same" });
  const pools = () => db.inspect.sandboxPool.count({ where: { userId: o.id, label: input.label } });
  const results = await Promise.all([
    settle(db.run("first", () => createPool(p, input, { receipt }))),
    settle(db.run("second", () => createPool(p, input, { receipt }))),
  ]);
  // A loser wrote nothing: the receipt answered it, or (same process) the
  // other request's in-flight authority change fenced it: at entry ("Credential
  // is inactive.", FORBIDDEN) or after its body (the retryable 503
  // key.authority_changed), depending on timing. Never the slug.
  for (const result of results)
    if ("error" in result && !(result.error instanceof SetupReceiptTaken))
      expect(result.error).toSatisfy(
        (error: { code?: string; message?: string; data?: { code?: string } }) =>
          (error.code === "FORBIDDEN" && error.message === "Credential is inactive.") ||
          (error.code === "SERVICE_UNAVAILABLE" && error.data?.code === "key.authority_changed"),
      );
  expect(results.filter((result) => "value" in result).length).toBeLessThanOrEqual(1);
  // Receipt and pool committed together or not at all.
  expect(await receiptsOf(p.keyId)).toHaveLength(await pools());
  // The agent's retry with the same key: runs only if nothing committed.
  const retry = await settle(createPool(p, input, { receipt }));
  expect(await pools()).toBe(1);
  const rows = await receiptsOf(p.keyId);
  expect(rows).toHaveLength(1);
  const poolId = (rows[0]!.outcome as { poolId: string }).poolId;
  if ("error" in retry) expect(retry.error).toBeInstanceOf(SetupReceiptTaken);
  else expect(retry.value).toMatchObject({ id: poolId });
  // Ids only, 24 hours.
  expect(rows[0]).toMatchObject({ tool: "pool_create", argsHash: receipt.argsHash });
  // createdAt is the transaction's start (database clock); expiresAt the insert's.
  expect(
    Math.abs(rows[0]!.expiresAt.getTime() - rows[0]!.createdAt.getTime() - SETUP_RECEIPT_TTL_MS),
  ).toBeLessThan(5_000);
  expect(await findSetupReceipt(p, receipt)).toEqual({
    argsHash: receipt.argsHash,
    outcome: { poolId },
  });
});

/**
 * Two writers in different processes reach PostgreSQL together (no in-process
 * fence between them). Each is a real write transaction shaped like the
 * services': `serialize` stands for their owner placement lock (or none).
 */
async function databaseRace(serialize: boolean) {
  const o = await owner();
  const p = await agent(o.id);
  const input = { slug: randomUUID(), label: "Raced" };
  const receipt = setupReceiptRequest("pool_create", { ...input, idempotencyKey: "race" });
  const write = (slug: string) =>
    db.prisma.$transaction(async (tx) => {
      if (serialize) await lockOwnerPlacement(tx, o.id);
      return withSetupReceipt(
        tx,
        p,
        receipt,
        (pool) => ({ poolId: pool.id }),
        () =>
          tx.sandboxPool.create({
            data: { userId: o.id, slug, label: input.label },
            select: { id: true },
          }),
      );
    });
  const gate = db.pauseAt("first", { after: RECEIPT_INSERT });
  const first = settle(db.run("first", () => write(randomUUID())));
  await gate.waitReached();
  const second = settle(db.run("second", () => write(randomUUID())));
  // Serialized: the second waits on placement. Not serialized: it wrote its
  // own pool and now waits on the first's uncommitted receipt key.
  await db.waitUntilBlocked("second", { by: "first" });
  gate.release();
  const [won, lost] = await Promise.all([first, second]);
  expect(won).toHaveProperty("value");
  expect((lost as { error: unknown }).error).toBeInstanceOf(SetupReceiptTaken);
  expect(await db.inspect.sandboxPool.count({ where: { userId: o.id, label: "Raced" } })).toBe(1);
  expect(await receiptsOf(p.keyId)).toHaveLength(1);
}

it("in the database, a same-key writer waiting on the winner's locks sees its receipt and writes nothing", async () => {
  await databaseRace(true);
});

it("in the database, an unserialized same-key writer loses on the receipt key and its write rolls back", async () => {
  await databaseRace(false);
});

it("a write that fails after its receipt insert rolls the receipt back with it; the key runs again", async () => {
  const o = await owner();
  const p = await agent(o.id);
  const input = { id: o.pool.id, slug: o.pool.slug, label: "Renamed" };
  const receipt = setupReceiptRequest("pool_update", { ...input, idempotencyKey: "retry" });
  const gate = db.pauseAt("write", { after: RECEIPT_INSERT });
  const failing = settle(db.run("write", () => updatePool(p, input, { receipt })));
  await gate.waitReached();
  gate.fail(new Error("connection lost before commit"));
  expect(await failing).toHaveProperty("error");
  expect(await receiptsOf(p.keyId)).toEqual([]);
  expect(await label(o.pool.id)).toBe("Original");
  expect(await findSetupReceipt(p, receipt)).toBeNull();

  await updatePool(p, input, { receipt });
  expect(await label(o.pool.id)).toBe("Renamed");
  expect(await receiptsOf(p.keyId)).toHaveLength(1);
});

it("a same-key retry after commit never runs the write again, even after the owner changed it back", async () => {
  const o = await owner();
  const p = await agent(o.id);
  const input = { poolId: o.pool.id, sandboxHostId: o.host.id, enabled: false };
  const receipt = setupReceiptRequest("pool_host_add", { ...input, idempotencyKey: "disable" });
  await addPoolMember(p, input, { receipt });
  const member = () =>
    db.inspect.sandboxPoolMember.findUniqueOrThrow({
      where: { poolId_sandboxHostId: { poolId: o.pool.id, sandboxHostId: o.host.id } },
      select: { enabled: true },
    });
  expect(await member()).toEqual({ enabled: false });
  // The owner enables the host in the dashboard.
  await db.inspect.sandboxPoolMember.update({
    where: { poolId_sandboxHostId: { poolId: o.pool.id, sandboxHostId: o.host.id } },
    data: { enabled: true },
  });
  await expect(addPoolMember(p, input, { receipt })).rejects.toBeInstanceOf(SetupReceiptTaken);
  expect(await member()).toEqual({ enabled: true });
  expect(await receiptsOf(p.keyId)).toHaveLength(1);
});

it("template_retire records its receipt in the archiving transaction", async () => {
  const o = await owner();
  const p = await agent(o.id);
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: o.id,
      sandboxHostId: o.host.id,
      slug: `rev-${randomUUID()}`,
      label: "Revision",
      incusFingerprint: `sha256:${randomUUID().replaceAll("-", "").repeat(2)}`,
    },
  });
  const receipt = setupReceiptRequest("template_retire", {
    templateId: revision.templateId,
    idempotencyKey: "retire",
  });
  await retireTemplate(p, { id: revision.templateId }, { receipt });
  expect(await receiptsOf(p.keyId)).toEqual([
    expect.objectContaining({
      tool: "template_retire",
      outcome: { templateId: revision.templateId },
    }),
  ]);
  await expect(retireTemplate(p, { id: revision.templateId }, { receipt })).rejects.toBeInstanceOf(
    SetupReceiptTaken,
  );
});

it("another credential with the same key neither sees nor blocks the receipt", async () => {
  const o = await owner();
  const [p, other] = [await agent(o.id), await agent(o.id)];
  const input = { id: o.pool.id, slug: o.pool.slug, label: "First" };
  const receipt = setupReceiptRequest("pool_update", { ...input, idempotencyKey: "shared-key" });
  await updatePool(p, input, { receipt });
  expect(await findSetupReceipt(other, receipt)).toBeNull();
  await updatePool(
    other,
    { ...input, label: "Second" },
    {
      receipt: setupReceiptRequest("pool_update", {
        ...input,
        label: "Second",
        idempotencyKey: "shared-key",
      }),
    },
  );
  expect(await label(o.pool.id)).toBe("Second");
  expect(await receiptsOf(p.keyId)).toHaveLength(1);
  expect(await receiptsOf(other.keyId)).toHaveLength(1);
});

it("the expiry sweep deletes only expired receipts; an expired key may be reused", async () => {
  const o = await owner();
  const p = await agent(o.id);
  const now = new Date();
  const seed = (key: string, expiresAt: Date) =>
    db.inspect.mcpSetupReceipt.create({
      data: {
        userId: o.id,
        sdkKeyId: p.keyId,
        tool: "pool_update",
        idempotencyKeyHash: setupReceiptRequest("pool_update", { idempotencyKey: key })
          .idempotencyKeyHash,
        argsHash: "0".repeat(64),
        outcome: { poolId: o.pool.id },
        expiresAt,
      },
    });
  const expired = await seed("old", new Date(now.getTime() - 1000));
  const live = await seed("live", new Date(now.getTime() + 60_000));
  const swept = await sweepHostAccessRetention(now, 1);
  expect(swept.setupReceipts).toBeGreaterThanOrEqual(1);
  const left = await db.inspect.mcpSetupReceipt.findMany({
    where: { id: { in: [expired.id, live.id] } },
    select: { id: true },
  });
  expect(left).toEqual([{ id: live.id }]);

  // An expired, not yet swept receipt does not block its key.
  const stale = await seed("stale", new Date(now.getTime() - 1000));
  const input = { id: o.pool.id, slug: o.pool.slug, label: "Reused" };
  const receipt = setupReceiptRequest("pool_update", { ...input, idempotencyKey: "stale" });
  expect(await findSetupReceipt(p, receipt)).toBeNull();
  await updatePool(p, input, { receipt });
  expect(await label(o.pool.id)).toBe("Reused");
  expect(await db.inspect.mcpSetupReceipt.findUnique({ where: { id: stale.id } })).toBeNull();
  expect(await findSetupReceipt(p, receipt)).toMatchObject({ argsHash: receipt.argsHash });
});

it("an OAuth pool write paused before its in-transaction credential gate never commits once a same-scope consent rotated its generation", async () => {
  const o = await owner();
  const referenceId = randomBytes(32).toString("hex");
  // The same permissions every time: only the generation changes.
  const consent = () =>
    recordMcpConsent({
      userId: o.id,
      sessionId: `mint:${o.id}`,
      clientId: "client",
      referenceId,
      requestedScopes: SETUP,
      choices: { scopes: SETUP, resourceMode: "ALL_OWNED" },
      query: { signature: randomUUID(), expiresAt: new Date(Date.now() + 600_000) },
    });
  await consent();
  const grant = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: o.id } });
  const p = await principalForMcpGrant(grant.id, o.id, "client");
  if (!p) throw new Error("Fixture OAuth grant inactive");
  const input = { slug: randomUUID(), label: "OAuth pool" };
  const receipt = setupReceiptRequest("pool_create", { ...input, idempotencyKey: "rotated" });
  const gate = db.pauseAt("write", {
    before: /sql:SELECT id FROM sdk_key WHERE id = .* FOR SHARE/,
  });
  const write = settle(db.run("write", () => createPool(p, input, { receipt })));
  await gate.waitReached();
  try {
    // Another server instance's consent: its rotation reaches this process
    // only through the database (no in-process authority event or ticket), so
    // only the exact grant-generation check can refuse the paused write.
    await db.inspect.$transaction([
      db.inspect.mcpGrant.delete({ where: { id: grant.id } }),
      db.inspect.mcpGrant.create({
        data: {
          userId: o.id,
          clientId: "client",
          referenceId: `${referenceId}.${randomBytes(16).toString("hex")}`,
          sdkKeyId: grant.sdkKeyId,
          createdAt: grant.createdAt,
        },
      }),
    ]);
  } finally {
    gate.release();
  }
  // Refused by the generation check in the write's credential gate; the
  // service boundary may withhold that refusal as the retryable 503 (its own
  // owner hold was still marked). Without the check the pool would commit:
  // the rotation reached this process only through the database.
  expect((await write) as { error?: unknown }).toSatisfy(
    (result: { error?: { code?: string; message?: string; data?: { code?: string } } }) =>
      (result.error?.code === "FORBIDDEN" && result.error.message === "Credential is inactive.") ||
      (result.error?.code === "SERVICE_UNAVAILABLE" &&
        result.error.data?.code === "key.authority_changed"),
  );
  expect(await db.inspect.sandboxPool.count({ where: { userId: o.id, label: input.label } })).toBe(
    0,
  );
  expect(await receiptsOf(grant.sdkKeyId)).toHaveLength(0);
  // The rotated generation itself still writes.
  const rotated = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: o.id } });
  const fresh = await principalForMcpGrant(rotated.id, o.id, "client");
  if (!fresh) throw new Error("Rotated OAuth grant inactive");
  const freshInput = { slug: randomUUID(), label: "Fresh pool" };
  await createPool(fresh, freshInput, {
    receipt: setupReceiptRequest("pool_create", { ...freshInput, idempotencyKey: "fresh" }),
  });
  expect(await db.inspect.sandboxPool.count({ where: { userId: o.id, label: "Fresh pool" } })).toBe(
    1,
  );
});
