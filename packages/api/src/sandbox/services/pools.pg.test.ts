import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";
import {
  seedLaunchHost,
  seedMintSession,
  seedTemplateRevision,
} from "../testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "pool-setup-test-credential-secret-long-enough",
    SANDBOX_REQUEST_HMAC_SECRET: "a".repeat(64),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("../budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("../../lib/procedure-budget", () => ({ createProcedureBudget: () => async () => {} }));
vi.mock("@wssp/mailer", () => ({
  renderPoolShare: vi.fn(() => ({ subject: "Invitation", html: "mail" })),
  sendEmail: vi.fn(async () => {}),
}));

import { authenticateAgentTokenSecret } from "../../lib/sdk-key-access";
import type { ServiceScope } from "../../lib/service-scopes";
import { writeRevisionDefaults } from "../revision-config";
import { createAgentToken, revokeAgentToken } from "./agent-tokens";
import {
  addPoolMember,
  createPool,
  deletePool,
  removePoolMember,
  updatePool,
  updatePoolMember,
} from "./pools";
import { contributePoolHost, grantPoolShare } from "./sharing";
import { retireTemplate } from "./templates";

const db = await pgTestDatabase();
afterAll(() => db.close());

const SETUP: ServiceScope[] = ["pools:read", "hosts:read", "setup:write"];
const session = (ownerId: string) => ({
  kind: "session" as const,
  ownerId,
  sessionId: `mint:${ownerId}`,
});
const settle = (promise: Promise<unknown>) =>
  promise.then(
    () => undefined,
    (error) => error,
  );
/** Errors compare by everything a caller sees. */
const shape = (error: unknown) => JSON.stringify(error);

async function person() {
  const id = randomUUID();
  const user = await db.inspect.user.create({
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
  return user;
}

async function agent(
  ownerId: string,
  grant: {
    hostIds?: string[];
    poolIds?: string[];
    templateRevisionIds?: string[];
    scopes?: ServiceScope[];
  } = {},
) {
  const token = await createAgentToken(session(ownerId), {
    name: "Setup agent",
    scopes: grant.scopes ?? SETUP,
    resourceMode: grant.hostIds ? "ALLOWLIST" : "ALL_OWNED",
    ...(grant.hostIds
      ? { hostIds: grant.hostIds, templateRevisionIds: grant.templateRevisionIds ?? [] }
      : {}),
    ...(grant.poolIds ? { poolMode: "SELECTED" as const, poolIds: grant.poolIds } : {}),
    expiresAt: new Date(Date.now() + 86_400_000),
  });
  const principal = await authenticateAgentTokenSecret(token.secret);
  if (!principal) throw new Error("Fixture agent token inactive");
  return principal;
}

/** An owned template revision on `hostId` (an ALLOWLIST token needs one). */
function revisionOn(userId: string, hostId: string) {
  const slug = `rev-${randomUUID()}`;
  return seedTemplateRevision(db.inspect, {
    data: {
      userId,
      sandboxHostId: hostId,
      slug,
      label: slug,
      incusFingerprint: `sha256:${randomUUID().replaceAll("-", "").repeat(2)}`,
    },
  });
}

/**
 * A owns `pool` with its own host `own` and a second own host `spare`; C
 * contributed `contributed` into A's pool; B owns `foreign` (host) and
 * `foreignPool`, which B shares with A (canUse).
 */
async function fixture() {
  const [a, b, c] = [await person(), await person(), await person()];
  const host = (userId: string, label: string) =>
    seedLaunchHost(db.inspect, { data: { userId, slug: randomUUID(), label } });
  const own = await host(a.id, "Own");
  const spare = await host(a.id, "Spare");
  const contributed = await host(c.id, "Contributed");
  const foreign = await host(b.id, "Foreign");
  const pool = await db.inspect.sandboxPool.create({
    data: { userId: a.id, slug: randomUUID(), label: "A pool" },
  });
  await grantPoolShare(session(a.id), { poolId: pool.id, email: c.email });
  await contributePoolHost(session(c.id), { poolId: pool.id, sandboxHostId: contributed.id });
  const foreignPool = await db.inspect.sandboxPool.create({
    data: { userId: b.id, slug: randomUUID(), label: "B pool" },
  });
  const shared = await grantPoolShare(session(b.id), { poolId: foreignPool.id, email: a.email });
  expect(shared).toMatchObject({ kind: "share", share: { canUse: true } });
  return { a, b, c, own, spare, contributed, foreign, pool, foreignPool };
}

it("an agent token with setup:write creates a pool, manages its own host in it and deletes it", async () => {
  const f = await fixture();
  const p = await agent(f.a.id);
  const created = await createPool(p, { slug: randomUUID(), label: "Agent pool" });
  expect(
    await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: created.id } }),
  ).toMatchObject({ userId: f.a.id, label: "Agent pool", unlimitedLeaseForShares: false });

  const target = { poolId: created.id, sandboxHostId: f.own.id };
  await addPoolMember(p, { ...target, enabled: true });
  const member = () =>
    db.inspect.sandboxPoolMember.findUniqueOrThrow({
      where: { poolId_sandboxHostId: target },
    });
  expect(await member()).toMatchObject({ enabled: true, removedAt: null, hostOwnerId: f.a.id });
  await updatePoolMember(p, { ...target, enabled: false });
  expect(await member()).toMatchObject({ enabled: false, removedAt: null });
  await updatePoolMember(p, { ...target, enabled: true });
  expect(await member()).toMatchObject({ enabled: true, removedAt: null });
  await removePoolMember(p, target);
  expect((await member()).removedAt).not.toBeNull();

  await updatePool(p, { id: created.id, slug: created.slug, label: "Renamed", maxLeaseMs: null });
  expect(
    await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: created.id } }),
  ).toMatchObject({ label: "Renamed" });
  await deletePool(p, { id: created.id });
  expect(
    (await db.inspect.sandboxPool.findUniqueOrThrow({ where: { id: created.id } })).deletedAt,
  ).not.toBeNull();
});

it("another account's pool, a pool shared with the owner and a missing pool are one poolNotFound", async () => {
  const f = await fixture();
  const p = await agent(f.a.id);
  const ownPoolOf = await db.inspect.sandboxPool.create({
    data: { userId: f.b.id, slug: randomUUID(), label: "Unshared B pool" },
  });
  const errors: unknown[] = [];
  for (const poolId of [ownPoolOf.id, f.foreignPool.id, randomUUID()]) {
    const target = { poolId, sandboxHostId: f.own.id };
    errors.push(await settle(updatePool(p, { id: poolId, slug: randomUUID(), label: "X" })));
    errors.push(await settle(deletePool(p, { id: poolId })));
    errors.push(await settle(addPoolMember(p, { ...target, enabled: true })));
    errors.push(await settle(updatePoolMember(p, { ...target, enabled: false })));
    errors.push(await settle(removePoolMember(p, target)));
  }
  expect(errors[0]).toMatchObject({ code: "NOT_FOUND", data: { code: "sandbox.pool_not_found" } });
  for (const error of errors) expect(shape(error)).toBe(shape(errors[0]));
  // Nothing about B's pools changed.
  for (const id of [ownPoolOf.id, f.foreignPool.id])
    expect(
      await db.inspect.sandboxPool.findUniqueOrThrow({
        where: { id },
        select: { deletedAt: true },
      }),
    ).toEqual({ deletedAt: null });
});

it("a foreign, contributed, non-allowlisted or missing host is one hostNotFound; sessions keep contributed-host control", async () => {
  const f = await fixture();
  const all = await agent(f.a.id);
  // An ALLOWLIST token with non-host scopes must name at least one owned revision.
  const revision = await revisionOn(f.a.id, f.own.id);
  const restricted = await agent(f.a.id, {
    hostIds: [f.own.id],
    poolIds: [f.pool.id],
    templateRevisionIds: [revision.id],
  });
  const cases = [
    [all, f.foreign.id],
    [all, f.contributed.id],
    [restricted, f.spare.id],
    [all, randomUUID()],
  ] as const;
  const errors: unknown[] = [];
  for (const [p, sandboxHostId] of cases) {
    const target = { poolId: f.pool.id, sandboxHostId };
    errors.push(await settle(addPoolMember(p, { ...target, enabled: true })));
    errors.push(await settle(updatePoolMember(p, { ...target, enabled: false })));
    errors.push(await settle(updatePoolMember(p, { ...target, enabled: true })));
    errors.push(await settle(removePoolMember(p, target)));
  }
  expect(errors[0]).toMatchObject({ code: "NOT_FOUND", data: { code: "sandbox.host_not_found" } });
  for (const error of errors) expect(shape(error)).toBe(shape(errors[0]));
  const contribution = { poolId: f.pool.id, sandboxHostId: f.contributed.id };
  expect(
    await db.inspect.sandboxPoolMember.findUniqueOrThrow({
      where: { poolId_sandboxHostId: contribution },
    }),
  ).toMatchObject({ enabled: true, removedAt: null });
  expect(
    await db.inspect.sandboxPoolMember.count({
      where: { poolId: f.pool.id, sandboxHostId: { in: [f.foreign.id, f.spare.id] } },
    }),
  ).toBe(0);

  // The restricted agent still manages its own allowlisted host in its selected pool.
  await addPoolMember(restricted, { poolId: f.pool.id, sandboxHostId: f.own.id, enabled: true });

  // Unchanged dashboard behaviour: the pool owner's session may disable a contributed host.
  await updatePoolMember(session(f.a.id), { ...contribution, enabled: false });
  expect(
    await db.inspect.sandboxPoolMember.findUniqueOrThrow({
      where: { poolId_sandboxHostId: contribution },
    }),
  ).toMatchObject({ enabled: false, removedAt: null });
});

it("a pool-restricted credential cannot create pools; sharing policy and API keys stay out", async () => {
  const f = await fixture();
  const selected = await agent(f.a.id, { poolIds: [f.pool.id] });
  await expect(createPool(selected, { slug: randomUUID(), label: "No" })).rejects.toMatchObject({
    code: "FORBIDDEN",
    message:
      "This credential is limited to selected pools; creating pools needs access to all usable pools.",
  });
  const p = await agent(f.a.id);
  await expect(
    createPool(p, { slug: randomUUID(), label: "No", unlimitedLeaseForShares: true }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
  await expect(
    updatePool(p, {
      id: f.pool.id,
      slug: randomUUID(),
      label: "No",
      unlimitedLeaseForShares: true,
    }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
  // Without setup:write the same token reads pools but writes none.
  const reader = await agent(f.a.id, { scopes: ["pools:read", "hosts:read"] });
  await expect(createPool(reader, { slug: randomUUID(), label: "No" })).rejects.toMatchObject({
    code: "FORBIDDEN",
  });
  expect(await db.inspect.sandboxPool.count({ where: { userId: f.a.id } })).toBe(1);
});

it("templates.retire: setup:write agents retire only templates their revision allowlist fully holds", async () => {
  const f = await fixture();
  const seed = (slug: string, fill: string) =>
    seedTemplateRevision(db.inspect, {
      data: {
        userId: f.a.id,
        sandboxHostId: f.own.id,
        slug,
        label: slug,
        incusFingerprint: `sha256:${fill.repeat(64)}`,
      },
    });
  const held = await seed(`held-${randomUUID()}`, "c");
  const other = await seed(`other-${randomUUID()}`, "d");
  const retire: ServiceScope[] = ["templates:write", "setup:write"];
  const restricted = await agent(f.a.id, {
    scopes: retire,
    hostIds: [f.own.id],
    templateRevisionIds: [held.id],
    poolIds: [f.pool.id],
  });
  const outside = await settle(retireTemplate(restricted, { id: other.templateId }));
  const missing = await settle(retireTemplate(restricted, { id: randomUUID() }));
  expect(outside).toMatchObject({
    code: "NOT_FOUND",
    data: { code: "sandbox.template_not_found" },
  });
  expect(shape(outside)).toBe(shape(missing));
  // templates:write alone (the /v1 write scope) never retires.
  const writer = await agent(f.a.id, { scopes: ["templates:write"] });
  await expect(retireTemplate(writer, { id: other.templateId })).rejects.toMatchObject({
    code: "FORBIDDEN",
  });
  const archived = (id: string) =>
    db.inspect.sandboxTemplate
      .findUniqueOrThrow({ where: { id }, select: { archivedAt: true } })
      .then((row) => row.archivedAt !== null);
  expect(await archived(other.templateId)).toBe(false);

  await retireTemplate(restricted, { id: held.templateId });
  expect(await archived(held.templateId)).toBe(true);
  await retireTemplate(await agent(f.a.id, { scopes: retire }), { id: other.templateId });
  expect(await archived(other.templateId)).toBe(true);
});

/** The in-transaction owner lock: the first statement of every pool write's transaction. */
const OWNER_LOCK = /^sql:SELECT id FROM "user" WHERE id = \? FOR SHARE$/;
const KEY_LOCK = /^sql:SELECT id FROM sdk_key WHERE id = \? FOR SHARE$/;
const PLACEMENT_LOCK = /pg_advisory_xact_lock\(hashtextextended\(\?, 31\)\)/;

/** Everything an agent pool write could change, for "nothing changed" checks. */
async function poolGraph(poolIds: string[]) {
  return {
    pools: await db.inspect.sandboxPool.findMany({
      where: { id: { in: poolIds } },
      orderBy: { id: "asc" },
    }),
    members: await db.inspect.sandboxPoolMember.findMany({
      where: { poolId: { in: poolIds } },
      orderBy: { id: "asc" },
    }),
  };
}

/**
 * Runs `write` as actor "write", parked at its transaction's owner lock (entry
 * authorization has passed and its budget is spent), applies `change` while
 * it waits, then lets it continue.
 */
async function raceBeforeTransaction(
  write: () => Promise<unknown>,
  change: () => Promise<unknown>,
) {
  const gate = db.pauseAt("write", { before: OWNER_LOCK });
  const writing = settle(db.run("write", write));
  await gate.waitReached();
  await change();
  gate.release();
  return writing;
}

it("a revocation committed after entry authorization leaves every pool write uncommitted", async () => {
  const f = await fixture();
  await addPoolMember(session(f.a.id), {
    poolId: f.pool.id,
    sandboxHostId: f.own.id,
    enabled: true,
  });
  const before = await poolGraph([f.pool.id]);
  const own = { poolId: f.pool.id, sandboxHostId: f.own.id };
  const writes = [
    (p: Awaited<ReturnType<typeof agent>>) =>
      updatePool(p, { id: f.pool.id, slug: randomUUID(), label: "Revoked" }),
    (p: Awaited<ReturnType<typeof agent>>) => deletePool(p, { id: f.pool.id }),
    (p: Awaited<ReturnType<typeof agent>>) =>
      addPoolMember(p, { poolId: f.pool.id, sandboxHostId: f.spare.id, enabled: true }),
    (p: Awaited<ReturnType<typeof agent>>) => updatePoolMember(p, { ...own, enabled: false }),
    (p: Awaited<ReturnType<typeof agent>>) => removePoolMember(p, own),
  ];
  for (const write of writes) {
    const p = await agent(f.a.id);
    const error = await raceBeforeTransaction(
      () => write(p),
      () => revokeAgentToken(session(f.a.id), { id: p.keyId }),
    );
    expect(error).toMatchObject({ code: "FORBIDDEN" });
    expect(await poolGraph([f.pool.id])).toEqual(before);
  }
});

it("a grant narrowed in the database after entry authorization leaves the pool write uncommitted", async () => {
  const f = await fixture();
  const other = await db.inspect.sandboxPool.create({
    data: { userId: f.a.id, slug: randomUUID(), label: "Other A pool" },
  });
  const revision = await revisionOn(f.a.id, f.own.id);
  const before = await poolGraph([f.pool.id, other.id]);

  // Pool allowlist narrowed away from the target pool (no in-process authority event).
  const pools = await agent(f.a.id, { poolIds: [f.pool.id, other.id] });
  const narrowedPool = await raceBeforeTransaction(
    () => updatePool(pools, { id: f.pool.id, slug: randomUUID(), label: "Narrowed" }),
    () =>
      db.inspect.sdkKeyPoolAllowlist.deleteMany({
        where: { sdkKeyId: pools.keyId, poolId: f.pool.id },
      }),
  );
  // The narrowed allowlist hides the pool.
  expect(narrowedPool).toMatchObject({ code: "NOT_FOUND" });

  // setup:write removed from the stored scopes.
  const scoped = await agent(f.a.id);
  const narrowedScope = await raceBeforeTransaction(
    () => deletePool(scoped, { id: f.pool.id }),
    () =>
      db.inspect.sdkKey.update({
        where: { id: scoped.keyId },
        data: { scopes: ["pools:read", "hosts:read"] },
      }),
  );
  expect(narrowedScope).toMatchObject({ code: "FORBIDDEN" });

  // Host allowlist narrowed away from the host being added.
  const hosts = await agent(f.a.id, {
    hostIds: [f.own.id, f.spare.id],
    poolIds: [f.pool.id],
    templateRevisionIds: [revision.id],
  });
  const narrowedHost = await raceBeforeTransaction(
    () => addPoolMember(hosts, { poolId: f.pool.id, sandboxHostId: f.spare.id, enabled: true }),
    () =>
      db.inspect.sdkKeyHostAllowlist.deleteMany({
        where: { sdkKeyId: hosts.keyId, sandboxHostId: f.spare.id },
      }),
  );
  // Detected only in the transaction, by the grant signature (which cannot
  // tell a narrowing from a widening), after the body's own host check
  // passed: withheld as retryable, as before; the retry is refused at entry.
  expect(narrowedHost).toMatchObject({
    code: "SERVICE_UNAVAILABLE",
    data: { code: "key.authority_changed" },
  });

  expect(await poolGraph([f.pool.id, other.id])).toEqual(before);
});

it("a revocation that reaches the key after the write locked it waits, and its change in progress refuses the write before it writes", async () => {
  const f = await fixture();
  const p = await agent(f.a.id);
  const before = await db.inspect.sandboxPool.findUniqueOrThrow({
    where: { id: f.pool.id },
    select: { label: true },
  });
  const gate = db.pauseAt("write", { after: KEY_LOCK });
  const writing = settle(
    db.run("write", () => updatePool(p, { id: f.pool.id, slug: randomUUID(), label: "Won" })),
  );
  await gate.waitReached();
  const revoking = db.run("revoke", () => revokeAgentToken(session(f.a.id), { id: p.keyId }));
  // The revocation's UPDATE of the key row waits for the write's FOR SHARE.
  await db.waitUntilBlocked("revoke", { by: "write" });
  gate.release();
  const [error] = await Promise.all([writing, revoking]);
  // The revocation's authority change is in progress while it waits on the
  // key row: the write's last check (after its final lock wait) sees it.
  expect(
    await db.inspect.sandboxPool.findUniqueOrThrow({
      where: { id: f.pool.id },
      select: { label: true },
    }),
  ).toEqual(before);
  expect(error).toMatchObject({ code: "FORBIDDEN" });
  expect(
    (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: p.keyId } })).revokedAt,
  ).not.toBeNull();
});

it("lock order: owner admission, then the credential key, then owner placement", async () => {
  const f = await fixture();
  const p = await agent(f.a.id);
  const key = db.pauseAt("write", { before: KEY_LOCK });
  const placement = db.pauseAt("write", { before: PLACEMENT_LOCK });
  const writing = settle(
    db.run("write", () => updatePool(p, { id: f.pool.id, slug: randomUUID(), label: "Order" })),
  );
  await key.waitReached();
  key.release();
  await placement.waitReached();
  placement.release();
  expect(await writing).toBeUndefined();
});

it("templates.retire re-checks the revision allowlist under its locks: a revision appended meanwhile is not retired", async () => {
  const f = await fixture();
  const held = await revisionOn(f.a.id, f.own.id);
  const restricted = await agent(f.a.id, {
    scopes: ["templates:write", "setup:write"],
    hostIds: [f.own.id],
    templateRevisionIds: [held.id],
    poolIds: [f.pool.id],
  });
  // Park retire after its first (whole-template) authorization, before the
  // placement and template locks an append holds; the append commits there.
  const gate = db.pauseAt("retire", { before: PLACEMENT_LOCK });
  const retiring = settle(
    db.run("retire", () => retireTemplate(restricted, { id: held.templateId })),
  );
  await gate.waitReached();
  const {
    id: _id,
    createdAt: _createdAt,
    ...source
  } = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: held.id } });
  const appended = await db.inspect.sandboxTemplateRevision.create({
    data: {
      ...source,
      revision: 2,
      incusFingerprint: `sha256:${randomUUID().replaceAll("-", "").repeat(2)}`,
    },
  });
  await writeRevisionDefaults(db.inspect, f.a.id, appended.id, {});
  gate.release();
  const error = await retiring;
  expect(error).toMatchObject({ code: "NOT_FOUND", data: { code: "sandbox.template_not_found" } });
  expect(
    (
      await db.inspect.sandboxTemplate.findUniqueOrThrow({
        where: { id: held.templateId },
        select: { archivedAt: true },
      })
    ).archivedAt,
  ).toBeNull();
});
