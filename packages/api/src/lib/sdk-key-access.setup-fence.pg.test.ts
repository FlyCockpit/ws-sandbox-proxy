/**
 * Pool setup writes by MCP credentials discount only their own owner hold:
 * a global policy change (an admin requiring 2FA for an overdue, unenrolled
 * owner) still fences them, in process and in the database. The write takes
 * the shared side of the admin governance lock first, so the policy it reads
 * under its key lock is the policy it commits under. Unit: sdk-key-access.test.ts.
 */
import { randomUUID } from "node:crypto";
import { FORCE_2FA_PUBLIC_USERS_SETTING_KEY } from "@wssp/auth/two-factor-policy";
import { lockAdminGovernance } from "@wssp/db/admin-governance";
import { withGlobalAuthorityChange } from "@wssp/db/authority";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, afterEach, expect, it, vi } from "vitest";
import { seedMintSession } from "../sandbox/testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "setup-fence-test-credential-secret-long-enough",
    SANDBOX_REQUEST_HMAC_SECRET: "a".repeat(64),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("../sandbox/budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("./procedure-budget", () => ({ createProcedureBudget: () => async () => {} }));
vi.mock("@wssp/mailer", () => ({
  renderPoolShare: vi.fn(() => ({ subject: "Invitation", html: "mail" })),
  sendEmail: vi.fn(async () => {}),
}));

import prisma, { type Prisma } from "@wssp/db";
import { createAgentToken } from "../sandbox/services/agent-tokens";
import { createPool } from "../sandbox/services/pools";
import { authenticateAgentTokenSecret } from "./sdk-key-access";
import { invalidateForceTwoFactorSettingsCache } from "./two-factor-policy";

const db = await pgTestDatabase();
afterAll(() => db.close());

const POLICY_LOCK = /pg_advisory_xact_lock_shared\(490049::bigint\)/;
const KEY_LOCK = /^sql:SELECT id FROM sdk_key WHERE id = \? FOR SHARE$/;

const settle = (promise: Promise<unknown>) =>
  promise.then(
    () => undefined,
    (error) => error,
  );

async function setPublicTwoFactor(
  value: "true" | "false",
  client: Pick<Prisma.TransactionClient, "appSetting"> = db.inspect,
) {
  await client.appSetting.upsert({
    where: { key: FORCE_2FA_PUBLIC_USERS_SETTING_KEY },
    update: { value },
    create: { key: FORCE_2FA_PUBLIC_USERS_SETTING_KEY, value },
  });
}

afterEach(async () => {
  await setPublicTwoFactor("false");
  invalidateForceTwoFactorSettingsCache();
});

/**
 * An overdue owner without 2FA (usable only while public 2FA is not
 * required) and an agent token with setup:write, authenticated.
 */
async function overdueOwnerAgent() {
  await setPublicTwoFactor("false");
  invalidateForceTwoFactorSettingsCache();
  const id = randomUUID();
  await db.inspect.user.create({
    data: {
      id,
      name: "Overdue",
      email: `${id}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
      createdAt: new Date(0),
    },
  });
  await seedMintSession(db.inspect, { ownerId: id });
  const token = await createAgentToken(
    { kind: "session", ownerId: id, sessionId: `mint:${id}` },
    {
      name: "Setup agent",
      scopes: ["pools:read", "setup:write"],
      resourceMode: "ALL_OWNED",
      expiresAt: new Date(Date.now() + 86_400_000),
    },
  );
  // Long past the enrollment grace and unenrolled: only the policy keeps it usable.
  await db.inspect.user.update({ where: { id }, data: { twoFactorEnabled: false } });
  const principal = await authenticateAgentTokenSecret(token.secret);
  if (!principal) throw new Error("Fixture agent token inactive");
  return principal;
}

/** The admin settings write, as `adminWriteProcedure` runs it. */
function requireTwoFactor(options: { inProcess: boolean }) {
  const change = async () => {
    try {
      return await prisma.$transaction(async (tx) => {
        await lockAdminGovernance(tx);
        await setPublicTwoFactor("true", tx);
      });
    } finally {
      invalidateForceTwoFactorSettingsCache();
    }
  };
  // `inProcess: false` is the same write from another control-plane process:
  // only the database can fence it.
  return options.inProcess ? withGlobalAuthorityChange(change) : change();
}

async function ownerPools(ownerId: string) {
  return db.inspect.sandboxPool.count({ where: { userId: ownerId } });
}

for (const inProcess of [true, false])
  it(`an admin policy change in progress when the write starts its transaction makes it refuse with no change (${inProcess ? "same" : "another"} process)`, async () => {
    const p = await overdueOwnerAgent();
    // The write passed entry authorization and parks before its first lock.
    const parked = db.pauseAt("write", { before: POLICY_LOCK });
    const writing = settle(
      db.run("write", () => createPool(p, { slug: randomUUID(), label: "X" })),
    );
    await parked.waitReached();
    // The admin holds governance and has written the setting, uncommitted.
    const written = db.pauseAt("admin", { after: "appSetting.upsert" });
    const admin = db.run("admin", () => requireTwoFactor({ inProcess }));
    await written.waitReached();
    parked.release();
    // The write's policy lock waits for the admin's governance lock...
    await db.waitUntilBlocked("write", { by: "admin" });
    written.release();
    await admin;
    // ...and then reads the committed policy: the credential is unusable.
    const error = await writing;
    expect(error).toMatchObject({
      code: "SERVICE_UNAVAILABLE",
      data: { code: "key.authority_changed" },
    });
    expect(await ownerPools(p.ownerId)).toBe(0);
  });

it("an admin policy change that starts while the write waits on its locks makes it refuse with no change", async () => {
  const p = await overdueOwnerAgent();
  // The write holds the policy lock and its key lock; it is about to wait on placement.
  const gate = db.pauseAt("write", { after: KEY_LOCK });
  const writing = settle(db.run("write", () => createPool(p, { slug: randomUUID(), label: "X" })));
  await gate.waitReached();
  const admin = settle(db.run("admin", () => requireTwoFactor({ inProcess: true })));
  // The admin cannot commit across the write: its governance lock waits.
  await db.waitUntilBlocked("admin", { by: "write" });
  gate.release();
  const error = await writing;
  expect(await admin).toBeUndefined();
  // The global change was in progress: the write refused before writing.
  expect(error).toMatchObject({
    code: "SERVICE_UNAVAILABLE",
    data: { code: "key.authority_changed" },
  });
  expect(await ownerPools(p.ownerId)).toBe(0);
  expect(
    await db.inspect.appSetting.findUnique({ where: { key: FORCE_2FA_PUBLIC_USERS_SETTING_KEY } }),
  ).toMatchObject({ value: "true" });
});

it("a policy change from another process that starts after the write's policy read waits for its commit", async () => {
  const p = await overdueOwnerAgent();
  const gate = db.pauseAt("write", { after: KEY_LOCK });
  const writing = settle(db.run("write", () => createPool(p, { slug: randomUUID(), label: "X" })));
  await gate.waitReached();
  const admin = settle(db.run("admin", () => requireTwoFactor({ inProcess: false })));
  await db.waitUntilBlocked("admin", { by: "write" });
  gate.release();
  // Serialized before the policy change: the write commits under the old
  // policy. Its result may still be withheld (the request's exit check can
  // already see the new policy), with retryable key.authority_changed after the commit.
  const result = await writing;
  if (result !== undefined)
    expect(result).toMatchObject({
      code: "SERVICE_UNAVAILABLE",
      data: { code: "key.authority_changed" },
    });
  expect(await admin).toBeUndefined();
  expect(await ownerPools(p.ownerId)).toBe(1);
});

it("the write's own owner hold does not refuse it", async () => {
  const p = await overdueOwnerAgent();
  await expect(createPool(p, { slug: randomUUID(), label: "Own" })).resolves.toMatchObject({
    label: "Own",
  });
  expect(await ownerPools(p.ownerId)).toBe(1);
});
