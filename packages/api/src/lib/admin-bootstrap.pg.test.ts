import { createHash } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";

/**
 * The SETUP_KEY first-admin claim against real PostgreSQL: the unique email
 * settles a sign-up racing the claim, and the admin governance lock
 * serializes two claims of one link. Barriers are statement pauses and lock
 * waits observed through pg_stat_activity, never sleeps.
 */
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/shared", () => ({
  env: { DATABASE_POOL_MAX: 10 },
}));
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_URL: "https://wssp.example" },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/auth", () => ({
  auth: {
    $context: Promise.resolve({
      password: {
        hash: async (password: string) => `hashed:${password}`,
        config: { minPasswordLength: 12, maxPasswordLength: 128 },
      },
    }),
  },
}));

const db = await pgTestDatabase();
const {
  BOOTSTRAP_TOKEN_IDENTIFIER,
  SETUP_TOKEN_PREFIX,
  bootstrapFirstAdmin,
  claimBootstrapAdmin,
  claimFirstAdmin,
  hasActiveBootstrapToken,
  issueBootstrapTokenIfNeeded,
} = await import("./admin-bootstrap");
const { hasActiveAdministrator } = await import("@wssp/db/admin-governance");
const { createPasswordResetAdapter } = await import("../../../auth/src/password-reset-adapter");
afterAll(() => db.close());

const PASSWORD = "a-long-new-password";

async function issue(email: string): Promise<string> {
  const result = await bootstrapFirstAdmin(email, { ttlSeconds: 3600 });
  if (result.kind !== "ready") throw new Error(`expected a link, got ${result.kind}`);
  return new URL(result.url).searchParams.get("token") ?? "";
}

const setupLinks = () =>
  db.inspect.verification.count({ where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } } });

it("a sign-up that takes the address mid-claim wins the unique email; the claim never promotes it", async () => {
  const token = await issue("raced@example.test");
  // Park the claim after its "address still free" check, inside the locked tx.
  const gate = db.pauseAt("claim", { after: "user.findUnique" });
  const claim = db.run("claim", () => claimFirstAdmin({ token, newPassword: PASSWORD }));
  await gate.waitReached();
  // A Better-Auth sign-up (which takes no governance lock) commits meanwhile.
  const signedUp = await db.inspect.user.create({
    data: { email: "raced@example.test", name: "Someone", emailVerified: false },
    select: { id: true },
  });
  gate.release();

  expect(await claim).toEqual({ kind: "invalid_token" });
  // Rolled back as a whole: the account is untouched and has no password.
  expect(
    await db.inspect.user.findMany({
      where: { email: "raced@example.test" },
      select: { id: true, role: true },
    }),
  ).toEqual([{ id: signedUp.id, role: "user" }]);
  expect(await db.inspect.account.count({ where: { userId: signedUp.id } })).toBe(0);
  expect(await hasActiveAdministrator(db.inspect)).toBe(false);
});

it("two claims of one link serialize on the governance lock: exactly one admin", async () => {
  const token = await issue("owner@example.test");
  const gate = db.pauseAt("first", { after: /pg_advisory_xact_lock/ });
  const first = db.run("first", () => claimFirstAdmin({ token, newPassword: PASSWORD }));
  await gate.waitReached();
  const second = db.run("second", () => claimFirstAdmin({ token, newPassword: PASSWORD }));
  await db.waitUntilBlocked("second", { by: "first" });
  gate.release();

  const outcomes = [await first, await second];
  expect(outcomes[0]).toMatchObject({ kind: "claimed" });
  expect(outcomes[1]).toEqual({ kind: "invalid_token" });

  const admins = await db.inspect.user.findMany({
    where: { email: "owner@example.test" },
    select: { id: true, role: true, emailVerified: true },
  });
  expect(admins).toEqual([
    {
      id: (outcomes[0] as { userId: string }).userId,
      role: "admin",
      emailVerified: true,
    },
  ]);
  expect(
    await db.inspect.account.findMany({
      where: { userId: admins[0]?.id },
      select: { providerId: true, accountId: true, password: true },
    }),
  ).toEqual([
    { providerId: "credential", accountId: admins[0]?.id, password: `hashed:${PASSWORD}` },
  ]);
  expect(await setupLinks()).toBe(0);
  expect(await hasActiveAdministrator(db.inspect)).toBe(true);
});

it("once the administrator exists the key issues nothing more", async () => {
  expect(await bootstrapFirstAdmin("late@example.test", { ttlSeconds: 3600 })).toEqual({
    kind: "admin_exists",
  });
  expect(await setupLinks()).toBe(0);
});

describe("boot-log [bootstrap] token on real PostgreSQL", () => {
  async function resetUsersAndTokens() {
    const testUsers = await db.inspect.user.findMany({
      where: { email: { endsWith: "@example.test" } },
      select: { id: true },
    });
    const userIds = testUsers.map((u) => u.id);
    if (userIds.length > 0) {
      await db.inspect.account.deleteMany({ where: { userId: { in: userIds } } });
      await db.inspect.user.deleteMany({ where: { id: { in: userIds } } });
    }
    await db.inspect.verification.deleteMany({
      where: {
        OR: [
          { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
          { identifier: { startsWith: SETUP_TOKEN_PREFIX } },
        ],
      },
    });
  }

  async function issueBootToken(): Promise<string> {
    const logs: string[] = [];
    const issued = await issueBootstrapTokenIfNeeded({
      ttlSeconds: 1800,
      log: (line) => logs.push(line),
    });
    expect(issued.kind).toBe("issued");
    expect(logs).toHaveLength(1);
    const token = /\[bootstrap\] {3}(\S+)/.exec(logs[0] ?? "")?.[1] ?? "";
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return token;
  }

  it("stores only the sha256 hex digest, serializes concurrent claims, refuses replay, and stays silent on restart", async () => {
    await resetUsersAndTokens();
    const token = await issueBootToken();
    expect(await hasActiveBootstrapToken()).toBe(true);

    const row = await db.inspect.verification.findFirst({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
      select: { value: true },
    });
    expect(row?.value).toBe(createHash("sha256").update(token, "utf8").digest("hex"));
    expect(row?.value).not.toBe(token);

    // ADMIN_EMAILS mismatch does not burn the token.
    expect(
      await claimBootstrapAdmin({
        token,
        name: "Wrong Admin",
        email: "wrong@example.test",
        password: PASSWORD,
        adminEmails: new Set(["allowed@example.test"]),
      }),
    ).toEqual({ kind: "email_not_allowed" });
    expect(await hasActiveBootstrapToken()).toBe(true);

    // Existing user email is refused without promoting it or burning the token.
    await db.inspect.user.create({
      data: { email: "taken@example.test", name: "Existing", emailVerified: false },
      select: { id: true },
    });
    expect(
      await claimBootstrapAdmin({
        token,
        name: "Takeover",
        email: "taken@example.test",
        password: PASSWORD,
      }),
    ).toEqual({ kind: "email_taken" });
    expect(
      await db.inspect.user.findUnique({
        where: { email: "taken@example.test" },
        select: { role: true, emailVerified: true },
      }),
    ).toEqual({ role: "user", emailVerified: false });
    expect(await hasActiveBootstrapToken()).toBe(true);

    // Two concurrent valid claims serialize on lockAdminGovernance: exactly one succeeds.
    const gate = db.pauseAt("boot-first", { after: /pg_advisory_xact_lock/ });
    const first = db.run("boot-first", () =>
      claimBootstrapAdmin({
        token,
        name: "First Admin",
        email: "boot-first@example.test",
        password: PASSWORD,
        locale: "es-MX",
      }),
    );
    await gate.waitReached();
    const second = db.run("boot-second", () =>
      claimBootstrapAdmin({
        token,
        name: "Second Admin",
        email: "boot-second@example.test",
        password: PASSWORD,
        locale: "en-US",
      }),
    );
    await db.waitUntilBlocked("boot-second", { by: "boot-first" });
    gate.release();

    const outcomes = [await first, await second];
    expect(outcomes[0]).toMatchObject({ kind: "claimed" });
    expect(outcomes[1]).toEqual({ kind: "invalid_token" });
    expect(await hasActiveAdministrator(db.inspect)).toBe(true);
    expect(await hasActiveBootstrapToken()).toBe(false);
    expect(await setupLinks()).toBe(0);

    // Replaying the spent token is refused.
    expect(
      await claimBootstrapAdmin({
        token,
        name: "Replay Admin",
        email: "replay@example.test",
        password: PASSWORD,
      }),
    ).toEqual({ kind: "invalid_token" });

    // Rebooting once an active admin exists prints nothing and writes no token.
    const rebootLogs: string[] = [];
    expect(await issueBootstrapTokenIfNeeded({ log: (line) => rebootLogs.push(line) })).toEqual({
      kind: "admin_exists",
    });
    expect(rebootLogs).toEqual([]);
    expect(await hasActiveBootstrapToken()).toBe(false);
  });

  it("preserves both setup paths across unverified admin signup, then revokes both atomically on verified activation", async () => {
    await resetUsersAndTokens();
    const token = await issueBootToken();
    const setupToken = await issue("setup-race@example.test");
    expect(await hasActiveBootstrapToken()).toBe(true);
    expect(await setupLinks()).toBe(1);

    const adapter = createPasswordResetAdapter(db.prisma as never)({
      user: { additionalFields: { role: { type: "string", required: false } } },
    } as never);

    // An unauthenticated caller signing up with an ADMIN_EMAILS address
    // creates an UNVERIFIED admin row; that must NOT invalidate either the
    // operator's boot-log token or any issued SETUP_KEY link.
    const unverifiedAdmin = await adapter.create<
      {
        name: string;
        email: string;
        emailVerified: boolean;
        role: string;
        createdAt: Date;
        updatedAt: Date;
      },
      { id: string }
    >({
      model: "user",
      data: {
        name: "SMTP Admin",
        email: "smtp-admin@example.test",
        emailVerified: false,
        role: "admin",
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    });
    expect(await hasActiveAdministrator(db.inspect)).toBe(false);
    expect(await hasActiveBootstrapToken()).toBe(true);
    expect(await setupLinks()).toBe(1);

    // Once that administrator verifies their mailbox, activation acquires
    // lockAdminGovernance before password-write/owner locks and atomically
    // revokes BOTH token classes; a racing claimBootstrapAdmin blocks until
    // verification commits and then fails with invalid_token.
    const verifyGate = db.pauseAt("auth-verify", { after: /pg_advisory_xact_lock/ });
    const authVerify = db.run("auth-verify", () =>
      adapter.update({
        model: "user",
        where: [{ field: "id", value: unverifiedAdmin.id }],
        update: { emailVerified: true },
      }),
    );
    await verifyGate.waitReached();
    const racingBoot = db.run("racing-boot", () =>
      claimBootstrapAdmin({
        token,
        name: "Racing Boot",
        email: "racing-boot@example.test",
        password: PASSWORD,
      }),
    );
    await db.waitUntilBlocked("racing-boot", { by: "auth-verify" });
    verifyGate.release();

    await authVerify;
    expect(await racingBoot).toEqual({ kind: "invalid_token" });
    expect(await hasActiveAdministrator(db.inspect)).toBe(true);
    expect(await hasActiveBootstrapToken()).toBe(false);
    expect(await setupLinks()).toBe(0);
    expect(await claimFirstAdmin({ token: setupToken, newPassword: PASSWORD })).toEqual({
      kind: "invalid_token",
    });
    expect(await db.inspect.user.count({ where: { role: "admin" } })).toBe(1);

    // Direct verified Better-Auth admin creation also serializes on
    // lockAdminGovernance and purges both token classes atomically.
    await resetUsersAndTokens();
    const directBootToken = await issueBootToken();
    const directSetupToken = await issue("direct-setup@example.test");
    const createGate = db.pauseAt("auth-create", { after: /pg_advisory_xact_lock/ });
    const authCreate = db.run("auth-create", () =>
      adapter.create<
        {
          name: string;
          email: string;
          emailVerified: boolean;
          role: string;
          createdAt: Date;
          updatedAt: Date;
        },
        { id: string }
      >({
        model: "user",
        data: {
          name: "Direct Verified Admin",
          email: "direct-admin@example.test",
          emailVerified: true,
          role: "admin",
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      }),
    );
    await createGate.waitReached();
    const lateBoot = db.run("late-boot", () =>
      claimBootstrapAdmin({
        token: directBootToken,
        name: "Late Boot",
        email: "late-boot@example.test",
        password: PASSWORD,
      }),
    );
    await db.waitUntilBlocked("late-boot", { by: "auth-create" });
    createGate.release();

    await authCreate;
    expect(await lateBoot).toEqual({ kind: "invalid_token" });
    expect(await hasActiveAdministrator(db.inspect)).toBe(true);
    expect(await hasActiveBootstrapToken()).toBe(false);
    expect(await setupLinks()).toBe(0);
    expect(await claimFirstAdmin({ token: directSetupToken, newPassword: PASSWORD })).toEqual({
      kind: "invalid_token",
    });
    expect(await db.inspect.user.count({ where: { role: "admin" } })).toBe(1);
  });
});
