import { createHash } from "node:crypto";
import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { mockDeep } = await import("vitest-mock-extended");
  return { default: mockDeep() };
});
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_URL: "https://app.example.com" },
  ADMIN_EMAILS: new Set<string>(),
}));
// The admin governance lock and the active-administrator read are the real
// boundaries (packages/db/src/admin-governance.ts, proven against Postgres in
// admin-governance.pg.test.ts); here they are spies so their order is visible.
vi.mock("@wssp/db/admin-governance", () => ({
  lockAdminGovernance: vi.fn(),
  hasActiveAdministrator: vi.fn(),
}));
const hashPassword = vi.hoisted(() => vi.fn(async (password: string) => `hashed:${password}`));
vi.mock("@wssp/auth", () => ({
  auth: {
    $context: Promise.resolve({
      password: {
        hash: hashPassword,
        config: { minPasswordLength: 12, maxPasswordLength: 128 },
      },
    }),
  },
}));

const { default: prisma } = await import("@wssp/db");
const governance = await import("@wssp/db/admin-governance");
const lock = governance.lockAdminGovernance as unknown as MockInstance;
const activeAdmin = governance.hasActiveAdministrator as unknown as MockInstance;
const {
  BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS,
  BOOTSTRAP_TOKEN_IDENTIFIER,
  bootstrapAdminName,
  bootstrapFirstAdmin,
  bootstrapSetupUrl,
  claimBootstrapAdmin,
  claimFirstAdmin,
  hasActiveBootstrapToken,
  issueBootstrapTokenIfNeeded,
  setupTokenIdentifier,
  stopBootstrapNoticeReminder,
  verifyBootstrapTokenDigest,
} = await import("./admin-bootstrap");
const { notifyBootstrapTokensInvalidated } = await import("@wssp/auth/user-creation-policy");

const db = prisma as unknown as {
  $transaction: MockInstance;
  $executeRaw: MockInstance;
  user: { findUnique: MockInstance; create: MockInstance };
  account: { create: MockInstance };
  verification: { findFirst: MockInstance; deleteMany: MockInstance; create: MockInstance };
};

/** The order calls happened in, by mock. */
function order(...mocks: MockInstance[]): number[] {
  return mocks.map((mock) => mock.mock.invocationCallOrder[0] ?? -1);
}

const adminExists = (flag: boolean) => activeAdmin.mockResolvedValueOnce(flag);

const NOW = new Date("2026-11-23T12:00:00Z");
const TTL = 3600;
const run = (email = "owner@example.com") =>
  bootstrapFirstAdmin(email, { ttlSeconds: TTL, now: NOW });

beforeEach(() => {
  stopBootstrapNoticeReminder();
  vi.clearAllMocks();
  db.$transaction.mockImplementation(async (operation: (tx: unknown) => unknown) => operation(db));
  db.$executeRaw.mockResolvedValue(0);
  lock.mockResolvedValue(undefined);
  activeAdmin.mockReset();
  db.user.findUnique.mockResolvedValue(null);
  db.user.create.mockResolvedValue({ id: "new-admin" });
  db.account.create.mockResolvedValue({ id: "acc" });
  db.verification.findFirst.mockResolvedValue(null);
  db.verification.deleteMany.mockResolvedValue({ count: 0 });
  db.verification.create.mockResolvedValue({ id: "v1" });
});

afterEach(() => {
  stopBootstrapNoticeReminder();
  vi.useRealTimers();
});

describe("bootstrapFirstAdmin", () => {
  it("writes no user, only the hash of a one-hour setup token naming the address", async () => {
    adminExists(false);

    const result = await run();

    expect(result.kind).toBe("ready");
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.account.create).not.toHaveBeenCalled();
    if (result.kind !== "ready") throw new Error("expected ready");
    const link = new URL(result.url);
    expect(`${link.origin}${link.pathname}`).toBe("https://app.example.com/en-US/reset-password");
    expect(link.searchParams.get("setup")).toBe("1");
    const token = link.searchParams.get("token") ?? "";
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const written = db.verification.create.mock.calls[0]?.[0].data;
    // Only the hash is stored, under a prefix no Better-Auth endpoint reads.
    expect(written).toEqual({
      identifier: `setup-admin:${createHash("sha256").update(token).digest("base64url")}`,
      value: "owner@example.com",
      expiresAt: new Date(NOW.getTime() + TTL * 1000),
    });
    expect(written.identifier).not.toContain(token);
    expect(result.expiresAt).toEqual(written.expiresAt);
  });

  it("replaces every earlier link: one live link at a time", async () => {
    adminExists(false);
    await run();
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: "setup-admin:" } },
    });
    const [deleted, created] = order(db.verification.deleteMany, db.verification.create);
    expect(deleted).toBeLessThan(created ?? 0);
  });

  it("takes the admin governance lock before checking for an administrator, in the same tx", async () => {
    adminExists(false);
    await run();
    expect(lock).toHaveBeenCalledWith(db);
    expect(activeAdmin).toHaveBeenCalledWith(db);
    const [locked, checked] = order(lock, activeAdmin);
    expect(locked).toBeLessThan(checked ?? 0);
  });

  it("is closed for good once an administrator exists", async () => {
    adminExists(true);
    expect(await run()).toEqual({ kind: "admin_exists" });
    expect(db.verification.create).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
  });

  it("never issues a link for an address an account already uses", async () => {
    adminExists(false);
    db.user.findUnique.mockResolvedValueOnce({ id: "someone" });
    expect(await run()).toEqual({ kind: "email_taken" });
    expect(db.user.findUnique).toHaveBeenCalledWith({
      where: { email: "owner@example.com" },
      select: { id: true },
    });
    expect(db.verification.create).not.toHaveBeenCalled();
  });
});

describe("claimFirstAdmin", () => {
  const PASSWORD = "a-long-new-password";
  const EMAIL = "owner@example.com";
  const identifier = setupTokenIdentifier("tok");
  const claim = (newPassword = PASSWORD, clock = () => NOW) =>
    claimFirstAdmin({ token: "tok", newPassword, clock });
  /** The pre-lock lookup, then the re-read under the lock. */
  const links = (first: unknown, second: unknown) => {
    db.verification.findFirst.mockResolvedValueOnce(first);
    db.verification.findFirst.mockResolvedValueOnce(second);
  };

  it("refuses an unknown or expired link before hashing or locking anything", async () => {
    db.verification.findFirst.mockResolvedValueOnce(null);

    expect((await claim()).kind).toBe("invalid_token");
    expect(db.verification.findFirst).toHaveBeenCalledWith({
      where: { identifier, expiresAt: { gt: NOW } },
      select: { id: true },
    });
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("enforces Better-Auth's password length policy before the transaction", async () => {
    db.verification.findFirst.mockResolvedValue({ id: "v1" });

    expect(await claim("short")).toEqual({ kind: "password_too_short" });
    expect((await claim("x".repeat(129))).kind).toBe("password_too_long");
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("creates the verified admin and its password atomically, then spends every link", async () => {
    links({ id: "v1" }, { value: EMAIL });
    adminExists(false);

    expect(await claim()).toEqual({ kind: "claimed", userId: "new-admin" });

    expect(db.$transaction).toHaveBeenCalledTimes(1);
    expect(lock).toHaveBeenCalledWith(db);
    // Lock → re-read the link → admin check → create, in that order.
    const [locked, checked, created] = order(lock, activeAdmin, db.user.create);
    const reread = db.verification.findFirst.mock.invocationCallOrder[1];
    expect(locked).toBeLessThan(reread ?? 0);
    expect(reread).toBeLessThan(checked ?? 0);
    expect(checked).toBeLessThan(created ?? 0);
    expect(db.verification.findFirst.mock.calls[1]?.[0]).toEqual({
      where: { identifier, expiresAt: { gt: NOW } },
      select: { value: true },
    });
    expect(db.user.create).toHaveBeenCalledWith({
      data: { email: EMAIL, name: "owner", emailVerified: true, role: "admin" },
      select: { id: true },
    });
    expect(db.account.create).toHaveBeenCalledWith({
      data: {
        userId: "new-admin",
        providerId: "credential",
        accountId: "new-admin",
        password: `hashed:${PASSWORD}`,
      },
      select: { id: true },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: "setup-admin:" } },
    });
  });

  it("re-checks expiry with a fresh clock once the lock is held", async () => {
    links({ id: "v1" }, null);
    const later = new Date(NOW.getTime() + 60_000);
    const times = [NOW, later];
    const clock = () => times.shift() ?? later;

    expect((await claim(PASSWORD, clock)).kind).toBe("invalid_token");
    expect(db.verification.findFirst.mock.calls[1]?.[0].where.expiresAt).toEqual({ gt: later });
    expect(db.user.create).not.toHaveBeenCalled();
  });

  it("refuses if the link was replaced before the lock was granted", async () => {
    links({ id: "v1" }, null);
    expect((await claim()).kind).toBe("invalid_token");
    expect(db.user.create).not.toHaveBeenCalled();
  });

  // An unspent link must die once another administrator exists (ADMIN_EMAILS, say).
  it("refuses once an administrator exists, checked under the lock", async () => {
    links({ id: "v1" }, { value: EMAIL });
    adminExists(true);
    expect((await claim()).kind).toBe("invalid_token");
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.account.create).not.toHaveBeenCalled();
  });

  it("never promotes an account that took the address after the link was issued", async () => {
    links({ id: "v1" }, { value: EMAIL });
    adminExists(false);
    db.user.findUnique.mockResolvedValueOnce({ id: "signed-up" });
    expect(await claim()).toEqual({ kind: "email_taken" });
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.account.create).not.toHaveBeenCalled();
    // Fixable from the operator's side: the link is not dead, so it is not purged
    // (unlike an existing administrator, which closes the link for good).
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
    expect(db.user.findUnique).toHaveBeenCalledWith({
      where: { email: EMAIL },
      select: { id: true },
    });
  });

  it("treats a sign-up that wins the unique email mid-claim as email_taken", async () => {
    links({ id: "v1" }, { value: EMAIL });
    adminExists(false);
    db.user.create.mockRejectedValueOnce(Object.assign(new Error("unique"), { code: "P2002" }));
    expect((await claim()).kind).toBe("email_taken");
    expect(db.account.create).not.toHaveBeenCalled();
  });

  it("rethrows any other failure (the transaction rolls back)", async () => {
    links({ id: "v1" }, { value: EMAIL });
    adminExists(false);
    db.account.create.mockRejectedValueOnce(new Error("db down"));
    await expect(claim()).rejects.toThrow("db down");
  });
});

describe("bootstrapAdminName", () => {
  it("uses the local part, bounded", () => {
    expect(bootstrapAdminName("jane.doe@example.com")).toBe("jane.doe");
    expect(bootstrapAdminName(`${"x".repeat(150)}@example.com`)).toHaveLength(100);
  });
});

describe("verifyBootstrapTokenDigest", () => {
  it("matches only the exact token against its 64-char sha256 hex digest", () => {
    const token = "a".repeat(43);
    const digest = createHash("sha256").update(token, "utf8").digest("hex");
    expect(verifyBootstrapTokenDigest(token, digest)).toBe(true);
    expect(verifyBootstrapTokenDigest(`${token}x`, digest)).toBe(false);
    expect(verifyBootstrapTokenDigest("", digest)).toBe(false);
    expect(verifyBootstrapTokenDigest("x".repeat(300), digest)).toBe(false);
    expect(verifyBootstrapTokenDigest(null, digest)).toBe(false);
    expect(verifyBootstrapTokenDigest(token, null)).toBe(false);
    expect(verifyBootstrapTokenDigest(token, "not-hex")).toBe(false);
  });
});

describe("issueBootstrapTokenIfNeeded", () => {
  it("stores only the sha256 hex digest and prints the token once under [bootstrap]", async () => {
    activeAdmin.mockResolvedValue(false);
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementationOnce(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementationOnce(async () => stored);
    const logged: string[] = [];

    const result = await issueBootstrapTokenIfNeeded({
      ttlSeconds: 1800,
      now: NOW,
      log: (line) => logged.push(line),
    });

    expect(result).toEqual({ kind: "issued", expiresAt: new Date(NOW.getTime() + 1800 * 1000) });
    expect(logged).toHaveLength(1);
    const lines = logged[0]!.split("\n");
    for (const line of lines) expect(line.startsWith("[bootstrap]")).toBe(true);
    const token = /\[bootstrap\] {3}(\S+)/.exec(logged[0]!)?.[1];
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(logged[0]).toContain(bootstrapSetupUrl());

    const [locked, checked, deleted, created] = order(
      lock,
      activeAdmin,
      db.verification.deleteMany,
      db.verification.create,
    );
    expect(locked).toBeLessThan(checked ?? 0);
    expect(checked).toBeLessThan(deleted ?? 0);
    expect(deleted).toBeLessThan(created ?? 0);

    const written = db.verification.create.mock.calls[0]?.[0].data;
    expect(written).toEqual({
      identifier: BOOTSTRAP_TOKEN_IDENTIFIER,
      value: createHash("sha256").update(token!, "utf8").digest("hex"),
      expiresAt: new Date(NOW.getTime() + 1800 * 1000),
    });
    expect(written.value).not.toContain(token!);
  });

  it("issues nothing and purges any stale token when an active admin already exists", async () => {
    adminExists(true);
    const logged: string[] = [];

    const result = await issueBootstrapTokenIfNeeded({ log: (line) => logged.push(line) });

    expect(result).toEqual({ kind: "admin_exists" });
    expect(logged).toEqual([]);
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.create).not.toHaveBeenCalled();
  });
});

describe("hasActiveBootstrapToken", () => {
  it("checks for an unexpired singleton bootstrap token row", async () => {
    db.verification.findFirst.mockResolvedValueOnce({ id: "v1" });
    expect(await hasActiveBootstrapToken(NOW)).toBe(true);
    expect(db.verification.findFirst).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER, expiresAt: { gt: NOW } },
      orderBy: { createdAt: "desc" },
      select: { id: true },
    });

    db.verification.findFirst.mockResolvedValueOnce(null);
    expect(await hasActiveBootstrapToken(NOW)).toBe(false);
  });
});

describe("claimBootstrapAdmin", () => {
  const TOKEN = "t".repeat(43);
  const DIGEST = createHash("sha256").update(TOKEN, "utf8").digest("hex");
  const FUTURE = new Date(NOW.getTime() + 60_000);
  const PAST = new Date(NOW.getTime() - 1000);
  const PASSWORD = "a-long-new-password";
  const base = {
    token: TOKEN,
    name: "Ada Lovelace",
    email: "Ada@Example.com",
    password: PASSWORD,
    locale: "es-MX",
    clock: () => NOW,
  };

  it("refuses wrong, missing, or expired tokens before password hashing, admin checks, or locking", async () => {
    db.verification.findFirst.mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    expect(await claimBootstrapAdmin({ ...base, token: "wrong-token" })).toEqual({
      kind: "invalid_token",
    });
    expect(hashPassword).not.toHaveBeenCalled();
    expect(activeAdmin).not.toHaveBeenCalled();
    expect(db.user.findUnique).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();

    db.verification.findFirst.mockResolvedValueOnce({ value: DIGEST, expiresAt: PAST });
    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "invalid_token" });
    expect(hashPassword).not.toHaveBeenCalled();
    expect(activeAdmin).not.toHaveBeenCalled();
    expect(db.user.findUnique).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();

    db.verification.findFirst.mockResolvedValueOnce(null);
    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "invalid_token" });
    expect(hashPassword).not.toHaveBeenCalled();
    expect(activeAdmin).not.toHaveBeenCalled();
    expect(db.user.findUnique).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("enforces Better-Auth password length policy before hashing or locking", async () => {
    db.verification.findFirst.mockResolvedValue({ value: DIGEST, expiresAt: FUTURE });
    expect(await claimBootstrapAdmin({ ...base, password: "short" })).toEqual({
      kind: "password_too_short",
    });
    expect(await claimBootstrapAdmin({ ...base, password: "x".repeat(129) })).toEqual({
      kind: "password_too_long",
    });
    expect(hashPassword).not.toHaveBeenCalled();
    expect(db.$transaction).not.toHaveBeenCalled();
  });

  it("creates the verified admin atomically under lockAdminGovernance and deletes all setup tokens", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(false);

    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "claimed", userId: "new-admin" });

    const [locked, checked, created] = order(lock, activeAdmin, db.user.create);
    expect(locked).toBeLessThan(checked ?? 0);
    expect(checked).toBeLessThan(created ?? 0);
    expect(db.user.create).toHaveBeenCalledWith({
      data: {
        email: "ada@example.com",
        name: "Ada Lovelace",
        emailVerified: true,
        role: "admin",
        locale: "es-MX",
      },
      select: { id: true },
    });
    expect(db.account.create).toHaveBeenCalledWith({
      data: {
        userId: "new-admin",
        providerId: "credential",
        accountId: "new-admin",
        password: `hashed:${PASSWORD}`,
      },
      select: { id: true },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: "setup-admin:" } },
    });
  });

  it("falls back to en-US for unsupported locales", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(false);

    expect(await claimBootstrapAdmin({ ...base, locale: "fr-FR" })).toEqual({
      kind: "claimed",
      userId: "new-admin",
    });
    expect(db.user.create.mock.calls[0]?.[0].data.locale).toBe("en-US");
  });

  it("closes permanently and purges tokens once an active admin exists", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(true);

    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "invalid_token" });
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });
    expect(db.verification.deleteMany).toHaveBeenCalledWith({
      where: { identifier: { startsWith: "setup-admin:" } },
    });
  });

  it("enforces ADMIN_EMAILS when non-empty without burning the token on mismatch", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(false);

    expect(
      await claimBootstrapAdmin({ ...base, adminEmails: new Set(["owner@example.com"]) }),
    ).toEqual({ kind: "email_not_allowed" });
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
  });

  it("refuses email_taken without promoting an existing user or burning the token", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(false);
    db.user.findUnique.mockResolvedValueOnce({ id: "existing" });

    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "email_taken" });
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.verification.deleteMany).not.toHaveBeenCalled();
  });

  it("treats a concurrent unique-email race (P2002) as email_taken", async () => {
    db.verification.findFirst
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE })
      .mockResolvedValueOnce({ value: DIGEST, expiresAt: FUTURE });
    adminExists(false);
    db.user.create.mockRejectedValueOnce(Object.assign(new Error("unique"), { code: "P2002" }));

    expect(await claimBootstrapAdmin(base)).toEqual({ kind: "email_taken" });
    expect(db.account.create).not.toHaveBeenCalled();
  });
});

describe("bootstrap notice periodic reminder", () => {
  it("re-prints the exact same [bootstrap] notice every 5 minutes until expiry, never after", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    const warns: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    expect(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS).toBe(5 * 60_000);
    const issued = await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
      warn: (line) => warns.push(line),
    });
    expect(issued.kind).toBe("issued");
    expect(logged).toHaveLength(1);
    const initialNotice = logged[0]!;

    // 5, 10, 15, 20, 25 minutes: same unclaimed notice is re-printed each time.
    for (let step = 1; step <= 5; step++) {
      await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
      expect(logged).toHaveLength(1 + step);
      expect(logged[step]).toBe(initialNotice);
    }

    // At 30 minutes the token expires: reminder stops without printing or hitting DB again.
    const txCallsBeforeExpiry = db.$transaction.mock.calls.length;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(6);
    expect(db.$transaction.mock.calls.length).toBe(txCallsBeforeExpiry);

    // Further intervals stay silent permanently.
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toHaveLength(6);
    expect(warns).toEqual([]);
  });

  it("stops immediately once claimBootstrapAdmin succeeds and never prints again", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
    });
    expect(logged).toHaveLength(1);
    const token = /\[bootstrap\] {3}(\S+)/.exec(logged[0]!)?.[1] ?? "";

    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(2);

    const claim = await claimBootstrapAdmin({
      token,
      name: "Admin",
      email: "admin@example.com",
      password: "a-long-new-password",
    });
    expect(claim).toEqual({ kind: "claimed", userId: "new-admin" });
    stored = null;
    activeAdmin.mockResolvedValue(true);

    const txCallsAfterClaim = db.$transaction.mock.calls.length;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 4);
    expect(logged).toHaveLength(2);
    expect(db.$transaction.mock.calls.length).toBe(txCallsAfterClaim);
  });

  it("stops and purges tokens without printing if an administrator appears out of band", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
    });
    expect(logged).toHaveLength(1);

    // Admin created out of band (e.g. SMTP signup or DB restore) before first tick.
    activeAdmin.mockResolvedValue(true);
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(1);
    expect(db.verification.deleteMany).toHaveBeenLastCalledWith({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    });

    const txCallsAfterStop = db.$transaction.mock.calls.length;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toHaveLength(1);
    expect(db.$transaction.mock.calls.length).toBe(txCallsAfterStop);
  });

  it("stops without printing if the DB token row was deleted or replaced by another restart", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
    });
    expect(logged).toHaveLength(1);

    // Another server instance replaced the digest in Postgres.
    stored = { value: "0".repeat(64), expiresAt: new Date(NOW.getTime() + 30 * 60_000) };
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(1);

    const txCallsAfterStop = db.$transaction.mock.calls.length;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 2);
    expect(db.$transaction.mock.calls.length).toBe(txCallsAfterStop);
  });

  it("fails closed on transient DB errors during a tick, warns without leaking the token, and retries", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    const warns: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
      warn: (line) => warns.push(line),
    });
    expect(logged).toHaveLength(1);
    const token = /\[bootstrap\] {3}(\S+)/.exec(logged[0]!)?.[1] ?? "";

    // Transient DB failure on tick 1: no notice printed, sanitized warning logged.
    // Overridden err.name (potentially carrying sensitive text) must never appear.
    const taintedErr = new Error("connection lost");
    taintedErr.name = `LeakyName:${token}`;
    db.$transaction.mockRejectedValueOnce(taintedErr);
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(1);
    expect(warns).toEqual([
      "[bootstrap] Reminder check failed (Error); retrying on next interval.",
    ]);
    expect(warns.join("\n")).not.toContain(token);
    expect(warns.join("\n")).not.toContain("LeakyName");

    // Next tick recovers and re-prints the same notice.
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(logged).toHaveLength(2);
    expect(logged[1]).toBe(logged[0]);
  });

  it("serializes startup and reminder checks with a bounded SHARE lock on user", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const executedSql: string[] = [];
    db.$executeRaw.mockImplementation(async (strings: TemplateStringsArray) => {
      executedSql.push(strings.join(""));
      return 0;
    });
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: () => {},
    });
    // Tx 1 writes the digest; Tx 2 revalidates and logs after commit.
    expect(executedSql).toEqual([
      "SET LOCAL lock_timeout = '2s'",
      'LOCK TABLE "user" IN SHARE MODE',
      "SET LOCAL lock_timeout = '2s'",
      'LOCK TABLE "user" IN SHARE MODE',
    ]);

    executedSql.length = 0;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS);
    expect(executedSql).toEqual([
      "SET LOCAL lock_timeout = '2s'",
      'LOCK TABLE "user" IN SHARE MODE',
    ]);
  });

  it("never logs a token or arms a reminder when the issuance transaction fails to commit", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    activeAdmin.mockResolvedValue(false);
    db.$transaction.mockImplementationOnce(async (operation: (tx: unknown) => unknown) => {
      await operation(db);
      throw new Error("commit failed");
    });

    await expect(
      issueBootstrapTokenIfNeeded({
        ttlSeconds: 30 * 60,
        log: (line) => logged.push(line),
      }),
    ).rejects.toThrow("commit failed");
    expect(logged).toEqual([]);

    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toEqual([]);
  });

  it("never logs or arms a reminder if shutdown aborts before or during issuance", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];

    // Already aborted before issuance starts.
    const preAborted = new AbortController();
    preAborted.abort();
    expect(
      await issueBootstrapTokenIfNeeded({
        signal: preAborted.signal,
        log: (line) => logged.push(line),
      }),
    ).toEqual({ kind: "aborted" });
    expect(logged).toEqual([]);
    expect(db.$transaction).not.toHaveBeenCalled();

    // Shutdown occurs while issuance is awaiting its DB transaction.
    const controller = new AbortController();
    let releaseLock!: () => void;
    lock.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          releaseLock = resolve;
        }),
    );
    const pending = issueBootstrapTokenIfNeeded({
      signal: controller.signal,
      log: (line) => logged.push(line),
    });
    await vi.waitFor(() => expect(releaseLock).toBeDefined());
    controller.abort();
    stopBootstrapNoticeReminder();
    releaseLock();
    expect(await pending).toEqual({ kind: "aborted" });
    expect(logged).toEqual([]);
    expect(db.verification.create).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toEqual([]);
  });

  it("scrubs and stops immediately on in-process SMTP invalidation without waiting for a tick", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
    });
    expect(logged).toHaveLength(1);

    // Committed Better-Auth SMTP admin activation notifies immediately.
    notifyBootstrapTokensInvalidated();
    const txCallsAfterNotify = db.$transaction.mock.calls.length;
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toHaveLength(1);
    expect(db.$transaction.mock.calls.length).toBe(txCallsAfterNotify);
  });

  it("scrubs the plaintext notice at expiry even while a reminder tick is awaiting DB work", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    // TTL = 6 minutes, interval = 5 minutes: tick starts at t=5m, stalls across t=6m expiry.
    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 6 * 60,
      log: (line) => logged.push(line),
    });
    expect(logged).toHaveLength(1);

    let releaseTickLock!: () => void;
    lock.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          releaseTickLock = resolve;
        }),
    );

    // Advance to t=5m: tick enters transaction and stalls on lock.
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(releaseTickLock).toBeDefined();

    // Advance past t=6m expiry while tick is still stalled: independent expiry timer stops it.
    await vi.advanceTimersByTimeAsync(2 * 60_000);
    releaseTickLock();
    await vi.advanceTimersByTimeAsync(0);
    expect(logged).toHaveLength(1);
  });

  it("stops immediately when stopBootstrapNoticeReminder is called and supports disabling reminders", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const logged: string[] = [];
    let stored: { value: string; expiresAt: Date } | null = null;
    db.verification.create.mockImplementation(
      async ({ data }: { data: { value: string; expiresAt: Date } }) => {
        stored = { value: data.value, expiresAt: data.expiresAt };
        return { id: "v1" };
      },
    );
    db.verification.findFirst.mockImplementation(async () => stored);
    activeAdmin.mockResolvedValue(false);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      log: (line) => logged.push(line),
    });
    stopBootstrapNoticeReminder();
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toHaveLength(1);

    await issueBootstrapTokenIfNeeded({
      ttlSeconds: 30 * 60,
      reminderIntervalMs: null,
      log: (line) => logged.push(line),
    });
    await vi.advanceTimersByTimeAsync(BOOTSTRAP_NOTICE_REMINDER_INTERVAL_MS * 3);
    expect(logged).toHaveLength(2);
  });
});
