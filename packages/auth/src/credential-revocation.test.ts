import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 3 } }));
vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("../../api/src/test/mock-prisma");
  return { default: await createMockPrisma() };
});
const { default: prisma } = await import("@wssp/db");
const { authorityTicket, onAuthorityCommitted } = await import("@wssp/db/authority");
const { onAuthSessionsRevoked } = await import("@wssp/db/session-revocation");
const {
  passwordChangeRevocationTarget,
  revokeCredentialsAfterPasswordChange,
  revokePasswordResetLinks,
  snapshotResetLinkIds,
} = await import("./credential-revocation");

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(prisma.session.findMany).mockResolvedValue([]);
  vi.mocked(prisma.verification.findMany).mockResolvedValue([]);
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("standing credential revocation", () => {
  it("unit: reset deletes all owner sessions and notifies after commit (real-DB: credential-mint-revocation.pg.test.ts)", async () => {
    const notified = vi.fn();
    const off = onAuthSessionsRevoked(notified);
    vi.mocked(prisma.$transaction).mockImplementationOnce(async (work) => {
      const result = await (typeof work === "function" ? work(prisma) : Promise.all(work));
      expect(prisma.session.deleteMany).toHaveBeenCalledWith({
        where: { userId: "owner" },
      });
      expect(notified).not.toHaveBeenCalled();
      return result;
    });
    try {
      await revokeCredentialsAfterPasswordChange("owner", { revokeSessions: true });
      await Promise.resolve();
      expect(notified).toHaveBeenCalledExactlyOnceWith({ userId: "owner" });
    } finally {
      off();
    }
  });

  it.each([true, false])(
    "unit: removes impersonations during reset/sign-out sweep (all sessions=%s)",
    async (revokeSessions) => {
      const notified = vi.fn();
      const off = onAuthSessionsRevoked(notified);
      vi.mocked(prisma.session.findMany).mockResolvedValueOnce([
        { id: "impersonation", userId: "target" },
      ] as never);
      try {
        await revokeCredentialsAfterPasswordChange("owner", { revokeSessions });
        expect(prisma.session.deleteMany).toHaveBeenCalledWith({
          where: { impersonatedBy: "owner" },
        });
        expect(notified).toHaveBeenCalledWith({ userId: "target", sessionId: "impersonation" });
      } finally {
        off();
      }
    },
  );

  it("revokes CLI/API and OAuth credentials with owner-scoped writes in one transaction", async () => {
    await revokeCredentialsAfterPasswordChange("owner");
    expect(prisma.$transaction).toHaveBeenCalledOnce();
    for (const model of [prisma.sdkKey, prisma.mcpGrant]) {
      expect(model.updateMany).toHaveBeenCalledExactlyOnceWith({
        where: { userId: "owner", revokedAt: null },
        data: { revokedAt: expect.any(Date) },
      });
    }
    for (const model of [prisma.oauthAccessToken, prisma.oauthRefreshToken, prisma.oauthConsent]) {
      expect(model.deleteMany).toHaveBeenCalledExactlyOnceWith({ where: { userId: "owner" } });
    }
    // No status filter: both claimed pending codes and approved codes are ended.
    expect(prisma.deviceCode.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: {
        userId: "owner",
        OR: [{ scope: "user-login" }, { scope: { startsWith: "user-login " } }],
      },
    });
    expect(prisma.session.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: { impersonatedBy: "owner" },
    });
  });

  it("selects extended user-login scopes for revocation", async () => {
    await revokeCredentialsAfterPasswordChange("owner");
    const where = vi.mocked(prisma.deviceCode.deleteMany).mock.calls[0]?.[0]?.where;
    expect(where).toEqual({
      userId: "owner",
      OR: [{ scope: "user-login" }, { scope: { startsWith: "user-login " } }],
    });
    expect("user-login access:write".startsWith("user-login ")).toBe(true);
  });

  it("a signed-in password change preserves machine enrollments and host credentials", async () => {
    await revokeCredentialsAfterPasswordChange("owner", { keepSessionToken: "changer-token" });
    for (const model of [prisma.hostToken, prisma.hostDeviceCredential, prisma.sandboxHost]) {
      expect(model.updateMany).not.toHaveBeenCalled();
      expect(model.update).not.toHaveBeenCalled();
      expect(model.deleteMany).not.toHaveBeenCalled();
      expect(model.delete).not.toHaveBeenCalled();
    }
    expect(prisma.deviceCode.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: {
        userId: "owner",
        OR: [{ scope: "user-login" }, { scope: { startsWith: "user-login " } }],
      },
    });
  });

  it("reset sweeps revoke both machine credential types and all owner-bound device requests", async () => {
    await revokeCredentialsAfterPasswordChange("owner", { revokeSessions: true });
    for (const model of [prisma.hostToken, prisma.hostDeviceCredential]) {
      expect(model.updateMany).toHaveBeenCalledExactlyOnceWith({
        where: { userId: "owner", revokedAt: null },
        data: { revokedAt: expect.any(Date) },
      });
    }
    expect(prisma.deviceCode.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: { userId: "owner" },
    });
    expect(prisma.sandboxHost.updateMany).not.toHaveBeenCalled();
    expect(prisma.sandboxHost.deleteMany).not.toHaveBeenCalled();
  });

  it("invalidates the owner's existing and in-flight authority tickets and signals live consumers", async () => {
    const before = authorityTicket({ ownerId: "owner", credentialId: "key" });
    const unrelated = authorityTicket({ ownerId: "other-owner" });
    const seen = vi.fn();
    const off = onAuthorityCommitted(seen);
    let inFlight: (() => boolean) | undefined;
    vi.mocked(prisma.$transaction).mockImplementationOnce(async (work) => {
      inFlight = authorityTicket({ ownerId: "owner", credentialId: "key" });
      expect(before()).toBe(false);
      expect(inFlight()).toBe(false);
      return typeof work === "function" ? work(prisma) : Promise.all(work);
    });
    try {
      await revokeCredentialsAfterPasswordChange("owner");
      await Promise.resolve();
      expect(before()).toBe(false);
      expect(inFlight?.()).toBe(false);
      expect(unrelated()).toBe(true);
      expect(seen).toHaveBeenCalledWith({ kind: "scoped", ownerId: "owner" });
    } finally {
      off();
    }
  });

  it("retries a transient transaction failure", async () => {
    vi.mocked(prisma.$transaction).mockRejectedValueOnce(new Error("temporary failure"));
    const pending = revokeCredentialsAfterPasswordChange("owner");
    await vi.runAllTimersAsync();
    await pending;
    expect(prisma.$transaction).toHaveBeenCalledTimes(2);
  });

  it("logs a security failure without query details and rethrows after three failures", async () => {
    const error = new Error("private query parameters");
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.mocked(prisma.$transaction)
      .mockRejectedValueOnce(error)
      .mockRejectedValueOnce(error)
      .mockRejectedValueOnce(error);
    const pending = expect(revokeCredentialsAfterPasswordChange("owner")).rejects.toBe(error);
    await Promise.all([pending, vi.runAllTimersAsync()]);
    expect(prisma.$transaction).toHaveBeenCalledTimes(3);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("SECURITY"), {
      userId: "owner",
      errorClass: "Error",
    });
    expect(JSON.stringify(log.mock.calls)).not.toContain(error.message);
  });
});

describe("reset link snapshot", () => {
  it("locks the owner row before reading reset-link IDs and returns a frozen list", async () => {
    vi.mocked(prisma.verification.findMany).mockResolvedValueOnce([
      { id: "link-a" },
      { id: "link-b" },
    ] as never);
    const ids = await snapshotResetLinkIds("owner");
    expect(ids).toEqual(["link-a", "link-b"]);
    expect(Object.isFrozen(ids)).toBe(true);
    expect(prisma.$transaction).toHaveBeenCalledOnce();
    expect(prisma.$queryRaw).toHaveBeenCalledOnce();
    expect(
      (vi.mocked(prisma.$queryRaw).mock.calls[0]?.[0] as TemplateStringsArray | undefined)?.join(
        "",
      ),
    ).toContain("FOR NO KEY UPDATE");
    expect(prisma.verification.findMany).toHaveBeenCalledExactlyOnceWith({
      where: { value: "owner", identifier: { startsWith: "reset-password:" } },
      select: { id: true, identifier: true },
    });
    expect(vi.mocked(prisma.$queryRaw).mock.invocationCallOrder[0]!).toBeLessThan(
      vi.mocked(prisma.verification.findMany).mock.invocationCallOrder[0]!,
    );
  });

  it("reuses an explicit transaction client without opening a new transaction or taking a slot", async () => {
    const { tryAcquireSlots, releaseSlots } = await import("./lock-slots");
    vi.mocked(prisma.verification.findMany).mockResolvedValueOnce([{ id: "link-tx" }] as never);
    expect(tryAcquireSlots(2)).toBe(true);
    try {
      const ids = await snapshotResetLinkIds("owner", prisma as never);
      expect(ids).toEqual(["link-tx"]);
      expect(Object.isFrozen(ids)).toBe(true);
      expect(prisma.$transaction).not.toHaveBeenCalled();
    } finally {
      releaseSlots(2);
    }
  });

  it("reuses an active credential transaction scope without nesting", async () => {
    const { withCredentialTransaction } = await import("./credential-revocation");
    vi.mocked(prisma.verification.findMany).mockResolvedValueOnce([{ id: "link-scope" }] as never);
    const before = vi.mocked(prisma.$transaction).mock.calls.length;
    await withCredentialTransaction(prisma, async () => {
      const ids = await snapshotResetLinkIds("owner");
      expect(ids).toEqual(["link-scope"]);
      expect(vi.mocked(prisma.$transaction).mock.calls.length).toBe(before + 1);
    });
  });

  it("waits for shared lock slots when called standalone", async () => {
    const { tryAcquireSlots, releaseSlots } = await import("./lock-slots");
    vi.mocked(prisma.verification.findMany).mockResolvedValueOnce([{ id: "link-slot" }] as never);
    expect(tryAcquireSlots(2)).toBe(true);
    const pending = snapshotResetLinkIds("owner");
    await Promise.resolve();
    expect(prisma.$transaction).not.toHaveBeenCalled();
    releaseSlots(2);
    expect(await pending).toEqual(["link-slot"]);
    expect(prisma.$transaction).toHaveBeenCalledOnce();
  });
});

describe("reset link revocation", () => {
  const linkWhere = (ids?: readonly string[]) => ({
    value: "owner",
    identifier: { startsWith: `reset-password:` },
    ...(ids ? { id: { in: [...ids] } } : {}),
  });

  it("deletes only the snapshotted owner reset links under the owner lock", async () => {
    const ids = Object.freeze(["link-1", "link-2"]);
    await revokePasswordResetLinks("owner", { resetLinkIds: ids });
    expect(prisma.$transaction).toHaveBeenCalledOnce();
    expect(prisma.$queryRaw).toHaveBeenCalledOnce();
    expect(vi.mocked(prisma.$queryRaw).mock.invocationCallOrder[0]!).toBeLessThan(
      vi.mocked(prisma.verification.deleteMany).mock.invocationCallOrder[0]!,
    );
    expect(prisma.verification.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: linkWhere(ids),
    });
    // Links only: no session or standing-credential writes.
    expect(prisma.session.deleteMany).not.toHaveBeenCalled();
    expect(prisma.sdkKey.updateMany).not.toHaveBeenCalled();
    expect(prisma.mcpGrant.updateMany).not.toHaveBeenCalled();
    expect(prisma.hostToken.updateMany).not.toHaveBeenCalled();
    expect(prisma.oauthAccessToken.deleteMany).not.toHaveBeenCalled();
    expect(prisma.deviceCode.deleteMany).not.toHaveBeenCalled();
  });

  it("skips transaction, locks, writes, and authority invalidation when resetLinkIds is empty", async () => {
    const { tryAcquireSlots, releaseSlots } = await import("./lock-slots");
    const ticket = authorityTicket({ ownerId: "owner", credentialId: "key" });
    const seen = vi.fn();
    const off = onAuthorityCommitted(seen);
    expect(tryAcquireSlots(2)).toBe(true);
    try {
      await revokePasswordResetLinks("owner", { resetLinkIds: Object.freeze([]) });
      expect(prisma.$transaction).not.toHaveBeenCalled();
      expect(prisma.$queryRaw).not.toHaveBeenCalled();
      expect(prisma.verification.deleteMany).not.toHaveBeenCalled();
      expect(ticket()).toBe(true);
      expect(seen).not.toHaveBeenCalled();
    } finally {
      releaseSlots(2);
      off();
    }
  });

  it("without resetLinkIds deletes every reset link (unconstrained, like the reset adapter)", async () => {
    await revokePasswordResetLinks("owner");
    expect(prisma.verification.deleteMany).toHaveBeenCalledExactlyOnceWith({
      where: linkWhere(),
    });
  });

  it("runs inside an existing credential transaction without nesting another", async () => {
    const { withCredentialTransaction } = await import("./credential-revocation");
    const before = vi.mocked(prisma.$transaction).mock.calls.length;
    await withCredentialTransaction(prisma, async () => {
      await revokePasswordResetLinks("owner", { resetLinkIds: ["link-1"] });
      // Exactly the reuse transaction itself: the sweep joined it (ALS scope).
      expect(vi.mocked(prisma.$transaction).mock.calls.length).toBe(before + 1);
    });
  });

  it("retries a transient failure against the exact same resetLinkIds", async () => {
    const ids = Object.freeze(["link-1", "link-2"]);
    // The first attempt runs the sweep, then the transaction rejects at commit.
    vi.mocked(prisma.$transaction).mockImplementationOnce(async (work) => {
      await (work as (tx: unknown) => Promise<unknown>)(prisma);
      throw new Error("temporary failure");
    });
    const pending = revokePasswordResetLinks("owner", { resetLinkIds: ids });
    await vi.runAllTimersAsync();
    await pending;
    expect(prisma.$transaction).toHaveBeenCalledTimes(2);
    expect(prisma.verification.deleteMany).toHaveBeenCalledTimes(2);
    for (const call of vi.mocked(prisma.verification.deleteMany).mock.calls)
      expect(call[0]?.where).toEqual(linkWhere(ids));
  });

  it("logs SECURITY without query details and rethrows after three failures", async () => {
    const error = new Error("private query parameters");
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.mocked(prisma.$transaction)
      .mockRejectedValueOnce(error)
      .mockRejectedValueOnce(error)
      .mockRejectedValueOnce(error);
    const pending = expect(
      revokePasswordResetLinks("owner", { resetLinkIds: ["link-1"] }),
    ).rejects.toBe(error);
    await Promise.all([pending, vi.runAllTimersAsync()]);
    expect(prisma.$transaction).toHaveBeenCalledTimes(3);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("SECURITY"), {
      userId: "owner",
      errorClass: "Error",
    });
    expect(JSON.stringify(log.mock.calls)).not.toContain(error.message);
  });

  it("waits for the same shared slots as password writes", async () => {
    const { tryAcquireSlots, releaseSlots } = await import("./lock-slots");
    expect(tryAcquireSlots(2)).toBe(true);
    const pending = revokePasswordResetLinks("owner", { resetLinkIds: ["link-1"] });
    await Promise.resolve();
    expect(prisma.$transaction).not.toHaveBeenCalled();
    releaseSlots(2);
    await pending;
    expect(prisma.$transaction).toHaveBeenCalledOnce();
  });

  it("invalidates the owner's authority tickets and settles them after commit", async () => {
    const before = authorityTicket({ ownerId: "owner", credentialId: "key" });
    const seen = vi.fn();
    const off = onAuthorityCommitted(seen);
    let inFlight: (() => boolean) | undefined;
    vi.mocked(prisma.$transaction).mockImplementationOnce(async (work) => {
      inFlight = authorityTicket({ ownerId: "owner", credentialId: "key" });
      expect(before()).toBe(false);
      expect(inFlight()).toBe(false);
      return typeof work === "function" ? work(prisma) : Promise.all(work);
    });
    try {
      await revokePasswordResetLinks("owner", { resetLinkIds: ["link-1"] });
      await Promise.resolve();
      expect(before()).toBe(false);
      expect(inFlight?.()).toBe(false);
      expect(seen).toHaveBeenCalledWith({ kind: "scoped", ownerId: "owner" });
    } finally {
      off();
    }
  });
});

describe("password change revocation target", () => {
  it.each([
    {
      path: "/reset-password",
      body: { revokeOtherSessions: true },
      returned: { user: { id: "u" } },
    },
    {
      path: "/change-password",
      body: { revokeOtherSessions: false },
      returned: { user: { id: "u" } },
    },
    {
      path: "/change-password",
      body: { revokeOtherSessions: true },
      returned: { status: "BAD_REQUEST" },
    },
    {
      path: "/change-password",
      body: { revokeOtherSessions: true },
      returned: { user: { id: "" } },
    },
  ])("ignores unsuccessful or ineligible requests: %j", (ctx) => {
    expect(passwordChangeRevocationTarget(ctx)).toBeNull();
  });
});

describe("password-write security cleanup", () => {
  it("a change keeps only its own issued token", async () => {
    expect(
      passwordChangeRevocationTarget({
        path: "/change-password",
        body: { revokeOtherSessions: true },
        returned: { user: { id: "owner" }, token: "mine" },
      }),
    ).toEqual({ userId: "owner", keepSessionToken: "mine" });
    expect(
      passwordChangeRevocationTarget({
        path: "/change-password",
        body: { revokeOtherSessions: true },
        returned: { user: { id: "owner" } },
      }),
    ).toBeNull();
    await revokeCredentialsAfterPasswordChange("owner", { keepSessionToken: "mine" });
    expect(prisma.session.deleteMany).toHaveBeenCalledWith({
      where: { userId: "owner", token: { not: "mine" } },
    });
  });

  it("scrambles first, then revokes all sessions and standing credentials under the owner lock", async () => {
    const { quarantineUntrustedPasswordWrite } = await import("./credential-revocation");
    const order: string[] = [];
    vi.mocked(prisma.account.updateMany).mockImplementationOnce(() => {
      order.push("scramble");
      return Object.defineProperty(Promise.resolve({ count: 1 }), Symbol.toStringTag, {
        value: "PrismaPromise",
      }) as ReturnType<typeof prisma.account.updateMany>;
    });
    vi.mocked(prisma.$transaction).mockImplementationOnce(async (work) => {
      order.push("sweep");
      return typeof work === "function" ? work(prisma) : Promise.all(work);
    });
    const hash = vi.fn(async () => "peppered-unusable-hash");
    await quarantineUntrustedPasswordWrite("owner", { hash });
    expect(order).toEqual(["scramble", "sweep"]);
    expect(hash).toHaveBeenCalledWith(expect.any(String));
    expect(prisma.account.updateMany).toHaveBeenCalledWith({
      where: { userId: "owner", providerId: "credential" },
      data: { password: "peppered-unusable-hash" },
    });
    expect(prisma.session.deleteMany).toHaveBeenCalledWith({ where: { userId: "owner" } });
    expect(prisma.hostToken.updateMany).toHaveBeenCalledWith({
      where: { userId: "owner", revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    });
    expect(prisma.hostDeviceCredential.updateMany).toHaveBeenCalledWith({
      where: { userId: "owner", revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    });
  });

  it("revocation waits for the same shared slots as password writes", async () => {
    const { tryAcquireSlots, releaseSlots } = await import("./lock-slots");
    expect(tryAcquireSlots(2)).toBe(true);
    const pending = revokeCredentialsAfterPasswordChange("owner", { revokeSessions: true });
    await Promise.resolve();
    expect(prisma.$transaction).not.toHaveBeenCalled();
    releaseSlots(2);
    await pending;
    expect(prisma.$transaction).toHaveBeenCalledOnce();
  });
});

it.each([true, false])(
  "a reused transaction settles authority and session notifications after commit=%s",
  async (commit) => {
    const { afterCredentialCommit, withCredentialTransaction } = await import(
      "./credential-revocation"
    );
    const seen = vi.fn();
    const notified = vi.fn();
    const extra = vi.fn();
    const off = onAuthorityCommitted(seen);
    const offSessions = onAuthSessionsRevoked(notified);
    const error = new Error("owned fixture transaction rollback");
    const before = authorityTicket({ ownerId: "transaction-owner" });
    try {
      const work = withCredentialTransaction(prisma, async (tx) => {
        await revokeCredentialsAfterPasswordChange("transaction-owner", { revokeSessions: true });
        expect(tx).toBe(prisma);
        expect(prisma.$transaction).toHaveBeenCalledOnce();
        expect(before()).toBe(false);
        expect(authorityTicket({ ownerId: "transaction-owner" })()).toBe(false);
        expect(seen).not.toHaveBeenCalled();
        expect(notified).not.toHaveBeenCalled();
        afterCredentialCommit(extra);
        if (!commit) throw error;
      });
      if (commit) await work;
      else await expect(work).rejects.toBe(error);
      await Promise.resolve();
      expect(seen).toHaveBeenCalledTimes(commit ? 1 : 0);
      expect(notified).toHaveBeenCalledTimes(commit ? 1 : 0);
      expect(extra).toHaveBeenCalledTimes(commit ? 1 : 0);
      expect(authorityTicket({ ownerId: "transaction-owner" })()).toBe(true);
      for (const model of [prisma.hostToken, prisma.hostDeviceCredential])
        expect(model.updateMany).toHaveBeenCalledWith({
          where: { userId: "transaction-owner", revokedAt: null },
          data: { revokedAt: expect.any(Date) },
        });
    } finally {
      off();
      offSessions();
    }
  },
);

it("does not retry a failed statement in an already-aborted reused transaction", async () => {
  vi.useRealTimers();
  const { withCredentialTransaction } = await import("./credential-revocation");
  const failure = new Error("owned fixture statement failure");
  vi.mocked(prisma.hostToken.updateMany).mockRejectedValueOnce(failure);
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  await expect(
    withCredentialTransaction(prisma, async () => {
      await revokeCredentialsAfterPasswordChange("owner", { revokeSessions: true });
    }),
  ).rejects.toBe(failure);
  expect(prisma.$transaction).toHaveBeenCalledOnce();
  expect(prisma.hostToken.updateMany).toHaveBeenCalledOnce();
  expect(log).toHaveBeenCalledWith(expect.stringContaining("SECURITY"), {
    userId: "owner",
    errorClass: "Error",
  });
});
