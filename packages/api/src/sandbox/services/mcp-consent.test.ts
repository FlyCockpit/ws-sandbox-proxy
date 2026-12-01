import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_SECRET: "consent-test-secret" },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
const { default: prisma } = await import("@wssp/db");
const db = prisma as import("../../test/mock-prisma").MockPrisma;
const { recordMcpConsent, activeMcpConsent, revokedMcpConsent, revokeMcpOAuthTokens } =
  await import("./mcp-consent");
const input = () => ({
  userId: "owner",
  sessionId: "session",
  clientId: "client",
  referenceId: "reference",
  requestedScopes: ["sandboxes:read", "hosts:read"],
  choices: { scopes: ["sandboxes:read"], resourceMode: "ALL_OWNED" },
  query: { signature: "signed-query", expiresAt: new Date(Date.now() + 600_000) },
});
beforeEach(() => {
  vi.clearAllMocks();
  db.$transaction.mockImplementation(async (fn) => fn(db));
  db.$queryRaw.mockResolvedValue([{ now: new Date() }]);
  db.user.findUnique.mockResolvedValue({
    id: "owner",
    banned: false,
    banExpires: null,
    deletionRequestedAt: null,
    twoFactorEnabled: true,
    createdAt: new Date(0),
    role: "user",
  } as never);
  db.session.findFirst.mockResolvedValue({ id: "session" } as never);
  db.appSetting.findMany.mockResolvedValue([]);
  db.mcpGrant.findUnique.mockResolvedValue(null);
  db.mcpGrant.findFirst.mockResolvedValue(null);
  db.verification.findFirst.mockResolvedValue(null);
  db.sdkKey.create.mockResolvedValue({ id: "backing-key" } as never);
});
it("records consent in a secretless OAUTH_GRANT key with own-only true by default", async () => {
  await recordMcpConsent(input());
  expect(db.sdkKey.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({
        kind: "OAUTH_GRANT",
        ownSandboxesOnly: true,
        scopes: ["sandboxes:read"],
        lookupPrefix: null,
        secretDigest: null,
      }),
    }),
  );
  expect(db.mcpGrant.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: {
        userId: "owner",
        clientId: "client",
        referenceId: "reference",
        sdkKeyId: "backing-key",
      },
    }),
  );
});
it("refuses unrequested scopes before writes", async () => {
  await expect(
    recordMcpConsent({
      ...input(),
      choices: { scopes: ["hosts:execute"], resourceMode: "ALL_OWNED" },
    }),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
});
it("records consent to setup:write (MCP-only) when the client requested it", async () => {
  const scopes = ["pools:read", "hosts:read", "setup:write"];
  await recordMcpConsent({
    ...input(),
    requestedScopes: scopes,
    choices: { scopes, resourceMode: "ALL_OWNED" },
  });
  expect(db.sdkKey.create).toHaveBeenCalledWith(
    expect.objectContaining({ data: expect.objectContaining({ kind: "OAUTH_GRANT", scopes }) }),
  );
});
it("refuses setup:write the client did not request", async () => {
  await expect(
    recordMcpConsent({
      ...input(),
      requestedScopes: ["pools:read", "hosts:read"],
      choices: { scopes: ["pools:read", "setup:write"], resourceMode: "ALL_OWNED" },
    }),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
});
it("refuses a foreign host allowlist and never revives a revoked generation", async () => {
  db.sandboxHost.findMany.mockResolvedValue([]);
  await expect(
    recordMcpConsent({
      ...input(),
      choices: { scopes: ["hosts:read"], resourceMode: "ALLOWLIST", hostIds: ["foreign-host"] },
    }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
  db.mcpGrant.findFirst.mockResolvedValue({
    sdkKeyId: "key",
    revokedAt: new Date(),
    SdkKey: { revokedAt: null },
  } as never);
  await expect(recordMcpConsent(input())).rejects.toMatchObject({ code: "FORBIDDEN" });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
  expect(db.sdkKey.update).not.toHaveBeenCalled();
});
it("requires a live owner and replaces existing grant choices on the same backing key", async () => {
  db.mcpGrant.findFirst.mockResolvedValue({
    id: "grant",
    sdkKeyId: "key",
    revokedAt: null,
    SdkKey: {
      revokedAt: null,
      scopes: ["sandboxes:read"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      ownSandboxesOnly: false,
      CredentialAllowlist: [],
    },
  } as never);
  await recordMcpConsent({ ...input(), choices: { ...input().choices, ownSandboxesOnly: false } });
  expect(db.sdkKey.update).toHaveBeenCalledWith(
    expect.objectContaining({
      where: { id: "key" },
      data: expect.objectContaining({
        ownSandboxesOnly: false,
        HostAllowlist: { deleteMany: {}, create: [] },
      }),
    }),
  );
  // The key keeps its id; the grant row is rotated onto it (never a second key).
  expect(db.sdkKey.create).not.toHaveBeenCalled();
  expect(db.mcpGrant.create).toHaveBeenCalledWith(
    expect.objectContaining({ data: expect.objectContaining({ sdkKeyId: "key" }) }),
  );
  db.user.findUnique.mockResolvedValue({ deletionRequestedAt: new Date() } as never);
  await expect(recordMcpConsent(input())).rejects.toThrow();
});
it("requires the exact live generation for token claims", async () => {
  expect(
    await activeMcpConsent({ userId: "owner", clientId: "client", referenceId: "reference" }),
  ).toBeNull();
  db.mcpGrant.findUnique.mockResolvedValue({
    id: "grant",
    revokedAt: null,
    SdkKey: { kind: "OAUTH_GRANT", revokedAt: null, expiresAt: null },
  } as never);
  expect(
    await activeMcpConsent({ userId: "owner", clientId: "client", referenceId: "reference" }),
  ).toBe("grant");
  db.mcpGrant.findUnique.mockResolvedValue({
    id: "grant",
    revokedAt: null,
    SdkKey: { kind: "OAUTH_GRANT", revokedAt: new Date(), expiresAt: null },
  } as never);
  expect(
    await activeMcpConsent({ userId: "owner", clientId: "client", referenceId: "reference" }),
  ).toBeNull();
  db.mcpGrant.findFirst.mockResolvedValue({
    revokedAt: null,
    SdkKey: { revokedAt: new Date() },
  } as never);
  expect(
    await revokedMcpConsent({ userId: "owner", clientId: "client", referenceId: "reference" }),
  ).toBe(true);
});
it("deletes access and refresh tokens only for the revoking user and client", async () => {
  await revokeMcpOAuthTokens("owner", "client");
  expect(db.oauthAccessToken.deleteMany).toHaveBeenCalledWith({
    where: { userId: "owner", clientId: "client" },
  });
  expect(db.oauthRefreshToken.deleteMany).toHaveBeenCalledWith({
    where: { userId: "owner", clientId: "client" },
  });
});

it("checks durable session ownership, expiry and impersonation before any backing writes", async () => {
  db.session.findFirst.mockResolvedValue(null);
  await expect(recordMcpConsent(input())).rejects.toMatchObject({ code: "UNAUTHORIZED" });
  expect(db.session.findFirst).toHaveBeenCalledWith({
    where: {
      id: "session",
      userId: "owner",
      expiresAt: { gt: expect.any(Date) },
      impersonatedBy: null,
    },
    select: { id: true },
  });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
  expect(db.sdkKey.update).not.toHaveBeenCalled();
});
const WIDENINGS = [
  { scopes: ["sandboxes:read", "hosts:read"] },
  { resourceMode: "ALL_OWNED", hostIds: [], templateRevisionIds: [] },
  { poolMode: "ALL_USABLE" },
  { ownSandboxesOnly: false },
  { hostIds: ["new-host"] },
  { credentialIds: ["new-login"] },
  { scope: "sandboxes:read offline_access" },
];
const CREATED = new Date("2026-12-01T12:00:00.000Z");
const BASE = "a".repeat(64);
const allowlistGrant = () =>
  ({
    id: "grant",
    sdkKeyId: "key",
    revokedAt: null,
    createdAt: CREATED,
    referenceId: "reference",
    SdkKey: {
      revokedAt: null,
      scopes: ["sandboxes:read"],
      resourceMode: "ALLOWLIST",
      poolMode: "SELECTED",
      ownSandboxesOnly: true,
      HostAllowlist: [{ sandboxHostId: "known-host" }],
      RevisionAllowlist: [{ templateRevisionId: "known-revision" }],
      PoolAllowlist: [],
      CredentialAllowlist: [],
    },
  }) as never;
const allowlistChoices = (change: Record<string, unknown>) => ({
  scopes: ["sandboxes:read"],
  resourceMode: "ALLOWLIST",
  poolMode: "SELECTED",
  hostIds: ["known-host"],
  templateRevisionIds: ["known-revision"],
  ...change,
});
function ownedAllowlists() {
  db.$queryRaw.mockImplementation((async (strings: TemplateStringsArray) => {
    const sql = strings.join("?");
    if (sql.includes("clock_timestamp")) return [{ now: new Date() }];
    if (sql.includes("FROM credential")) return [{ id: "new-login" }];
    return [];
  }) as never);
  db.sandboxHost.findMany.mockImplementation((async (args: { where: { id: { in: string[] } } }) =>
    args.where.id.in.map((id) => ({ id }))) as never);
  db.sandboxTemplateRevision.findMany.mockResolvedValue([
    {
      id: "known-revision",
      retiredAt: null,
      Template: { archivedAt: null },
      Availability: [{ hostId: "known-host" }],
    },
  ] as never);
}
it.each(WIDENINGS)(
  "a replayed (already used) consent query is refused before any write: %j",
  async (change) => {
    db.mcpGrant.findFirst.mockResolvedValue(allowlistGrant());
    db.verification.findFirst.mockResolvedValue({ id: "used" } as never);
    await expect(
      recordMcpConsent({ ...input(), choices: allowlistChoices(change) }),
    ).rejects.toMatchObject({ code: "FORBIDDEN", data: { reason: "consent_stale" } });
    expect(db.verification.findFirst).toHaveBeenCalledWith({
      where: { identifier: expect.stringMatching(/^wssp-mcp-consent-query:[0-9a-f]{64}$/) },
      select: { id: true },
    });
    expect(db.sdkKey.update).not.toHaveBeenCalled();
    expect(db.sdkKey.create).not.toHaveBeenCalled();
    expect(db.mcpGrant.create).not.toHaveBeenCalled();
    expect(db.verification.create).not.toHaveBeenCalled();
  },
);
it("a narrowing replay is refused too: every approval page approves once", async () => {
  db.mcpGrant.findFirst.mockResolvedValue(allowlistGrant());
  db.verification.findFirst.mockResolvedValue({ id: "used" } as never);
  await expect(
    recordMcpConsent({ ...input(), choices: allowlistChoices({}) }),
  ).rejects.toMatchObject({
    data: { reason: "consent_stale" },
  });
});
it.each([...WIDENINGS, {}, { templateRevisionIds: [] }])(
  "every approval of an existing generation rotates its identity (widen, same or narrow): %j",
  async (change) => {
    ownedAllowlists();
    db.mcpGrant.findFirst.mockResolvedValue(allowlistGrant());
    const approved = await recordMcpConsent({
      ...input(),
      referenceId: BASE,
      choices: allowlistChoices(change),
    }).catch((error: unknown) => error);
    if (approved instanceof Error) {
      // A narrowing to an invalid selection is refused: never a rotation.
      expect(approved).toMatchObject({ code: "BAD_REQUEST" });
      expect(db.mcpGrant.delete).not.toHaveBeenCalled();
      return;
    }
    expect(db.sdkKey.update).toHaveBeenCalledTimes(1);
    expect(db.sdkKey.create).not.toHaveBeenCalled();
    // Same backing key, new grant id and reference: nothing issued earlier resolves.
    expect(db.mcpGrant.delete).toHaveBeenCalledWith({
      where: { id: "grant" },
      select: { id: true },
    });
    const created = db.mcpGrant.create.mock.calls[0]![0] as {
      data: { referenceId: string; sdkKeyId: string; createdAt: Date };
    };
    expect(created.data.sdkKeyId).toBe("key");
    expect(created.data.createdAt).toBe(CREATED);
    expect(created.data.referenceId).toMatch(new RegExp(`^${BASE}\\.[0-9a-f]{32}$`));
    // The provider must bind this consent's code to exactly that reference.
    expect(approved).toBe(created.data.referenceId);
    const previous = { userId: "owner", clientId: "client", referenceId: "reference" };
    expect(db.oauthAccessToken.deleteMany).toHaveBeenCalledWith({ where: previous });
    expect(db.oauthRefreshToken.deleteMany).toHaveBeenCalledWith({ where: previous });
    expect(db.oauthConsent.deleteMany).toHaveBeenCalledWith({ where: previous });
    expect(db.verification.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          identifier: expect.stringMatching(/^wssp-mcp-consent-query:/),
        }),
      }),
    );
  },
);
it("an expired page is refused by the database clock after the lock waits", async () => {
  db.mcpGrant.findFirst.mockResolvedValue(allowlistGrant());
  const dbNow = new Date("2026-12-01T13:00:00.000Z");
  db.$queryRaw.mockImplementation((async (strings: TemplateStringsArray) =>
    strings.join("?").includes("clock_timestamp") ? [{ now: dbNow }] : []) as never);
  for (const expiresAt of [dbNow, new Date(dbNow.getTime() - 1)])
    await expect(
      recordMcpConsent({
        ...input(),
        query: { signature: "late", expiresAt },
        choices: allowlistChoices({}),
      }),
    ).rejects.toMatchObject({ data: { reason: "consent_stale" } });
  expect(db.sdkKey.update).not.toHaveBeenCalled();
  expect(db.verification.create).not.toHaveBeenCalled();
});
it("a used-page mark outlives its page by a day (generic reaper safe) and prunes by the locked clock", async () => {
  const dbNow = new Date("2026-12-01T13:00:00.000Z");
  let clockReads = 0;
  db.$queryRaw.mockImplementation((async (strings: TemplateStringsArray) => {
    if (!strings.join("?").includes("clock_timestamp")) return [];
    clockReads += 1;
    // The clock read after the placement lock is later than the first one.
    return [{ now: new Date(dbNow.getTime() + (clockReads - 1) * 1000) }];
  }) as never);
  const pageExpiry = new Date(dbNow.getTime() + 60_000);
  await recordMcpConsent({ ...input(), query: { signature: "s", expiresAt: pageExpiry } });
  // Pruning uses the last clock read: the one after the placement lock.
  expect(db.verification.deleteMany).toHaveBeenCalledWith({
    where: {
      identifier: { startsWith: "wssp-mcp-consent-query:" },
      expiresAt: { lt: new Date(dbNow.getTime() + (clockReads - 1) * 1000) },
    },
  });
  expect(db.verification.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({
        expiresAt: new Date(pageExpiry.getTime() + 24 * 3600 * 1000),
      }),
    }),
  );
});
it("a page that expires while the consent waits for its locks is refused", async () => {
  const dbNow = new Date("2026-12-01T13:00:00.000Z");
  let clockReads = 0;
  db.$queryRaw.mockImplementation((async (strings: TemplateStringsArray) => {
    if (!strings.join("?").includes("clock_timestamp")) return [];
    clockReads += 1;
    // Unexpired before the lock waits (earlier reads), expired after them.
    return [{ now: clockReads < 3 ? dbNow : new Date(dbNow.getTime() + 120_000) }];
  }) as never);
  await expect(
    recordMcpConsent({
      ...input(),
      query: { signature: "s", expiresAt: new Date(dbNow.getTime() + 60_000) },
    }),
  ).rejects.toMatchObject({ data: { reason: "consent_stale" } });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
});
it("a first consent uses up its page and keeps the base reference", async () => {
  expect(await recordMcpConsent(input())).toBe("reference");
  expect(db.verification.create).toHaveBeenCalledTimes(1);
  expect(db.mcpGrant.delete).not.toHaveBeenCalled();
});
it("rotated references belong only to their full base", async () => {
  const { mcpGrantGenerationWhere } = await import("./mcp-consent");
  expect(mcpGrantGenerationWhere({ userId: "u", clientId: "c", referenceId: BASE })).toEqual({
    userId: "u",
    clientId: "c",
    OR: [{ referenceId: BASE }, { referenceId: { startsWith: `${BASE}.` } }],
  });
  // Anything else (a short or rotated reference) matches exactly.
  expect(mcpGrantGenerationWhere({ userId: "u", clientId: "c", referenceId: "abc" })).toEqual({
    userId: "u",
    clientId: "c",
    referenceId: "abc",
  });
});
it("a pending deletion of the owner is account_not_ready; of a selected pool's owner, the selection", async () => {
  const { AccountDeletionConflictError } = await import("@wssp/db/account-deletion");
  db.$queryRaw.mockImplementation((async (strings: TemplateStringsArray) => {
    const sql = strings.join("?");
    if (sql.includes("clock_timestamp")) return [{ now: new Date() }];
    return [];
  }) as never);
  db.user.findUnique
    .mockResolvedValueOnce({ deletionRequestedAt: new Date() } as never)
    .mockResolvedValueOnce({ deletionRequestedAt: new Date() } as never);
  await expect(recordMcpConsent(input())).rejects.toMatchObject({
    data: { reason: "account_not_ready" },
  });
  // A shared pool's owner pending deletion: the owner is fine, the selection is not.
  db.sandboxPool.findMany.mockResolvedValue([{ userId: "zz-pool-owner" }] as never);
  db.user.findUnique.mockImplementation((async (args: { where: { id: string } }) =>
    args.where.id === "zz-pool-owner"
      ? { deletionRequestedAt: new Date() }
      : { deletionRequestedAt: null, banned: false, banExpires: null }) as never);
  const refused = await recordMcpConsent({
    ...input(),
    choices: {
      scopes: ["sandboxes:read"],
      resourceMode: "ALL_OWNED",
      poolMode: "SELECTED",
      poolIds: ["pool"],
    },
  }).catch((error: unknown) => error);
  expect(refused).toMatchObject({ code: "BAD_REQUEST" });
  expect(refused).not.toBeInstanceOf(AccountDeletionConflictError);
});
it("a revoked generation is refused with grant_revoked even from a fresh query", async () => {
  db.mcpGrant.findFirst.mockResolvedValue({
    ...(allowlistGrant() as object),
    revokedAt: new Date(),
  } as never);
  await expect(
    recordMcpConsent({ ...input(), choices: allowlistChoices({}) }),
  ).rejects.toMatchObject({ code: "FORBIDDEN", data: { reason: "grant_revoked" } });
  expect(db.sdkKey.update).not.toHaveBeenCalled();
});
it("an owner that fails the credential policy is refused with account_not_ready", async () => {
  db.user.findUnique.mockResolvedValue({
    id: "owner",
    banned: false,
    banExpires: null,
    deletionRequestedAt: null,
    twoFactorEnabled: true,
    mustChangePassword: true,
    createdAt: new Date(0),
    role: "user",
  } as never);
  await expect(recordMcpConsent(input())).rejects.toMatchObject({
    code: "FORBIDDEN",
    data: { reason: "account_not_ready" },
  });
});

const liveGrant = (sdkKeyId: string) =>
  ({
    id: "grant",
    sdkKeyId,
    revokedAt: null,
    SdkKey: {
      revokedAt: null,
      scopes: ["sandboxes:read", "setup:write"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      ownSandboxesOnly: true,
      CredentialAllowlist: [],
    },
  }) as never;
const sqlOf = (call: unknown[]) => (call[0] as string[]).join("?");

it("narrowing an existing grant locks its key before placement (owner → key → placement, as pool writes)", async () => {
  db.mcpGrant.findFirst.mockResolvedValue(liveGrant("key"));
  await recordMcpConsent(input());
  const locks = db.$queryRaw.mock.calls.map(sqlOf);
  const owner = locks.findIndex((sql) => sql.includes('FROM "user"'));
  const key = locks.findIndex(
    (sql) => sql.includes("FROM sdk_key") && sql.includes("FOR NO KEY UPDATE"),
  );
  const placement = locks.findIndex((sql) => sql.includes("pg_advisory_xact_lock("));
  expect(owner).toBeGreaterThanOrEqual(0);
  expect(key).toBeGreaterThan(owner);
  expect(placement).toBeGreaterThan(key);
  expect(db.$queryRaw.mock.calls[key]![1]).toBe("key");
  // The grant is re-read under those locks, then narrowed in place.
  const reread = db.mcpGrant.findFirst.mock.invocationCallOrder.at(-1)!;
  expect(reread).toBeGreaterThan(db.$queryRaw.mock.invocationCallOrder[placement]!);
  expect(db.sdkKey.update).toHaveBeenCalledWith(expect.objectContaining({ where: { id: "key" } }));
});

it("a first consent locks no key", async () => {
  await recordMcpConsent(input());
  expect(db.$queryRaw.mock.calls.map(sqlOf).some((sql) => sql.includes("FROM sdk_key"))).toBe(
    false,
  );
  expect(db.sdkKey.create).toHaveBeenCalled();
});

it("a grant created concurrently after the key lock was chosen rolls back and retries with its key locked first", async () => {
  // Outside the transaction: none. Under the locks: a concurrent first consent's grant.
  db.mcpGrant.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(liveGrant("raced"))
    .mockResolvedValue(liveGrant("raced"));
  await recordMcpConsent(input());
  const keyLocks = db.$queryRaw.mock.calls.filter((call) => sqlOf(call).includes("FROM sdk_key"));
  expect(keyLocks.map((call) => call[1])).toEqual(["raced"]);
  expect(db.sdkKey.create).not.toHaveBeenCalled();
  expect(db.sdkKey.update).toHaveBeenCalledTimes(1);
  expect(db.sdkKey.update).toHaveBeenCalledWith(
    expect.objectContaining({ where: { id: "raced" } }),
  );
});

it("a grant that keeps moving is a conflict, never a write with an unlocked key", async () => {
  db.mcpGrant.findFirst
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(liveGrant("first"))
    .mockResolvedValueOnce(liveGrant("first"))
    .mockResolvedValueOnce(liveGrant("second"));
  await expect(recordMcpConsent(input())).rejects.toMatchObject({ code: "CONFLICT" });
  expect(db.sdkKey.create).not.toHaveBeenCalled();
  expect(db.sdkKey.update).not.toHaveBeenCalled();
});
