import { randomBytes, randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_SECRET: "mcp-consent-pg-fixture", BETTER_AUTH_URL: "http://localhost:3000" },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("../capacity-queue-wake", () => ({ notifyCapacityChanged: () => {} }));
const db = await pgTestDatabase();
const {
  recordMcpConsent: recordWithQuery,
  currentMcpConsentReference,
  activeMcpConsent,
} = await import("./mcp-consent");
type ConsentInput = Parameters<typeof recordWithQuery>[0];
/** Every call is a new approval page unless the test passes its own query. */
const newPage = () => ({ signature: randomUUID(), expiresAt: new Date(Date.now() + 600_000) });
const recordMcpConsent = (input: Omit<ConsentInput, "query"> & { query?: ConsentInput["query"] }) =>
  recordWithQuery({ ...input, query: input.query ?? newPage() });
afterAll(() => db.close());
async function fixture() {
  const userId = randomUUID();
  await db.inspect.user.create({
    data: {
      id: userId,
      name: "Owner",
      email: `${userId}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
    },
  });
  const session = await db.inspect.session.create({
    data: { userId, token: randomUUID(), expiresAt: new Date(Date.now() + 3600000) },
  });
  return {
    userId,
    sessionId: session.id,
    clientId: "client",
    referenceId: randomUUID(),
    requestedScopes: ["sandboxes:read", "hosts:read"],
    choices: { scopes: ["sandboxes:read"], resourceMode: "ALL_OWNED" },
  };
}
it.each(["revoked", "expired", "foreign", "impersonated"] as const)(
  "refuses a %s durable session before changing the existing key",
  async (kind) => {
    const f = await fixture();
    await recordMcpConsent(f);
    const grant = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } });
    if (kind === "revoked") await db.inspect.session.delete({ where: { id: f.sessionId } });
    if (kind === "expired")
      await db.inspect.session.update({
        where: { id: f.sessionId },
        data: { expiresAt: new Date(0) },
      });
    if (kind === "impersonated")
      await db.inspect.session.update({
        where: { id: f.sessionId },
        data: { impersonatedBy: "admin" },
      });
    if (kind === "foreign") f.sessionId = (await fixture()).sessionId;
    await expect(
      recordMcpConsent({
        ...f,
        choices: { ...f.choices, scopes: ["sandboxes:read", "hosts:read"] },
      }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(
      (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: grant.sdkKeyId } })).scopes,
    ).toEqual(["sandboxes:read"]);
  },
);
it("session revocation waits for the consent transaction's share lock", async () => {
  const f = await fixture();
  const pause = db.pauseAt("consent", { after: /sql:SELECT id FROM session.*FOR SHARE/ });
  const recording = db.run("consent", () => recordMcpConsent(f));
  await pause.waitReached();
  const revocation = db.run("revoke", () =>
    db.prisma.$transaction((tx) => tx.session.delete({ where: { id: f.sessionId } })),
  );
  try {
    await db.waitUntilBlocked("revoke", { by: "consent" });
  } finally {
    pause.release();
  }
  await recording;
  await revocation;
  await expect(recordMcpConsent(f)).rejects.toMatchObject({ code: "UNAUTHORIZED" });
});
it("consent waits for a winning session revocation and then refuses without inserting a grant", async () => {
  const f = await fixture();
  const pause = db.pauseAt("revoke", { after: "session.delete" });
  const revocation = db.run("revoke", () =>
    db.prisma.$transaction((tx) => tx.session.delete({ where: { id: f.sessionId } })),
  );
  await pause.waitReached();
  const recording = db.run("consent", () => recordMcpConsent(f));
  const outcome = recording.then(
    () => "accepted",
    () => "refused",
  );
  try {
    await db.waitUntilBlocked("consent", { by: "revoke" });
  } finally {
    pause.release();
  }
  await revocation;
  expect(await outcome).toBe("refused");
  expect(await db.inspect.mcpGrant.count({ where: { userId: f.userId } })).toBe(0);
});
it("serializes a concurrent approval and widening of one generation into one grant row", async () => {
  const f = { ...(await fixture()), referenceId: randomBytes(32).toString("hex") };
  await recordMcpConsent(f);
  const attempts = await Promise.allSettled([
    recordMcpConsent(f),
    recordMcpConsent({ ...f, choices: { ...f.choices, scopes: ["sandboxes:read", "hosts:read"] } }),
  ]);
  expect(attempts.map((result) => result.status)).toEqual(["fulfilled", "fulfilled"]);
  expect(await db.inspect.mcpGrant.count({ where: { userId: f.userId } })).toBe(1);
  expect(await db.inspect.sdkKey.count({ where: { userId: f.userId } })).toBe(1);
});
it("narrowing a grant whose key a pool write holds waits on the key, never on placement first (no deadlock)", async () => {
  const f = await fixture();
  await recordMcpConsent({
    ...f,
    choices: { ...f.choices, scopes: ["sandboxes:read", "hosts:read"] },
  });
  const { sdkKeyId } = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } });
  const { lockOwnerForAdmission } = await import("@wssp/db/account-deletion");
  const { lockOwnerPlacement } = await import("../direct-placement");
  // The pool write's sequence (pools.ts poolWrite): owner → key FOR SHARE → placement(31).
  const keyHeld = db.pauseAt("pool", {
    after: /sql:SELECT id FROM sdk_key WHERE id = \? FOR SHARE/,
  });
  const pool = db.run("pool", () =>
    db.prisma.$transaction(async (tx) => {
      await lockOwnerForAdmission(tx, f.userId);
      await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${sdkKeyId} FOR SHARE`;
      await lockOwnerPlacement(tx, f.userId);
    }),
  );
  await keyHeld.waitReached();
  const narrowing = db.run("consent", () => recordMcpConsent(f));
  try {
    // Consent waits on the key the pool write holds, before taking placement...
    await db.waitUntilBlocked("consent", { by: "pool" });
  } finally {
    keyHeld.release();
  }
  // ...so the pool write gets placement and commits, then consent narrows.
  await pool;
  await narrowing;
  expect((await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: sdkKeyId } })).scopes).toEqual([
    "sandboxes:read",
  ]);
});
async function refreshToken(userId: string, referenceId: string, sessionId?: string) {
  await db.inspect.oauthClient.upsert({
    where: { clientId: "client" },
    create: { clientId: "client", scopes: [] },
    update: {},
  });
  return db.inspect.oauthRefreshToken.create({
    data: {
      token: randomUUID(),
      clientId: "client",
      userId,
      referenceId,
      sessionId: sessionId ?? null,
      resources: [],
      requestedUserInfoClaims: [],
      scopes: ["sandboxes:read"],
      expiresAt: new Date(Date.now() + 3600000),
    },
    select: { id: true },
  });
}
const wide = ["sandboxes:read", "hosts:read"];
const base = () => randomBytes(32).toString("hex");
it("an unused approval page widens by rotating the generation; only its earlier tokens and codes stop resolving", async () => {
  const f = { ...(await fixture()), referenceId: base() };
  await recordMcpConsent(f);
  const before = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } });
  expect(before.referenceId).toBe(f.referenceId);
  // Another browser session of the same person, and another person, keep theirs.
  const other = { ...(await fixture()), referenceId: base() };
  const otherSession = await db.inspect.session.create({
    data: { userId: f.userId, token: randomUUID(), expiresAt: new Date(Date.now() + 3600000) },
  });
  const sibling = { ...f, sessionId: otherSession.id, referenceId: base() };
  await recordMcpConsent(sibling);
  await recordMcpConsent(other);
  const mine = await refreshToken(f.userId, f.referenceId, f.sessionId);
  const siblingToken = await refreshToken(f.userId, sibling.referenceId, otherSession.id);
  const foreign = await refreshToken(other.userId, other.referenceId, other.sessionId);
  await recordMcpConsent({ ...f, choices: { ...f.choices, scopes: wide } });
  const after = await db.inspect.mcpGrant.findFirstOrThrow({
    where: { userId: f.userId, sdkKeyId: before.sdkKeyId },
  });
  // Same backing key (now wider), new grant id and reference.
  expect(
    (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: before.sdkKeyId } })).scopes,
  ).toEqual(wide);
  expect(after.id).not.toBe(before.id);
  expect(after.referenceId.startsWith(`${f.referenceId}.`)).toBe(true);
  expect(after.createdAt).toEqual(before.createdAt);
  // Codes and refresh tokens carry the old reference; access tokens the old grant id.
  expect(
    await activeMcpConsent({ userId: f.userId, clientId: "client", referenceId: f.referenceId }),
  ).toBeNull();
  expect(await db.inspect.mcpGrant.findUnique({ where: { id: before.id } })).toBeNull();
  // The provider binds the new code to the rotated reference, which is live.
  const current = await currentMcpConsentReference({
    userId: f.userId,
    clientId: "client",
    referenceId: f.referenceId,
  });
  expect(current).toBe(after.referenceId);
  expect(
    await activeMcpConsent({ userId: f.userId, clientId: "client", referenceId: current }),
  ).toBe(after.id);
  const left = await db.inspect.oauthRefreshToken.findMany({
    where: { id: { in: [mine.id, siblingToken.id, foreign.id] } },
    select: { id: true },
  });
  expect(left.map((row) => row.id).sort()).toEqual([siblingToken.id, foreign.id].sort());
  for (const g of [sibling, other])
    expect(
      (
        await db.inspect.sdkKey.findFirstOrThrow({
          where: { McpGrant: { is: { userId: g.userId, referenceId: g.referenceId } } },
        })
      ).scopes,
    ).toEqual(["sandboxes:read"]);
  // A later narrowing from another page rotates again (still one generation row).
  const narrowed = await recordMcpConsent(f);
  expect(narrowed).not.toBe(after.referenceId);
  expect(narrowed.startsWith(`${f.referenceId}.`)).toBe(true);
  expect(
    await activeMcpConsent({
      userId: f.userId,
      clientId: "client",
      referenceId: after.referenceId,
    }),
  ).toBeNull();
  expect(
    await db.inspect.mcpGrant.count({
      where: { userId: f.userId, clientId: "client", sdkKeyId: before.sdkKeyId },
    }),
  ).toBe(1);
  expect(
    (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: before.sdkKeyId } })).scopes,
  ).toEqual(["sandboxes:read"]);
});
it("a used approval page cannot approve again, so a replay never re-widens after a narrowing", async () => {
  const f = { ...(await fixture()), referenceId: base() };
  await recordMcpConsent(f);
  const widening = newPage();
  await recordMcpConsent({ ...f, query: widening, choices: { ...f.choices, scopes: wide } });
  await recordMcpConsent(f);
  await expect(
    recordMcpConsent({ ...f, query: widening, choices: { ...f.choices, scopes: wide } }),
  ).rejects.toMatchObject({ code: "FORBIDDEN", data: { reason: "consent_stale" } });
  expect(
    (await db.inspect.sdkKey.findFirstOrThrow({ where: { userId: f.userId } })).scopes,
  ).toEqual(["sandboxes:read"]);
});
it("two submissions of one page at once: exactly one approves", async () => {
  const f = { ...(await fixture()), referenceId: base() };
  await recordMcpConsent(f);
  const page = newPage();
  const attempts = await Promise.allSettled([
    recordMcpConsent({ ...f, query: page, choices: { ...f.choices, scopes: wide } }),
    recordMcpConsent({ ...f, query: page, choices: { ...f.choices, scopes: wide } }),
  ]);
  expect(attempts.filter((a) => a.status === "fulfilled")).toHaveLength(1);
  expect(attempts.find((a) => a.status === "rejected")).toMatchObject({
    reason: { data: { reason: "consent_stale" } },
  });
  expect(await db.inspect.mcpGrant.count({ where: { userId: f.userId } })).toBe(1);
});
it("an expired page is refused by the database clock, with no change", async () => {
  const f = { ...(await fixture()), referenceId: randomBytes(32).toString("hex") };
  await recordMcpConsent(f);
  const before = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } });
  await expect(
    recordMcpConsent({
      ...f,
      query: { signature: randomUUID(), expiresAt: new Date(Date.now() - 1000) },
      choices: { ...f.choices, scopes: wide },
    }),
  ).rejects.toMatchObject({ code: "FORBIDDEN", data: { reason: "consent_stale" } });
  expect(await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } })).toEqual(
    before,
  );
});
const { revokeMcpGrant } = await import("./mcp-grants");
const { sessionPrincipal } = await import("../contracts");
const { revokedMcpConsent } = await import("./mcp-consent");
it.each(["consent", "revoke"] as const)(
  "a dashboard revoke racing a consent (%s takes the key first) never deadlocks and stays revoked",
  async (first) => {
    const f = { ...(await fixture()), referenceId: randomBytes(32).toString("hex") };
    await recordMcpConsent(f);
    const grant = await db.inspect.mcpGrant.findFirstOrThrow({ where: { userId: f.userId } });
    const keyLock = { after: /sql:SELECT id FROM sdk_key WHERE id = .* FOR NO KEY UPDATE/ };
    const second = first === "consent" ? "revoke" : "consent";
    const pause = db.pauseAt(first, keyLock);
    const run = (actor: "consent" | "revoke") =>
      db.run(actor, () =>
        actor === "consent"
          ? recordMcpConsent({ ...f, choices: { ...f.choices, scopes: wide } })
          : revokeMcpGrant(sessionPrincipal(f.userId), { id: grant.id }),
      );
    const winner = run(first).then(
      () => "ok",
      (error: unknown) => error,
    );
    await pause.waitReached();
    const loser = run(second).then(
      () => "ok",
      (error: unknown) => error,
    );
    try {
      await db.waitUntilBlocked(second, { by: first });
    } finally {
      pause.release();
    }
    const outcomes = { [first]: await winner, [second]: await loser };
    expect(outcomes.revoke).toBe("ok");
    // A consent after the revoke sees a revoked generation; one before it is
    // revoked with it (the shared key). Never a deadlock or a 500.
    if (first === "revoke")
      expect(outcomes.consent).toMatchObject({ data: { reason: "grant_revoked" } });
    else expect(outcomes.consent).toBe("ok");
    expect(
      (await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: grant.sdkKeyId } })).revokedAt,
    ).toBeInstanceOf(Date);
    expect(
      await revokedMcpConsent({ userId: f.userId, clientId: "client", referenceId: f.referenceId }),
    ).toBe(true);
  },
);
it("the generic expired-token reaper on a fast clock never reopens a used page", async () => {
  const { reapExpiredAuthTokens } = await import("../../lib/auth-token-retention");
  const f = { ...(await fixture()), referenceId: randomBytes(32).toString("hex") };
  await recordMcpConsent(f);
  // The page is still valid by the database clock...
  const page = { signature: randomUUID(), expiresAt: new Date(Date.now() + 60_000) };
  await recordMcpConsent({ ...f, query: page, choices: { ...f.choices, scopes: wide } });
  await recordMcpConsent(f);
  // ...while a worker whose clock runs an hour ahead reaps "expired" rows
  // (the browser session itself lasts longer).
  await db.inspect.session.update({
    where: { id: f.sessionId },
    data: { expiresAt: new Date(Date.now() + 86_400_000) },
  });
  await reapExpiredAuthTokens(new Date(Date.now() + 3_600_000));
  await expect(
    recordMcpConsent({ ...f, query: page, choices: { ...f.choices, scopes: wide } }),
  ).rejects.toMatchObject({ data: { reason: "consent_stale" } });
  expect(
    (await db.inspect.sdkKey.findFirstOrThrow({ where: { userId: f.userId } })).scopes,
  ).toEqual(["sandboxes:read"]);
});
