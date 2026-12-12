import { createRouterClient, ORPCError } from "@orpc/server";
import type { Session } from "@wssp/auth";
import type { MockInstance } from "vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Context } from "../context";
import { settingsRouter } from "./settings";

// Mock @wssp/db before importing the module
vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});

// Mock @wssp/env/server so settings.ts (ADMIN_EMAILS) and adminOr404Procedure
// (via index.ts) can load without a real .env.
const serverEnv = vi.hoisted(() => ({}) as { SETUP_KEY?: string });
vi.mock("@wssp/env/server", () => ({
  env: serverEnv,
  SIGNUP_ENABLED: false,
  ADMIN_EMAILS: new Set<string>(),
}));

// The image-policy procedures reach sandbox placement modules; no queue IO.
vi.mock("@wssp/queue", () => ({}));

const isEmailConfigured = vi.hoisted(() => vi.fn(() => true));
vi.mock("@wssp/mailer", () => ({ isEmailConfigured }));

// Re-import the mocked module so we can configure return values
const { default: prisma } = await import("@wssp/db");
const { wireSensitiveSessionGateUser } = await import("@wssp/api/test/mock-prisma");

// Re-import the mocked ADMIN_EMAILS Set so tests can mutate it. Both settings.ts
// and this file receive the same Set instance from the vi.mock factory above.
const { ADMIN_EMAILS: mockAdminEmails } = (await import("@wssp/env/server")) as {
  ADMIN_EMAILS: Set<string>;
};

// Type-safe handle to the mocked Prisma methods
const db = prisma as unknown as {
  appSetting: {
    findMany: MockInstance;
    upsert: MockInstance;
  };
  user: {
    findUnique: MockInstance;
    update: MockInstance;
  };
};

/** Build a minimal oRPC context for testing. */
function buildContext(
  sessionOverride?: Partial<{
    user: Partial<Session["user"]>;
    session: Partial<Session["session"]>;
  }> | null,
): Context {
  if (sessionOverride === null) return { session: null };

  const ctx: Context = {
    session: {
      user: {
        id: "test-user-id",
        email: "test@example.com",
        name: "Test User",
        emailVerified: true,
        role: "user",
        twoFactorEnabled: false,
        image: null,
        banned: false,
        banReason: null,
        banExpires: null,
        createdAt: new Date("2025-01-01"),
        updatedAt: new Date("2025-01-01"),
        ...sessionOverride?.user,
      },
      session: {
        id: "test-session-id",
        userId: sessionOverride?.user?.id ?? "test-user-id",
        token: "test-token",
        expiresAt: new Date(Date.now() + 86_400_000),
        ipAddress: "127.0.0.1",
        userAgent: "vitest",
        createdAt: new Date("2025-01-01"),
        updatedAt: new Date("2025-01-01"),
        ...sessionOverride?.session,
      },
    } as Session,
  };
  wireSensitiveSessionGateUser(prisma as never, {
    role: ctx.session!.user.role,
    emailVerified: ctx.session!.user.emailVerified,
    twoFactorEnabled: ctx.session!.user.twoFactorEnabled,
    createdAt: ctx.session!.user.createdAt,
    banned: ctx.session!.user.banned,
    banExpires: ctx.session!.user.banExpires,
  });
  return ctx;
}

describe("settingsRouter", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockAdminEmails.clear();
  });

  describe("getAll", () => {
    it("returns allowlisted settings as a key-value map and filters at the DB", async () => {
      db.appSetting.findMany.mockResolvedValue([
        { key: "force2faPublicUsers", value: "false" },
        { key: "force2faInternalUsers", value: "true" },
      ]);

      const ctx = buildContext(); // authenticated user
      const client = createRouterClient(settingsRouter, { context: ctx });

      const result = await client.getAll();

      expect(result).toEqual({
        force2faPublicUsers: "false",
        force2faInternalUsers: "true",
      });
      expect(db.appSetting.findMany).toHaveBeenCalledOnce();
      // Verify the allowlist is enforced at the query level so non-allowlisted
      // keys (e.g. future secrets/integration flags) never leave the DB.
      const call = db.appSetting.findMany.mock.calls[0]?.[0] as {
        where: { key: { in: string[] } };
      };
      expect(call.where.key.in).toContain("force2faPublicUsers");
      expect(call.where.key.in).toContain("force2faInternalUsers");
      expect(call.where.key.in).not.toContain("siteName");
    });

    it("remains readable when scoped 2FA is enabled and the user has not enrolled yet", async () => {
      db.appSetting.findMany.mockResolvedValue([{ key: "force2faPublicUsers", value: "true" }]);

      const ctx = buildContext({ user: { twoFactorEnabled: false } });
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.getAll()).resolves.toEqual({ force2faPublicUsers: "true" });
    });

    it("returns an empty object when no settings exist", async () => {
      db.appSetting.findMany.mockResolvedValue([]);

      const ctx = buildContext();
      const client = createRouterClient(settingsRouter, { context: ctx });

      const result = await client.getAll();

      expect(result).toEqual({});
    });

    it("throws UNAUTHORIZED for unauthenticated requests", async () => {
      const ctx = buildContext(null);
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.getAll()).rejects.toSatisfy((error: ORPCError) => {
        expect(error).toBeInstanceOf(ORPCError);
        expect(error.code).toBe("UNAUTHORIZED");
        return true;
      });
    });
  });

  describe("myNotificationPreferences", () => {
    it("returns the user's operational alert preference", async () => {
      const ctx = buildContext();
      db.user.findUnique.mockImplementation(
        async (args: { where: { id: string }; select?: { operationalAlerts?: boolean } }) => {
          if (
            args.select?.operationalAlerts !== undefined &&
            !("twoFactorEnabled" in (args.select ?? {}))
          ) {
            return { operationalAlerts: false };
          }
          return {
            twoFactorEnabled: ctx.session!.user.twoFactorEnabled,
            role: ctx.session!.user.role,
            emailVerified: ctx.session!.user.emailVerified,
            banned: ctx.session!.user.banned,
            banExpires: ctx.session!.user.banExpires,
            createdAt: ctx.session!.user.createdAt,
          };
        },
      );

      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.myNotificationPreferences()).resolves.toEqual({
        operationalAlerts: false,
      });
      expect(db.user.findUnique).toHaveBeenCalledWith({
        where: { id: "test-user-id" },
        select: { operationalAlerts: true },
      });
    });

    it("defaults operational alerts on when the row is unavailable", async () => {
      db.user.findUnique.mockResolvedValue(null);

      const client = createRouterClient(settingsRouter, { context: buildContext() });

      await expect(client.myNotificationPreferences()).resolves.toEqual({
        operationalAlerts: true,
      });
    });
  });

  describe("updateMyNotificationPreferences", () => {
    it("is refused before a temporary password is replaced, or for a revoked session", async () => {
      const ctx = buildContext();
      wireSensitiveSessionGateUser(prisma as never, { mustChangePassword: true });
      const client = createRouterClient(settingsRouter, { context: ctx });
      await expect(
        client.updateMyNotificationPreferences({ operationalAlerts: false }),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      await expect(client.myNotificationPreferences()).rejects.toMatchObject({
        code: "FORBIDDEN",
      });
      wireSensitiveSessionGateUser(prisma as never, { mustChangePassword: false });
      vi.mocked(prisma.session.findUnique).mockResolvedValueOnce(null);
      await expect(
        client.updateMyNotificationPreferences({ operationalAlerts: false }),
      ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
      expect(db.user.update).not.toHaveBeenCalled();
    });

    it("updates the user's operational alert preference", async () => {
      db.user.update.mockResolvedValue({});

      const client = createRouterClient(settingsRouter, { context: buildContext() });

      await expect(
        client.updateMyNotificationPreferences({ operationalAlerts: false }),
      ).resolves.toEqual({ success: true });
      expect(db.user.update).toHaveBeenCalledWith({
        where: { id: "test-user-id" },
        data: { operationalAlerts: false },
      });
    });
  });

  // ADM-1 (D-14): the "does any administrator exist" probe had no web consumer
  // and told every signed-in user whether the deployment was administered. It
  // is removed; the server startup log is the operator signal.
  it("exposes no adminSetupStatus procedure", () => {
    expect(Object.hasOwn(settingsRouter, "adminSetupStatus")).toBe(false);
  });

  describe("update", () => {
    it("upserts the setting and returns success", async () => {
      db.appSetting.upsert.mockResolvedValue({
        key: "force2faPublicUsers",
        value: "false",
      });

      const ctx = buildContext({ user: { role: "admin", twoFactorEnabled: true } });
      const client = createRouterClient(settingsRouter, { context: ctx });

      const result = await client.update({
        key: "force2faPublicUsers",
        value: "false",
      });

      expect(result).toEqual({ success: true });
      expect(db.appSetting.upsert).toHaveBeenCalledWith({
        where: { key: "force2faPublicUsers" },
        update: { value: "false" },
        create: { key: "force2faPublicUsers", value: "false" },
      });
    });

    // The escape hatch for an owner who does not want forced admin 2FA: the
    // internal default is on, so turning it off has to be reachable during the
    // enrollment grace window, before the gate starts rejecting them.
    it("lets an admin inside the enrollment grace window turn internal enforcement off", async () => {
      db.appSetting.upsert.mockResolvedValue({
        key: "force2faInternalUsers",
        value: "false",
      });

      const ctx = buildContext({
        user: { role: "admin", twoFactorEnabled: false, createdAt: new Date(Date.now() - 60_000) },
      });
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(
        client.update({ key: "force2faInternalUsers", value: "false" }),
      ).resolves.toEqual({ success: true });
    });

    it("rejects unknown setting keys", async () => {
      const ctx = buildContext({ user: { role: "admin", twoFactorEnabled: true } });
      const client = createRouterClient(settingsRouter, { context: ctx });
      const update = client.update as (input: { key: string; value: string }) => Promise<unknown>;

      await expect(update({ key: "siteName", value: "Nope" })).rejects.toThrow();
      expect(db.appSetting.upsert).not.toHaveBeenCalled();
    });

    // Inside the enrollment grace window this admin still gets past
    // `adminOr404Procedure`, so the self-2FA precondition is the check that
    // actually answers — which is what this test is about.
    it("throws FORBIDDEN when enabling scoped 2FA without 2FA on own account", async () => {
      const ctx = buildContext({
        user: { role: "admin", twoFactorEnabled: false, createdAt: new Date(Date.now() - 60_000) },
      });
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(
        client.update({ key: "force2faInternalUsers", value: "true" }),
      ).rejects.toSatisfy((error: ORPCError) => {
        expect(error).toBeInstanceOf(ORPCError);
        expect(error.code).toBe("FORBIDDEN");
        expect(error.message).toMatch(/enable 2FA/i);
        expect(error.data).toEqual({ code: "admin.own_two_factor_required" });
        return true;
      });

      expect(db.appSetting.upsert).not.toHaveBeenCalled();
    });

    it("rejects writes to keys outside the writable enum", async () => {
      const ctx = buildContext({ user: { role: "admin", twoFactorEnabled: true } });
      const client = createRouterClient(settingsRouter, { context: ctx });
      const update = client.update as (input: { key: string; value: string }) => Promise<unknown>;

      await expect(update({ key: "siteName", value: "false" })).rejects.toThrow();
      expect(db.appSetting.upsert).not.toHaveBeenCalled();
    });

    it("throws NOT_FOUND for unauthenticated requests", async () => {
      const ctx = buildContext(null);
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.update({ key: "force2faPublicUsers", value: "false" })).rejects.toSatisfy(
        (error: ORPCError) => {
          expect(error).toBeInstanceOf(ORPCError);
          expect(error.code).toBe("NOT_FOUND");
          return true;
        },
      );
    });

    it("throws NOT_FOUND for non-admin users", async () => {
      const ctx = buildContext({ user: { role: "user" } });
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.update({ key: "force2faPublicUsers", value: "false" })).rejects.toSatisfy(
        (error: ORPCError) => {
          expect(error).toBeInstanceOf(ORPCError);
          expect(error.code).toBe("NOT_FOUND");
          return true;
        },
      );
    });

    it("throws NOT_FOUND when admin email is not verified", async () => {
      const ctx = buildContext({ user: { role: "admin", emailVerified: false } });
      const client = createRouterClient(settingsRouter, { context: ctx });

      await expect(client.update({ key: "force2faPublicUsers", value: "false" })).rejects.toSatisfy(
        (error: ORPCError) => {
          expect(error).toBeInstanceOf(ORPCError);
          expect(error.code).toBe("NOT_FOUND");
          return true;
        },
      );
    });
  });
});

it("permits signup policy writes during enrollment grace but rejects effective-limit writes", async () => {
  const ctx = buildContext({
    user: { role: "admin", twoFactorEnabled: false, createdAt: new Date() },
  });
  const client = createRouterClient(settingsRouter, { context: ctx });
  await expect(client.update({ key: "signupEnabled", value: "true" })).resolves.toEqual({
    success: true,
  });
  expect(db.appSetting.upsert).toHaveBeenCalledWith({
    where: { key: "signupEnabled" },
    update: { value: "true" },
    create: { key: "signupEnabled", value: "true" },
  });
  const update = client.update as (input: { key: string; value: string }) => Promise<unknown>;
  await expect(update({ key: "transferMaxBytes", value: "false" })).rejects.toMatchObject({
    code: "BAD_REQUEST",
  });
});

it("refuses to enable signup without email delivery, but still allows disabling it", async () => {
  const client = createRouterClient(settingsRouter, {
    context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
  });
  db.appSetting.upsert.mockClear();
  isEmailConfigured.mockReturnValue(false);
  try {
    await expect(client.update({ key: "signupEnabled", value: "true" })).rejects.toMatchObject({
      code: "PRECONDITION_FAILED",
      data: { code: "admin.signup_email_required" },
    });
    expect(db.appSetting.upsert).not.toHaveBeenCalled();
    await expect(client.update({ key: "signupEnabled", value: "false" })).resolves.toEqual({
      success: true,
    });
  } finally {
    isEmailConfigured.mockReturnValue(true);
  }
});

it("projects admin settings without arbitrary stored values or environment secrets", async () => {
  const client = createRouterClient(settingsRouter, {
    context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
  });
  db.appSetting.findMany.mockResolvedValue([{ key: "secret", value: "must-not-leak" }]);
  const result = await client.adminGet();
  expect(Object.keys(result).sort()).toEqual([
    "force2faInternalUsers",
    "force2faPublicUsers",
    "imageStoreMode",
    "limits",
    "offloadConsumedGraceSeconds",
    "setupKeySet",
    "signupEnabled",
  ]);
  // The image store is reported by mode only.
  expect(["off", "peer", "s3"]).toContain(result.imageStoreMode);
  expect(Object.keys(result.limits).sort()).toEqual([
    "commandPayloadMaxBytes",
    "commandTimeoutDefaultMs",
    "commandTimeoutMaxMs",
    "outputMaxBytes",
    "sandboxLeaseMaxMs",
    "sandboxOutputMaxBytes",
    "transferAbsoluteSeconds",
    "transferDiskBytes",
    "transferGlobalActive",
    "transferIdleSeconds",
    "transferMaxBytes",
    "transferOwnerActive",
  ]);
  expect(JSON.stringify(result)).not.toContain("must-not-leak");
});

it("tells admins whether SETUP_KEY is still set, as a boolean only", async () => {
  const client = createRouterClient(settingsRouter, {
    context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
  });
  db.appSetting.findMany.mockResolvedValue([]);
  try {
    expect((await client.adminGet()).setupKeySet).toBe(false);
    serverEnv.SETUP_KEY = "setup-key-must-not-leak-0123456789";
    const result = await client.adminGet();
    expect(result.setupKeySet).toBe(true);
    expect(JSON.stringify(result)).not.toContain("must-not-leak");
  } finally {
    delete serverEnv.SETUP_KEY;
  }
});

it("reports the image store mode from the deployment environment, never its settings", async () => {
  const client = createRouterClient(settingsRouter, {
    context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
  });
  db.appSetting.findMany.mockResolvedValue([]);
  vi.stubEnv("IMAGE_DISTRIBUTION", "off");
  try {
    expect((await client.adminGet()).imageStoreMode).toBe("off");
    vi.stubEnv("IMAGE_DISTRIBUTION", "");
    vi.stubEnv("IMAGE_S3_BUCKET", "bucket-must-not-leak");
    vi.stubEnv("IMAGE_S3_ACCESS_KEY_ID", "key-must-not-leak");
    vi.stubEnv("IMAGE_S3_SECRET_ACCESS_KEY", "secret-must-not-leak");
    vi.stubEnv("IMAGE_S3_ENDPOINT", "https://s3.example.test");
    const result = await client.adminGet();
    expect(result.imageStoreMode).toBe("s3");
    expect(JSON.stringify(result)).not.toMatch(/must-not-leak|s3\.example\.test/);
  } finally {
    vi.unstubAllEnvs();
  }
});

describe("setImagePolicyInput (foreign builds consent)", async () => {
  const { setImagePolicyInput } = await import("../sandbox/image-store/settings");
  it("turns foreign builds on only with the warning acknowledged", () => {
    expect(setImagePolicyInput.safeParse({ allowForeignBuilds: true }).success).toBe(false);
    expect(
      setImagePolicyInput.safeParse({ allowForeignBuilds: true, acknowledgeForeignBuilds: true })
        .success,
    ).toBe(true);
    expect(setImagePolicyInput.safeParse({ allowForeignBuilds: false }).success).toBe(true);
  });
  it("still accepts a placement-only change and refuses an empty one", () => {
    expect(setImagePolicyInput.safeParse({ imagePlacement: "OWNED_NODES_ONLY" }).success).toBe(
      true,
    );
    expect(setImagePolicyInput.safeParse({}).success).toBe(false);
  });
});

describe("offload consumed grace setting (offload plan §6a)", () => {
  const KEY = "sandbox.offload.consumedGraceSeconds";
  const appSetting = (prisma as unknown as { appSetting: { findUnique: MockInstance } }).appSetting;
  beforeEach(() => vi.clearAllMocks());

  it("an admin writes a decimal integer in [0, 604800]", async () => {
    const client = createRouterClient(settingsRouter, {
      context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
    });
    for (const value of ["0", "3600", "604800"]) {
      await expect(client.update({ key: KEY, value })).resolves.toEqual({ success: true });
      expect(db.appSetting.upsert).toHaveBeenLastCalledWith({
        where: { key: KEY },
        update: { value },
        create: { key: KEY, value },
      });
    }
  });

  it("refuses -1, 604801, non-integers and non-canonical spellings", async () => {
    const client = createRouterClient(settingsRouter, {
      context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
    });
    for (const value of ["-1", "604801", "1.5", "1e3", "abc", "", "01", " 60", "true"])
      await expect(client.update({ key: KEY, value })).rejects.toThrow();
    // The boolean keys still take only true/false.
    const update = client.update as (input: { key: string; value: string }) => Promise<unknown>;
    await expect(update({ key: "force2faPublicUsers", value: "60" })).rejects.toThrow();
    expect(db.appSetting.upsert).not.toHaveBeenCalled();
  });

  it("requires an admin", async () => {
    mockAdminEmails.clear();
    const client = createRouterClient(settingsRouter, {
      context: buildContext({ user: { role: "user", twoFactorEnabled: true } }),
    });
    await expect(client.update({ key: KEY, value: "60" })).rejects.toThrow();
    expect(db.appSetting.upsert).not.toHaveBeenCalled();
  });

  it("is never client-readable through getAll", async () => {
    db.appSetting.findMany.mockResolvedValue([]);
    const client = createRouterClient(settingsRouter, { context: buildContext() });
    await client.getAll();
    const where = db.appSetting.findMany.mock.calls[0]?.[0]?.where?.key?.in as string[];
    expect(where).not.toContain(KEY);
  });

  it("adminGet reads it through the range-checked reader (default on a bad stored value)", async () => {
    const client = createRouterClient(settingsRouter, {
      context: buildContext({ user: { role: "admin", twoFactorEnabled: true } }),
    });
    db.appSetting.findMany.mockResolvedValue([]);
    appSetting.findUnique.mockResolvedValueOnce({ value: "7200" });
    expect((await client.adminGet()).offloadConsumedGraceSeconds).toBe(7200);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    appSetting.findUnique.mockResolvedValueOnce({ value: "999999999" });
    expect((await client.adminGet()).offloadConsumedGraceSeconds).toBe(3600);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).not.toContain("999999999");
    appSetting.findUnique.mockResolvedValueOnce(null);
    expect((await client.adminGet()).offloadConsumedGraceSeconds).toBe(3600);
    warn.mockRestore();
  });
});
