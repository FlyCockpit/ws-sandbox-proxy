import { createRouterClient, ORPCError } from "@orpc/server";
import type { Session } from "@wssp/auth";
import type { MockInstance } from "vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Context } from "../context";
import {
  authRouter,
  resetVerifyEmailTransportCacheForTests,
  verifyEmailTransportBudgetKey,
  verifyEmailTransportCached,
} from "./auth";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});

vi.mock("@wssp/env/server", () => ({
  env: {},
  ADMIN_EMAILS: new Set<string>(),
}));

// authRouter imports verifyTransport for the email-OTP delivery preflight.
const verifyTransportMock = vi.fn<() => Promise<boolean>>();
vi.mock("@wssp/mailer", () => ({
  verifyTransport: () => verifyTransportMock(),
}));

// Capture how the budget is DECLARED, what key it is charged against, and
// let a test make the next consume throw — `createProcedureBudget` itself is
// covered by its own test.
const budget = vi.hoisted(() => ({
  options: [] as Array<Record<string, unknown>>,
  keys: [] as string[],
  errorQueue: [] as unknown[],
}));
vi.mock("../lib/procedure-budget", () => ({
  createProcedureBudget: (options: Record<string, unknown>) => {
    budget.options.push(options);
    return async (key: string) => {
      budget.keys.push(key);
      const error = budget.errorQueue.shift();
      if (error) throw error;
    };
  },
}));

const { default: prisma } = await import("@wssp/db");

const db = prisma as unknown as {
  account: { findFirst: MockInstance };
  user: { update: MockInstance };
};

function buildContext(
  sessionOverride?: Partial<{
    user: Partial<Session["user"]>;
    session: Partial<Session["session"]>;
  }> | null,
  clientIp?: string,
): Context {
  if (sessionOverride === null) return { session: null, clientIp };
  return {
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
    clientIp,
  };
}

describe("authRouter", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // The transport verdict cache is module state: without this reset one
    // test's cached ok (true or false) would answer every later test for the
    // next 60s of wall clock.
    resetVerifyEmailTransportCacheForTests();
    budget.keys.length = 0;
    budget.errorQueue.length = 0;
  });

  describe("passwordCapabilities", () => {
    it("requires authentication", async () => {
      const ctx = buildContext(null);
      const client = createRouterClient(authRouter, { context: ctx });

      await expect(client.passwordCapabilities()).rejects.toSatisfy((err: ORPCError) => {
        expect(err).toBeInstanceOf(ORPCError);
        expect(err.code).toBe("UNAUTHORIZED");
        return true;
      });
      expect(db.account.findFirst).not.toHaveBeenCalled();
    });

    it("enables changes for the calling user's password-bearing credential account", async () => {
      db.account.findFirst.mockResolvedValue({ id: "credential-account-id" });

      const ctx = buildContext();
      const client = createRouterClient(authRouter, { context: ctx });

      const result = await client.passwordCapabilities();

      expect(result).toEqual({ canChangePassword: true });
      expect(db.account.findFirst).toHaveBeenCalledWith({
        where: {
          userId: "test-user-id",
          providerId: "credential",
          password: { not: null },
        },
        select: { id: true },
      });
      expect(Object.keys(result)).toEqual(["canChangePassword"]);
      expect(typeof result.canChangePassword).toBe("boolean");
    });

    it("disables changes when no password-bearing credential account exists", async () => {
      db.account.findFirst.mockResolvedValue(null);

      const ctx = buildContext();
      const client = createRouterClient(authRouter, { context: ctx });

      await expect(client.passwordCapabilities()).resolves.toEqual({
        canChangePassword: false,
      });
    });
  });

  describe("updateLocale", () => {
    it("requires authentication (unauthenticated → UNAUTHORIZED)", async () => {
      const ctx = buildContext(null);
      const client = createRouterClient(authRouter, { context: ctx });

      await expect(client.updateLocale({ locale: "es-MX" })).rejects.toSatisfy((err: ORPCError) => {
        expect(err).toBeInstanceOf(ORPCError);
        expect(err.code).toBe("UNAUTHORIZED");
        return true;
      });
      expect(db.user.update).not.toHaveBeenCalled();
    });

    it("updates the calling user's locale on a valid input", async () => {
      db.user.update.mockResolvedValue({});

      const ctx = buildContext();
      const client = createRouterClient(authRouter, { context: ctx });

      const result = await client.updateLocale({ locale: "es-MX" });

      expect(result).toEqual({ success: true });
      expect(db.user.update).toHaveBeenCalledWith({
        where: { id: "test-user-id" },
        data: { locale: "es-MX" },
      });
    });

    it("rejects an unsupported locale at Zod input validation (no Prisma write)", async () => {
      const ctx = buildContext();
      const client = createRouterClient(authRouter, { context: ctx });

      await expect(
        // @ts-expect-error — exercising input validation against an unsupported locale.
        client.updateLocale({ locale: "fr-FR" }),
      ).rejects.toBeInstanceOf(Error);
      expect(db.user.update).not.toHaveBeenCalled();
    });
  });

  describe("verifyEmailTransport", () => {
    it("is public — callable without a session", async () => {
      verifyTransportMock.mockResolvedValue(true);
      const client = createRouterClient(authRouter, { context: buildContext(null) });

      const result = await client.verifyEmailTransport();

      expect(result).toEqual({ ok: true });
    });

    it("reports ok=false when the SMTP transport is unreachable", async () => {
      verifyTransportMock.mockResolvedValue(false);
      const client = createRouterClient(authRouter, { context: buildContext(null) });

      const result = await client.verifyEmailTransport();

      expect(result).toEqual({ ok: false });
      expect(verifyTransportMock).toHaveBeenCalledOnce();
    });

    it("refuses the call over budget WITHOUT opening an SMTP connection", async () => {
      budget.errorQueue.push(
        new ORPCError("TOO_MANY_REQUESTS", {
          message: "Too many email code requests. Try again in 42s.",
          data: { retryAfterSeconds: 42 },
        }),
      );
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "198.51.100.9"),
      });

      await expect(client.verifyEmailTransport()).rejects.toSatisfy((err: ORPCError) => {
        expect(err).toBeInstanceOf(ORPCError);
        expect(err.code).toBe("TOO_MANY_REQUESTS");
        return true;
      });
      // The budget must be consumed BEFORE verifyTransport: a refused call
      // must never reach SMTP.
      expect(verifyTransportMock).not.toHaveBeenCalled();
      expect(budget.keys).toEqual(["ip:198.51.100.9"]);
      // A refused call must not populate the transport cache either: the next
      // caller still triggers a real probe (which here reaches the mock and
      // resolves true — any cached verdict would have short-circuited it).
      verifyTransportMock.mockResolvedValue(true);
      await expect(verifyEmailTransportCached()).resolves.toBe(true);
      expect(verifyTransportMock).toHaveBeenCalledOnce();
    });

    it("surfaces the fail-closed SERVICE_UNAVAILABLE mode without touching SMTP", async () => {
      budget.errorQueue.push(new ORPCError("SERVICE_UNAVAILABLE", { message: "unavailable" }));
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "198.51.100.9"),
      });

      await expect(client.verifyEmailTransport()).rejects.toSatisfy((err: ORPCError) => {
        expect(err).toBeInstanceOf(ORPCError);
        expect(err.code).toBe("SERVICE_UNAVAILABLE");
        return true;
      });
      expect(verifyTransportMock).not.toHaveBeenCalled();
    });
  });

  describe("verifyEmailTransportCached", () => {
    function deferred(): { promise: Promise<boolean>; resolve: (ok: boolean) => void } {
      let resolve!: (ok: boolean) => void;
      const promise = new Promise<boolean>((res) => {
        resolve = res;
      });
      return { promise, resolve };
    }

    it("collapses concurrent callers into ONE SMTP handshake", async () => {
      const first = deferred();
      verifyTransportMock.mockReturnValue(first.promise);

      // Distinct IPs: only the cache may deduplicate these calls — never a
      // shared rate-limit bucket.
      const clients = Array.from({ length: 5 }, (_, i) =>
        createRouterClient(authRouter, {
          context: buildContext(null, `198.51.100.${i + 1}`),
        }),
      );
      const calls = clients.map((client) => client.verifyEmailTransport());

      first.resolve(true);
      await expect(Promise.all(calls)).resolves.toEqual([
        { ok: true },
        { ok: true },
        { ok: true },
        { ok: true },
        { ok: true },
      ]);
      expect(verifyTransportMock).toHaveBeenCalledOnce();
      // Each caller still paid its own budget point: the cache shares the
      // probe, never the rate limit.
      expect(budget.keys).toHaveLength(5);
    });

    it("serves the cached verdict — including ok=false — within the 60s TTL", async () => {
      verifyTransportMock.mockResolvedValue(false);
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "198.51.100.2"),
      });

      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: false });
      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: false });
      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: false });

      // A false verdict is cached too: an unreachable host would otherwise be
      // re-probed on every call, which is the traffic the cache exists to bound.
      expect(verifyTransportMock).toHaveBeenCalledOnce();
    });

    it("probes again once 60s have elapsed and caches the fresh verdict", async () => {
      verifyTransportMock.mockResolvedValueOnce(true);
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "198.51.100.3"),
      });

      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: true });
      expect(verifyTransportMock).toHaveBeenCalledOnce();

      verifyTransportMock.mockResolvedValueOnce(false);
      await expect(verifyEmailTransportCached(Date.now() + 60_001)).resolves.toBe(false);
      expect(verifyTransportMock).toHaveBeenCalledTimes(2);

      // The fresh probe replaced the cached verdict.
      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: false });
      expect(verifyTransportMock).toHaveBeenCalledTimes(2);
    });

    it("never caches a rejection — the next caller gets a real probe", async () => {
      verifyTransportMock.mockRejectedValueOnce(new Error("smtp exploded"));
      verifyTransportMock.mockResolvedValueOnce(true);
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "198.51.100.4"),
      });

      await expect(verifyEmailTransportCached()).rejects.toThrow("smtp exploded");
      expect(verifyTransportMock).toHaveBeenCalledOnce();

      await expect(client.verifyEmailTransport()).resolves.toEqual({ ok: true });
      expect(verifyTransportMock).toHaveBeenCalledTimes(2);
    });
  });

  describe("verifyEmailTransport rate budget", () => {
    it("is declared fail-closed with its own SMTP-sized bucket", () => {
      expect(budget.options[0]).toMatchObject({
        keyPrefix: "rl:auth-verify-email-transport",
        points: 5,
        durationSeconds: 600,
        failClosed: true,
      });
    });

    it("charges the budget keyed on the resolved client IP", async () => {
      verifyTransportMock.mockResolvedValue(true);
      const client = createRouterClient(authRouter, {
        context: buildContext(null, "203.0.113.7"),
      });

      await client.verifyEmailTransport();

      expect(budget.keys).toEqual(["ip:203.0.113.7"]);
    });

    it("shares one fallback bucket when the client IP cannot be resolved", async () => {
      verifyTransportMock.mockResolvedValue(true);
      const unknown = createRouterClient(authRouter, { context: buildContext(null, "unknown") });
      const absent = createRouterClient(authRouter, { context: buildContext(null) });

      await unknown.verifyEmailTransport();
      await absent.verifyEmailTransport();

      expect(budget.keys).toEqual(["ip:unknown", "ip:unknown"]);
    });
  });

  describe("verifyEmailTransportBudgetKey", () => {
    it('treats the literal "unknown" and an absent IP alike', () => {
      expect(verifyEmailTransportBudgetKey("198.51.100.1")).toBe("ip:198.51.100.1");
      expect(verifyEmailTransportBudgetKey("unknown")).toBe("ip:unknown");
      expect(verifyEmailTransportBudgetKey(undefined)).toBe("ip:unknown");
      expect(verifyEmailTransportBudgetKey("")).toBe("ip:unknown");
    });
  });
});
