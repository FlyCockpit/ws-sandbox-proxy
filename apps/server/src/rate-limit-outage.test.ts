import { Hono } from "hono";
import { RateLimiterMemory, RateLimiterRedis, RateLimiterRes } from "rate-limiter-flexible";
import { afterEach, describe, expect, it, vi } from "vitest";

const redis = vi.hoisted(() => ({
  defineCommand: vi.fn(),
  rlflxIncr: vi.fn().mockRejectedValue(new Error("Redis connection refused")),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: redis }));
vi.mock("@wssp/api/lib/admin-bootstrap", () => ({ bootstrapFirstAdmin: vi.fn() }));
vi.mock("@wssp/env/server", () => ({
  env: {
    RATE_LIMIT_AUTH_POINTS: 30,
    RATE_LIMIT_AUTH_WINDOW_SECONDS: 60,
    RATE_LIMIT_RPC_POINTS: 100,
    RATE_LIMIT_RPC_WINDOW_SECONDS: 60,
    RATE_LIMIT_EMAIL_POINTS: 3,
    RATE_LIMIT_EMAIL_WINDOW_SECONDS: 3600,
  },
}));
vi.mock("@hono/node-server/conninfo", () => ({
  getConnInfo: () => ({ remote: { address: "192.0.2.1" } }),
}));

// Keep the REAL Redis limiter: replacing it with Memory hides insurance fallback.
const limits = await import("./rate-limit.js");
const { emailRecipientLimit, FORM_OR_JSON_MEDIA_TYPES, signinSentMail } = await import(
  "./email-recipient-limit.js"
);
const { signinFailureLimit } = await import("./signin-failure-limit.js");
const { twoFactorOtpLimit } = await import("./two-factor-otp-limit.js");

afterEach(() => vi.restoreAllMocks());

const closed = [
  ["authLimiter", "/api/auth/request-password-reset"],
  ["credentialLimiter", "/api/auth/sign-in/email"],
  ["credentialBurstLimiter", "/api/auth/two-factor/verify-totp"],
  ["signupLimiter", "/api/auth/sign-up/email"],
  ["setupLimiter", "/api/setup/admin"],
  ["hostRelayLimiter", "/ws/sandbox-host"],
  ["terminalUpgradeLimiter", "/api/dashboard/sandboxes/sandbox/terminal/ws"],
  ["imageRelayLimiter", "/host/image-relay/v1/parts/link"],
  ["rpcPreSessionGuardLimiter", "/rpc/sandboxes/list"],
  ["rpcAnonLimiter", "/rpc/hostCredentials/exchangeDeviceCode"],
  ["rpcUserLimiter", "/rpc/sandboxes/list"],
] as const;

describe("production limiter policies with Redis unreachable", () => {
  it.each(closed)(
    "%s returns 503 + Retry-After on %s without invoking the handler",
    async (name, path) => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      const limiter = limits[name];
      expect(limiter).toBeInstanceOf(RateLimiterRedis);
      expect(Reflect.get(limiter, "insuranceLimiter")).toBeUndefined();
      const handler = vi.fn();
      const app = new Hono();
      app.use("*", limits.createRateLimiterMiddleware(limiter, { failClosed: true }));
      app.all(path, (c) => {
        handler();
        return c.text("handler");
      });
      const response = await app.request(path);
      expect(response.status).toBe(503);
      expect(response.headers.get("Retry-After")).toBe("5");
      expect(handler).not.toHaveBeenCalled();
      expect(redis.rlflxIncr).toHaveBeenCalled();
    },
  );

  it.each(["rpcLimiter", "readyLimiter", "ssrLimiter"] as const)(
    "%s keeps its bounded memory insurance during an outage",
    async (name) => {
      const limiter = limits[name];
      const insurance: unknown = Reflect.get(limiter, "insuranceLimiter");
      expect(insurance).toBeInstanceOf(RateLimiterMemory);
      const key = `outage:${name}`;
      const app = new Hono();
      app.use(
        "*",
        limits.createRateLimiterMiddleware(limiter, {
          failClosed: false,
          resolveKey: () => key,
        }),
      );
      app.get("/", (c) => c.text("available"));
      expect((await app.request("/")).status).toBe(200);
      if (!(insurance instanceof RateLimiterMemory)) throw new Error("Missing insurance limiter");
      await insurance.consume(key, insurance.points - 1);
      const response = await app.request("/");
      expect(response.status).toBe(429);
      expect(Number(response.headers.get("Retry-After"))).toBeGreaterThan(0);
    },
  );

  it.each(["emailRecipientLimiter", "signupRecipientLimiter", "signinRecipientLimiter"] as const)(
    "%s deliberately passes through a store fault in its recipient wrapper",
    async (name) => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      expect(Reflect.get(limits[name], "insuranceLimiter")).toBeUndefined();
      const app = new Hono();
      const middleware =
        name === "signinRecipientLimiter"
          ? emailRecipientLimit(limits[name], FORM_OR_JSON_MEDIA_TYPES, signinSentMail)
          : emailRecipientLimit(limits[name], FORM_OR_JSON_MEDIA_TYPES);
      app.use("*", middleware);
      app.post("/", (c) => c.json({ ok: true }));
      expect(
        (
          await app.request("/", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ email: "recipient@example.test" }),
          })
        ).status,
      ).toBe(200);
    },
  );

  it("the OTP wrapper deliberately passes through a store fault", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(Reflect.get(limits.twoFactorOtpLimiter, "insuranceLimiter")).toBeUndefined();
    const app = new Hono();
    app.use("*", twoFactorOtpLimit());
    app.post("/", (c) => c.text("available"));
    expect(
      (
        await app.request("/", {
          method: "POST",
          headers: {
            cookie: "better-auth.two_factor=outage-challenge",
          },
        })
      ).status,
    ).toBe(200);
  });

  it("the failed-sign-in wrapper enforces memory insurance during an outage", async () => {
    const limiter = limits.signinFailureLimiter;
    const insurance: unknown = Reflect.get(limiter, "insuranceLimiter");
    expect(insurance).toBeInstanceOf(RateLimiterMemory);
    const app = new Hono();
    app.use("*", signinFailureLimit());
    app.post("/", (c) => c.text("invalid credentials", 401));
    const request = () =>
      app.request("/", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "failed@example.test" }),
      });
    expect((await request()).status).toBe(401);
    if (!(insurance instanceof RateLimiterMemory)) throw new Error("Missing insurance limiter");
    await insurance.consume(limits.signinFailureKey("failed@example.test"), insurance.points - 1);
    const response = await request();
    expect(response.status).toBe(429);
    expect(Number(response.headers.get("Retry-After"))).toBeGreaterThan(0);
  });
});

it("refuses fail-closed mounting with real Redis insurance before any consume", () => {
  const limiter = new RateLimiterRedis({
    storeClient: redis,
    points: 1,
    duration: 60,
    insuranceLimiter: new RateLimiterMemory({ points: 2, duration: 60 }),
  });
  const consume = vi.spyOn(limiter, "consume");
  expect(() => limits.createRateLimiterMiddleware(limiter, { failClosed: true })).toThrow(
    "Fail-closed rate limiters must not have an insurance limiter",
  );
  expect(consume).not.toHaveBeenCalled();
  expect(() => limits.createRateLimiterMiddleware(limiter, { failClosed: false })).not.toThrow();
});

it("proves the real library hides a Redis outage when insurance is present", async () => {
  const limiter = new RateLimiterRedis({
    storeClient: redis,
    points: 1,
    duration: 60,
    insuranceLimiter: new RateLimiterMemory({ points: 2, duration: 60 }),
  });
  await expect(limiter.consume("regression")).resolves.toBeInstanceOf(RateLimiterRes);
});

it("the mounted setup route refuses a Redis outage before bootstrap", async () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const { mountSetupRoutes, SETUP_ADMIN_PATH } = await import("./setup-routes.js");
  const bootstrap = vi.fn();
  const app = new Hono();
  mountSetupRoutes(app, { setupKey: "outage-test-key", bootstrap, audit: vi.fn() });
  const response = await app.request(SETUP_ADMIN_PATH, { method: "POST" });
  expect(response.status).toBe(503);
  expect(response.headers.get("Retry-After")).toBe("5");
  expect(bootstrap).not.toHaveBeenCalled();
});
