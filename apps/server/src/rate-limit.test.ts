import { Hono } from "hono";
import { RateLimiterMemory, RateLimiterRes } from "rate-limiter-flexible";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";

// ---------------------------------------------------------------------------
// Mock heavy dependencies so the module loads without Redis / env / auth.
// ---------------------------------------------------------------------------

vi.mock("@wssp/auth", () => ({
  auth: {
    api: {
      getSession: vi.fn().mockResolvedValue(null),
    },
  },
}));

// Mutable env stub. The factory returns the OBJECT, not a spread, so the
// family-scaling tests below can mutate a budget and re-import the module
// under test — a spread would snapshot the defaults at first factory run and
// silently ignore every later mutation.
const envMock: Record<string, number | undefined> = {
  RATE_LIMIT_AUTH_POINTS: 30,
  RATE_LIMIT_AUTH_WINDOW_SECONDS: 60,
  RATE_LIMIT_RPC_POINTS: 100,
  RATE_LIMIT_RPC_WINDOW_SECONDS: 60,
  RATE_LIMIT_EMAIL_POINTS: 3,
  RATE_LIMIT_EMAIL_WINDOW_SECONDS: 3600,
  TRUST_PROXY_HOPS: undefined,
};

vi.mock("@wssp/env/server", () => ({
  env: envMock,
}));

vi.mock("@wssp/queue", () => ({
  redisConnection: {},
}));

const mockGetConnInfo = vi.fn(() => ({ remote: { address: "10.0.0.1" } }));

vi.mock("@hono/node-server/conninfo", () => ({
  getConnInfo: mockGetConnInfo,
}));

// Mock RateLimiterRedis so module-level `authLimiter` and `rpcLimiter`
// instantiate without a real Redis connection. We don't test those instances
// directly — we test `createRateLimiterMiddleware` with a RateLimiterMemory.
vi.mock("rate-limiter-flexible", async (importOriginal) => {
  const original = await importOriginal<typeof import("rate-limiter-flexible")>();
  return {
    ...original,
    // Replace RateLimiterRedis with RateLimiterMemory so module-level
    // constructors don't need a live Redis client.
    RateLimiterRedis: original.RateLimiterMemory,
  };
});

const { createPrincipalRateLimiterMiddleware, createRateLimiterMiddleware } = await import(
  "./rate-limit.js"
);

// ---------------------------------------------------------------------------
// Test: rate limiter middleware returns 429 with correct headers
// ---------------------------------------------------------------------------
// Trade-off: We use RateLimiterMemory instead of a real Redis-backed limiter.
// This means the test does NOT verify Redis round-trips, but it does exercise
// the full Hono middleware path including header serialisation, 429 body, and
// the consume → reject flow. For a true integration test against Redis, spin
// up a test container and replace RateLimiterMemory with RateLimiterRedis.
// ---------------------------------------------------------------------------

const LIMIT = 3;

describe("createRateLimiterMiddleware", () => {
  let app: Hono;

  beforeEach(() => {
    mockGetConnInfo.mockReturnValue({ remote: { address: "10.0.0.1" } });

    // Fresh limiter + app per test so counters reset.
    const limiter = new RateLimiterMemory({
      keyPrefix: "test",
      points: LIMIT,
      duration: 60,
    });

    app = new Hono();
    app.use("/*", createRateLimiterMiddleware(limiter));
    app.get("/ping", (c) => c.text("pong"));
  });

  it("allows requests within the limit and returns rate-limit headers", async () => {
    const res = await app.request("/ping");

    expect(res.status).toBe(200);
    expect(res.headers.get("X-RateLimit-Limit")).toBe(String(LIMIT));
    expect(res.headers.get("X-RateLimit-Remaining")).toBeTruthy();
    expect(res.headers.get("X-RateLimit-Reset")).toBeTruthy();
  });

  it("returns 429 with all rate-limit headers on the (limit + 1)th request", async () => {
    mockGetConnInfo.mockReturnValue({ remote: { address: "10.0.0.2" } });

    // Exhaust the allowance
    for (let i = 0; i < LIMIT; i++) {
      const res = await app.request("/ping");
      expect(res.status).toBe(200);
    }

    // The next request should be rejected
    const rejected = await app.request("/ping");

    expect(rejected.status).toBe(429);

    // Verify all four rate-limit headers are present and non-empty
    expect(rejected.headers.get("X-RateLimit-Limit")).toBe(String(LIMIT));
    expect(rejected.headers.get("X-RateLimit-Remaining")).toBe("0");
    expect(rejected.headers.get("X-RateLimit-Reset")).toBeTruthy();
    expect(rejected.headers.get("Retry-After")).toBeTruthy();

    // Verify numeric values are sensible
    const reset = Number(rejected.headers.get("X-RateLimit-Reset"));
    expect(reset).toBeGreaterThan(0);

    const retryAfter = Number(rejected.headers.get("Retry-After"));
    expect(retryAfter).toBeGreaterThan(0);

    // Verify response body
    const body = await rejected.json();
    expect(body).toEqual({ error: "Too many attempts. Please wait a moment and try again." });
  });

  it("tracks limits per IP independently", async () => {
    // Exhaust allowance for IP A
    mockGetConnInfo.mockReturnValue({ remote: { address: "10.0.0.3" } });
    for (let i = 0; i < LIMIT; i++) {
      await app.request("/ping");
    }

    // IP A is blocked
    const blockedA = await app.request("/ping");
    expect(blockedA.status).toBe(429);

    // IP B still has its full allowance
    mockGetConnInfo.mockReturnValue({ remote: { address: "10.0.0.4" } });
    const allowedB = await app.request("/ping");
    expect(allowedB.status).toBe(200);
  });

  it("behind one counted proxy (TRUST_PROXY_HOPS=1), keys on the proxy-appended client IP — not the spoofable leftmost X-Forwarded-For", async () => {
    // Socket peer is the proxy. It appends the real client IP as the
    // rightmost entry; the client controls only the left.
    envMock.TRUST_PROXY_HOPS = 1;
    onTestFinished(() => {
      envMock.TRUST_PROXY_HOPS = undefined;
    });
    mockGetConnInfo.mockReturnValue({ remote: { address: "10.0.0.5" } });

    for (let i = 0; i < LIMIT; i++) {
      const res = await app.request("/ping", {
        // Vary the spoofed leftmost entry every request; the proxy-appended
        // real client (198.51.100.7) stays constant.
        headers: { "x-forwarded-for": `203.0.113.${i}, 198.51.100.7` },
      });
      expect(res.status).toBe(200);
    }

    const rejected = await app.request("/ping", {
      headers: { "x-forwarded-for": "203.0.113.99, 198.51.100.7" },
    });
    // Throttled despite a fresh spoofed leftmost value: the key is the constant
    // proxy-appended client IP, so X-Forwarded-For spoofing can't escape it.
    expect(rejected.status).toBe(429);
  });

  it("on a bare deployment (public socket peer), ignores X-Forwarded-For entirely", async () => {
    // No proxy: the socket peer is the real, public client. A forged
    // X-Forwarded-For must not let it dodge the limit.
    mockGetConnInfo.mockReturnValue({ remote: { address: "198.51.100.50" } });

    for (let i = 0; i < LIMIT; i++) {
      const res = await app.request("/ping", {
        headers: { "x-forwarded-for": `203.0.113.${i}` },
      });
      expect(res.status).toBe(200);
    }

    const rejected = await app.request("/ping", {
      headers: { "x-forwarded-for": "203.0.113.99" },
    });
    expect(rejected.status).toBe(429);
  });
});

// ---------------------------------------------------------------------------
// Test: Redis-outage fail mode (fail-open vs fail-closed)
// ---------------------------------------------------------------------------
// A `RateLimiterRes` throw means "over the limit" (→ 429). Any OTHER throw
// means the backing store (Redis) is unavailable. Fail-open limiters let that
// request through; fail-closed limiters (auth/signup) reject it with a 503 so
// credential-stuffing / signup-spam protection can't silently vanish. We drive
// both by stubbing a limiter whose `consume` rejects with a plain Error.
// ---------------------------------------------------------------------------

describe("createRateLimiterMiddleware — Redis outage handling", () => {
  function makeApp(consumeReject: unknown, options?: { failClosed?: boolean }) {
    const limiter = {
      points: LIMIT,
      consume: vi.fn().mockRejectedValue(consumeReject),
    };
    const app = new Hono();
    app.use("/*", createRateLimiterMiddleware(limiter, options));
    app.get("/ping", (c) => c.text("pong"));
    return app;
  }

  it("fails open by default when the store errors (request passes through)", async () => {
    const app = makeApp(new Error("redis connection refused"));
    const res = await app.request("/ping");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("pong");
  });

  it("fails closed with a 503 + Retry-After when configured and the store errors", async () => {
    const app = makeApp(new Error("redis connection refused"), { failClosed: true });
    const res = await app.request("/ping");
    expect(res.status).toBe(503);
    expect(res.headers.get("Retry-After")).toBeTruthy();
    expect(Number(res.headers.get("Retry-After"))).toBeGreaterThan(0);
    const body = await res.json();
    expect(body).toEqual({
      error: "Service temporarily unavailable. Please try again in a moment.",
    });
  });

  it("still returns 429 (not 503) for an over-limit RateLimiterRes even when failClosed", async () => {
    // An over-limit rejection must stay a 429 regardless of fail mode — the
    // fail-closed branch is only for store connectivity errors.
    const overLimit = new RateLimiterRes(0, 1000, LIMIT, undefined);
    const app = makeApp(overLimit, { failClosed: true });
    const res = await app.request("/ping");
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({
      error: "Too many attempts. Please wait a moment and try again.",
    });
  });

  it("emits oRPC TOO_MANY_REQUESTS and SERVICE_UNAVAILABLE envelopes when format is orpc", async () => {
    const overLimit = new RateLimiterRes(0, 2_500, LIMIT, undefined);
    const limitedApp = new Hono();
    limitedApp.use(
      "/*",
      createRateLimiterMiddleware(
        { points: LIMIT, consume: vi.fn().mockRejectedValue(overLimit) },
        { format: "orpc" },
      ),
    );
    limitedApp.get("/ping", (c) => c.text("pong"));
    const res429 = await limitedApp.request("/ping");
    expect(res429.status).toBe(429);
    expect(res429.headers.get("Retry-After")).toBe("3");
    expect(res429.headers.get("X-RateLimit-Limit")).toBe(String(LIMIT));
    expect(res429.headers.get("X-RateLimit-Remaining")).toBe("0");
    expect(await res429.json()).toMatchObject({
      json: {
        defined: false,
        code: "TOO_MANY_REQUESTS",
        status: 429,
        message: "Too many attempts. Please wait a moment and try again.",
        data: { retryAfterSeconds: 3 },
      },
    });

    // Zero msBeforeNext still floors Retry-After and retryAfterSeconds to 1.
    const zeroFloorApp = new Hono();
    zeroFloorApp.use(
      "/*",
      createRateLimiterMiddleware(
        {
          points: LIMIT,
          consume: vi.fn().mockRejectedValue(new RateLimiterRes(0, 0, LIMIT, undefined)),
        },
        { format: "orpc" },
      ),
    );
    zeroFloorApp.get("/ping", (c) => c.text("pong"));
    const resFloor = await zeroFloorApp.request("/ping");
    expect(resFloor.status).toBe(429);
    expect(resFloor.headers.get("Retry-After")).toBe("1");
    expect(await resFloor.json()).toMatchObject({
      json: { code: "TOO_MANY_REQUESTS", data: { retryAfterSeconds: 1 } },
    });

    const unavailableApp = new Hono();
    unavailableApp.use(
      "/*",
      createRateLimiterMiddleware(
        { points: LIMIT, consume: vi.fn().mockRejectedValue(new Error("redis down")) },
        { failClosed: true, format: "orpc" },
      ),
    );
    unavailableApp.get("/ping", (c) => c.text("pong"));
    const res503 = await unavailableApp.request("/ping");
    expect(res503.status).toBe(503);
    expect(res503.headers.get("Retry-After")).toBe("5");
    expect(await res503.json()).toMatchObject({
      json: {
        defined: false,
        code: "SERVICE_UNAVAILABLE",
        status: 503,
        data: { retryAfterSeconds: 5 },
      },
    });
  });
});

// ---------------------------------------------------------------------------
// Test: each surface limiter has its own bucket
// ---------------------------------------------------------------------------
// The regression this guards: an earlier revision shipped one `rpcLimiter` mounted on
// /rpc and the SSR catch-all alike, so every surface shared a single 100/min
// bucket keyed `rl:rpc`. One chatty surface exhausted the entire API budget for
// the minute.
// ---------------------------------------------------------------------------

describe("surface limiters", () => {
  it("do not share a key prefix or a budget", async () => {
    const { rpcAnonLimiter, rpcLimiter, rpcPreSessionGuardLimiter, rpcUserLimiter, ssrLimiter } =
      await import("./rate-limit.js");
    const limiters = [
      rpcLimiter,
      rpcPreSessionGuardLimiter,
      rpcAnonLimiter,
      rpcUserLimiter,
      ssrLimiter,
    ];
    const prefixes = limiters.map((l) => (l as unknown as { keyPrefix: string }).keyPrefix);
    expect(new Set(prefixes).size).toBe(limiters.length);

    const key = "same-caller";
    for (let i = 0; i < rpcLimiter.points; i++) await rpcLimiter.consume(key);
    await expect(rpcLimiter.consume(key)).rejects.toBeInstanceOf(RateLimiterRes);
  });
});

describe("createPrincipalRateLimiterMiddleware", () => {
  function makePrincipalApp(options?: {
    userLimit?: number;
    anonLimit?: number;
    session?: {
      user: { id: string; banned?: boolean | null; banExpires?: Date | string | null };
    } | null;
  }) {
    const user = new RateLimiterMemory({
      keyPrefix: "test:rpc:user",
      points: options?.userLimit ?? 2,
      duration: 60,
    });
    const anon = new RateLimiterMemory({
      keyPrefix: "test:rpc:ip",
      points: options?.anonLimit ?? 2,
      duration: 60,
    });
    const app = new Hono<{ Variables: { session: unknown } }>();
    let currentSession: unknown = options?.session ?? null;
    app.use("/*", async (c, next) => {
      c.set("session", currentSession);
      await next();
    });
    app.use(
      "/*",
      createPrincipalRateLimiterMiddleware({ user, anon }, { failClosed: true, format: "orpc" }),
    );
    app.get("/ping", (c) => c.text("pong"));
    return {
      app,
      setSession: (next: unknown) => {
        currentSession = next;
      },
    };
  }

  it("isolates signed-in users from the shared client IP budget and from each other", async () => {
    mockGetConnInfo.mockReturnValue({ remote: { address: "198.51.100.10" } });
    const { app, setSession } = makePrincipalApp({
      userLimit: 2,
      anonLimit: 2,
      session: { user: { id: "user-1" } },
    });

    // Exhaust user-1's per-user budget from the shared IP.
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(200);
    const userBlocked = await app.request("/ping");
    expect(userBlocked.status).toBe(429);
    expect(await userBlocked.json()).toMatchObject({
      json: { code: "TOO_MANY_REQUESTS", status: 429 },
    });

    // Anonymous caller (e.g. wssp login / host enroll) on the SAME IP still has its full IP budget.
    setSession(null);
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(429);

    // Another signed-in user on the SAME IP still has their own full per-user budget.
    setSession({ user: { id: "user-2" } });
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(429);
  });

  it("charges active and permanent bans to the anonymous IP bucket, but honors expired temporary bans as signed-in users", async () => {
    mockGetConnInfo.mockReturnValue({ remote: { address: "198.51.100.11" } });
    const { app, setSession } = makePrincipalApp({
      userLimit: 5,
      anonLimit: 2,
      session: { user: { id: "perm-banned", banned: true, banExpires: null } },
    });
    // Permanent ban spends anon IP bucket (1/2).
    expect((await app.request("/ping")).status).toBe(200);

    // Active temporary ban also spends anon IP bucket (2/2) and then blocks.
    setSession({
      user: { id: "temp-banned", banned: true, banExpires: new Date(Date.now() + 60_000) },
    });
    expect((await app.request("/ping")).status).toBe(200);
    expect((await app.request("/ping")).status).toBe(429);

    // Unset session (e.g. missing upstream middleware) also falls back to the exhausted IP bucket.
    setSession(undefined);
    expect((await app.request("/ping")).status).toBe(429);

    // Expired temporary ban is no longer banned: uses the per-user bucket, not the exhausted IP bucket.
    setSession({
      user: { id: "unbanned-user", banned: true, banExpires: new Date(Date.now() - 60_000) },
    });
    expect((await app.request("/ping")).status).toBe(200);
  });

  it("fails closed with 503 oRPC envelope on store errors and refuses insurance limiters", async () => {
    const throwing = { points: 2, consume: vi.fn().mockRejectedValue(new Error("redis down")) };
    const app = new Hono<{ Variables: { session: unknown } }>();
    app.use("/*", async (c, next) => {
      c.set("session", { user: { id: "user-1" } });
      await next();
    });
    app.use(
      "/*",
      createPrincipalRateLimiterMiddleware(
        { user: throwing, anon: throwing },
        { failClosed: true, format: "orpc" },
      ),
    );
    app.get("/ping", (c) => c.text("pong"));
    const res = await app.request("/ping");
    expect(res.status).toBe(503);
    expect(res.headers.get("Retry-After")).toBe("5");
    expect(await res.json()).toMatchObject({
      json: { code: "SERVICE_UNAVAILABLE", status: 503, data: { retryAfterSeconds: 5 } },
    });

    const withInsurance = { points: 2, consume: vi.fn(), insuranceLimiter: {} };
    expect(() =>
      createPrincipalRateLimiterMiddleware(
        { user: withInsurance, anon: throwing },
        { failClosed: true },
      ),
    ).toThrow(/insurance limiter/);
  });
});

describe("rate-limit budget families", () => {
  async function importLimiters() {
    return import("./rate-limit.js");
  }

  afterEach(() => {
    vi.resetModules();
    Object.assign(envMock, {
      RATE_LIMIT_AUTH_POINTS: 30,
      RATE_LIMIT_AUTH_WINDOW_SECONDS: 60,
      RATE_LIMIT_RPC_POINTS: 100,
      RATE_LIMIT_RPC_WINDOW_SECONDS: 60,
      RATE_LIMIT_RPC_USER_POINTS: undefined,
      RATE_LIMIT_EMAIL_POINTS: 3,
      RATE_LIMIT_EMAIL_WINDOW_SECONDS: 3600,
    });
  });

  it("reproduces every shipped default when no budget is overridden", async () => {
    const l = await importLimiters();
    // AUTH family (reference: general auth 30/60s, 5-min block).
    expect(l.authLimiter.points).toBe(30);
    expect(l.credentialLimiter.points).toBe(10);
    expect(l.credentialBurstLimiter.points).toBe(3);
    expect(l.signupLimiter.points).toBe(10);
    expect(l.twoFactorOtpLimiter.points).toBe(3);
    expect(l.twoFactorOtpLimiter).toHaveProperty("duration", 900);
    // EMAIL family (reference: 3 per hour).
    expect(l.emailRecipientLimiter.points).toBe(3);
    expect(l.signupRecipientLimiter.points).toBe(6);
    expect(l.signinRecipientLimiter.points).toBe(10);
    expect(l.emailRecipientLimiter).toHaveProperty("blockDuration", 0);

    expect(l.rpcLimiter.points).toBe(100);
    expect(l.rpcAnonLimiter.points).toBe(100);
    expect(l.rpcAnonLimiter).toHaveProperty("keyPrefix", "rl:rpc:ip");
    expect(l.rpcUserLimiter.points).toBe(300);
    expect(l.rpcUserLimiter).toHaveProperty("keyPrefix", "rl:rpc:user");
    expect(l.readyLimiter.points).toBe(60);
    expect(l.ssrLimiter.points).toBe(300);
    expect(l.hostRelayLimiter).toHaveProperty("keyPrefix", "rl:host-relay");
    expect(l.hostRelayLimiter.points).toBe(1200);
    expect(l.hostRelayLimiter).toHaveProperty("duration", 60);
  });

  it("doubling RATE_LIMIT_AUTH_POINTS doubles every auth-family limiter's points, windows untouched", async () => {
    envMock.RATE_LIMIT_AUTH_POINTS = 60; // 2x the 30 reference
    const l = await importLimiters();
    // Reference member and every relative member scale by the same 2x.
    expect(l.authLimiter.points).toBe(60);
    expect(l.credentialLimiter.points).toBe(20);
    expect(l.credentialBurstLimiter.points).toBe(6);
    expect(l.signupLimiter.points).toBe(20);
    expect(l.twoFactorOtpLimiter.points).toBe(6);
    // Points-only override: windows and blocks keep their designed values.
    expect(l.credentialLimiter).toHaveProperty("duration", 60);
    expect(l.credentialLimiter).toHaveProperty("blockDuration", 300);
    expect(l.signupLimiter).toHaveProperty("duration", 3600);
    expect(l.credentialBurstLimiter).toHaveProperty("duration", 10);
    // Other families are untouched.
    expect(l.rpcLimiter.points).toBe(100);
    expect(l.emailRecipientLimiter.points).toBe(3);
    expect(l.hostRelayLimiter.points).toBe(1200);
    expect(l.hostRelayLimiter).toHaveProperty("duration", 60);
  });

  it("doubling RATE_LIMIT_AUTH_WINDOW_SECONDS doubles every auth-family window and block", async () => {
    envMock.RATE_LIMIT_AUTH_WINDOW_SECONDS = 120; // 2x the 60s reference
    const l = await importLimiters();
    expect(l.authLimiter).toHaveProperty("duration", 120);
    expect(l.authLimiter).toHaveProperty("blockDuration", 600);
    expect(l.credentialBurstLimiter).toHaveProperty("duration", 20);
    expect(l.signupLimiter).toHaveProperty("duration", 7200);
    expect(l.signupLimiter).toHaveProperty("blockDuration", 1800);
    expect(l.twoFactorOtpLimiter).toHaveProperty("duration", 1800);
    // Points are untouched by a window override.
    expect(l.credentialLimiter.points).toBe(10);
  });

  it("keeps the first-admin setup limiter code-only: no family budget moves it", async () => {
    envMock.RATE_LIMIT_AUTH_POINTS = 60;
    envMock.RATE_LIMIT_AUTH_WINDOW_SECONDS = 120;
    const l = await importLimiters();
    expect(l.setupLimiter).toHaveProperty("keyPrefix", "rl:setup");
    expect(l.setupLimiter.points).toBe(l.SETUP_POINTS);
    expect(l.SETUP_POINTS).toBe(5);
    expect(l.setupLimiter).toHaveProperty("duration", l.SETUP_WINDOW_SECONDS);
    expect(l.setupLimiter).toHaveProperty("blockDuration", l.SETUP_BLOCK_SECONDS);
    expect([l.SETUP_WINDOW_SECONDS, l.SETUP_BLOCK_SECONDS]).toEqual([900, 900]);
  });

  it("RATE_LIMIT_EMAIL_POINTS=0 disables the whole recipient family", async () => {
    envMock.RATE_LIMIT_EMAIL_POINTS = 0;
    const l = await importLimiters();
    expect(l.emailRecipientLimiter.points).toBe(0);
    expect(l.signupRecipientLimiter.points).toBe(0);
    expect(l.signinRecipientLimiter.points).toBe(0);
  });

  it("RATE_LIMIT_RPC_USER_POINTS overrides per-user RPC points independently of anonymous IP points", async () => {
    envMock.RATE_LIMIT_RPC_USER_POINTS = 500;
    envMock.RATE_LIMIT_RPC_WINDOW_SECONDS = 120;
    const l = await importLimiters();
    expect(l.rpcAnonLimiter.points).toBe(100);
    expect(l.rpcAnonLimiter).toHaveProperty("duration", 120);
    expect(l.rpcUserLimiter.points).toBe(500);
    expect(l.rpcUserLimiter).toHaveProperty("duration", 120);
    expect(l.rpcPreSessionGuardLimiter.points).toBe(1600);
    expect(l.rpcPreSessionGuardLimiter).toHaveProperty("duration", 120);
  });
});
