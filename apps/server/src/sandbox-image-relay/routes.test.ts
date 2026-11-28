import { Hono } from "hono";
import { expect, it, vi } from "vitest";

const redis = vi.hoisted(() => ({
  defineCommand: vi.fn(),
  rlflxIncr: vi.fn().mockRejectedValue(new Error("Redis connection refused")),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: redis }));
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
vi.mock("@wssp/db", () => ({ default: { $queryRaw: vi.fn() } }));
vi.mock("@wssp/api/lib/host-token-access", () => ({
  authenticateSandboxHostWebsocketSecret: vi.fn().mockResolvedValue({
    hostId: "host-outage",
    userId: "owner-outage",
  }),
}));
vi.mock("../sandbox-relay/image-handlers.js", () => ({ linkTokenDigest: vi.fn() }));
vi.mock("../sandbox-relay/image-authority.js", () => ({
  transferAuthoritySelect: {},
  transferAuthorized: vi.fn(),
}));

const { default: prisma } = await import("@wssp/db");
const { createImageRelayApi, IMAGE_RELAY_ROUTE } = await import("./routes.js");

it.each(["GET", "PUT"])(
  "%s refuses image part IO with 503 + Retry-After when Redis is down",
  async (method) => {
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const spool = vi.fn();
      const app = new Hono();
      app.route(IMAGE_RELAY_ROUTE, createImageRelayApi(spool));
      const response = await app.request(`${IMAGE_RELAY_ROUTE}/v1/parts/test-link`, {
        method,
        headers: { authorization: "Bearer test-host-fixture" },
      });
      expect(response.status).toBe(503);
      expect(response.headers.get("Retry-After")).toBe("5");
      expect(redis.rlflxIncr).toHaveBeenCalled();
      expect(prisma.$queryRaw).not.toHaveBeenCalled();
      expect(spool).not.toHaveBeenCalled();
    } finally {
      log.mockRestore();
    }
  },
);
