import { createRouterClient } from "@orpc/server";
import type { Session } from "@wssp/auth";
import type { Prisma } from "@wssp/db";
import { beforeEach, expect, it, vi } from "vitest";
import { mockDeep } from "vitest-mock-extended";

vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_SECRET: "test-browser-gate",
    RATE_LIMIT_RPC_POINTS: 100,
    RATE_LIMIT_RPC_WINDOW_SECONDS: 60,
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
  },
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: await (await import("../test/mock-prisma")).createMockPrisma(),
}));
const { budget } = vi.hoisted(() => ({ budget: vi.fn(async (_key: string) => {}) }));
vi.mock("../lib/procedure-budget", () => ({ createProcedureBudget: () => budget }));
vi.mock("../sandbox/host-updates", () => ({
  startHostUpdate: vi.fn(async () => ({ updateId: "id" })),
  setHostUpdatePolicy: vi.fn(async () => ({ ok: true })),
  hostUpdateCachedRelease: vi.fn(() => null),
}));
vi.mock("../sandbox/host-update-batches", () => ({
  startAllHostUpdates: vi.fn(async () => ({ batchId: "batch" })),
  stopAllHostUpdates: vi.fn(async () => ({ ok: true })),
}));
vi.mock("../sandbox/host-update-overview", () => ({
  hostUpdateOverview: vi.fn(async () => ({
    hosts: [],
    release: { version: "1.1.0", available: true },
    batch: null,
  })),
}));

import prisma from "@wssp/db";
import { startAllHostUpdates } from "../sandbox/host-update-batches";
import { startHostUpdate } from "../sandbox/host-updates";
import { sandboxHostsRouter } from "./sandbox-hosts";

const db = vi.mocked(prisma, true);
const session = mockDeep<Session>({
  user: { id: "owner", emailVerified: true, twoFactorEnabled: true },
  session: {
    id: "browser-session",
    userId: "owner",
    expiresAt: new Date(Date.now() + 60000),
    impersonatedBy: null,
  },
});
beforeEach(() => {
  vi.clearAllMocks();
  budget.mockResolvedValue(undefined);
  db.session.findUnique.mockResolvedValue(
    mockDeep<Prisma.SessionGetPayload<Record<string, never>>>({ id: "browser-session" }),
  );
});
it("uses the live owner's browser authority to start updates", async () => {
  const client = createRouterClient(sandboxHostsRouter.update, {
    context: { session, clientIp: undefined },
  });
  expect(await client.start({ hostId: "owned-host", expectedVersion: "1.1.0" })).toEqual({
    updateId: "id",
  });
  expect(startHostUpdate).toHaveBeenCalledWith("owner", "owned-host", "browser-session", "1.1.0");
  expect(db.session.findUnique).toHaveBeenCalledWith(
    expect.objectContaining({
      where: expect.objectContaining({
        id: "browser-session",
        userId: "owner",
        impersonatedBy: null,
      }),
    }),
  );
});
it.each(["sdk-key", "agent-token"])(
  "refuses %s authority without a browser cookie session for every update procedure",
  async () => {
    const client = createRouterClient(sandboxHostsRouter.update, {
      context: { session: null, clientIp: undefined },
    });
    for (const call of [
      () => client.overview({}),
      () => client.start({ hostId: "h", expectedVersion: "1.1.0" }),
      () => client.startAll({ expectedVersion: "1.1.0" }),
      () => client.stopAll(),
      () => client.setPolicy({ hostId: "h", policy: "OFF" }),
    ])
      await expect(call()).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(startHostUpdate).not.toHaveBeenCalled();
  },
);
it("refuses an impersonated browser before any update action", async () => {
  db.session.findUnique.mockImplementation(
    (args) =>
      Promise.resolve(
        args?.where?.impersonatedBy === null
          ? null
          : mockDeep<Prisma.SessionGetPayload<Record<string, never>>>({
              id: "browser-session",
              impersonatedBy: "admin",
            }),
      ) as never,
  );
  const client = createRouterClient(sandboxHostsRouter.update, {
    context: {
      session: { ...session, session: { ...session.session, impersonatedBy: "admin" } },
      clientIp: undefined,
    },
  });
  await expect(
    client.start({ hostId: "victim-host", expectedVersion: "1.1.0" }),
  ).rejects.toMatchObject({
    code: "UNAUTHORIZED",
  });
  expect(startHostUpdate).not.toHaveBeenCalled();
});
it("refuses a revoked live session", async () => {
  db.session.findUnique.mockResolvedValue(null);
  const client = createRouterClient(sandboxHostsRouter.update, {
    context: { session, clientIp: undefined },
  });
  await expect(client.startAll({ expectedVersion: "1.1.0" })).rejects.toMatchObject({
    code: "UNAUTHORIZED",
  });
});

it("binds Update all to the initiating browser session and budgets starts and policy raises", async () => {
  const client = createRouterClient(sandboxHostsRouter.update, {
    context: { session, clientIp: undefined },
  });
  for (const call of [
    () => client.start({ hostId: "h", expectedVersion: "1.1.0" }),
    () => client.startAll({ expectedVersion: "1.1.0" }),
    () => client.setPolicy({ hostId: "h", policy: "ALLOWED" }),
  ]) {
    budget.mockClear();
    await call();
    expect(budget).toHaveBeenCalledWith("uid:owner");
  }
  expect(startAllHostUpdates).toHaveBeenCalledWith("owner", "browser-session", "1.1.0");
});

it("Stop and policy OFF remain available when the start budget is exhausted", async () => {
  budget.mockRejectedValue(new Error("Start budget exhausted"));
  const client = createRouterClient(sandboxHostsRouter.update, {
    context: { session, clientIp: undefined },
  });
  expect(await client.stopAll()).toEqual({ ok: true });
  expect(await client.setPolicy({ hostId: "h", policy: "OFF" })).toEqual({ ok: true });
  expect(budget).not.toHaveBeenCalled();
  await expect(client.setPolicy({ hostId: "h", policy: "ALLOWED" })).rejects.toThrow(
    "Start budget exhausted",
  );
});
