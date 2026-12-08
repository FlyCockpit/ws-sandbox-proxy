import type { Prisma } from "@wssp/db";
import { beforeEach, expect, it, vi } from "vitest";
import { mockDeep } from "vitest-mock-extended";

vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep<typeof import("@wssp/db").default>(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: {} }));

import prisma from "@wssp/db";
import { RELEASE_GUARD_VERSION } from "@wssp/sandbox-contracts";
import { hostUpdateOverview } from "./host-update-overview";
import { bindHostUpdates } from "./host-updates";

const db = vi.mocked(prisma, true);
beforeEach(() => vi.clearAllMocks());
it("paginates only owned hosts and returns active, ended and pending owner actions", async () => {
  const ad = {
    channel: 1,
    remote: "allowed",
    method: "self-replace",
    underService: true,
    target: "x86_64-unknown-linux-musl",
    disabled: false,
    disabledReason: null,
    guardVersion: RELEASE_GUARD_VERSION,
    pendingAction: {
      kind: "guard_install",
      binary: "/opt/wssp-1.1.0",
      daemonUser: "u",
      sha256: "b".repeat(64),
      version: "1.1.0",
    },
  };
  bindHostUpdates({
    release: async () => ({
      version: "1.1.0",
      available: true,
      artifacts: { [ad.target]: "a".repeat(64) },
      digest: "digest",
    }),
    live: () => null,
    send: () => false,
  });
  db.sandboxHost.findMany.mockResolvedValue([
    mockDeep<Prisma.SandboxHostGetPayload<{ include: { Updates: true } }>>({
      id: "h",
      userId: "u",
      createdAt: new Date(),
      label: "Node",
      status: "DISCONNECTED",
      deletionRequestedAt: null,
      daemonVersion: "1.0.0",
      daemonUpdate: ad,
      remoteUpdatePolicy: "ALLOWED",
      relayUpdateOnly: true,
      Updates: [],
    }),
  ]);
  db.sandboxHostUpdate.findFirst.mockResolvedValue(
    mockDeep<Prisma.SandboxHostUpdateGetPayload<Record<string, never>>>({
      phase: "REFUSED",
      reason: "guard_upgrade_required",
      detail: "Display text only",
    }),
  );
  db.sandboxHostUpdateBatch.findFirst.mockResolvedValue(null);
  const view = await hostUpdateOverview("u", { limit: 10 });
  expect(view.hosts[0]).toMatchObject({
    hostId: "h",
    updateOnly: true,
    eligible: false,
    blockedReason: "host_offline",
    updateAvailable: true,
    badge: "guard",
    pendingAction: ad.pendingAction,
    guardVersion: RELEASE_GUARD_VERSION,
    manualUpdate: false,
    disabledReason: null,
    lastEnded: { phase: "REFUSED", detail: "Display text only" },
  });
  expect(db.sandboxHost.findMany).toHaveBeenCalledWith(
    expect.objectContaining({
      where: { AND: [{ userId: "u", deletionRequestedAt: null }] },
      take: 11,
    }),
  );
  expect(db.sandboxHostUpdate.findFirst).toHaveBeenCalledWith(
    expect.objectContaining({ where: { hostId: "h", userId: "u", endedAt: { not: null } } }),
  );
  expect(view.release).toEqual({ version: "1.1.0", available: true });
});

it("projects batch metadata without initiating browser or owner identity", async () => {
  bindHostUpdates({
    release: async () => ({ version: "1.1.0", available: true, artifacts: {}, digest: "digest" }),
    live: () => null,
    send: () => false,
  });
  db.sandboxHost.findMany.mockResolvedValue([]);
  db.sandboxHostUpdateBatch.findFirst.mockImplementation((args) => {
    // Simulate Prisma's projection rather than leaking fields through a mock.
    const row = {
      id: "b",
      userId: "private-owner",
      sessionId: "private-session",
      state: "RUNNING",
    };
    return Promise.resolve(
      Object.fromEntries(
        Object.entries(row).filter(
          ([key]) =>
            args?.select &&
            Object.hasOwn(args.select, key) &&
            Reflect.get(args.select, key) === true,
        ),
      ),
    ) as never;
  });
  const view = await hostUpdateOverview("u", { limit: 10 });
  expect(view.batch).toMatchObject({ id: "b", state: "RUNNING" });
  expect(view.batch).not.toHaveProperty("userId");
  expect(view.batch).not.toHaveProperty("sessionId");
});

it("projects the current disabled advertisement with a distinct blocked reason", async () => {
  const update = {
    channel: 1 as const,
    remote: "off" as const,
    method: "self-replace" as const,
    underService: true,
    target: "x86_64-unknown-linux-musl",
    guardVersion: RELEASE_GUARD_VERSION,
    pendingAction: null,
    disabled: true,
    disabledReason: "state unavailable",
  };
  bindHostUpdates({
    release: async () => ({ version: "1.1.0", available: true, artifacts: {}, digest: "d" }),
    live: () => ({ connectionEpoch: 1, update }),
    send: () => false,
  });
  db.sandboxHost.findMany.mockResolvedValue([
    mockDeep<Prisma.SandboxHostGetPayload<{ include: { Updates: true } }>>({
      id: "h",
      userId: "u",
      createdAt: new Date(),
      status: "CONNECTED",
      connectionEpoch: 1,
      lastHeartbeatAt: new Date(),
      deletionRequestedAt: null,
      daemonVersion: "1.0.0",
      daemonUpdate: update,
      remoteUpdatePolicy: "ALLOWED",
      Updates: [],
    }),
  ]);
  const view = await hostUpdateOverview("u", { limit: 10 });
  expect(view.hosts[0]).toMatchObject({
    eligible: false,
    blockedReason: "disabled",
    updateAvailable: true,
    badge: "disabled",
    disabledReason: "state unavailable",
    guardVersion: RELEASE_GUARD_VERSION,
  });
});

it.each([
  ["manual", { method: "homebrew" as const, underService: false }, "ALLOWED" as const, "CONNECTED"],
  ["opted_out", { remote: "off" as const }, "OFF" as const, "CONNECTED"],
  ["disabled", { disabled: true, disabledReason: "state error" }, "ALLOWED" as const, "CONNECTED"],
  ["offline old guard", { guardVersion: 0 }, "ALLOWED" as const, "DISCONNECTED"],
])(
  "projects updateAvailable=false and badge=null for already-current %s hosts",
  async (_label, updateOverrides, policy, status) => {
    const update = {
      channel: 1 as const,
      remote: "allowed" as const,
      method: "self-replace" as const,
      underService: true,
      target: "x86_64-unknown-linux-musl",
      guardVersion: RELEASE_GUARD_VERSION,
      pendingAction: null,
      disabled: false,
      disabledReason: null,
      ...updateOverrides,
    };
    bindHostUpdates({
      release: async () => ({
        version: "1.1.0",
        available: true,
        artifacts: { [update.target]: "a".repeat(64) },
        digest: "d",
      }),
      live: () => (status === "CONNECTED" ? { connectionEpoch: 1, update } : null),
      send: () => false,
    });
    db.sandboxHost.findMany.mockResolvedValue([
      mockDeep<Prisma.SandboxHostGetPayload<{ include: { Updates: true } }>>({
        id: "h",
        userId: "u",
        createdAt: new Date(),
        status,
        connectionEpoch: 1,
        lastHeartbeatAt: new Date(),
        deletionRequestedAt: null,
        daemonVersion: "1.1.0",
        daemonUpdate: update,
        remoteUpdatePolicy: policy,
        Updates: [],
      }),
    ]);
    const view = await hostUpdateOverview("u", { limit: 10 });
    expect(view.hosts[0]).toMatchObject({
      updateAvailable: false,
      badge: null,
    });
  },
);
