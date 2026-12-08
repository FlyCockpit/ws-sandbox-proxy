import { INCUS_TESTED_SERIES } from "@wssp/sandbox-contracts";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/queue", () => ({ redisConnection: null }));
vi.mock("@wssp/env/server", () => ({ env: {}, ADMIN_EMAILS: new Set<string>() }));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
const { default: db } = await import("@wssp/db");
const { getHost, listHosts } = await import("./hosts");
const health = {
  enabled: true,
  lastPassUnixMs: 123,
  verified: 2,
  drift: 1,
  inconclusive: 0,
  foreign: 0,
  absent: 0,
  pending: 3,
  reportedAt: "2030-01-01T00:00:00.000Z",
};
describe("owner host reconciler-health projection", () => {
  beforeEach(() => vi.clearAllMocks());
  it.each([health, null, { ...health, unexpected: "private" }])(
    "discloses only a validated bounded report, preserving owner scope",
    async (report) => {
      db.sandboxHost.findMany.mockResolvedValue([
        {
          id: "host-1",
          draining: false,
          liveCount: 0,
          memoryReservedMiB: 0,
          vcpuReserved: 0,
          rootCount: 0,
          StoragePools: [],
          egressEnforcement: false,
          createdAt: new Date("2030-01-01"),
          policyReconcilerHealth: report,
        },
      ] as never);
      const result = await listHosts({ kind: "session", ownerId: "owner-1" }, { limit: 10 });
      expect(db.sandboxHost.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { AND: [{ userId: "owner-1" }] },
          take: 11,
        }),
      );
      expect(result.items[0]).not.toHaveProperty("capabilities");
      expect(result.items[0]).not.toHaveProperty("policyReconcilerHealth");
      expect(result.items[0]).not.toHaveProperty("privateMetadata");
      expect(result.items[0]!.egressEnforcement).toBe(false);
      if (report === health) expect(result.items[0]!.policyReconciler).toEqual(health);
      else expect(result.items[0]).not.toHaveProperty("policyReconciler");
    },
  );
});
it("projects only the last fifty audit metadata rows to the host owner's dashboard", async () => {
  db.sandboxHost.findFirst.mockResolvedValue({
    id: "host",
    userId: "owner",
    StoragePools: [],
    createdAt: new Date(),
    policyReconcilerHealth: null,
  } as never);
  const createdAt = new Date();
  db.hostAuditEvent.findMany.mockResolvedValue([
    {
      id: "a",
      createdAt,
      actor: "AGENT",
      kind: "COMMAND",
      program: "sh",
      state: null,
      sdkKeyId: "k",
    },
    {
      id: "p",
      createdAt,
      actor: "PERSON",
      kind: "POLICY_LOWER",
      program: null,
      state: null,
      sdkKeyId: null,
    },
  ] as never);
  db.sdkKey.findMany.mockResolvedValue([
    { id: "k", kind: "AGENT_TOKEN", name: "ci-bot", McpGrant: null },
  ] as never);
  const { getHost } = await import("./hosts");
  const result = await getHost({ kind: "session", ownerId: "owner" }, { id: "host" });
  // The credential id itself is never projected; only its display label.
  expect(result.recentAudit).toEqual([
    {
      id: "a",
      createdAt,
      actor: "AGENT",
      kind: "COMMAND",
      program: "sh",
      state: null,
      credential: { kind: "AGENT_TOKEN", name: "ci-bot" },
    },
    {
      id: "p",
      createdAt,
      actor: "PERSON",
      kind: "POLICY_LOWER",
      program: null,
      state: null,
      credential: null,
    },
  ]);
  expect(db.hostAuditEvent.findMany).toHaveBeenCalledWith({
    where: { userId: "owner", sandboxHostId: "host" },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 50,
    select: {
      id: true,
      createdAt: true,
      actor: true,
      kind: true,
      program: true,
      state: true,
      sdkKeyId: true,
    },
  });
  expect(db.sdkKey.findMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: { id: { in: ["k"] }, userId: "owner" } }),
  );
});

it("projects only the owner's node-reported agent access", async () => {
  const { bindHostAccess } = await import("../host-access");
  const { mockDeep } = await import("vitest-mock-extended");
  const bridge = mockDeep<import("../host-access").HostAccessBridge>();
  bridge.read.mockReturnValue({
    hostCommands: true,
    hostFiles: false,
    agentPolicyRevision: 1,
    lowerPending: false,
  });
  bindHostAccess(bridge);
  try {
    db.sandboxHost.findMany.mockResolvedValue([
      { id: "h", userId: "owner", StoragePools: [], createdAt: new Date() },
    ] as never);
    const result = await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 });
    expect(result.items[0]!.agentAccess).toEqual({
      owned: true,
      hostCommands: true,
      hostFiles: false,
    });
    db.sandboxHost.findMany.mockResolvedValue([
      { id: "h", userId: "someone-else", StoragePools: [], createdAt: new Date() },
    ] as never);
    const foreign = await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 });
    expect(foreign.items[0]!.agentAccess).toEqual({ owned: false });
  } finally {
    bindHostAccess(null);
  }
});

it.each(["list", "get"] as const)(
  "%s returns without waiting for an unresolved release fetch",
  async (operation) => {
    const { bindHostUpdates } = await import("../host-updates");
    const release = vi.fn(
      () => new Promise<import("../host-update-rules").HostUpdateRelease>(() => {}),
    );
    bindHostUpdates({ release, live: () => null, send: () => false });
    const row = {
      id: "h",
      userId: "owner",
      StoragePools: [],
      Updates: [],
      createdAt: new Date(),
      daemonVersion: "1.0.0",
    };
    db.sandboxHost.findMany.mockResolvedValue([row] as never);
    db.sandboxHost.findFirst.mockResolvedValue(row as never);
    db.hostAuditEvent.findMany.mockResolvedValue([]);
    const { getHost } = await import("./hosts");
    const result =
      operation === "list"
        ? (await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 })).items[0]
        : await getHost({ kind: "session", ownerId: "owner" }, { id: "h" });
    expect(result?.update.availableVersion).toBeNull();
    expect(release).toHaveBeenCalledOnce();
  },
);

it.each([
  [null, "ALLOWED", "manual"],
  [{ method: "homebrew" }, "ALLOWED", "manual"],
  [{ method: "cargo" }, "ALLOWED", "manual"],
  [{ method: "unknown" }, "ALLOWED", "manual"],
  [{ target: "aarch64-apple-darwin" }, "ALLOWED", "manual"],
  [{ underService: false }, "ALLOWED", "manual"],
  [{ remote: "off" }, "ALLOWED", "opted_out"],
  [{}, "OFF", "opted_out"],
  [{ disabled: true, disabledReason: "state unavailable" }, "ALLOWED", "disabled"],
  [{ guardVersion: 0 }, "ALLOWED", "guard"],
  [{}, "ALLOWED", "available"],
] as const)(
  "projects %j / %s as %s instead of unconditional availability",
  async (changed, policy, badge) => {
    const { bindHostUpdates } = await import("../host-updates");
    const release = {
      version: "1.1.0",
      available: true,
      artifacts: { "x86_64-unknown-linux-musl": "a".repeat(64) },
      digest: "d",
    };
    bindHostUpdates({
      release: async () => release,
      cachedRelease: () => release,
      live: () => null,
      send: () => false,
    });
    db.sandboxHost.findMany.mockResolvedValue([
      {
        id: "h",
        userId: "owner",
        StoragePools: [],
        Updates: [],
        createdAt: new Date(),
        daemonVersion: "1.0.0",
        remoteUpdatePolicy: policy,
        daemonUpdate:
          changed === null
            ? null
            : {
                channel: 1,
                remote: "allowed",
                method: "self-replace",
                underService: true,
                target: "x86_64-unknown-linux-musl",
                guardVersion: 2,
                ...changed,
              },
      },
    ] as never);
    const result = await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 });
    expect(result.items[0]?.update).toMatchObject({
      badge,
      availableVersion: badge === "available" ? "1.1.0" : null,
    });
    expect(result.items[0]).not.toHaveProperty("daemonUpdate");
    expect(result.items[0]).not.toHaveProperty("remoteUpdatePolicy");
  },
);

it("omits the update badge when the cached release lacks an artifact for the host target", async () => {
  const { bindHostUpdates } = await import("../host-updates");
  const release = {
    version: "1.1.0",
    available: true,
    artifacts: { "aarch64-unknown-linux-musl": "b".repeat(64) },
    digest: "d",
  };
  bindHostUpdates({
    release: async () => release,
    cachedRelease: () => release,
    live: () => null,
    send: () => false,
  });
  const hostRow = {
    id: "h",
    userId: "owner",
    StoragePools: [],
    Updates: [],
    createdAt: new Date(),
    daemonVersion: "1.0.0",
    remoteUpdatePolicy: "ALLOWED",
    daemonUpdate: {
      channel: 1,
      remote: "allowed",
      method: "self-replace",
      underService: true,
      target: "x86_64-unknown-linux-musl",
      guardVersion: 2,
    },
  };
  db.sandboxHost.findMany.mockResolvedValue([hostRow] as never);
  db.sandboxHost.findFirst.mockResolvedValue(hostRow as never);
  db.sandbox.findMany.mockResolvedValue([] as never);
  db.hostAuditEvent.findMany.mockResolvedValue([] as never);
  const listed = await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 });
  expect(listed.items[0]?.update).toMatchObject({ badge: null, availableVersion: null });
  const detail = await getHost({ kind: "session", ownerId: "owner" }, { id: "h" });
  expect(detail.update).toMatchObject({ badge: null, availableVersion: null });
});

it.each([
  [null, null],
  ["999.0", false],
  ["7.6-rc1", false],
  [INCUS_TESTED_SERIES[0]!, true],
  [`${INCUS_TESTED_SERIES[0]!}.3`, true],
] as const)("projects Incus %j as tested=%j (a warning, never a gate)", async (version, tested) => {
  db.sandboxHost.findMany.mockResolvedValue([
    {
      id: "h",
      userId: "owner",
      StoragePools: [],
      Updates: [],
      createdAt: new Date(),
      daemonIncusVersion: version,
    },
  ] as never);
  const result = await listHosts({ kind: "session", ownerId: "owner" }, { limit: 10 });
  expect(result.items[0]).toMatchObject({
    daemonIncusVersion: version,
    incusVersionTested: tested,
  });
});
