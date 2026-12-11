import { describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: await (await import("../test/mock-prisma")).createMockPrisma(),
}));
const { default: prisma } = await import("@wssp/db");
const db = prisma as unknown as import("../test/mock-prisma").MockPrisma;
vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
const budget = vi.hoisted(() => vi.fn(async () => {}));
vi.mock("../sandbox/budgets", () => ({
  consumeSandboxWriteBudget: budget,
  consumeCreateConnectBudget: async () => {},
}));
/** The stored key row the real authenticator revalidates. */
function storeKey(mode: "ALL_OWNED" | "ALLOWLIST", scopes: readonly string[]) {
  db.sdkKey.findUnique.mockResolvedValue({
    id: `key-${mode}`,
    userId: "owner-1",
    kind: "API",
    ownSandboxesOnly: false,
    resourceMode: mode,
    poolMode: mode === "ALL_OWNED" ? "ALL_USABLE" : "SELECTED",
    scopes: [...scopes],
    revokedAt: null,
    expiresAt: null,
    HostAllowlist:
      mode === "ALL_OWNED" ? [] : [{ sandboxHostId: "h", SandboxHost: { userId: "owner-1" } }],
    RevisionAllowlist: mode === "ALL_OWNED" ? [] : [{ templateRevisionId: "r" }],
    PoolAllowlist: [],
    User: {
      banned: false,
      banExpires: null,
      twoFactorEnabled: true,
      createdAt: new Date("2020-01-01"),
      role: "user",
    },
  } as never);
}

const { visibleBuildWhere } = await import("./visibility");
const views = await import("./views");
const { loadBuildPrincipal } = await import("./principal");
const { sessionPrincipal } = await import("../sandbox/contracts");
const { SERVICE_SCOPES } = await import("../lib/service-scopes");

type Scope = (typeof SERVICE_SCOPES)[number];
function key(mode: "ALL_OWNED" | "ALLOWLIST", scopes: readonly Scope[] = SERVICE_SCOPES) {
  const principal = {
    kind: "sdkKey" as const,
    credentialKind: "API" as const,
    ownSandboxesOnly: false,
    ownerId: "owner-1",
    keyId: `key-${mode}`,
    expiresAt: null,
    resourceMode: mode,
    scopes: new Set<Scope>(scopes),
    allowedHostIds: mode === "ALL_OWNED" ? ("allOwned" as const) : new Set<string>(["h"]),
    allowedRevisionIds: mode === "ALL_OWNED" ? ("allOwned" as const) : new Set<string>(["r"]),
    allowedPoolIds: mode === "ALL_OWNED" ? ("allUsable" as const) : new Set<string>(),
  };
  return principal;
}
const NOTHING = { id: { in: [] } };

/** Rows a where-clause matches, evaluated in memory (the clause is flat). */
function matches(where: Record<string, unknown>, row: Record<string, unknown>): boolean {
  if ("id" in where && typeof where.id === "object") return false;
  return Object.entries(where).every(([field, value]) => row[field] === value);
}
const builds = [
  { id: "by-session", userId: "owner-1", principalKind: "session", authorizingKeyId: null },
  {
    id: "by-allowlist",
    userId: "owner-1",
    principalKind: "sdkKey",
    authorizingKeyId: "key-ALLOWLIST",
  },
  { id: "by-other-key", userId: "owner-1", principalKind: "sdkKey", authorizingKeyId: "key-other" },
  { id: "by-system", userId: "owner-1", principalKind: "system", authorizingKeyId: null },
  { id: "other-owner", userId: "owner-2", principalKind: "session", authorizingKeyId: null },
];
const visible = (where: Record<string, unknown>) =>
  builds.filter((row) => matches(where, row)).map((row) => row.id);

describe("visibleBuildWhere (r3 N20)", () => {
  it("a session sees every build of its owner, never another owner's", () => {
    const where = visibleBuildWhere(sessionPrincipal("owner-1"));
    expect(where).toEqual({ userId: "owner-1" });
    expect(visible(where)).toEqual(["by-session", "by-allowlist", "by-other-key", "by-system"]);
  });

  it("an ALL_OWNED key sees every build of its owner (session, other keys, system)", () => {
    const where = visibleBuildWhere(key("ALL_OWNED"));
    expect(visible(where)).toEqual(["by-session", "by-allowlist", "by-other-key", "by-system"]);
  });

  it("an ALLOWLIST key sees only builds it accepted itself", () => {
    const where = visibleBuildWhere(key("ALLOWLIST"));
    expect(where).toEqual({
      userId: "owner-1",
      principalKind: "sdkKey",
      authorizingKeyId: "key-ALLOWLIST",
    });
    expect(visible(where)).toEqual(["by-allowlist"]);
  });

  it("a key without either build-read scope sees nothing", () => {
    for (const mode of ["ALL_OWNED", "ALLOWLIST"] as const)
      expect(
        visibleBuildWhere(
          key(
            mode,
            SERVICE_SCOPES.filter((s) => s !== "templates:build" && s !== "templates:read"),
          ),
        ),
      ).toEqual(NOTHING);
  });

  it("a build principal sees no build through the routes", async () => {
    db.sandboxTemplateBuild.findFirst.mockResolvedValueOnce({
      id: "b1",
      userId: "owner-1",
      authorizingKeyId: null,
    } as never);
    const build = await loadBuildPrincipal(db as never, "b1", "owner-1");
    expect(build).not.toBeNull();
    expect(visibleBuildWhere(build!)).toEqual(NOTHING);
  });
});

describe("template-build entries require templates:build before any IO", () => {
  const withoutScope = () =>
    Object.assign(
      key(
        "ALL_OWNED",
        SERVICE_SCOPES.filter((s) => s !== "templates:build"),
      ),
      {},
    );
  const calls: [string, (p: never) => Promise<unknown>][] = [
    ["getTemplateBuild", (p) => views.getTemplateBuild(p, { id: "b1" })],
    ["listTemplateBuilds", (p) => views.listTemplateBuilds(p, {})],
    ["getTemplateBuildLogs", (p) => views.getTemplateBuildLogs(p, { id: "b1", step: 0 })],
    ["cancelTemplateBuild", (p) => views.cancelTemplateBuild(p, { id: "b1" })],
    [
      "createTemplateBuild",
      (p) =>
        views.createTemplateBuild(p, {
          idempotencyKey: "k",
          template: { slug: "t" },
          recipe: {},
          sandboxHostId: "h",
        }),
    ],
  ];
  for (const [name, call] of calls)
    it(`${name} refuses FORBIDDEN without the scope`, async () => {
      vi.clearAllMocks();
      const principal = withoutScope();
      storeKey("ALL_OWNED", [...principal.scopes]);
      await expect(call(principal as never)).rejects.toMatchObject({
        code: "FORBIDDEN",
        message: expect.not.stringContaining("inactive"),
      });
      expect(db.sdkKey.findUnique).toHaveBeenCalled();
      expect(db.sandboxTemplateBuild.findFirst).not.toHaveBeenCalled();
      expect(db.sandboxTemplateBuild.findMany).not.toHaveBeenCalled();
      expect(db.$transaction).not.toHaveBeenCalled();
      expect(budget).not.toHaveBeenCalled();
    });

  it("a visible-build miss is NOT_FOUND (cross-owner ids look absent)", async () => {
    vi.clearAllMocks();
    const principal = key("ALL_OWNED");
    storeKey("ALL_OWNED", SERVICE_SCOPES);
    db.sandboxTemplateBuild.findFirst.mockResolvedValue(null);
    await expect(views.getTemplateBuild(principal as never, { id: "b1" })).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
    expect(db.sandboxTemplateBuild.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          AND: [{ userId: "owner-1" }, { id: "b1" }],
        },
      }),
    );
  });
});

describe("getTemplateBuildFailureTail (owner-only projection, plan §5)", () => {
  it("returns the owner's failure tail as text through the session visibility rule", async () => {
    vi.clearAllMocks();
    db.sandboxTemplateBuild.findFirst.mockResolvedValue({
      failureTail: new TextEncoder().encode("E: Unable to locate package nope\n"),
    } as never);
    await expect(
      views.getTemplateBuildFailureTail(sessionPrincipal("owner-1"), { id: "b1" }),
    ).resolves.toEqual({ tail: "E: Unable to locate package nope\n" });
    expect(db.sandboxTemplateBuild.findFirst).toHaveBeenCalledWith({
      where: { AND: [{ userId: "owner-1" }, { id: "b1", userId: "owner-1" }] },
      select: { failureTail: true },
    });
  });

  it("returns null when the build kept no tail", async () => {
    vi.clearAllMocks();
    db.sandboxTemplateBuild.findFirst.mockResolvedValue({ failureTail: null } as never);
    await expect(
      views.getTemplateBuildFailureTail(sessionPrincipal("owner-1"), { id: "b1" }),
    ).resolves.toEqual({ tail: null });
  });

  it("is NOT_FOUND for a build the session cannot see", async () => {
    vi.clearAllMocks();
    db.sandboxTemplateBuild.findFirst.mockResolvedValue(null);
    await expect(
      views.getTemplateBuildFailureTail(sessionPrincipal("owner-1"), { id: "b1" }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  it("refuses every SDK key before any read, even an ALL_OWNED one", async () => {
    vi.clearAllMocks();
    storeKey("ALL_OWNED", SERVICE_SCOPES);
    await expect(
      views.getTemplateBuildFailureTail(key("ALL_OWNED") as never, { id: "b1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(db.sandboxTemplateBuild.findFirst).not.toHaveBeenCalled();
  });
});

const buildRow = {
  id: "b1",
  templateId: "t1",
  poolId: "owner-pool",
  requestedHostId: "owner-host",
  tag: "latest",
  principalKind: "sdkKey",
  state: "QUEUED",
  phase: null,
  stepIndex: -1,
  steps: [],
  recipeDigest: "a".repeat(64),
  buildDigest: "b".repeat(64),
  contextSha256: null,
  contextBytes: null,
  timeoutMinutes: 30,
  reservedMinutes: 30,
  chargedMinutes: null,
  defaultDiskGiB: 32,
  revisionId: null,
  cacheHitRevisionId: null,
  errorCode: null,
  errorDetail: null,
  failureStepIndex: null,
  failureExitCode: null,
  cancelRequestedAt: null,
  cleanupState: "PENDING",
  createdAt: new Date(0),
  updatedAt: new Date(0),
  completedAt: null,
} satisfies import("./visibility").TemplateBuildSummary;

it.each(["revisionId", "cacheHitRevisionId"] as const)(
  "reports actual published disk sizes for %s",
  async (field) => {
    db.sandboxTemplateRevision.findFirst.mockResolvedValueOnce({
      minDiskGiB: 34,
      defaultDiskGiB: 34,
    } as never);
    await expect(
      views.toTemplateBuildDetailDto("owner-1", { ...buildRow, [field]: "revision-1" }),
    ).resolves.toMatchObject({ minDiskGiB: 34, defaultDiskGiB: 34 });
    expect(db.sandboxTemplateRevision.findFirst).toHaveBeenCalledWith({
      where: { userId: "owner-1", id: "revision-1", templateId: buildRow.templateId },
      select: { minDiskGiB: true, defaultDiskGiB: true },
    });
  },
);

it("shows the planned default while the minimum is pending", async () => {
  await expect(views.toTemplateBuildDetailDto("owner-1", buildRow)).resolves.toMatchObject({
    minDiskGiB: null,
    defaultDiskGiB: 32,
  });
});

it.each(["revisionId", "cacheHitRevisionId"] as const)(
  "withholds start details if the SDK key is revoked during the %s lookup",
  async (field) => {
    const principal = key("ALL_OWNED");
    const { withAuthorityChange } = await import("@wssp/db/authority");
    const service = await import("./service");
    const accept = vi.spyOn(service, "acceptTemplateBuild").mockResolvedValueOnce({
      build: { ...buildRow, [field]: "revision-1" },
      joined: false,
      cacheHit: field === "cacheHitRevisionId",
      needsContext: false,
    });
    storeKey("ALL_OWNED", SERVICE_SCOPES);
    db.sandboxTemplateRevision.findFirst.mockImplementationOnce(
      () =>
        withAuthorityChange({ credentialId: principal.keyId }, async () => {
          db.sdkKey.findUnique.mockResolvedValue(null);
          return { minDiskGiB: 32, defaultDiskGiB: 32 };
        }) as never,
    );
    try {
      await expect(
        views.createTemplateBuild(
          principal,
          { idempotencyKey: "k", template: { id: "t" }, recipe: {}, sandboxHostId: "h" },
          true,
        ),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      expect(accept).toHaveBeenCalledOnce();
    } finally {
      accept.mockRestore();
      storeKey("ALL_OWNED", SERVICE_SCOPES);
    }
  },
);

it.each(["templates:read", "templates:build"] as const)(
  "%s reads builds with the same placement DTO and ALLOWLIST visibility",
  async (scope) => {
    vi.clearAllMocks();
    const principal = key("ALLOWLIST", [scope]);
    storeKey("ALLOWLIST", [scope]);
    db.sandbox.findMany.mockResolvedValue([]);
    db.sandboxTemplateBuild.findFirst.mockResolvedValue(buildRow as never);
    db.sandboxTemplateBuild.findMany.mockResolvedValue([buildRow] as never);
    const get =
      scope === "templates:build" ? views.getTemplateBuild : views.getTemplateBuildForRead;
    const list =
      scope === "templates:build" ? views.listTemplateBuilds : views.listTemplateBuildsForRead;
    const dto = await get(principal, { id: "b1" });
    expect(dto).toMatchObject({ poolId: "owner-pool", hostId: "owner-host" });
    // The list carries the same DTO minus the detail-only placement diagnostics.
    const { placement: _detailOnly, ...summary } = dto;
    expect(await list(principal, {})).toMatchObject({ items: [summary], nextCursor: null });
    const visibility = {
      userId: "owner-1",
      principalKind: "sdkKey",
      authorizingKeyId: "key-ALLOWLIST",
    };
    expect(visibleBuildWhere(principal)).toEqual(visibility);
    expect(db.sandboxTemplateBuild.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { AND: [visibility, { id: "b1" }] },
      }),
    );
    expect(db.sandboxTemplateBuild.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { AND: [{ AND: [visibility] }] },
        take: 21,
      }),
    );
  },
);

it("read procedures refuse a key with neither scope", async () => {
  const principal = key("ALL_OWNED", []);
  storeKey("ALL_OWNED", []);
  await expect(views.getTemplateBuildForRead(principal, { id: "b1" })).rejects.toMatchObject({
    code: "FORBIDDEN",
  });
  await expect(views.listTemplateBuildsForRead(principal, {})).rejects.toMatchObject({
    code: "FORBIDDEN",
  });
});

describe("detail placement projection", () => {
  const failure = {
    attempt: 0,
    hostId: "host-a",
    errorCode: "guest_network_unavailable",
    at: "2026-12-07T12:00:00.000Z",
  };
  const placing = (poolId: string | null = null) => ({
    id: "b1",
    userId: "owner-1",
    state: "PLACING",
    poolId,
    requestedHostId: "host-a",
    buildSandboxId: "vm1",
    placementAttempt: 1,
    placementFailures: [failure],
    cancelRequestedAt: null,
  });
  const setup = () => {
    vi.clearAllMocks();
    db.$transaction.mockImplementation(async (work: (tx: typeof db) => Promise<unknown>) =>
      work(db),
    );
    db.sandboxTemplateBuild.findFirst.mockResolvedValue({ ...placing(), buildSandboxId: null });
    db.sandbox.findFirst.mockResolvedValue({ sandboxHostId: "host-b", state: "PROVISIONING" });
    db.sandboxHost.findMany.mockResolvedValue([
      { id: "host-a", label: "Halo 1" },
      { id: "host-b", label: "Halo 0" },
    ]);
  };
  it("shows the current VM and failed host labels in detail, without a pool host scan", async () => {
    setup();
    const { buildPlacementView } = await import("./placement-view");
    await expect(buildPlacementView(sessionPrincipal("owner-1"), "b1")).resolves.toEqual({
      attempt: 1,
      maxAttempts: 3,
      failures: [{ ...failure, hostLabel: "Halo 1" }],
      host: { id: "host-b", label: "Halo 0" },
      waiting: false,
      hosts: null,
      otherHostReasons: [],
    });
    expect(db.sandboxPool.findFirst).not.toHaveBeenCalled();
    expect(db.sandbox.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({ where: expect.objectContaining({ buildAttempt: 1 }) }),
    );
  });
  it("redacts identities when the viewer cannot see them", async () => {
    setup();
    db.sandboxHost.findMany.mockResolvedValue([]);
    const { buildPlacementView } = await import("./placement-view");
    await expect(buildPlacementView(sessionPrincipal("owner-1"), "b1")).resolves.toMatchObject({
      failures: [{ hostId: null, hostLabel: null }],
      host: { id: null, label: null },
    });
  });
  it("reports a capacity wait, with no hosts for a pool the viewer no longer sees", async () => {
    setup();
    db.sandboxTemplateBuild.findFirst.mockResolvedValue(placing("pool-a"));
    db.sandboxPool.findFirst.mockResolvedValue(null);
    db.sandbox.findFirst.mockResolvedValue({ sandboxHostId: null, state: "WAITING_FOR_CAPACITY" });
    const { buildPlacementView } = await import("./placement-view");
    await expect(buildPlacementView(sessionPrincipal("owner-1"), "b1")).resolves.toMatchObject({
      waiting: true,
      host: null,
      hosts: null,
      otherHostReasons: [],
    });
  });
  it("requires hosts:read even for the pool owner's current and failed hosts", async () => {
    setup();
    db.sandboxTemplateBuild.findFirst.mockResolvedValue(placing("pool-a"));
    db.sandboxPool.findFirst.mockResolvedValue({ userId: "owner-1" });
    db.sandboxHost.findMany.mockResolvedValue([]);
    const { buildPlacementView } = await import("./placement-view");
    const result = await buildPlacementView(
      key("ALL_OWNED", ["templates:build", "pools:read"]),
      "b1",
    );
    expect(result).toMatchObject({
      host: { id: null, label: null },
      failures: [{ hostId: null, hostLabel: null }],
    });
    expect(db.sandboxHost.findMany).not.toHaveBeenCalled();
  });
  it("intersects the host identity lookup with the viewer's own host allowlist", async () => {
    setup();
    const { buildPlacementView } = await import("./placement-view");
    await buildPlacementView(key("ALLOWLIST", ["templates:build", "hosts:read"]), "b1");
    const query = db.sandboxHost.findMany.mock.calls[0]![0];
    expect(query.where.AND).toContainEqual({
      OR: [{ userId: { not: "owner-1" } }, { id: { in: ["h"] } }],
    });
  });
  it("degrades diagnostic failures without taking the placement lock", async () => {
    setup();
    db.sandboxTemplateBuild.findFirst
      .mockResolvedValueOnce(placing("pool-a"))
      .mockRejectedValueOnce(new Error("diagnostics unavailable"));
    db.sandboxPool.findFirst.mockResolvedValue({ userId: "owner-1" });
    db.sandbox.findFirst.mockResolvedValue({ sandboxHostId: null, state: "WAITING_FOR_CAPACITY" });
    const { buildPlacementView } = await import("./placement-view");
    await expect(buildPlacementView(sessionPrincipal("owner-1"), "b1")).resolves.toMatchObject({
      waiting: true,
      hosts: null,
      otherHostReasons: [],
    });
    expect(db.$queryRaw).not.toHaveBeenCalled();
  });
  it("omits expensive placement from the list DTO projection", () => {
    const row = {
      id: "b1",
      steps: [],
      errorCode: null,
      contextBytes: null,
      createdAt: new Date(),
      updatedAt: new Date(),
      cancelRequestedAt: null,
      completedAt: null,
    };
    expect(views.toTemplateBuildDto(row as never)).not.toHaveProperty("placement");
    expect(views.buildViewSelect).not.toHaveProperty("placementFailures");
  });
});

it("reads effective egress only from the current placement attempt", async () => {
  db.$queryRaw.mockResolvedValueOnce([{ buildId: "b1", egressModeReason: "NODE_POLICY" }]);
  expect(await views.buildEgressModeReasons("owner-1", ["b1"])).toEqual(
    new Map([["b1", "node_policy"]]),
  );
  const [parts] = db.$queryRaw.mock.calls.at(-1)!;
  expect(parts.join("?")).toContain('s."buildAttempt" = b."placementAttempt"');
  expect(parts.join("?")).toContain('s."buildId" = b.id');
});
