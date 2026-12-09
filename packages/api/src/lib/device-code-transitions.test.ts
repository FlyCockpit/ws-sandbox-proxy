import { beforeEach, expect, it, vi } from "vitest";
import { deviceRow, deviceStore, gate } from "./device-code-test-harness";

vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {}, QUEUE_NAMES: {} }));
vi.mock("@wssp/db", async () => ({
  default: await (await import("../test/mock-prisma")).createMockPrisma(),
}));
const { default: prisma } = await import("@wssp/db");
const { transitionDeviceCode } = await import("./device-code-transitions");
let store: ReturnType<typeof deviceStore>;
const decide = (action: "claim" | "approve" | "deny", userId = "user-1") =>
  transitionDeviceCode({
    userCode: "ABCD-EFGH",
    ...(action === "claim" ? {} : { deviceRequestId: "code-1" }),
    userId,
    action,
    intent: { kind: "create" },
    sessionId: userId === "user-1" ? "approver-session" : "second-session",
  });
beforeEach(() => {
  vi.mocked(prisma.sandboxPool.findMany).mockReset().mockResolvedValue([]);
  vi.mocked(prisma.sandboxPool.findFirst).mockReset().mockResolvedValue(null);
  vi.mocked(prisma.user.count).mockReset().mockResolvedValue(1);
  store = deviceStore();
  Object.assign(prisma, store.db);
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending" }));
  store.state.user.set("user-1", { id: "user-1" });
  store.state.user.set("user-2", { id: "user-2" });
  store.state.session.set("second-session", {
    id: "second-session",
    userId: "user-2",
    expiresAt: new Date("2099-01-01"),
    impersonatedBy: null,
  });
  store.state.session.set("approver-session", {
    id: "approver-session",
    userId: "user-1",
    expiresAt: new Date("2099-01-01"),
    impersonatedBy: null,
  });
});

const approveLogin = (scope: string, chosen: unknown, confirmWiden?: boolean) => {
  store.state.deviceCode.set(
    "code-1",
    deviceRow({ status: "pending", scope, enrollmentIntent: null }),
  );
  return transitionDeviceCode({
    userCode: "ABCDEFGH",
    userId: "user-1",
    sessionId: "approver-session",
    action: "approve",
    grant: chosen,
    confirmWiden,
  });
};

it.each([undefined, false])(
  "refuses unconfirmed widening (%s) before any transaction",
  async (confirm) => {
    await expect(
      approveLogin(
        "user-login access:read own-only limit:1 expires:1",
        { ...grant, access: "write" },
        confirm,
      ),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      data: {
        code: "user_login.widens_request",
        widened: ["access", "ownSandboxesOnly", "maxLiveSandboxes", "expiresInDays"],
      },
    });
    expect(store.db.$transaction).not.toHaveBeenCalled();
    expect(store.state.deviceCode.get("code-1")).toMatchObject({ status: "pending" });
    expect(store.state.deviceCode.get("code-1")?.loginGrant).toBeUndefined();
  },
);

it("explicit confirmation stores exactly the wider chosen grant", async () => {
  const chosen = { ...grant, access: "write", maxLiveSandboxes: null };
  await approveLogin("user-login access:read own-only limit:1 expires:1", chosen, true);
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    loginGrant: chosen,
    enrollmentIntent: null,
  });
});

it.each([undefined, true])("narrowing needs no confirmation (%s)", async (confirm) => {
  const chosen = { ...grant, ownSandboxesOnly: true, maxLiveSandboxes: 1, expiresInDays: 1 };
  await approveLogin("user-login access:write limit:3 expires:90", chosen, confirm);
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    loginGrant: chosen,
  });
});

it("resolves requested slugs to IDs before comparing the selected grant", async () => {
  const pool = {
    id: "pool-1",
    slug: "build",
    label: "Build",
    userId: "user-1",
    User: { id: "user-1", name: "Owner" },
  };
  vi.mocked(prisma.sandboxPool.findMany)
    .mockResolvedValueOnce([{ id: pool.id, slug: pool.slug, userId: pool.userId }] as never)
    .mockResolvedValueOnce([pool] as never)
    .mockResolvedValueOnce([pool] as never)
    .mockResolvedValueOnce([{ id: pool.id }] as never);
  vi.mocked(prisma.sandboxPool.findFirst).mockResolvedValue({ userId: "user-1" } as never);
  const chosen = { ...grant, poolMode: "SELECTED", poolIds: ["pool-1"] };
  await approveLogin("user-login pools:build", chosen);
  expect(store.state.deviceCode.get("code-1")?.loginGrant).toEqual(chosen);
  expect(prisma.sandboxPool.findMany).toHaveBeenCalledTimes(4);
});

it.each(["user-login pools:missing", "user-login pools:ambiguous"])(
  "unresolved or ambiguous refs cannot silently authorize selected pools (%s)",
  async (scope) => {
    vi.mocked(prisma.sandboxPool.findMany).mockResolvedValue([
      { id: "shared-1", slug: "ambiguous", userId: "other-1", User: { name: "Other" } },
      { id: "shared-2", slug: "ambiguous", userId: "other-2", User: { name: "Other" } },
    ] as never);
    vi.mocked(prisma.sandboxPool.findFirst).mockResolvedValue({ userId: "user-1" } as never);
    await expect(
      approveLogin(scope, { ...grant, poolMode: "SELECTED", poolIds: ["pool-1"] }),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      data: { code: "user_login.widens_request", widened: ["pools"] },
    });
    expect(store.db.$transaction).not.toHaveBeenCalled();
  },
);

it("all-usable pools widen an explicit pool request even with no other changes", async () => {
  await expect(approveLogin("user-login pools:build", grant)).rejects.toMatchObject({
    data: { code: "user_login.widens_request", widened: ["pools"] },
  });
  expect(store.db.$transaction).not.toHaveBeenCalled();
});

it("confirmation permits all-usable pools beyond an unresolved requested pool", async () => {
  await approveLogin("user-login pools:missing", grant, true);
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    loginGrant: grant,
  });
});

it("a selected subset of requested pools narrows without confirmation", async () => {
  const pools = [
    {
      id: "pool-1",
      slug: "build",
      label: "Build",
      userId: "user-1",
      User: { id: "user-1", name: "Owner" },
    },
    {
      id: "pool-2",
      slug: "gpu",
      label: "GPU",
      userId: "user-1",
      User: { id: "user-1", name: "Owner" },
    },
  ];
  vi.mocked(prisma.sandboxPool.findMany)
    .mockResolvedValueOnce(pools.map(({ id, slug, userId }) => ({ id, slug, userId })) as never)
    .mockResolvedValueOnce(pools as never)
    .mockResolvedValueOnce(pools as never)
    .mockResolvedValueOnce(pools.map(({ id }) => ({ id })) as never);
  vi.mocked(prisma.sandboxPool.findFirst).mockResolvedValue({ userId: "user-1" } as never);
  const chosen = { ...grant, poolMode: "SELECTED", poolIds: ["pool-2"] };
  await approveLogin("user-login pools:build,gpu", chosen);
  expect(store.state.deviceCode.get("code-1")?.loginGrant).toEqual(chosen);
});

it("confirmation is harmless on a host approval", async () => {
  await transitionDeviceCode({
    userCode: "ABCDEFGH",
    userId: "user-1",
    sessionId: "approver-session",
    action: "approve",
    intent: { kind: "create" },
    confirmWiden: true,
  });
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    enrollmentIntent: "create",
  });
  expect(store.state.deviceCode.get("code-1")?.loginGrant).toBeUndefined();
  expect(prisma.sandboxPool.findMany).not.toHaveBeenCalled();
});
it.each(["approve", "deny"] as const)(
  "interleaved %s cannot overwrite a committed opposite decision",
  async (action) => {
    const reached = gate(),
      release = gate();
    let first = true;
    store.hooks.beforeLock = async () => {
      if (first) {
        first = false;
        reached.open();
        await release.promise;
      }
    };
    const delayed = decide(action);
    await reached.promise;
    await decide(action === "approve" ? "deny" : "approve");
    release.open();
    await expect(delayed).rejects.toMatchObject({
      code: "CONFLICT",
      data: { deviceRequestState: "used" },
    });
    expect(store.state.deviceCode.get("code-1")?.status).toBe(
      action === "approve" ? "denied" : "approved",
    );
  },
);
it("competing claims cannot change the winning owner", async () => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", userId: null }));
  const results = await Promise.allSettled([decide("claim"), decide("claim", "user-2")]);
  expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  expect(store.state.deviceCode.get("code-1")?.userId).toBe("user-1");
});
it("approval persists exactly the displayed replacement identity", async () => {
  await transitionDeviceCode({
    userCode: "ABCDEFGH",
    userId: "user-1",
    sessionId: "approver-session",
    action: "approve",
    intent: { kind: "replace", hostId: "host-reviewed" },
  });
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    enrollmentIntent: "replace",
    replaceHostId: "host-reviewed",
  });
});
it.each(["claim", "approve", "deny"] as const)("expiry after waiting blocks %s", async (action) => {
  store.hooks.beforeLock = async () => {
    store.now = new Date("2026-07-01T00:11:00Z");
  };
  await expect(decide(action)).rejects.toMatchObject({
    code: "CONFLICT",
    data: { deviceRequestState: "expired" },
  });
  expect(store.state.deviceCode.get("code-1")?.status).toBe("pending");
});
it("unclaimed approval and missing requests cannot succeed", async () => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", userId: null }));
  await expect(decide("approve")).rejects.toMatchObject({ code: "BAD_REQUEST" });
  store.state.deviceCode.clear();
  await expect(decide("claim")).rejects.toMatchObject({ code: "CONFLICT" });
});

it("unknown and expired claim failures share the same CONFLICT message", async () => {
  store.state.deviceCode.clear();
  const unknown = await decide("claim").catch((error: { message?: string }) => error);
  store.state.deviceCode.set(
    "code-1",
    deviceRow({ status: "pending", userId: null, expiresAt: new Date("2026-06-01") }),
  );
  store.hooks.beforeLock = async () => {
    store.now = new Date("2026-07-01T00:11:00Z");
  };
  const expired = await decide("claim").catch((error: { message?: string }) => error);
  expect(unknown).toMatchObject({
    code: "CONFLICT",
    message: "Device request is no longer available.",
    data: { deviceRequestState: "unavailable" },
  });
  expect(expired).toMatchObject({
    code: "CONFLICT",
    message: "Device request is no longer available.",
    data: { deviceRequestState: "unavailable" },
  });
});

it("a stale decision cannot approve a recycled user code, even for the same owner", async () => {
  store.state.deviceCode.clear();
  store.state.deviceCode.set("code-2", deviceRow({ id: "code-2", status: "pending" }));
  await expect(decide("approve")).rejects.toMatchObject({
    data: { deviceRequestState: "unavailable" },
  });
  expect(store.state.deviceCode.get("code-2")?.status).toBe("pending");
});

it("a different owner cannot learn whether a request was already used", async () => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "approved" }));
  await expect(decide("claim")).rejects.toMatchObject({ data: { deviceRequestState: "used" } });
  await expect(decide("claim", "user-2")).rejects.toMatchObject({
    data: { deviceRequestState: "unavailable" },
  });
});

it("concurrent same-owner claims succeed idempotently and Deny remains available", async () => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", userId: null }));
  const reached = gate(),
    release = gate();
  let first = true;
  store.hooks.beforeLock = async () => {
    if (first) {
      first = false;
      reached.open();
      await release.promise;
    }
  };
  const delayed = decide("claim");
  await reached.promise;
  await expect(decide("claim")).resolves.toEqual({ success: true, deviceRequestId: "code-1" });
  release.open();
  await expect(delayed).resolves.toEqual({ success: true, deviceRequestId: "code-1" });
  await expect(decide("claim")).resolves.toEqual({ success: true, deviceRequestId: "code-1" });
  await expect(decide("deny")).resolves.toEqual({ success: true, deviceRequestId: "code-1" });
  expect(store.state.deviceCode.get("code-1")?.status).toBe("denied");
  expect(store.events).not.toContain("lock:user:user-1");
});

it.each(["P2034", "40P01", "40001"])(
  "claim maps %s to a retryable device outcome",
  async (code) => {
    store.db.$transaction.mockRejectedValueOnce({ code });
    await expect(decide("claim")).rejects.toMatchObject({
      code: "SERVICE_UNAVAILABLE",
      data: { deviceFlowError: "authorization_pending" },
    });
  },
);

const grant = {
  access: "read",
  templates: false,
  templatesRetire: false,
  credentialsRead: false,
  credentialsWrite: false,
  credentialsUse: "none",
  credentialIds: [],
  poolMode: "ALL_USABLE",
  poolIds: [],
  ownSandboxesOnly: false,
  maxLiveSandboxes: 3,
  expiresInDays: 30,
  name: "wssp login",
} as const;

it("user-login approval stores exactly the chosen grant and no enrollment intent", async () => {
  store.state.deviceCode.set(
    "code-1",
    deviceRow({ status: "pending", scope: "user-login", enrollmentIntent: null }),
  );
  await transitionDeviceCode({
    userCode: "ABCDEFGH",
    userId: "user-1",
    action: "approve",
    grant,
    sessionId: "approver-session",
  });
  expect(store.state.deviceCode.get("code-1")).toMatchObject({
    status: "approved",
    enrollmentIntent: null,
    loginGrant: grant,
  });
});

it.each([
  ["user-login row with an intent", "user-login", { intent: { kind: "create" } as const }],
  ["user-login row without a grant", "user-login", {}],
  ["host row with a grant", "host-slug:desk-01", { intent: { kind: "create" } as const, grant }],
  ["host row with only a grant", "host-slug:desk-01", { grant }],
  ["row of neither kind", "openid", { grant }],
  ["malformed extended user-login scope", "user-login access:admin", { grant }],
])("approval refuses a %s", async (_name, scope, decision) => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", scope }));
  await expect(
    transitionDeviceCode({
      userCode: "ABCDEFGH",
      userId: "user-1",
      action: "approve",
      ...decision,
    }),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  expect(store.state.deviceCode.get("code-1")?.status).toBe("pending");
});

it.each([
  { ...grant, poolMode: "SELECTED", poolIds: [] },
  { ...grant, poolIds: ["pool-1"] },
  { ...grant, expiresInDays: 0 },
  { ...grant, maxLiveSandboxes: 1001 },
  { ...grant, name: " " },
  { ...grant, scopes: ["hosts:execute"] },
])("user-login approval refuses an invalid grant %#", async (invalid) => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", scope: "user-login" }));
  await expect(
    transitionDeviceCode({
      userCode: "ABCDEFGH",
      userId: "user-1",
      action: "approve",
      grant: invalid,
    }),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  expect(store.state.deviceCode.get("code-1")?.status).toBe("pending");
});

it.each(["claim", "approve"] as const)(
  "refuses user-login %s from a revoked browser session",
  async (action) => {
    store.state.deviceCode.set(
      "code-1",
      deviceRow({
        status: "pending",
        scope: "user-login",
        userId: action === "claim" ? null : "user-1",
      }),
    );
    store.state.session.clear();
    await expect(
      transitionDeviceCode({
        userCode: "ABCDEFGH",
        userId: "user-1",
        sessionId: "approver-session",
        action,
        grant,
      }),
    ).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(store.state.deviceCode.get("code-1")).toMatchObject({
      status: "pending",
      userId: action === "claim" ? null : "user-1",
    });
  },
);

it("takes the owner and session locks before approving a CLI login", async () => {
  store.state.deviceCode.set("code-1", deviceRow({ status: "pending", scope: "user-login" }));
  await transitionDeviceCode({
    userCode: "ABCDEFGH",
    userId: "user-1",
    sessionId: "approver-session",
    action: "approve",
    grant,
  });
  expect(store.events.indexOf("share:user:user-1")).toBeLessThan(
    store.events.indexOf("share:session:approver-session"),
  );
  expect(store.events.indexOf("share:session:approver-session")).toBeLessThan(
    store.events.indexOf("lock:deviceCode:code-1"),
  );
});

it.each(["claim", "approve", "deny"] as const)(
  "refuses host-enrollment %s from a revoked browser session before changing the code",
  async (action) => {
    store.state.deviceCode.set(
      "code-1",
      deviceRow({ status: "pending", userId: action === "claim" ? null : "user-1" }),
    );
    store.state.session.clear();
    await expect(decide(action)).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(store.state.deviceCode.get("code-1")).toMatchObject({
      status: "pending",
      userId: action === "claim" ? null : "user-1",
    });
  },
);

it("takes the owner and live-session locks before approving a host enrollment", async () => {
  await decide("approve");
  expect(store.events.indexOf("share:user:user-1")).toBeLessThan(
    store.events.indexOf("share:session:approver-session"),
  );
  expect(store.events.indexOf("share:session:approver-session")).toBeLessThan(
    store.events.indexOf("lock:deviceCode:code-1"),
  );
});

it.each([undefined, false])(
  "unrequested template authoring needs confirmation (%s)",
  async (confirm) => {
    await expect(
      approveLogin(
        "user-login access:write",
        { ...grant, access: "write", templates: true },
        confirm,
      ),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      data: { code: "user_login.widens_request", widened: ["templates"] },
    });
    expect(store.db.$transaction).not.toHaveBeenCalled();
  },
);

it.each([
  ["user-login access:write", true],
  ["user-login access:write templates", undefined],
] as const)("stores opted-in authoring with request %s", async (scope, confirm) => {
  const chosen = { ...grant, access: "write", templates: true };
  await approveLogin(scope, chosen, confirm);
  expect(store.state.deviceCode.get("code-1")?.loginGrant).toEqual(chosen);
});

it("refuses read with template authoring even with widening confirmation", async () => {
  await expect(
    approveLogin("user-login", { ...grant, templates: true }, true),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  expect(store.db.$transaction).not.toHaveBeenCalled();
});

it.each([
  ["templatesRetire", "templates-retire"],
  ["credentialsRead", "credentials:read"],
  ["credentialsWrite", "credentials:write"],
] as const)(
  "unrequested %s needs widening confirmation and stores when requested or confirmed",
  async (field, token) => {
    await expect(
      approveLogin("user-login access:write", { ...grant, access: "write", [field]: true }, false),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      data: { code: "user_login.widens_request", widened: [field] },
    });
    expect(store.db.$transaction).not.toHaveBeenCalled();

    const chosen = {
      ...grant,
      access: "write" as const,
      templates: false,
      templatesRetire: false,
      credentialsRead: false,
      credentialsWrite: false,
      credentialsUse: "none" as const,
      credentialIds: [] as string[],
      [field]: true,
    };
    await approveLogin(`user-login access:write ${token}`, chosen, undefined);
    expect(store.state.deviceCode.get("code-1")?.loginGrant).toEqual(chosen);

    await expect(
      approveLogin("user-login", { ...grant, access: "read", [field]: true }, true),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  },
);

it("validates credentialsUse allowlist ownership and widening on approve", async () => {
  vi.mocked(prisma.credential.count).mockResolvedValue(1);
  vi.mocked(prisma.credential.findMany).mockResolvedValue([
    { id: "cred-1", name: "codex" },
  ] as never);

  // Unrequested credentialsUse needs widening confirmation.
  await expect(
    approveLogin(
      "user-login access:write",
      { ...grant, access: "write", credentialsUse: "selected", credentialIds: ["cred-1"] },
      false,
    ),
  ).rejects.toMatchObject({
    code: "BAD_REQUEST",
    data: { code: "user_login.widens_request", widened: ["credentialsUse"] },
  });

  // Matching requested login ref approves without confirmWiden.
  const chosen = {
    ...grant,
    access: "write" as const,
    templates: false,
    templatesRetire: false,
    credentialsRead: false,
    credentialsWrite: false,
    credentialsUse: "selected" as const,
    credentialIds: ["cred-1"],
  };
  await approveLogin("user-login access:write credentials-use:codex", chosen, undefined);
  expect(store.state.deviceCode.get("code-1")?.loginGrant).toEqual(chosen);

  // Widening from a specific login to `all` requires confirmWiden.
  await expect(
    approveLogin(
      "user-login access:write credentials-use:codex",
      { ...chosen, credentialsUse: "all", credentialIds: [] },
      false,
    ),
  ).rejects.toMatchObject({
    code: "BAD_REQUEST",
    data: { code: "user_login.widens_request", widened: ["credentialsUse"] },
  });

  // Unowned/missing login is rejected with NOT_FOUND.
  vi.mocked(prisma.credential.count).mockResolvedValueOnce(0);
  await expect(
    approveLogin("user-login access:write credentials-use:codex", chosen, true),
  ).rejects.toMatchObject({ code: "NOT_FOUND" });
});
