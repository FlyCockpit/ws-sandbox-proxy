import { digestContextSnapshot } from "../sandbox/digest-context";

vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "sdk-key-test-secret",
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
  },
}));

const { default: prisma } = await import("@wssp/db");
const crypto = await import("@wssp/db/credential-security");
const access = await import("./sdk-key-access");
const scopes = await import("./service-scopes");
const authority = await import("@wssp/db/authority");
const { ORPCError } = await import("@orpc/server");
const { env: mockedEnv } = (await import("@wssp/env/server")) as unknown as {
  env: { WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: boolean };
};

const now = new Date("2026-09-17T00:00:00Z");

function fullScopePrincipal(
  overrides: Partial<access.ServicePrincipal> = {},
): access.ServicePrincipal {
  const principal = {
    kind: "sdkKey",
    credentialKind: "API",
    expiresAt: null,
    keyId: "key-1",
    ownerId: "user-a",
    ownSandboxesOnly: false,
    resourceMode: "ALL_OWNED",
    scopes: new Set(scopes.SERVICE_SCOPES),
    allowedHostIds: "allOwned",
    allowedRevisionIds: "allOwned",
    allowedPoolIds: "allUsable",
    ...overrides,
  } satisfies access.ServicePrincipal;
  prisma.sdkKey.findUnique.mockResolvedValue({
    id: principal.keyId,
    userId: principal.ownerId,
    kind: "API",
    ownSandboxesOnly: false,
    resourceMode: principal.resourceMode,
    scopes: [...principal.scopes],
    revokedAt: null,
    expiresAt: null,
    HostAllowlist:
      principal.allowedHostIds === "allOwned"
        ? []
        : [...principal.allowedHostIds].map((sandboxHostId) => ({
            sandboxHostId,
            SandboxHost: { userId: principal.ownerId },
          })),
    RevisionAllowlist:
      principal.allowedRevisionIds === "allOwned"
        ? []
        : [...principal.allowedRevisionIds].map((templateRevisionId) => ({ templateRevisionId })),
    User: {
      banned: false,
      banExpires: null,
      deletionRequestedAt: null,
      twoFactorEnabled: true,
      createdAt: new Date("2020-01-01"),
      role: "user",
    },
  } as never);
  prisma.sandboxHost.findFirst.mockResolvedValue({ id: "host-1", userId: "user-a" } as never);
  prisma.sandboxTemplateRevision.findFirst.mockResolvedValue({ id: "tpl-1" } as never);
  return principal;
}

function allowlistPrincipal(
  hostIds: string[],
  templateRevisionIds: string[],
  scopeList: scopes.ServiceScope[],
): access.ServicePrincipal {
  const principal = {
    kind: "sdkKey",
    credentialKind: "API",
    expiresAt: null,
    keyId: "key-allow",
    ownerId: "user-a",
    ownSandboxesOnly: false,
    resourceMode: "ALLOWLIST",
    scopes: new Set(scopeList),
    allowedHostIds: new Set(hostIds),
    allowedRevisionIds: new Set(templateRevisionIds),
    allowedPoolIds: new Set<string>(),
  } satisfies access.ServicePrincipal;
  prisma.sdkKey.findUnique.mockResolvedValue({
    id: principal.keyId,
    userId: principal.ownerId,
    kind: "API",
    ownSandboxesOnly: false,
    resourceMode: principal.resourceMode,
    scopes: [...principal.scopes],
    revokedAt: null,
    expiresAt: null,
    HostAllowlist:
      principal.allowedHostIds === "allOwned"
        ? []
        : [...principal.allowedHostIds].map((sandboxHostId) => ({
            sandboxHostId,
            SandboxHost: { userId: principal.ownerId },
          })),
    RevisionAllowlist:
      principal.allowedRevisionIds === "allOwned"
        ? []
        : [...principal.allowedRevisionIds].map((templateRevisionId) => ({ templateRevisionId })),
    User: {
      banned: false,
      banExpires: null,
      deletionRequestedAt: null,
      twoFactorEnabled: true,
      createdAt: new Date("2020-01-01"),
      role: "user",
    },
  } as never);
  prisma.sandboxHost.findFirst.mockResolvedValue({ id: "host-1", userId: "user-a" } as never);
  prisma.sandboxTemplateRevision.findFirst.mockResolvedValue({ id: "tpl-1" } as never);
  return principal;
}

describe("parseServiceScopeSet", () => {
  it("rejects empty, wildcard, and unknown scopes", () => {
    expect(() => scopes.parseServiceScopeSet([])).toThrow(/At least one/);
    expect(() => scopes.parseServiceScopeSet(["hosts:read", ""])).toThrow(/empty/);
    expect(() => scopes.parseServiceScopeSet(["*"])).toThrow(/Wildcard/);
    expect(() => scopes.parseServiceScopeSet(["hosts:read", "bogus:write"])).toThrow(/Unknown/);
  });

  it("deduplicates known scopes", () => {
    expect(scopes.parseServiceScopeSet(["hosts:read", "hosts:read", "sandboxes:read"])).toEqual([
      "hosts:read",
      "sandboxes:read",
    ]);
  });
});

describe("authorizeServiceAction scope matrix", () => {
  it("separates operation metadata from command output and file bytes", async () => {
    const metadataOnly = allowlistPrincipal(["host-1"], ["tpl-1"], ["operations:read"]);
    await access.authorizeServiceAction(metadataOnly, "operations.get", {
      sandboxHostId: "host-1",
      templateRevisionId: "tpl-1",
      originPoolId: null,
    });
    await expect(
      access.authorizeServiceAction(metadataOnly, "operations.getCommandOutput", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      access.authorizeServiceAction(metadataOnly, "operations.downloadFile", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("requires mutation scope plus operations:cancel", async () => {
    const cancelOnly = allowlistPrincipal(["host-1"], ["tpl-1"], ["operations:cancel"]);
    await expect(
      access.authorizeServiceAction(cancelOnly, "operations.cancel", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
        operationKind: "RUN_COMMAND",
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    const allowed = allowlistPrincipal(
      ["host-1"],
      ["tpl-1"],
      ["operations:cancel", "commands:execute"],
    );
    await access.authorizeServiceAction(allowed, "operations.cancel", {
      sandboxHostId: "host-1",
      templateRevisionId: "tpl-1",
      originPoolId: null,
      operationKind: "RUN_COMMAND",
    });
  });

  it("rejects out-of-allowlist hosts and templates", async () => {
    const principal = allowlistPrincipal(
      ["host-1"],
      ["tpl-1"],
      ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy"],
    );
    await expect(
      access.authorizeServiceAction(principal, "sandboxes.create", {
        sandboxHostId: "host-2",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      access.authorizeServiceAction(principal, "sandboxes.create", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-2",
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("treats empty allowlists as granting no restricted resources", async () => {
    const principal = allowlistPrincipal(
      [],
      [],
      ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy"],
    );
    await expect(
      access.authorizeServiceAction(principal, "sandboxes.create", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });
});

describe("authenticateSdkKeySecret", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    prisma.appSetting.findMany.mockResolvedValue([]);
  });

  const activeOwner = {
    banned: false,
    banExpires: null,
    twoFactorEnabled: true,
    createdAt: now,
    role: "user",
  };

  it("returns null for malformed, revoked, expired, banned-owner, and wrong-digest keys", async () => {
    expect(await access.authenticateSdkKeySecret("not-a-key", now)).toBeNull();

    const credential = crypto.generateProductCredentialSecret("sdkKey");
    prisma.sdkKey.findUnique.mockResolvedValue(null);
    expect(await access.authenticateSdkKeySecret(credential.raw, now)).toBeNull();

    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      scopes: ["hosts:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: "bad-digest",
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      User: activeOwner,
    });
    expect(await access.authenticateSdkKeySecret(credential.raw, now)).toBeNull();

    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      scopes: ["hosts:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: access.digestSdkKeySecret(credential.raw),
      revokedAt: new Date("2026-01-01"),
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      User: activeOwner,
    });
    expect(await access.authenticateSdkKeySecret(credential.raw, now)).toBeNull();

    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      scopes: ["hosts:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: access.digestSdkKeySecret(credential.raw),
      revokedAt: null,
      expiresAt: new Date("2026-01-01"),
      HostAllowlist: [],
      RevisionAllowlist: [],
      User: { ...activeOwner, banned: true, banExpires: null },
    });
    expect(await access.authenticateSdkKeySecret(credential.raw, now)).toBeNull();
  });

  it("authenticates active keys and stamps lastUsedAt", async () => {
    const credential = crypto.generateProductCredentialSecret("sdkKey");
    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALLOWLIST",
      scopes: ["sandboxes:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: access.digestSdkKeySecret(credential.raw),
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [{ sandboxHostId: "host-1", SandboxHost: { userId: "user-a" } }],
      RevisionAllowlist: [{ templateRevisionId: "tpl-1" }],
      User: activeOwner,
    });
    prisma.sdkKey.updateMany.mockResolvedValue({ count: 1 });

    const principal = await access.authenticateSdkKeySecret(credential.raw, now);
    expect(principal).toMatchObject({
      ownerId: "user-a",
      credentialKind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALLOWLIST",
    });
    expect(principal?.allowedHostIds).toEqual(new Set(["host-1"]));
    // The first lookup is narrow; allowlists come from the full revalidation read.
    expect(prisma.sdkKey.findUnique.mock.calls[0]?.[0]).toMatchObject({
      where: { lookupPrefix: crypto.credentialLookupPrefix(credential) },
    });
    expect(prisma.sdkKey.findUnique.mock.calls[0]?.[0]?.select).not.toHaveProperty("HostAllowlist");
    expect(prisma.sdkKey.findUnique.mock.calls[1]?.[0]?.select).toHaveProperty("HostAllowlist");
    // lastUsedAt is throttled to one write per precision window.
    expect(prisma.sdkKey.updateMany).toHaveBeenCalledWith({
      where: {
        id: "key-1",
        OR: [
          { lastUsedAt: null },
          {
            lastUsedAt: {
              lt: new Date(now.getTime() - access.SDK_KEY_LAST_USED_PRECISION_MS),
            },
          },
        ],
      },
      data: { lastUsedAt: now },
    });
  });

  it("refuses a key deleted between the lookup and the lastUsedAt write", async () => {
    const credential = crypto.generateProductCredentialSecret("sdkKey");
    prisma.sdkKey.findUnique
      .mockResolvedValueOnce({
        id: "key-1",
        userId: "user-a",
        scopes: ["sandboxes:read"],
        secretDigest: access.digestSdkKeySecret(credential.raw),
        revokedAt: null,
        expiresAt: null,
        User: activeOwner,
      } as never)
      .mockResolvedValueOnce(null);
    prisma.sdkKey.updateMany.mockResolvedValue({ count: 0 });
    await expect(access.authenticateSdkKeySecret(credential.raw, now)).resolves.toBeNull();
    expect(prisma.sdkKey.update).not.toHaveBeenCalled();
  });

  it("rejects keys whose owner is past forced-2FA enrollment without re-enabling", async () => {
    const { invalidateForceTwoFactorSettingsCache } = await import("./two-factor-policy");
    prisma.appSetting.findMany.mockResolvedValue([{ key: "force2faPublicUsers", value: "true" }]);
    invalidateForceTwoFactorSettingsCache();
    const credential = crypto.generateProductCredentialSecret("sdkKey");
    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      scopes: ["hosts:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: access.digestSdkKeySecret(credential.raw),
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      User: {
        banned: false,
        banExpires: null,
        twoFactorEnabled: false,
        createdAt: new Date("2020-01-01T00:00:00.000Z"),
        role: "user",
      },
    });
    await expect(access.authenticateSdkKeySecret(credential.raw, now)).resolves.toBeNull();
    expect(prisma.sdkKey.updateMany).not.toHaveBeenCalled();
  });
});

describe("no-expiry agent token policy at authentication", () => {
  const activeOwner = {
    banned: false,
    banExpires: null,
    twoFactorEnabled: true,
    createdAt: now,
    role: "user",
  };
  function agentRow(
    credential: ReturnType<typeof crypto.generateProductCredentialSecret>,
    overrides: Record<string, unknown> = {},
  ) {
    return {
      id: "agent-1",
      userId: "user-a",
      kind: "AGENT_TOKEN",
      ownSandboxesOnly: true,
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      scopes: ["sandboxes:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: crypto.hmacDigestForProductPurpose({
        purpose: "agentToken",
        value: credential.raw,
      }),
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      PoolAllowlist: [],
      User: activeOwner,
      ...overrides,
    };
  }
  beforeEach(() => {
    vi.clearAllMocks();
    prisma.appSetting.findMany.mockResolvedValue([]);
    prisma.sdkKey.updateMany.mockResolvedValue({ count: 1 });
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
  });
  afterEach(() => {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
  });

  it("refuses an existing no-expiry agent token with a typed error while the switch is off, and accepts it again once on", async () => {
    const credential = crypto.generateProductCredentialSecret("agentToken");
    prisma.sdkKey.findUnique.mockResolvedValue(agentRow(credential) as never);
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    const refused = access.authenticateAgentTokenSecret(credential.raw, now);
    await expect(refused).rejects.toBeInstanceOf(access.AgentTokenPolicyBlockedError);
    await expect(refused).rejects.toMatchObject({ code: "agent_token.no_expiry_blocked" });
    await expect(access.revalidateSdkKey("agent-1", "user-a")).resolves.toBeNull();
    // Not deleted, revoked or stamped as used.
    expect(prisma.sdkKey.update).not.toHaveBeenCalled();
    expect(prisma.sdkKey.updateMany).not.toHaveBeenCalled();
    expect(prisma.sdkKey.delete).not.toHaveBeenCalled();

    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
    await expect(access.authenticateAgentTokenSecret(credential.raw, now)).resolves.toMatchObject({
      keyId: "agent-1",
      credentialKind: "AGENT_TOKEN",
    });
    await expect(access.revalidateSdkKey("agent-1", "user-a")).resolves.toMatchObject({
      keyId: "agent-1",
    });
  });

  it("leaves dated agent tokens and no-expiry SDK keys unaffected while the switch is off", async () => {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    const credential = crypto.generateProductCredentialSecret("agentToken");
    prisma.sdkKey.findUnique.mockResolvedValue(
      agentRow(credential, { expiresAt: new Date(Date.now() + 86_400_000) }) as never,
    );
    await expect(access.authenticateAgentTokenSecret(credential.raw, now)).resolves.toMatchObject({
      keyId: "agent-1",
    });

    const sdk = crypto.generateProductCredentialSecret("sdkKey");
    prisma.sdkKey.findUnique.mockResolvedValue({
      ...agentRow(sdk),
      id: "key-1",
      kind: "API",
      secretDigest: access.digestSdkKeySecret(sdk.raw),
    } as never);
    await expect(access.authenticateSdkKeySecret(sdk.raw, now)).resolves.toMatchObject({
      keyId: "key-1",
      credentialKind: "API",
    });
  });

  it("never reports the policy for a wrong secret or a revoked token", async () => {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    const credential = crypto.generateProductCredentialSecret("agentToken");
    prisma.sdkKey.findUnique.mockResolvedValue(
      agentRow(credential, { secretDigest: "bad-digest" }) as never,
    );
    await expect(access.authenticateAgentTokenSecret(credential.raw, now)).resolves.toBeNull();
    prisma.sdkKey.findUnique.mockResolvedValue(
      agentRow(credential, { revokedAt: new Date("2026-01-01") }) as never,
    );
    await expect(access.authenticateAgentTokenSecret(credential.raw, now)).resolves.toBeNull();
  });

  it("decides on the final durable read: a switch turned off after the first lookup still refuses", async () => {
    const credential = crypto.generateProductCredentialSecret("agentToken");
    const row = agentRow(credential);
    prisma.sdkKey.findUnique
      .mockImplementationOnce((async () => row) as never)
      .mockImplementationOnce((async () => {
        // The policy changes between the pre-digest lookup and the final read.
        mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
        return row;
      }) as never);
    await expect(access.authenticateAgentTokenSecret(credential.raw, now)).rejects.toBeInstanceOf(
      access.AgentTokenPolicyBlockedError,
    );
  });

  it("refuses an in-flight agent principal at its next credential check once the switch is off", async () => {
    const credential = crypto.generateProductCredentialSecret("agentToken");
    prisma.sdkKey.findUnique.mockResolvedValue(agentRow(credential) as never);
    const principal = await access.authenticateAgentTokenSecret(credential.raw, now);
    expect(principal).not.toBeNull();
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    await expect(access.revalidateSdkKey(principal!.keyId, principal!.ownerId)).resolves.toBeNull();
  });
});

describe("service idempotency replay authorization", () => {
  it("reauthorizes create replay instead of skipping scope checks", async () => {
    const { createSandbox } = await import("../sandbox/services/sandboxes");
    const { hashRequestBody, requestDigestMetadata } = await import("../sandbox/idempotency");
    const input = {
      sandboxHostId: "host-1",
      template: "revision/" + "tpl-1",
      idempotencyKey: "retry",
    };
    const receipt = {
      id: "sbx-1",
      state: "DESTROYED",
      sandboxHostId: null,
      originHostId: "host-1",
      hostOwnerId: "user-a",
      templateId: "tpl-1",
      templateRevisionId: "tpl-1",
      originPoolId: null,
    };
    prisma.sandboxOperation.findFirst.mockResolvedValue({
      authorizingKeyId: "key-allow",
      digestContext: digestContextSnapshot({
        domain: "wssp-request-v1",
        hostId: "host-1",
        hostOwnerId: "user-a",
      }),
      requestBodyHash: hashRequestBody(
        { ...input, timeoutMs: 300000, lifecycle: { onTimeout: "kill", autoResume: false } },
        {
          ownerId: "user-a",
          hostOwnerId: "user-a",
          hostId: "host-1",
          authorizingKeyId: "key-allow",
        },
      ),
      ...requestDigestMetadata(),
      kind: "CREATE_SANDBOX",
      id: "op-1",
      sandboxId: "sbx-1",
      Sandbox: receipt,
    });
    prisma.sandbox.findFirst.mockResolvedValue(receipt as never);
    prisma.$transaction.mockImplementation(async (fn: (tx: typeof prisma) => Promise<unknown>) =>
      fn(prisma),
    );
    const principal = allowlistPrincipal(
      ["host-1"],
      ["tpl-1"],
      ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy"],
    );
    const { hostOwnerId: _transportOwner, ...publicReceipt } = receipt;
    await expect(createSandbox(principal, input)).resolves.toEqual({
      ...publicReceipt,
      acceptedGraceSeconds: 0,
    });
    await expect(
      createSandbox(
        fullScopePrincipal({
          keyId: "key-allow",
          scopes: new Set(["sandboxes:create", "sandboxes:manage", "sandboxes:destroy"]),
        }),
        input,
      ),
    ).resolves.toEqual({
      ...publicReceipt,
      acceptedGraceSeconds: 0,
    });
    prisma.sandboxOperation.findFirst.mockClear();
    await expect(
      createSandbox(allowlistPrincipal(["host-1"], ["tpl-1"], ["sandboxes:read"]), input),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(prisma.sandboxOperation.findFirst).not.toHaveBeenCalled();
  });
});

describe("sdkKeyListSelect", () => {
  it("excludes secret digests from list projections", () => {
    expect(access.sdkKeyListSelect).not.toHaveProperty("secretDigest");
  });
});

describe("persisted SDK credentials", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    prisma.appSetting.findMany.mockResolvedValue([]);
  });
  const credential = crypto.generateProductCredentialSecret("sdkKey");
  function activeRow(overrides: Record<string, unknown> = {}) {
    return {
      id: "key-1",
      userId: "user-a",
      kind: "API",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      scopes: ["hosts:read"],
      lookupPrefix: crypto.credentialLookupPrefix(credential),
      secretDigest: access.digestSdkKeySecret(credential.raw),
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      User: {
        banned: false,
        banExpires: null,
        twoFactorEnabled: true,
        createdAt: now,
        role: "user",
      },
      ...overrides,
    };
  }
  it.each([
    [],
    ["bogus:write"],
    ["hosts:read", "bogus:write"],
    [""],
    ["*"],
    ["hosts:read", " "],
    [" hosts:read"],
    Array(access.SERVICE_SCOPES.length + 1).fill("hosts:read"),
  ])("rejects invalid persisted scope set %j using the real authenticator", async (...values) => {
    // Vitest spreads array rows, so collect the row's scope values.
    prisma.sdkKey.findUnique.mockResolvedValue(activeRow({ scopes: values }));
    await expect(access.authenticateSdkKeySecret(credential.raw, now)).resolves.toBeNull();
    expect(prisma.sdkKey.updateMany).not.toHaveBeenCalled();
  });
  it.each([
    { name: "expired key", change: { expiresAt: now }, allowed: false },
    { name: "revoked key", change: { revokedAt: now }, allowed: false },
    {
      name: "permanent ban",
      change: {
        User: {
          banned: true,
          banExpires: null,
          twoFactorEnabled: true,
          createdAt: now,
          role: "user",
        },
      },
      allowed: false,
    },
    {
      name: "future ban",
      change: {
        User: {
          banned: true,
          banExpires: new Date(now.getTime() + 1),
          twoFactorEnabled: true,
          createdAt: now,
          role: "user",
        },
      },
      allowed: false,
    },
    {
      name: "exact ban boundary",
      change: {
        User: {
          banned: true,
          banExpires: now,
          twoFactorEnabled: true,
          createdAt: now,
          role: "user",
        },
      },
      allowed: false,
    },
    {
      name: "expired temporary ban",
      change: {
        User: {
          banned: true,
          banExpires: new Date(now.getTime() - 1),
          twoFactorEnabled: true,
          createdAt: now,
          role: "user",
        },
      },
      allowed: true,
    },
    { name: "unbanned", change: {}, allowed: true },
  ])("$name is evaluated independently", async ({ change, allowed }) => {
    prisma.sdkKey.findUnique.mockResolvedValue(activeRow(change));
    const result = await access.authenticateSdkKeySecret(credential.raw, now);
    expect(result !== null).toBe(allowed);
    expect(prisma.sdkKey.updateMany).toHaveBeenCalledTimes(allowed ? 1 : 0);
  });
  it("rejects a digest made with a different server secret or purpose", async () => {
    for (const secretDigest of [
      crypto.hmacDigestForProductPurpose({ purpose: "hostToken", value: credential.raw }),
      "0".repeat(64),
    ]) {
      prisma.sdkKey.findUnique.mockResolvedValue(activeRow({ secretDigest }));
      await expect(access.authenticateSdkKeySecret(credential.raw, now)).resolves.toBeNull();
    }
    expect(prisma.sdkKey.updateMany).not.toHaveBeenCalled();
  });
});

describe("active SDK credential authority", () => {
  it("rejects expiry crossing during authorization and before read disclosure", async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(now);
      const actor = fullScopePrincipal();
      const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
      if (!row) throw new Error("fixture missing");
      const expiresAt = new Date(now.getTime() + 1);
      prisma.sdkKey.findUnique.mockResolvedValue({ ...row, expiresAt });
      prisma.sandboxHost.findFirst.mockImplementationOnce(async () => {
        vi.setSystemTime(expiresAt);
        return { id: "host-1", userId: "user-a" } as never;
      });
      await expect(
        access.authorizeServiceAction(actor, "commands.run", {
          sandboxHostId: "host-1",
          templateRevisionId: "tpl-1",
          originPoolId: null,
        }),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      vi.setSystemTime(now);
      const disclose = access.serviceProcedure(
        { action: "hosts.list" },
        async (_principal, cross: boolean) => {
          if (cross) vi.setSystemTime(expiresAt);
          return "disclosed";
        },
      );
      await expect(disclose({ ...actor }, false)).resolves.toBe("disclosed");
      vi.setSystemTime(now);
      // Expiry is a durable refusal, never the retryable moved answer.
      await expect(disclose({ ...actor }, true)).rejects.toMatchObject({ code: "FORBIDDEN" });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    "revoke",
    "ban",
    "delete-owner",
    "expire",
    "remove-host-grant",
    "remove-template-grant",
  ])("rechecks a cached principal after %s", async (change) => {
    const actor = allowlistPrincipal(["host-1"], ["tpl-1"], ["commands:execute"]);
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    if (!row) throw new Error("fixture missing");
    const changed = { ...row };
    if (change === "revoke") changed.revokedAt = new Date();
    if (change === "expire") changed.expiresAt = new Date(0);
    if (change === "ban") changed.User = { ...row.User, banned: true };
    if (change === "delete-owner") changed.User = { ...row.User, deletionRequestedAt: new Date() };
    if (change === "remove-host-grant") changed.HostAllowlist = [];
    if (change === "remove-template-grant") changed.RevisionAllowlist = [];
    prisma.sdkKey.findUnique.mockResolvedValue(changed);
    await expect(
      access.authorizeServiceAction(actor, "commands.run", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    prisma.sdkKey.findUnique.mockResolvedValue(row);
    await expect(
      access.authorizeServiceAction(actor, "commands.run", {
        sandboxHostId: "host-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
      }),
    ).resolves.toEqual(expect.any(Object));
  });
});

describe("C21-READEXIT serviceProcedure wrapper", () => {
  const { withAuthorityChange } = authority;
  const revoke = () =>
    withAuthorityChange({ ownerId: "user-a", credentialId: "key-1" }, async () => undefined);
  const STALE = {
    code: "SERVICE_UNAVAILABLE",
    status: 503,
    data: { code: "key.authority_changed" },
  };

  it("replaces a RESOLVED result with key.authority_changed when a revoke commits after entry authorization", async () => {
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async () => {
      await revoke();
      return { secret: "post-revocation data" };
    });
    await expect(procedure(fullScopePrincipal(), undefined)).rejects.toMatchObject(STALE);
  });

  it("replaces a REJECTED data-dependent error with key.authority_changed when a revoke commits after entry", async () => {
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async () => {
      await revoke();
      throw new ORPCError("NOT_FOUND", { message: "Sandbox not found" });
    });
    await expect(procedure(fullScopePrincipal(), undefined)).rejects.toMatchObject(STALE);
  });

  it.each(["resolve", "reject"])(
    "withholds the body's %s after a concurrent global change",
    async (outcome) => {
      let entered!: () => void;
      let release!: () => void;
      const bodyEntered = new Promise<void>((resolve) => {
        entered = resolve;
      });
      const bodyRelease = new Promise<void>((resolve) => {
        release = resolve;
      });
      const procedure = access.serviceProcedure({ action: "hosts.list" }, async () => {
        entered();
        await bodyRelease;
        if (outcome === "reject") throw new ORPCError("NOT_FOUND", { message: "private failure" });
        return { secret: "private result" };
      });
      const pending = procedure(fullScopePrincipal(), undefined);
      const withheld = expect(pending).rejects.toMatchObject(STALE);
      await bodyEntered;
      // The admin write stays in flight while the service body finishes.
      await authority.withGlobalAuthorityChange(async () => {
        release();
        await withheld;
      });
    },
  );

  it("refuses (never retryable) a committed result after this key is revoked, and its retry at entry", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    if (!row) throw new Error("fixture missing");
    const body = vi.fn(async () => {
      await authority.withAuthorityChange({ credentialId: actor.keyId }, async () => {
        prisma.sdkKey.findUnique.mockResolvedValue({ ...row, revokedAt: new Date() });
      });
      return { secret: "committed result" };
    });
    const procedure = access.serviceProcedure({ action: "hosts.list" }, body);
    await expect(procedure(actor, undefined)).rejects.toMatchObject({
      code: "FORBIDDEN",
      status: 403,
    });
    await expect(procedure(actor, undefined)).rejects.toMatchObject({
      code: "FORBIDDEN",
      status: 403,
    });
    expect(body).toHaveBeenCalledOnce();
  });

  it("passes results and errors through unchanged when authority is unchanged", async () => {
    const ok = access.serviceProcedure({ action: "hosts.list" }, async () => "value");
    const miss = access.serviceProcedure({ action: "hosts.list" }, async () => {
      throw new ORPCError("NOT_FOUND", { message: "Sandbox not found" });
    });
    await expect(ok(fullScopePrincipal(), undefined)).resolves.toBe("value");
    await expect(miss(fullScopePrincipal(), undefined)).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
  });

  it("an unrelated key's revoke does not fence this request", async () => {
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async () => {
      await withAuthorityChange(
        { ownerId: "user-b", credentialId: "key-9" },
        async () => undefined,
      );
      return "value";
    });
    await expect(procedure(fullScopePrincipal(), undefined)).resolves.toBe("value");
  });

  it("a revoke before entry is denied by entry authorization, before the body runs", async () => {
    const body = vi.fn(async () => "value");
    const procedure = access.serviceProcedure({ action: "hosts.list" }, body);
    const actor = fullScopePrincipal();
    prisma.sdkKey.findUnique.mockResolvedValue(null);
    await expect(procedure(actor, undefined)).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(body).not.toHaveBeenCalled();
  });
});

describe("entry-time authority races: a moved ticket is retryable, a refusal is not", () => {
  const STALE = {
    code: "SERVICE_UNAVAILABLE",
    status: 503,
    data: { code: "key.authority_changed" },
  };
  const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
  /** An admin write (global) in flight from now until the returned release runs. */
  function globalChangeInFlight() {
    let release!: () => void;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    const done = authority.withGlobalAuthorityChange(() => released);
    return async () => {
      release();
      await done;
    };
  }

  it("re-checks internally once an in-flight admin write settles: the valid key is admitted", async () => {
    const actor = fullScopePrincipal();
    const body = vi.fn(async () => "value");
    const procedure = access.serviceProcedure({ action: "hosts.list" }, body);
    const settle = globalChangeInFlight();
    const pending = procedure(actor, undefined);
    await sleep(30);
    await settle();
    await expect(pending).resolves.toBe("value");
    expect(body).toHaveBeenCalledOnce();
  });

  it("answers 503 key.authority_changed (never 403) when the change outlives the bounded re-check; nothing runs", async () => {
    const actor = fullScopePrincipal();
    const body = vi.fn(async () => "value");
    const procedure = access.serviceProcedure({ action: "hosts.list" }, body);
    const settle = globalChangeInFlight();
    try {
      await expect(procedure(actor, undefined)).rejects.toMatchObject(STALE);
    } finally {
      await settle();
    }
    expect(body).not.toHaveBeenCalled();
    // The same request once the change settled.
    await expect(procedure(actor, undefined)).resolves.toBe("value");
  });

  it("a revoke in flight at entry is refused once it commits, never answered as retryable", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    if (!row) throw new Error("fixture missing");
    const body = vi.fn(async () => "value");
    const procedure = access.serviceProcedure({ action: "hosts.list" }, body);
    const revoking = authority.withAuthorityChange(
      { ownerId: actor.ownerId, credentialId: actor.keyId },
      async () => {
        await sleep(40);
        prisma.sdkKey.findUnique.mockResolvedValue({ ...row, revokedAt: new Date() });
      },
    );
    await expect(procedure(actor, undefined)).rejects.toMatchObject({
      code: "FORBIDDEN",
      status: 403,
    });
    await revoking;
    expect(body).not.toHaveBeenCalled();
  });

  it("a key already revoked is refused at once, even while an admin write is in flight", async () => {
    const actor = fullScopePrincipal();
    prisma.sdkKey.findUnique.mockResolvedValue(null);
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async () => "value");
    const settle = globalChangeInFlight();
    try {
      const startedAt = Date.now();
      await expect(procedure(actor, undefined)).rejects.toMatchObject({ code: "FORBIDDEN" });
      // Decided by the row, not by waiting out the change.
      expect(Date.now() - startedAt).toBeLessThan(500);
    } finally {
      await settle();
    }
  });

  it("durable refusals win over a change that never settles: scope, allowlist, OAuth generation", async () => {
    const settle = globalChangeInFlight();
    try {
      const startedAt = Date.now();
      // Insufficient scope.
      const narrow = fullScopePrincipal({ scopes: new Set(["sandboxes:read"]) });
      await expect(
        access.serviceProcedure({ action: "hosts.list" }, async () => "value")(narrow, undefined),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      // Out-of-allowlist host.
      const allow = allowlistPrincipal(["host-1"], ["tpl-1"], ["sandboxes:create"]);
      await expect(
        access.authorizeServiceAction(allow, "sandboxes.create", {
          sandboxHostId: "host-2",
          templateRevisionId: "tpl-1",
          originPoolId: null,
        }),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      // A rotated or revoked OAuth grant generation.
      const oauth = fullScopePrincipal({ credentialKind: "OAUTH_GRANT", mcpGrantId: "grant-1" });
      const row = await prisma.sdkKey.findUnique({ where: { id: oauth.keyId } });
      prisma.sdkKey.findUnique.mockResolvedValue({
        ...(row as object),
        kind: "OAUTH_GRANT",
      } as never);
      prisma.mcpGrant.findFirst.mockResolvedValue(null);
      await expect(access.authorizeServiceAction(oauth, "hosts.list")).rejects.toMatchObject({
        code: "FORBIDDEN",
      });
      // Each refusal is decided by the rows, never after waiting the change out.
      expect(Date.now() - startedAt).toBeLessThan(1_000);
    } finally {
      await settle();
    }
  });

  it("a connect (retained) authorization shares one bounded re-check budget", async () => {
    const actor = fullScopePrincipal();
    const settle = globalChangeInFlight();
    try {
      const startedAt = Date.now();
      // An authorized target: authorization reaches the moved-ticket decision.
      await expect(
        access.authorizeRetainedServiceAction(actor, "hosts.list", {}),
      ).rejects.toMatchObject(STALE);
      // Nested checks do not multiply the waits: one budget of three
      // attempts (two 750 ms waits); nesting would multiply it (> 4 s).
      const elapsed = Date.now() - startedAt;
      expect(elapsed).toBeGreaterThanOrEqual(1_400);
      expect(elapsed).toBeLessThan(2_500);
    } finally {
      await settle();
    }
  });

  it("a revoke committing under the last bounded attempt is still refused, never answered 503", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    if (!row) throw new Error("fixture missing");
    const settle = globalChangeInFlight();
    const startedAt = Date.now();
    let revoked = false;
    prisma.sdkKey.findUnique.mockImplementation((async () => {
      // Past both waits: the final attempt reads the active row, then the
      // revoke commits before that attempt decides.
      if (!revoked && Date.now() - startedAt > 1_300) {
        revoked = true;
        await authority.withAuthorityChange(
          { ownerId: actor.ownerId, credentialId: actor.keyId },
          async () => {
            prisma.sdkKey.findUnique.mockResolvedValue({ ...row, revokedAt: new Date() });
          },
        );
      }
      return row;
    }) as never);
    try {
      await expect(access.authorizeServiceAction(actor, "hosts.list")).rejects.toMatchObject({
        code: "FORBIDDEN",
        status: 403,
      });
      expect(revoked).toBe(true);
    } finally {
      await settle();
    }
  });

  it("a share withdrawn under the last bounded attempt is refused by the terminal re-read, never 503", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    prisma.sdkKey.findUnique.mockResolvedValue({
      ...(row as object),
      poolMode: "ALL_USABLE",
    } as never);
    const settle = globalChangeInFlight();
    const startedAt = Date.now();
    let withdrawn = false;
    prisma.sandboxPool.findFirst.mockImplementation((async () => {
      // The last waited attempt reads the shared pool; the withdrawal then
      // commits before that attempt decides (it answers moved).
      if (!withdrawn && Date.now() - startedAt > 1_300) {
        withdrawn = true;
        await authority.withAuthorityChange({ ownerId: actor.ownerId }, async () => {
          prisma.sandboxPool.findFirst.mockResolvedValue(null);
        });
      }
      return { id: "pool-1" };
    }) as never);
    try {
      await expect(
        access.authorizeServiceAction(actor, "pools.update", { poolId: "pool-1" }),
      ).rejects.toMatchObject({ code: "NOT_FOUND" });
      expect(withdrawn).toBe(true);
    } finally {
      await settle();
    }
  });

  it("a bound authorization that only moved does not hide a later one's durable refusal", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    prisma.sdkKey.findUnique.mockResolvedValue({
      ...(row as object),
      poolMode: "ALL_USABLE",
    } as never);
    prisma.sandboxPool.findFirst.mockImplementation((async (args: { where: { id: string } }) => ({
      id: args.where.id,
    })) as never);
    let settle = async () => {};
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async (principal) => {
      await access.authorizeServiceAction(principal, "pools.update", { poolId: "pool-1" });
      await access.authorizeServiceAction(principal, "pools.update", { poolId: "pool-2" });
      // pool-2's share is withdrawn, then an unrelated admin write stays in
      // flight through the result checks (pool-1's check only moves).
      prisma.sandboxPool.findFirst.mockImplementation((async (args: { where: { id: string } }) =>
        args.where.id === "pool-2" ? null : { id: args.where.id }) as never);
      settle = globalChangeInFlight();
      return "result";
    });
    try {
      await expect(procedure(actor, undefined)).rejects.toMatchObject({ code: "NOT_FOUND" });
    } finally {
      await settle();
    }
  });

  it.each([
    ["still withdrawn", false, { code: "NOT_FOUND" }],
    ["granted again (widened)", true, STALE],
  ] as const)("a failed body's own refusal at a stale exit: %s", async (_case, widen, expected) => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    prisma.sdkKey.findUnique.mockResolvedValue({
      ...(row as object),
      poolMode: "ALL_USABLE",
    } as never);
    // The body's target pool is not usable (a withdrawn share).
    prisma.sandboxPool.findFirst.mockResolvedValue(null);
    let settle = async () => {};
    const procedure = access.serviceProcedure({ action: "hosts.list" }, async (principal) => {
      try {
        await access.authorizeServiceAction(principal, "pools.update", { poolId: "pool-2" });
      } finally {
        // Then an unrelated admin write stays in flight through the exit;
        // the share may be granted again meanwhile.
        if (widen) prisma.sandboxPool.findFirst.mockResolvedValue({ id: "pool-2" } as never);
        settle = globalChangeInFlight();
      }
      return "unreachable";
    });
    try {
      await expect(procedure(actor, undefined)).rejects.toMatchObject(expected);
    } finally {
      await settle();
    }
  });

  it("a key that expires during the terminal attempt's last usability read is refused, never 503", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    // Past both bounded waits (about 1.5 s), during the terminal attempt.
    const expiresAt = new Date(Date.now() + 2_500);
    prisma.sdkKey.findUnique.mockResolvedValue({ ...(row as object), expiresAt } as never);
    const sandbox = {
      id: "sbx-1",
      userId: actor.ownerId,
      sandboxHostId: null,
      hostOwnerId: null,
      usagePoolId: null,
      accessGraceUntil: null,
      originPoolId: null,
      templateRevisionId: null,
      state: "RUNNING",
    };
    let crossed = false;
    let guestReads = 0;
    prisma.sandbox.findFirst.mockImplementation((async (args: { select?: object }) => {
      // The guest-access read is the last one after the expiry check; the
      // fourth is the terminal attempt's (three waited attempts before it).
      if (args.select && "accessGraceUntil" in args.select && ++guestReads === 4) {
        crossed = true;
        await sleep(expiresAt.getTime() - Date.now() + 10);
      }
      return sandbox;
    }) as never);
    const settle = globalChangeInFlight();
    try {
      await expect(
        access.authorizeServiceAction(actor, "files.stat", { sandboxId: "sbx-1" }),
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      expect(crossed).toBe(true);
    } finally {
      await settle();
    }
  });

  it("an intent authorization re-reads a key revoked during its read and refuses it", async () => {
    const actor = fullScopePrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: actor.keyId } });
    if (!row) throw new Error("fixture missing");
    prisma.sdkKey.findUnique.mockImplementationOnce((async () => {
      // The revoke commits after the active row was read.
      await authority.withAuthorityChange(
        { ownerId: actor.ownerId, credentialId: actor.keyId },
        async () => {
          prisma.sdkKey.findUnique.mockResolvedValue({ ...row, revokedAt: new Date() });
        },
      );
      return row;
    }) as never);
    await expect(access.authorizeServiceIntent(actor, "hosts.list")).rejects.toMatchObject({
      code: "FORBIDDEN",
      status: 403,
    });
  });

  it("inside a transaction a moved ticket is answered at once (no wait holding locks)", async () => {
    const actor = fullScopePrincipal();
    const settle = globalChangeInFlight();
    try {
      const startedAt = Date.now();
      // A transaction client of its own (identity differs from the pool client).
      const raw = vi.fn(async () => []);
      const tx = new Proxy(prisma, {
        get: (target, key) =>
          key === "$queryRaw" || key === "$executeRaw" ? raw : Reflect.get(target, key),
      });
      await expect(
        access.authorizeServiceAction(actor, "hosts.list", {}, tx as never),
      ).rejects.toMatchObject(STALE);
      expect(Date.now() - startedAt).toBeLessThan(500);
    } finally {
      await settle();
    }
  });

  describe("authentication", () => {
    const owner = {
      banned: false,
      banExpires: null,
      twoFactorEnabled: true,
      createdAt: now,
      role: "user",
    };
    function keyRow(credential: ReturnType<typeof crypto.generateProductCredentialSecret>) {
      return {
        id: "key-1",
        userId: "user-a",
        kind: "API",
        ownSandboxesOnly: false,
        resourceMode: "ALL_OWNED",
        scopes: ["sandboxes:read"],
        lookupPrefix: crypto.credentialLookupPrefix(credential),
        secretDigest: access.digestSdkKeySecret(credential.raw),
        revokedAt: null as Date | null,
        expiresAt: null,
        HostAllowlist: [],
        RevisionAllowlist: [],
        User: owner,
      };
    }
    beforeEach(() => {
      prisma.appSetting.findMany.mockResolvedValue([]);
      prisma.sdkKey.updateMany.mockResolvedValue({ count: 1 });
    });

    it("admits a valid key once an in-flight admin write settles (no 401)", async () => {
      const credential = crypto.generateProductCredentialSecret("sdkKey");
      prisma.sdkKey.findUnique.mockResolvedValue(keyRow(credential) as never);
      const settle = globalChangeInFlight();
      const pending = access.authenticateSdkKeySecret(credential.raw);
      await sleep(30);
      await settle();
      await expect(pending).resolves.toMatchObject({ keyId: "key-1", credentialKind: "API" });
    });

    it("throws 503 key.authority_changed when the change outlives the bounded re-check", async () => {
      const credential = crypto.generateProductCredentialSecret("sdkKey");
      prisma.sdkKey.findUnique.mockResolvedValue(keyRow(credential) as never);
      const settle = globalChangeInFlight();
      try {
        await expect(access.authenticateSdkKeySecret(credential.raw)).rejects.toMatchObject(STALE);
      } finally {
        await settle();
      }
    });

    it("refuses (null) a key whose revoke commits under the last bounded attempt", async () => {
      const credential = crypto.generateProductCredentialSecret("sdkKey");
      const row = keyRow(credential);
      const settle = globalChangeInFlight();
      const startedAt = Date.now();
      let revoked = false;
      let lateReads = 0;
      prisma.sdkKey.findUnique.mockImplementation((async () => {
        // The final attempt's second read (its durable revalidation) returns
        // the active row; the revoke commits before that attempt decides.
        if (!revoked && Date.now() - startedAt > 1_300 && ++lateReads === 2) {
          revoked = true;
          await authority.withAuthorityChange(
            { ownerId: "user-a", credentialId: "key-1" },
            async () => {
              prisma.sdkKey.findUnique.mockResolvedValue({
                ...row,
                revokedAt: new Date(),
              } as never);
            },
          );
        }
        return row;
      }) as never);
      try {
        await expect(access.authenticateSdkKeySecret(credential.raw)).resolves.toBeNull();
        expect(revoked).toBe(true);
      } finally {
        await settle();
      }
    });

    it("refuses (null) a key whose revoke commits during the race", async () => {
      const credential = crypto.generateProductCredentialSecret("sdkKey");
      const row = keyRow(credential);
      prisma.sdkKey.findUnique.mockResolvedValue(row as never);
      const revoking = authority.withAuthorityChange(
        { ownerId: "user-a", credentialId: "key-1" },
        async () => {
          await sleep(40);
          prisma.sdkKey.findUnique.mockResolvedValue({ ...row, revokedAt: new Date() } as never);
        },
      );
      await expect(access.authenticateSdkKeySecret(credential.raw)).resolves.toBeNull();
      await revoking;
    });
  });

  describe("MCP principals", () => {
    beforeEach(() => {
      prisma.appSetting.findMany.mockResolvedValue([]);
    });
    function oauthPrincipal() {
      return fullScopePrincipal({ credentialKind: "OAUTH_GRANT", mcpGrantId: "grant-1" });
    }
    async function setKind(kind: "OAUTH_GRANT") {
      const row = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
      prisma.sdkKey.findUnique.mockResolvedValue({
        ...(row as object),
        kind,
        poolMode: "ALL_USABLE",
      } as never);
    }

    it("principalForMcpGrant waits out an in-flight admin write, and answers 503 if it never settles", async () => {
      oauthPrincipal();
      await setKind("OAUTH_GRANT");
      prisma.mcpGrant.findFirst.mockResolvedValue({
        id: "grant-1",
        sdkKeyId: "key-1",
        SdkKey: { lastUsedAt: new Date() },
      } as never);
      let settle = globalChangeInFlight();
      const pending = access.principalForMcpGrant("grant-1", "user-a", "client");
      await sleep(30);
      await settle();
      await expect(pending).resolves.toMatchObject({ keyId: "key-1", mcpGrantId: "grant-1" });

      settle = globalChangeInFlight();
      try {
        await expect(
          access.principalForMcpGrant("grant-1", "user-a", "client"),
        ).rejects.toMatchObject(STALE);
      } finally {
        await settle();
      }
      // A revoked grant is refused, never retryable.
      prisma.mcpGrant.findFirst.mockResolvedValue(null);
      settle = globalChangeInFlight();
      try {
        await expect(
          access.principalForMcpGrant("grant-1", "user-a", "client"),
        ).resolves.toBeNull();
      } finally {
        await settle();
      }
    });

    it("principalForMcpGrant refuses a key that expires during its last grant re-read, never 503", async () => {
      oauthPrincipal();
      await setKind("OAUTH_GRANT");
      // Past both bounded waits (about 1.5 s), before the terminal re-read ends.
      const expiresAt = new Date(Date.now() + 2_500);
      const row = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
      prisma.sdkKey.findUnique.mockResolvedValue({ ...(row as object), expiresAt } as never);
      let reads = 0;
      prisma.mcpGrant.findFirst.mockImplementation((async () => {
        // Three waited attempts and the terminal one read the grant twice
        // each: the key expires during the terminal re-read.
        if (++reads === 8) await sleep(expiresAt.getTime() - Date.now() + 10);
        return { id: "grant-1", sdkKeyId: "key-1", SdkKey: { lastUsedAt: new Date() } };
      }) as never);
      const settle = globalChangeInFlight();
      try {
        await expect(
          access.principalForMcpGrant("grant-1", "user-a", "client"),
        ).resolves.toBeNull();
        expect(reads).toBe(8);
      } finally {
        await settle();
      }
    });

    it("recheckServicePrincipal tells same, changed and inactive apart", async () => {
      const principal = oauthPrincipal();
      await setKind("OAUTH_GRANT");
      prisma.mcpGrant.findFirst.mockResolvedValue({ id: "grant-1" } as never);
      await expect(access.recheckServicePrincipal(principal)).resolves.toMatchObject({
        verdict: "same",
      });
      // A narrowed grant on the same key.
      const row = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
      prisma.sdkKey.findUnique.mockResolvedValue({
        ...(row as object),
        scopes: ["sandboxes:read"],
      } as never);
      await expect(access.recheckServicePrincipal(principal)).resolves.toMatchObject({
        verdict: "changed",
      });
      prisma.sdkKey.findUnique.mockResolvedValue(row as never);
      // The grant generation rotated or was revoked.
      prisma.mcpGrant.findFirst.mockResolvedValue(null);
      await expect(access.recheckServicePrincipal(principal)).resolves.toMatchObject({
        verdict: "inactive",
      });
      // The key itself was revoked.
      prisma.mcpGrant.findFirst.mockResolvedValue({ id: "grant-1" } as never);
      prisma.sdkKey.findUnique.mockResolvedValue({
        ...(row as object),
        revokedAt: new Date(),
      } as never);
      await expect(access.recheckServicePrincipal(principal)).resolves.toMatchObject({
        verdict: "inactive",
      });
    });

    it("recheckServicePrincipal reads the committed rows without waiting out a change in flight", async () => {
      const principal = oauthPrincipal();
      await setKind("OAUTH_GRANT");
      prisma.mcpGrant.findFirst.mockResolvedValue({ id: "grant-1" } as never);
      const settle = globalChangeInFlight();
      try {
        const startedAt = Date.now();
        await expect(access.recheckServicePrincipal(principal)).resolves.toMatchObject({
          verdict: "same",
        });
        expect(Date.now() - startedAt).toBeLessThan(500);
      } finally {
        await settle();
      }
    });
  });
});

it("3B undefined origin pool fails closed; stored operations.getReceipt requires the exact revision", async () => {
  const key = allowlistPrincipal(["host-1"], ["tpl-1"], ["sandboxes:read", "operations:read"]);
  await expect(
    access.authorizeServiceAction(key, "sandboxes.get", {
      sandboxHostId: "host-1",
      templateRevisionId: "tpl-1",
    }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
  prisma.sandboxOperation.findFirst.mockResolvedValue({
    kind: "RUN_COMMAND",
    Sandbox: { id: "s1", originHostId: "host-1", templateRevisionId: "other", originPoolId: null },
  } as never);
  await expect(
    access.authorizeServiceAction(key, "operations.getReceipt", { operationId: "o1" }),
  ).rejects.toMatchObject({ code: "FORBIDDEN" });
  prisma.sandboxOperation.findFirst.mockResolvedValue({
    kind: "RUN_COMMAND",
    authorizingKeyId: "key-allow",
    Sandbox: { id: "s1", originHostId: "host-1", templateRevisionId: "tpl-1", originPoolId: null },
  } as never);
  await expect(
    access.authorizeServiceAction(key, "operations.getReceipt", { operationId: "o1" }),
  ).resolves.toMatchObject({ templateRevisionId: "tpl-1", originPoolId: null });
});

it("session_reads_retained_history_after_host_deletion bypasses SDK resolution and grant fences", async () => {
  prisma.sandboxHost.findFirst.mockClear();
  prisma.sdkKey.findUnique.mockClear();
  prisma.sandbox.findFirst.mockClear();
  const target = { operationId: "retained-operation" };
  expect(
    await access.authorizeServiceAction(
      { kind: "session", ownerId: "user-a" },
      "operations.getCommandOutput",
      target,
    ),
  ).toBe(target);
  expect(prisma.sandboxHost.findFirst).not.toHaveBeenCalled();
  expect(prisma.sdkKey.findUnique).not.toHaveBeenCalled();
  expect(prisma.sandbox.findFirst).not.toHaveBeenCalled();
});

it("3B dispatch checks rows and stored grants, never mutation scopes or ambiguous revalidation", async () => {
  fullScopePrincipal({ scopes: new Set(["hosts:read"]) });
  const input = {
    ownerId: "user-a",
    principal: { kind: "sdkKey" as const, keyId: "key-1" },
    context: { sandboxHostId: "host-1", templateRevisionId: "tpl-1", originPoolId: null },
  };
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("active");
  const currentRow = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
  prisma.sdkKey.findUnique.mockResolvedValue({ ...currentRow, revokedAt: new Date() } as never);
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("inactive");
  prisma.sdkKey.findUnique.mockRejectedValueOnce(new Error("synthetic query failure"));
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("indeterminate");
});

it("accepted dispatch by a no-expiry agent token is inactive while the switch is off, active again once on", async () => {
  fullScopePrincipal();
  const input = {
    ownerId: "user-a",
    principal: { kind: "sdkKey" as const, keyId: "key-1" },
    context: { sandboxHostId: "host-1", templateRevisionId: "tpl-1", originPoolId: null },
  };
  const currentRow = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
  prisma.sdkKey.findUnique.mockResolvedValue({
    ...currentRow,
    kind: "AGENT_TOKEN",
    expiresAt: null,
  } as never);
  try {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("inactive");
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
    expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("active");
    // A dated agent token is unaffected by the switch.
    prisma.sdkKey.findUnique.mockResolvedValue({
      ...currentRow,
      kind: "AGENT_TOKEN",
      expiresAt: new Date(Date.now() + 86_400_000),
    } as never);
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("active");
  } finally {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
  }
});

it("accepted dispatch judges the no-expiry policy after its last read, and its relay gate re-judges it", async () => {
  fullScopePrincipal();
  const input = {
    ownerId: "user-a",
    principal: { kind: "sdkKey" as const, keyId: "key-1" },
    context: { sandboxHostId: "host-1", templateRevisionId: "tpl-1", originPoolId: null },
  };
  const currentRow = await prisma.sdkKey.findUnique({ where: { id: "key-1" } });
  prisma.sdkKey.findUnique.mockResolvedValue({
    ...currentRow,
    kind: "AGENT_TOKEN",
    expiresAt: null,
  } as never);
  const hostRead = prisma.sandboxHost.findFirst.getMockImplementation();
  try {
    // The flag turns off while the host read (after the early check) is pending.
    prisma.sandboxHost.findFirst.mockImplementationOnce((async (args: unknown) => {
      mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
      return hostRead ? hostRead(args as never) : { id: "host-1" };
    }) as never);
    expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("inactive");

    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
    let gate: (() => boolean) | undefined;
    expect(
      await access.checkAcceptedDispatchAuthority(
        { ...input, onActiveAuthority: (current) => (gate = current) },
        prisma,
      ),
    ).toBe("active");
    expect(gate?.()).toBe(true);
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = false;
    expect(gate?.()).toBe(false);
  } finally {
    mockedEnv.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY = true;
  }
});

it("3B moved authority fence is indeterminate even when its row is active", async () => {
  fullScopePrincipal();
  const read = prisma.sdkKey.findUnique.getMockImplementation()!;
  prisma.sdkKey.findUnique.mockImplementationOnce(async (args) => {
    const row = await read(args);
    await authority.withGlobalAuthorityChange(async () => undefined);
    return row;
  });
  expect(
    await access.checkAcceptedDispatchAuthority(
      {
        ownerId: "user-a",
        principal: { kind: "sdkKey", keyId: "key-1" },
        context: { sandboxHostId: "host-1", templateRevisionId: "tpl-1", originPoolId: null },
      },
      prisma,
    ),
  ).toBe("indeterminate");
});

it("retains a distinct pool owner's policy proof through session dispatch IO", async () => {
  const policy = {
    banned: false,
    banExpires: null,
    deletionRequestedAt: null,
    twoFactorEnabled: true,
    role: "user",
    createdAt: new Date("2020-01-01"),
  };
  prisma.user.findUnique.mockResolvedValue(policy as never);
  prisma.sandbox.findFirst
    .mockResolvedValueOnce({ hostOwnerId: "transport-owner", usagePoolId: "pool" } as never)
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce({
      sandboxHostId: "host",
      hostOwnerId: "transport-owner",
      usagePoolId: "pool",
      usageMemberId: "member",
      accessGraceUntil: null,
      SandboxHost: { userId: "transport-owner", deletionRequestedAt: null, User: policy },
    } as never);
  prisma.sandboxPool.findUnique.mockResolvedValue({ userId: "pool-owner" } as never);
  prisma.sandboxPoolMember.findFirst.mockResolvedValue({ Pool: { User: policy } } as never);
  let proof = () => false;
  expect(
    await access.checkAcceptedDispatchAuthority(
      {
        ownerId: "creator",
        principal: { kind: "session" },
        context: { sandboxId: "sandbox", sandboxHostId: "host" },
        onActiveAuthority: (current) => {
          proof = current;
        },
      },
      prisma,
    ),
  ).toBe("active");
  expect(proof()).toBe(true);
  await authority.withAuthorityChange({ ownerId: "unrelated" }, async () => undefined);
  expect(proof()).toBe(true);
  await authority.withAuthorityChange({ ownerId: "pool-owner" }, async () => undefined);
  expect(proof()).toBe(false);
});

it("ALL_OWNED dispatch uses durable creator ownership on a foreign transport; selected keys still need the initial CREATE key (PG: lifecycle-conformance.pg.test.ts)", async () => {
  const input = {
    ownerId: "user-a",
    principal: { kind: "sdkKey" as const, keyId: "key-1" },
    cleanup: true,
    context: {
      sandboxId: "owned-sandbox",
      sandboxHostId: "foreign-host",
      templateRevisionId: "tpl-1",
      originPoolId: "foreign-pool",
    },
  };
  fullScopePrincipal();
  prisma.sandboxOperation.findFirst.mockResolvedValue({ authorizingKeyId: "initial-key" } as never);
  prisma.sandboxHost.findFirst.mockResolvedValue(null);
  prisma.sandboxPool.findFirst.mockResolvedValue(null);
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("active");
  // An unbound context cannot inherit the retained-creator exception.
  prisma.sandboxOperation.findFirst.mockResolvedValue(null);
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("inactive");
  fullScopePrincipal({
    ownSandboxesOnly: false,
    resourceMode: "ALLOWLIST",
    allowedHostIds: new Set(),
    allowedRevisionIds: new Set(["tpl-1"]),
    allowedPoolIds: new Set(["foreign-pool"]),
  });
  prisma.sandboxOperation.findFirst.mockResolvedValue({ authorizingKeyId: "initial-key" } as never);
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("inactive");
  prisma.sandboxOperation.findFirst.mockResolvedValue({ authorizingKeyId: "key-1" } as never);
  expect(await access.checkAcceptedDispatchAuthority(input, prisma)).toBe("active");
});

describe("§5a retained-creator classification (V1)", () => {
  it("classifies every ServiceAction exactly once", () => {
    expect(Object.keys(access.SERVICE_ACTION_CUSTODY).sort()).toEqual(
      [...scopes.SERVICE_ACTIONS].sort(),
    );
  });

  it("keeps the shortcut only for history reads and cleanup", () => {
    expect([...access.RETAINED_CREATOR_ACTIONS].sort()).toEqual(
      [
        "operations.cancel",
        "operations.downloadFile",
        "operations.get",
        "operations.getCommandOutput",
        "operations.getCommandResult",
        "operations.getFileMutationResult",
        "operations.getFileResult",
        "operations.getReceipt",
        "operations.getRenameResult",
        "operations.getSignalResult",
        "operations.listCommands",
        "sandboxes.capabilities",
        "sandboxes.get",
        "sandboxes.kill",
        "sandboxes.list",
        "sandboxes.replayCreate",
        "sandboxes.stop",
      ].sort(),
    );
    // Guest IO, terminals, reconnect/restore, timeout, logins and capture
    // need current custody.
    for (const action of [
      "commands.run",
      "files.read",
      "processes.connect",
      "sandboxes.reconnect",
      "sandboxes.setTimeout",
      "sandboxCredentials.attach",
      "sandboxCredentials.free",
      "sandboxes.capture",
    ] as const)
      expect(access.SERVICE_ACTION_CUSTODY[action]).toBe("custody");
  });

  it("currentCustodyAllowed: host leg for ALLOWLIST only, pool leg whenever SELECTED (W1)", () => {
    const key = (over: Partial<Parameters<typeof access.currentCustodyAllowed>[0]>) => ({
      kind: "sdkKey" as const,
      credentialKind: "API",
      ownSandboxesOnly: false,
      expiresAt: null,
      keyId: "k",
      ownerId: "o",
      resourceMode: "ALLOWLIST" as const,
      scopes: new Set<never>(),
      allowedHostIds: new Set(["a"]),
      allowedRevisionIds: "allOwned" as const,
      allowedPoolIds: "allUsable" as const,
      ...over,
    });
    const at = (hostId: string, poolId: string | null, hostOwnerId = "o") => ({
      hostId,
      hostOwnerId,
      poolId,
    });
    expect(access.currentCustodyAllowed(key({}), at("a", null))).toBe(true);
    expect(access.currentCustodyAllowed(key({}), at("b", null))).toBe(false);
    // A foreign host is reached through a pool only.
    expect(access.currentCustodyAllowed(key({}), at("f", "p", "other"))).toBe(true);
    expect(access.currentCustodyAllowed(key({}), at("f", null, "other"))).toBe(false);
    const allOwnedSelected = key({
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      allowedHostIds: "allOwned",
      allowedPoolIds: new Set(["p"]),
    });
    expect(access.currentCustodyAllowed(allOwnedSelected, at("b", "p"))).toBe(true);
    expect(access.currentCustodyAllowed(allOwnedSelected, at("b", "q"))).toBe(false);
    expect(access.currentCustodyAllowed(allOwnedSelected, at("b", null))).toBe(true);
    const allUsable = key({ resourceMode: "ALL_OWNED", allowedHostIds: "allOwned" });
    expect(access.currentCustodyAllowed(allUsable, at("b", "q"))).toBe(true);
  });
});

describe("whole-template actions (templates.retire) hold the revision allowlist", () => {
  const retireScopes: scopes.ServiceScope[] = ["templates:write", "setup:write"];
  beforeEach(() => prisma.sandboxTemplate.findFirst.mockReset());

  it("a restricted credential reaches only a template whose every live revision it holds", async () => {
    const principal = allowlistPrincipal([], ["rev-1"], retireScopes);
    prisma.sandboxTemplate.findFirst.mockResolvedValue({ id: "tpl" } as never);
    await expect(
      access.authorizeServiceAction(principal, "templates.retire", { logicalTemplateId: "tpl" }),
    ).resolves.toMatchObject({ logicalTemplateId: "tpl" });
    expect(prisma.sandboxTemplate.findFirst).toHaveBeenCalledWith({
      where: {
        AND: [
          {
            userId: "user-a",
            Revisions: {
              some: { userId: "user-a", id: { in: ["rev-1"] } },
              none: { retiredAt: null, id: { notIn: ["rev-1"] } },
            },
          },
          { id: "tpl", deletedAt: null },
        ],
      },
      select: { id: true },
    });
  });

  it("a template outside the allowlist answers exactly like a missing one", async () => {
    const principal = allowlistPrincipal([], ["rev-1"], retireScopes);
    prisma.sandboxTemplate.findFirst.mockResolvedValue(null);
    const outside = await access
      .authorizeServiceAction(principal, "templates.retire", { logicalTemplateId: "other" })
      .catch((error: unknown) => error);
    const missing = await access
      .authorizeServiceAction(principal, "templates.retire", { logicalTemplateId: "missing" })
      .catch((error: unknown) => error);
    expect(outside).toBeInstanceOf(ORPCError);
    expect(outside).toMatchObject({ code: "NOT_FOUND", message: "Template not found." });
    expect(JSON.stringify(outside)).toBe(JSON.stringify(missing));
  });

  it("an all-owned credential reaches every owned template", async () => {
    const principal = fullScopePrincipal();
    prisma.sandboxTemplate.findFirst.mockResolvedValue({ id: "tpl" } as never);
    await access.authorizeServiceAction(principal, "templates.retire", {
      logicalTemplateId: "tpl",
    });
    expect(prisma.sandboxTemplate.findFirst).toHaveBeenCalledWith({
      where: { AND: [{ userId: "user-a" }, { id: "tpl", deletedAt: null }] },
      select: { id: true },
    });
  });

  it("templates.delete and templates.deleteFromAgent require every revision (including retired ones)", async () => {
    const deleteApi = allowlistPrincipal([], ["rev-1"], ["templates:retire"]);
    prisma.sandboxTemplate.findFirst.mockResolvedValue({ id: "tpl" } as never);
    await expect(
      access.authorizeServiceAction(deleteApi, "templates.delete", { logicalTemplateId: "tpl" }),
    ).resolves.toMatchObject({ logicalTemplateId: "tpl" });
    expect(prisma.sandboxTemplate.findFirst).toHaveBeenCalledWith({
      where: {
        AND: [
          {
            userId: "user-a",
            Revisions: {
              some: { userId: "user-a", id: { in: ["rev-1"] } },
              none: { id: { notIn: ["rev-1"] } },
            },
          },
          { id: "tpl", deletedAt: null },
        ],
      },
      select: { id: true },
    });
  });

  it("a named revision is still checked against the allowlist when a logical id rides along", async () => {
    const principal = allowlistPrincipal(["host-1"], ["rev-1"], ["templates:write"]);
    prisma.sandboxTemplate.findFirst.mockResolvedValue({ id: "tpl" } as never);
    await expect(
      access.authorizeServiceAction(principal, "templates.associate", {
        sandboxHostId: "host-1",
        logicalTemplateId: "tpl",
        templateRevisionId: "rev-2",
      }),
    ).rejects.toMatchObject({ code: "NOT_FOUND", message: "Template not found." });
  });
});

describe("lockServiceCredential exempts only the request's own owner hold (PG: sdk-key-access.setup-fence.pg.test.ts)", () => {
  async function agentPrincipal() {
    prisma.sdkKey.findUnique.mockResolvedValue({
      id: "agent-fence",
      userId: "owner-fence",
      kind: "AGENT_TOKEN",
      ownSandboxesOnly: false,
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      scopes: ["pools:read", "hosts:read", "setup:write"],
      revokedAt: null,
      expiresAt: null,
      HostAllowlist: [],
      RevisionAllowlist: [],
      PoolAllowlist: [],
      User: {
        banned: false,
        banExpires: null,
        deletionRequestedAt: null,
        twoFactorEnabled: true,
        createdAt: new Date("2020-01-01"),
        role: "user",
      },
    } as never);
    const principal = await access.revalidateSdkKey("agent-fence", "owner-fence");
    expect(principal).not.toBeNull();
    return principal!;
  }
  // A transaction client of its own (the policy is read on it, not the cache).
  const tx = {
    $queryRaw: vi.fn(async () => []),
    sdkKey: prisma.sdkKey,
    appSetting: { findMany: vi.fn(async () => []) },
  } as never;

  it("takes the shared governance lock only for service credentials", async () => {
    const principal = await agentPrincipal();
    const queries = (tx as { $queryRaw: ReturnType<typeof vi.fn> }).$queryRaw;
    queries.mockClear();
    await access.lockServiceWritePolicy(principal, tx);
    expect((queries.mock.calls[0]![0] as string[]).join("?")).toContain(
      "pg_advisory_xact_lock_shared(490049",
    );
    queries.mockClear();
    await access.lockServiceWritePolicy({ kind: "session", ownerId: "owner-fence" } as never, tx);
    expect(queries).not.toHaveBeenCalled();
  });

  it("passes under its own hold, and its check survives only its own hold", async () => {
    const principal = await agentPrincipal();
    const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
    try {
      const stillAuthorized = await access.lockServiceCredential(principal, "pools.create", tx, [
        own,
      ]);
      expect(() => stillAuthorized()).not.toThrow();
      // Without the exemption the same hold fences it.
      await expect(
        access.lockServiceCredential(principal, "pools.create", tx, []),
      ).rejects.toMatchObject({
        code: "SERVICE_UNAVAILABLE",
        data: { code: "key.authority_changed" },
      });
    } finally {
      own.settle(false);
    }
  });

  it("a global policy change in progress at the gate refuses", async () => {
    const principal = await agentPrincipal();
    const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
    try {
      await authority.withGlobalAuthorityChange(async () => {
        await expect(
          access.lockServiceCredential(principal, "pools.create", tx, [own]),
        ).rejects.toMatchObject({
          code: "SERVICE_UNAVAILABLE",
          data: { code: "key.authority_changed" },
        });
      });
    } finally {
      own.settle(false);
    }
  });

  it("a global policy change during the lock wait after the gate refuses before the write", async () => {
    const principal = await agentPrincipal();
    const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
    try {
      const stillAuthorized = await access.lockServiceCredential(principal, "pools.create", tx, [
        own,
      ]);
      // The admin's change starts (and even commits) while the write waits on placement.
      await authority.withGlobalAuthorityChange(async () => {
        expect(() => stillAuthorized()).toThrow(ORPCError);
      });
      expect(() => stillAuthorized()).toThrow(ORPCError);
    } finally {
      own.settle(false);
    }
  });

  it("a credential that expires during the lock wait refuses before the write", async () => {
    const principal = await agentPrincipal();
    const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
    try {
      const row = await prisma.sdkKey.findUnique({ where: { id: "agent-fence" } });
      const expiresAt = new Date(Date.now() + 60_000);
      prisma.sdkKey.findUnique.mockResolvedValue({ ...(row as object), expiresAt } as never);
      const stillAuthorized = await access.lockServiceCredential(principal, "pools.create", tx, [
        own,
      ]);
      expect(() => stillAuthorized()).not.toThrow();
      // Expiry moves no authority revision: only the clock passes it.
      vi.useFakeTimers({ now: expiresAt.getTime() + 1_000, toFake: ["Date"] });
      expect(() => stillAuthorized()).toThrow(ORPCError);
    } finally {
      vi.useRealTimers();
      own.settle(false);
    }
  });

  it("an owner whose required-2FA grace ends during the lock wait refuses before the write", async () => {
    const grace = 24 * 60 * 60 * 1000;
    const createdAt = new Date(Date.now() - grace + 60_000);
    const settings = (tx as { appSetting: { findMany: ReturnType<typeof vi.fn> } }).appSetting
      .findMany;
    settings.mockResolvedValue([{ key: "force2faPublicUsers", value: "true" }]);
    try {
      const principal = await agentPrincipal();
      const row = await prisma.sdkKey.findUnique({ where: { id: "agent-fence" } });
      prisma.sdkKey.findUnique.mockResolvedValue({
        ...(row as object),
        User: { ...(row as { User: object }).User, twoFactorEnabled: false, createdAt },
      } as never);
      const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
      try {
        const stillAuthorized = await access.lockServiceCredential(principal, "pools.create", tx, [
          own,
        ]);
        expect(() => stillAuthorized()).not.toThrow();
        // The grace deadline moves with the clock, not with any revision.
        vi.useFakeTimers({ now: createdAt.getTime() + grace + 1_000, toFake: ["Date"] });
        expect(() => stillAuthorized()).toThrow(ORPCError);
      } finally {
        vi.useRealTimers();
        own.settle(false);
      }
    } finally {
      settings.mockResolvedValue([]);
    }
  });

  it("credentialValidityCheck re-checks expiry on the clock; sessions pass", async () => {
    const principal = await agentPrincipal();
    const row = await prisma.sdkKey.findUnique({ where: { id: "agent-fence" } });
    const expiresAt = new Date(Date.now() + 60_000);
    prisma.sdkKey.findUnique.mockResolvedValue({ ...(row as object), expiresAt } as never);
    const stillValid = await access.credentialValidityCheck(principal, tx);
    expect(() => stillValid()).not.toThrow();
    try {
      vi.useFakeTimers({ now: expiresAt.getTime() + 1_000, toFake: ["Date"] });
      expect(() => stillValid()).toThrow(ORPCError);
    } finally {
      vi.useRealTimers();
    }
    const session = await access.credentialValidityCheck(
      { kind: "session", ownerId: "owner-fence" } as never,
      tx,
    );
    expect(() => session()).not.toThrow();
  });

  it("another request's change on the same owner, or a credential change, still fences", async () => {
    const principal = await agentPrincipal();
    const own = authority.holdAuthorityChange({ ownerId: "owner-fence" });
    try {
      const sameOwner = await access.lockServiceCredential(principal, "pools.create", tx, [own]);
      const other = authority.holdAuthorityChange({ ownerId: "owner-fence" });
      expect(() => sameOwner()).toThrow(ORPCError);
      other.settle();
      expect(() => sameOwner()).toThrow(ORPCError);

      const credential = await access.lockServiceCredential(principal, "pools.create", tx, [own]);
      await authority.withAuthorityChange({ credentialId: "agent-fence" }, async () => {});
      expect(() => credential()).toThrow(ORPCError);
    } finally {
      own.settle(false);
    }
  });
});
