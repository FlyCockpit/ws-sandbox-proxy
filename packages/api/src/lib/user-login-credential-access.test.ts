import { userLoginScopes } from "@wssp/config/user-device-login";
import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {}, QUEUE_NAMES: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep(),
}));
vi.mock("./device-code-transitions", () => ({
  deviceDatabaseNow: vi.fn().mockResolvedValue(new Date("2026-12-08T00:00:00Z")),
  rethrowDeviceTransactionError: (error: unknown) => {
    throw error;
  },
}));
vi.mock("./sdk-key-access", () => ({
  generateSdkKeySecret: () => ({ raw: "wssp_sdk_test", digest: "digest", prefix: "prefix" }),
}));
vi.mock("../sandbox/sdk-key-mint", () => ({
  assertMintableGrant: vi.fn(),
  lockSdkKeyMint: vi.fn(),
  selectedPoolOwnerIds: vi.fn().mockResolvedValue([]),
  insertSdkKey: vi.fn(),
  rethrowSdkKeyMintError: (error: unknown) => {
    throw error;
  },
}));
vi.mock("./two-factor-policy", () => ({
  getForcedTwoFactorSettingsRecord: vi.fn().mockResolvedValue({}),
}));
vi.mock("./owner-credential-policy", () => ({
  ownerCredentialPolicyUserSelect: {},
  isOwnerCredentialPolicySatisfied: vi.fn().mockResolvedValue(true),
}));
const { default: prisma } = await import("@wssp/db");
const { insertSdkKey } = await import("../sandbox/sdk-key-mint");
const { mintUserLoginFromApprovedDeviceCode: exchange } = await import(
  "./user-login-credential-access"
);
const now = new Date("2026-12-08T00:00:00Z");
const grant = {
  access: "write" as const,
  poolMode: "ALL_USABLE" as const,
  poolIds: [],
  ownSandboxesOnly: false,
  maxLiveSandboxes: 3,
  expiresInDays: 7 as const,
  name: "laptop",
};

function approved(loginGrant: object, scope = "user-login access:write") {
  vi.mocked(prisma.deviceCode.findUnique).mockResolvedValue({
    id: "code-1",
    userId: "owner-1",
    status: "approved",
    scope,
    expiresAt: new Date(now.getTime() + 600_000),
    loginGrant,
  } as never);
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(prisma.$transaction).mockImplementation(async (work) => {
    if (typeof work !== "function") throw new Error("Expected interactive transaction");
    return work(prisma);
  });
  vi.mocked(prisma.$queryRaw).mockResolvedValue([{ now }]);
  vi.mocked(prisma.sdkKey.count).mockResolvedValue(0);
  vi.mocked(prisma.deviceCode.deleteMany).mockResolvedValue({ count: 1 });
  vi.mocked(prisma.user.findUnique).mockResolvedValue({
    emailVerified: true,
    email: "owner@example.test",
  } as never);
  vi.mocked(insertSdkKey).mockImplementation(
    async (_tx, _userId, input) =>
      ({
        id: "key-1",
        ...input,
        PoolAllowlist: [],
      }) as never,
  );
});

it.each([undefined, false, true])(
  "mints exactly the approved scopes (templates %s)",
  async (templates) => {
    // Undefined is an approved grant stored before this field existed.
    approved(templates === undefined ? grant : { ...grant, templates });
    const minted = await exchange({ deviceCode: "secret-code" });
    const scopes = [...userLoginScopes("write", templates ?? false)];
    expect(minted.scopes).toEqual(scopes);
    expect(insertSdkKey).toHaveBeenCalledWith(
      prisma,
      "owner-1",
      expect.objectContaining({
        kind: "API",
        origin: "CLI_LOGIN",
        scopes,
        resourceMode: "ALL_OWNED",
        hostIds: [],
        credentialIds: [],
        expiresAt: new Date(now.getTime() + 7 * 86_400_000),
      }),
    );
  },
);

it("read grants never mint template mutation scopes", async () => {
  approved({ ...grant, access: "read", templates: false });
  expect((await exchange({ deviceCode: "secret-code" })).scopes).toEqual([
    ...userLoginScopes("read", false),
  ]);
});

it("refuses a stored read-plus-templates grant before minting or consuming", async () => {
  approved({ ...grant, access: "read", templates: true });
  await expect(exchange({ deviceCode: "secret-code" })).rejects.toMatchObject({ code: "CONFLICT" });
  expect(prisma.$transaction).not.toHaveBeenCalled();
  expect(insertSdkKey).not.toHaveBeenCalled();
  expect(prisma.deviceCode.deleteMany).not.toHaveBeenCalled();
});

it.each([undefined, false])(
  "a CLI request for templates never mints them when the approver declined (templates %s)",
  async (templates) => {
    approved(
      templates === undefined ? grant : { ...grant, templates },
      "user-login access:write templates",
    );
    const minted = await exchange({ deviceCode: "secret-code" });
    expect(minted.scopes).toEqual([...userLoginScopes("write", false)]);
    expect(minted.scopes).not.toContain("templates:write");
    expect(minted.scopes).not.toContain("templates:build");
  },
);
