import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({
  env: { SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4) },
}));
vi.mock("../lib/two-factor-policy", () => ({
  getForcedTwoFactorSettingsRecord: async () => ({}),
}));
vi.mock("../lib/owner-credential-policy", () => ({
  isOwnerCredentialPolicySatisfied: async () => true,
  ownerCredentialPolicyUserSelect: {},
}));

const { default: prisma } = await import("@wssp/db");
const authority = await import("@wssp/db/authority");
const { requireCurrentHostUsability } = await import("./sharing-access");

/** A sandbox on a host its creator owns; the durable rows allow it. */
function ownedRows() {
  prisma.sandbox.findFirst.mockResolvedValue({
    sandboxHostId: "host-1",
    hostOwnerId: "owner-1",
    usagePoolId: null,
    usageMemberId: null,
    accessGraceUntil: null,
    SandboxHost: { userId: "owner-1", deletionRequestedAt: null, User: {} },
    CurrentPlacement: { hostOwnerId: "owner-1", originHostId: "host-1" },
  } as never);
  prisma.sandboxHost.findFirst.mockResolvedValue({ User: {} } as never);
}

beforeEach(() => {
  vi.clearAllMocks();
  prisma.$queryRaw.mockResolvedValue([{ now: new Date() }] as never);
});

it("a durable path whose authority moved during the reads is retryable, not a refusal", async () => {
  ownedRows();
  let release!: () => void;
  // The host owner's authority changes while the usability reads run.
  prisma.sandboxHost.findFirst.mockImplementationOnce((async () => {
    void authority.withAuthorityChange(
      { ownerId: "owner-1", hostId: "host-1" },
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    return { User: {} };
  }) as never);
  try {
    await expect(requireCurrentHostUsability(prisma, "owner-1", "sbx-1")).rejects.toMatchObject({
      code: "SERVICE_UNAVAILABLE",
      data: { code: "key.authority_changed" },
    });
  } finally {
    release();
  }
  // Once settled, the same rows allow it.
  await expect(requireCurrentHostUsability(prisma, "owner-1", "sbx-1")).resolves.toBeTypeOf(
    "function",
  );
});

it("a withdrawn path is refused (403) even while an authority change is in flight", async () => {
  ownedRows();
  prisma.sandboxHost.findFirst.mockResolvedValue(null);
  let release!: () => void;
  const change = authority.withGlobalAuthorityChange(
    () =>
      new Promise<void>((resolve) => {
        release = resolve;
      }),
  );
  try {
    await expect(requireCurrentHostUsability(prisma, "owner-1", "sbx-1")).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  } finally {
    release();
    await change;
  }
});
