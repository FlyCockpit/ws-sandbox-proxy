import { beforeEach, expect, it, vi } from "vitest";
import type { ServicePrincipal, ServiceScope } from "../../lib/sdk-key-access";

// MCP template_create (templates.registerFromAgent) must still hold setup:write
// inside the creating transaction, after the slow image verification.
vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/env/server", () => ({ env: { BETTER_AUTH_SECRET: "setup-scope-fixture" } }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
const verifier = vi.hoisted(() => ({ verify: vi.fn() }));
vi.mock("../host-image-verifier", () => ({
  HostImageMissing: class HostImageMissing extends Error {},
  HostImageRejected: class HostImageRejected extends Error {},
  verifyHostImageRegistration: verifier.verify,
}));
// Host fencing is covered elsewhere; here the host stays current.
vi.mock("../host-admission", async (original) => ({
  ...(await original<typeof import("../host-admission")>()),
  lockAdmissionHost: vi.fn(async () => {}),
  lockWorkAdmissionHost: vi.fn(async () => {}),
}));

const { default: prisma } = await import("@wssp/db");
const db = prisma as unknown as import("../../test/mock-prisma").MockPrisma;
const { createTemplate } = await import("./templates");

const granted: ServiceScope[] = ["templates:read", "templates:write", "setup:write"];
let rowScopes: ServiceScope[] = granted;
function principal(): ServicePrincipal {
  return {
    kind: "sdkKey",
    credentialKind: "OAUTH_GRANT",
    keyId: "key",
    ownerId: "owner",
    expiresAt: null,
    resourceMode: "ALL_OWNED",
    ownSandboxesOnly: true,
    scopes: new Set(granted),
    allowedHostIds: "allOwned",
    allowedRevisionIds: "allOwned",
    allowedPoolIds: "allUsable",
  };
}
beforeEach(() => {
  vi.clearAllMocks();
  rowScopes = granted;
  db.sdkKey.findUnique.mockImplementation((async () => ({
    id: "key",
    userId: "owner",
    kind: "OAUTH_GRANT",
    scopes: [...rowScopes],
    ownSandboxesOnly: true,
    resourceMode: "ALL_OWNED",
    poolMode: "ALL_USABLE",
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
      role: "user",
      createdAt: new Date(0),
    },
  })) as never);
  db.sandboxTemplate.findFirst.mockResolvedValue(null);
  db.sandboxHost.findFirst.mockResolvedValue({
    id: "host",
    connectionEpoch: 1,
    status: "CONNECTED",
    draining: false,
  } as never);
  db.sandboxTemplate.create.mockResolvedValue({ id: "tpl" } as never);
  // Consent drops setup:write (keeping templates:write) while the host verifies the image.
  verifier.verify.mockImplementation(async () => {
    rowScopes = ["templates:read", "templates:write"];
    return { incusFingerprint: `sha256:${"a".repeat(64)}`, architecture: "x86_64" };
  });
});

const input = {
  slug: "tpl",
  label: "Template",
  imageRef: "debian-12",
  hostId: "host",
  architecture: "x86_64",
} as const;

it("refuses the agent registration under the transaction once setup:write is gone", async () => {
  await expect(
    createTemplate(principal(), input as never, "templates.registerFromAgent"),
    // The post-body ticket withholds the refusal: retryable; the retry is refused at entry.
  ).rejects.toMatchObject({ code: "SERVICE_UNAVAILABLE", data: { code: "key.authority_changed" } });
  expect(verifier.verify).toHaveBeenCalledOnce();
  expect(db.sandboxTemplate.create).not.toHaveBeenCalled();
});

it("keeps the native registration on templates:write alone", async () => {
  await createTemplate(principal(), input as never).catch(() => undefined);
  expect(verifier.verify).toHaveBeenCalledOnce();
  expect(db.sandboxTemplate.create).toHaveBeenCalledOnce();
});

it("reads the credential policy under the shared governance lock, taken first in the transaction", async () => {
  verifier.verify.mockResolvedValue({
    incusFingerprint: `sha256:${"a".repeat(64)}`,
    architecture: "x86_64",
  });
  const order: string[] = [];
  db.$queryRaw.mockImplementation((async (sql: TemplateStringsArray) => {
    order.push(sql.join("?"));
    return [];
  }) as never);
  await createTemplate(principal(), input as never, "templates.registerFromAgent").catch(
    () => undefined,
  );
  expect(order[0]).toContain("pg_advisory_xact_lock_shared(490049");
});
