import type { ServicePrincipal, ServiceScope } from "@wssp/api/lib/sdk-key-access";
import { beforeEach, expect, it, vi } from "vitest";

// Real tool layer, dispatch, receipt and credential revalidation; only the
// database rows, budgets and transfer runtime are stubbed.
vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_SECRET: "setup-scope-fixture", CAPACITY_RETRY_AFTER_SECONDS: 5 },
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeSandboxWriteBudget: vi.fn(async () => {}),
  consumeCreateConnectBudget: vi.fn(async () => {}),
}));
vi.mock("../sandbox-transfers/runtime.js", () => ({ transferStore: () => ({}) }));
vi.mock("../sandbox-transfers/http-admission.js", () => ({
  admitted: (_principal: unknown, work: () => Promise<unknown>) => work(),
}));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));

const { default: prisma } = await import("@wssp/db");
const db = prisma as unknown as import("@wssp/api/test/mock-prisma").MockPrisma;
const { callMcpTool } = await import("./tools");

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
  db.appSetting.findMany.mockResolvedValue([]);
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
});

const args = {
  slug: "tpl",
  label: "Template",
  imageRef: "debian-12",
  hostId: "host",
  idempotencyKey: "tc-1",
};

it("refuses template_create when consent drops setup:write during the setup-quota wait", async () => {
  let resume!: () => void;
  const paused = new Promise<void>((resolve) => (resume = resolve));
  const setupQuota = vi.fn(() => paused);
  const call = callMcpTool(principal(), "template_create", args, { setupQuota });
  await vi.waitFor(() => expect(setupQuota).toHaveBeenCalledOnce());
  // The grant keeps templates:write (POST /v1/templates would still pass) but loses setup:write.
  rowScopes = ["templates:read", "templates:write"];
  resume();
  expect(await call).toMatchObject({
    isError: true,
    structuredContent: { error: { code: "FORBIDDEN", idempotencyKey: "tc-1" } },
  });
  expect(db.sandboxActionReceipt.create).not.toHaveBeenCalled();
  expect(db.sandboxTemplate.create).not.toHaveBeenCalled();
});

it("admits the same call while setup:write is still granted", async () => {
  db.sandboxActionReceipt.findUnique.mockResolvedValue(null);
  await callMcpTool(principal(), "template_create", args, { setupQuota: vi.fn() });
  // Admission passed: the receipt lookup ran under the agent action.
  expect(db.sandboxActionReceipt.findUnique).toHaveBeenCalled();
});
