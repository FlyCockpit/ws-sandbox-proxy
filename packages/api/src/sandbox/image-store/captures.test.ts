import type { Prisma } from "@wssp/db";
import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: await (await import("../../test/mock-prisma")).createMockPrisma(),
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "capture-unit-fixture",
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
  },
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("../budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("../host-admission", async (original) => ({
  ...(await original<typeof import("../host-admission")>()),
  lockHostForSandboxOperation: async () => {},
}));
vi.mock("./config", async (original) => ({
  ...(await original<typeof import("./config")>()),
  imageDistributionMode: () => "peer",
}));
// Transaction atomicity and competing slug writers are exercised in captures.pg.test.ts.
vi.mock("../outbox", async (original) => ({
  ...(await original<typeof import("../outbox")>()),
  sandboxOutboxTransaction: async (work: (tx: Prisma.TransactionClient) => Promise<unknown>) => {
    const { default: prisma } = await import("@wssp/db");
    return prisma.$transaction(work);
  },
  createSandboxOutboxEvent: async () => {},
}));

const { default: prisma } = await import("@wssp/db");
const db = prisma as unknown as import("../../test/mock-prisma").MockPrisma;
const { captureSandbox, captureSessionInput } = await import("./captures");
const { loadBuildPrincipal } = await import("../../template-builds/principal");
const owner = { kind: "session" as const, ownerId: "owner" };
const input = {
  id: "sandbox",
  idempotencyKey: "capture-new",
  newTemplate: { slug: "new", label: "New" },
};
let savedOperation: Prisma.SandboxOperationUncheckedCreateInput | null;

beforeEach(() => {
  vi.clearAllMocks();
  savedOperation = null;
  db.user.findUnique.mockResolvedValue({ deletionRequestedAt: null } as never);
  db.sandbox.findFirst.mockResolvedValue({
    id: "sandbox",
    userId: "owner",
    templateId: "source",
    state: "STOPPED",
    generation: 1,
    sandboxHostId: "host",
    originHostId: "host",
    hostOwnerId: "owner",
    diskGiB: 8,
    storagePoolId: "storage",
    incusName: "wssp-sbx-sandbox",
  } as never);
  db.sandbox.findUniqueOrThrow.mockResolvedValue({
    userId: "owner",
    hostOwnerId: "owner",
    credentialPathHistory: [],
  } as never);
  db.sandboxTemplate.findFirst.mockResolvedValue(null);
  db.sandboxTemplate.create.mockResolvedValue({ id: "created-template" } as never);
  db.$queryRaw.mockImplementation((query) => {
    const sql = Array.isArray(query) ? query.join("?") : "";
    const promise = Promise.resolve(
      sql.includes('"captureScrubPaths"')
        ? [{ id: "created-template", archivedAt: null, captureScrubPaths: [] }]
        : [],
    );
    return Object.defineProperty(promise, Symbol.toStringTag, {
      value: "PrismaPromise",
    }) as Prisma.PrismaPromise<unknown>;
  });
  db.sandboxHost.findFirst.mockResolvedValue({
    status: "CONNECTED",
    imageCacheEpoch: 1,
    connectionEpoch: 1,
    daemonFeatures: {
      image: {
        fetch: true,
        serve: true,
        publish: true,
        capture: true,
        acceptForeign: false,
        leaseFromReady: true,
        captureStorageMarkers: [],
      },
    },
    memoryReservedMiB: 0,
    daemonMemoryBudgetMiB: 16384,
    vcpuReserved: 0,
    daemonVcpuBudget: 8,
  } as never);
  db.sandboxHostStoragePool.findFirst.mockResolvedValue({
    capacityGiB: 1000,
    diskReservedGiB: 0,
  } as never);
  db.sandboxTemplateCapture.findFirst.mockResolvedValue(null);
  db.credentialLease.count.mockResolvedValue(0);
  db.sandbox.updateMany.mockResolvedValue({ count: 1 });
  db.sandboxTransfer.findUnique.mockResolvedValue(null);
  db.sandboxActionReceipt.findUnique.mockResolvedValue(null);
  db.sandboxOperation.findUnique.mockResolvedValue(null);
  db.sandboxOperation.findFirst.mockImplementation((async () =>
    savedOperation ? { ...savedOperation, id: "operation" } : null) as never);
  db.sandboxOperation.create.mockImplementation((async ({
    data,
  }: {
    data: Prisma.SandboxOperationUncheckedCreateInput;
  }) => {
    savedOperation = data;
    return { ...data, id: "operation" };
  }) as never);
});

it("creates a private logical template and targets the capture at it", async () => {
  expect(captureSessionInput.parse(input)).toEqual(input);
  await expect(captureSandbox(owner, input)).resolves.toEqual({
    operationId: "operation",
    state: "QUEUED",
  });
  expect(db.sandboxTemplate.create).toHaveBeenCalledWith({
    data: { userId: "owner", slug: "new", label: "New" },
    select: { id: true },
  });
  expect(db.sandboxTemplateCapture.create).toHaveBeenCalledWith(
    expect.objectContaining({
      data: expect.objectContaining({ templateId: "created-template", tag: "latest" }),
    }),
  );
});

it("rejects both template selectors before creating a template", async () => {
  await expect(captureSandbox(owner, { ...input, templateId: "existing" })).rejects.toMatchObject({
    code: "BAD_REQUEST",
    data: { code: "sandbox.capture_invalid" },
  });
  expect(db.sandboxTemplate.create).not.toHaveBeenCalled();
});

it.each(["existing", "unique-index"])(
  "maps a slug conflict (%s) to the existing template conflict",
  async (kind) => {
    if (kind === "existing")
      db.sandboxTemplate.findFirst.mockResolvedValue({ id: "active-template" } as never);
    else db.sandboxTemplate.create.mockRejectedValueOnce({ code: "P2002" });
    await expect(captureSandbox(owner, input)).rejects.toMatchObject({
      data: { code: "sandbox.template_revision_exists" },
    });
    expect(db.sandboxTemplateCapture.create).not.toHaveBeenCalled();
  },
);

it("rejects newTemplate for a build's capture", async () => {
  db.sandboxTemplateBuild.findFirst.mockResolvedValue({
    id: "build",
    userId: "owner",
    authorizingKeyId: null,
    state: "CAPTURING",
    cancelRequestedAt: null,
  } as never);
  const principal = await loadBuildPrincipal(db, "build", "owner");
  expect(principal).not.toBeNull();
  await expect(captureSandbox(principal!, input)).rejects.toMatchObject({
    data: { code: "sandbox.capture_invalid" },
  });
  expect(db.sandboxTemplate.create).not.toHaveBeenCalled();
});

it("replays the same operation without a second template and hashes newTemplate into the intent", async () => {
  const accepted = await captureSandbox(owner, input);
  expect(await captureSandbox(owner, input)).toEqual(accepted);
  expect(db.sandboxTemplate.create).toHaveBeenCalledOnce();
  await expect(
    captureSandbox(owner, { ...input, newTemplate: { slug: "other", label: "Other" } }),
  ).rejects.toMatchObject({ data: { code: "sandbox.idempotency_conflict" } });
  expect(db.sandboxTemplate.create).toHaveBeenCalledOnce();
});

it("the community default refusal tells the caller how to choose a private target", async () => {
  db.sandboxTemplate.findFirst.mockResolvedValue({ communitySource: "ubuntu-26.04" } as never);
  await expect(
    captureSandbox(owner, { id: input.id, idempotencyKey: input.idempotencyKey }),
  ).rejects.toMatchObject({
    data: { code: "template.community_managed" },
    message: expect.stringContaining("pass newTemplate or an owned private templateId"),
  });
  expect(db.sandboxTemplate.create).not.toHaveBeenCalled();
});
