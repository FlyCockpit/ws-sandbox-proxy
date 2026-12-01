import { digestContextSnapshot } from "../../../../packages/api/src/sandbox/digest-context";
import { requestDigestMetadata } from "../../../../packages/api/src/sandbox/idempotency";
import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    CAPACITY_RETRY_AFTER_SECONDS: 5,
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

/**
 * F4/F5 against real PostgreSQL: `operation_get` follows the caller's own
 * operation like GET /v1/operations/{id}; another owner's operation answers
 * exactly like one that does not exist; a FAILED receipt's reason is read
 * only within the owner.
 */
const db = await pgTestDatabase();
const access = await import("@wssp/api/lib/sdk-key-access");
const { receiptFailure } = await import("@wssp/api/sandbox/receipt-failure");
const { callMcpTool } = await import("./tools");
afterAll(() => db.close());

const SCOPES = ["sandboxes:read", "operations:read"];

async function owner() {
  const id = `mcp-op-${randomUUID()}`;
  await db.inspect.user.create({
    data: { id, email: `${id}@example.test`, name: "Owner", twoFactorEnabled: true },
  });
  const host = await seedLaunchHost(db.inspect, {
    data: { userId: id, slug: "lab", label: "Lab", status: "CONNECTED", connectionEpoch: 1 },
  });
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: id,
      sandboxHostId: host.id,
      slug: "base",
      label: "Base",
      imageRef: "images:base",
      incusFingerprint: `sha256:${"a".repeat(64)}`,
    },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      userId: id,
      templateId: revision.id,
      originPoolId: null,
      originHostId: host.id,
      sandboxHostId: host.id,
      state: "READY",
    },
  });
  /** An agent token of this owner; by default unrestricted (ALL_OWNED, any sandbox). */
  const mint = async (restrict: { ownSandboxesOnly?: boolean; hostIds?: string[] } = {}) => {
    const key = await db.inspect.sdkKey.create({
      data: {
        userId: id,
        kind: "AGENT_TOKEN",
        name: "agent",
        lookupPrefix: randomUUID(),
        secretDigest: randomUUID(),
        scopes: SCOPES,
        resourceMode: restrict.hostIds ? "ALLOWLIST" : "ALL_OWNED",
        ownSandboxesOnly: restrict.ownSandboxesOnly ?? false,
        expiresAt: new Date(Date.now() + 86_400_000),
        ...(restrict.hostIds
          ? {
              HostAllowlist: {
                create: restrict.hostIds.map((sandboxHostId) => ({ sandboxHostId })),
              },
            }
          : {}),
      },
    });
    const principal = await access.revalidateSdkKey(key.id, id);
    if (!principal) throw new Error("Fixture agent token was refused.");
    return principal;
  };
  const principal = await mint();
  const failed = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: id,
      sandboxId: sandbox.id,
      authorizingKeyId: principal.keyId,
      kind: "RUN_COMMAND",
      state: "FAILED",
      errorCode: "timeout",
      generation: 1,
      dispatchAttempt: 1,
      dispatchedHostId: host.id,
      idempotencyKey: `k-${randomUUID()}`,
      requestBodyHash: "h",
      completedAt: new Date(),
    },
  });
  return { id, host, sandbox, failed, principal, mint };
}
const result = (reply: unknown) =>
  (reply as { structuredContent?: { result?: Record<string, unknown> } }).structuredContent?.result;

it("follows the owner's operation to its public failure", async () => {
  const a = await owner();
  const reply = await callMcpTool(a.principal, "operation_get", {
    operationId: a.failed.id,
    waitMs: 0,
  });
  expect(result(reply)).toMatchObject({
    id: a.failed.id,
    sandboxId: a.sandbox.id,
    state: "FAILED",
    outcome: "failed",
    errorCode: "timeout",
  });
  expect(await receiptFailure(a.principal, a.failed.id)).toEqual({ errorCode: "timeout" });
});

it("answers another owner's operation exactly like a missing one", async () => {
  const a = await owner();
  const b = await owner();
  const foreign = await callMcpTool(b.principal, "operation_get", {
    operationId: a.failed.id,
    waitMs: 0,
  });
  const missing = await callMcpTool(b.principal, "operation_get", {
    operationId: `missing-${randomUUID()}`,
    waitMs: 0,
  });
  expect(foreign).toMatchObject({ isError: true });
  expect(foreign).toEqual(missing);
  expect(JSON.stringify(foreign)).not.toContain(a.sandbox.id);
  expect(await receiptFailure(b.principal, a.failed.id)).toBeNull();
});

it("refuses operation_get to a credential without operations:read as an unknown tool", async () => {
  const a = await owner();
  const narrowed = {
    ...a.principal,
    scopes: new Set([...a.principal.scopes].filter((scope) => scope !== "operations:read")),
  };
  expect(
    await callMcpTool(narrowed, "operation_get", { operationId: a.failed.id, waitMs: 0 }),
  ).toEqual({
    content: [{ type: "text", text: "Tool operation_get not found" }],
    isError: true,
  });
});

it("a real FAILED template receipt carries its errorCode and message, for its owner only", async () => {
  const a = await owner();
  const b = await owner();
  const receipt = await db.inspect.sandboxActionReceipt.create({
    data: {
      digestContext: digestContextSnapshot({ domain: "wssp-request-v1" }),
      ...requestDigestMetadata(),
      userId: a.id,
      hostId: a.host.id,
      action: "templates.create",
      idempotencyKey: randomUUID(),
      requestBodyHash: "hash",
      state: "FAILED",
      errorCode: "sandbox.template_image_missing",
      authorizingKeyId: a.principal.keyId,
    },
  });
  const setup = (principal: typeof a.principal): typeof a.principal => ({
    ...principal,
    scopes: new Set([...principal.scopes, "templates:write" as const, "setup:write" as const]),
  });
  const args = { hostId: a.host.id, imageRef: "missing-alias", slug: "tpl", label: "T" };
  // The service (stubbed here) returned this receipt; the reason is read from the database.
  const dispatch = vi.fn(async () => ({ operationId: receipt.id, state: "FAILED" }));
  const own = await callMcpTool(setup(a.principal), "template_create", args, {
    dispatch,
    setupQuota: vi.fn(),
  });
  expect(result(own)).toEqual({
    operationId: receipt.id,
    state: "FAILED",
    errorCode: "sandbox.template_image_missing",
    errorMessage: "The exact template image is missing on this host.",
  });
  // Never another owner's receipt, even if a service handed its id back.
  const foreign = await callMcpTool(setup(b.principal), "template_create", args, {
    dispatch,
    setupQuota: vi.fn(),
  });
  expect(result(foreign)).toEqual({ operationId: receipt.id, state: "FAILED" });
});

it("a restricted credential of the same owner gets exactly the /v1 refusal, with nothing disclosed", async () => {
  const a = await owner();
  const other = await seedLaunchHost(db.inspect, {
    data: { userId: a.id, slug: "lab-2", label: "Lab 2", status: "CONNECTED", connectionEpoch: 1 },
  });
  // Not created by this credential (ownSandboxesOnly), or outside its host allowlist.
  const own = await a.mint({ ownSandboxesOnly: true });
  const elsewhere = await a.mint({ hostIds: [other.id] });
  for (const principal of [own, elsewhere]) {
    const reply = await callMcpTool(principal, "operation_get", {
      operationId: a.failed.id,
      waitMs: 0,
    });
    // GET /v1/operations/{id} (the same readOperation) answers FORBIDDEN here: the
    // owner's own resource, a credential not allowed to use it. Another owner's
    // operation stays NOT_FOUND, like a missing id (test above).
    expect(reply).toEqual({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            error: { code: "FORBIDDEN", message: "This key cannot perform this action." },
          }),
        },
      ],
      structuredContent: {
        error: { code: "FORBIDDEN", message: "This key cannot perform this action." },
      },
      isError: true,
    });
    // Recorded under another credential: its reason is never read for this one.
    expect(await receiptFailure(principal, a.failed.id)).toBeNull();
  }
});
