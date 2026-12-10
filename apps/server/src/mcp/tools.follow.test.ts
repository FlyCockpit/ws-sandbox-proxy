import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { beforeEach, expect, it, vi } from "vitest";

vi.mock("./tool-dispatch.js", () => ({ dispatchMcpTool: vi.fn() }));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));
vi.mock("@wssp/db", () => ({ default: {} }));

import { MCP_TOOLS } from "@wssp/api/mcp/tool-contracts";
import { SDK_ERRORS } from "@wssp/sandbox-contracts";
import { dispatchMcpTool } from "./tool-dispatch";
import { callMcpTool, describedInput } from "./tools";

/** F4/F5 of the live e2e run: an agent can follow a create and see why a write failed. */
const dispatch = vi.mocked(dispatchMcpTool);
const p: ServicePrincipal = {
  kind: "sdkKey",
  credentialKind: "AGENT_TOKEN",
  keyId: "key",
  ownerId: "owner",
  expiresAt: null,
  resourceMode: "ALL_OWNED",
  ownSandboxesOnly: true,
  scopes: new Set([
    "sandboxes:create",
    "sandboxes:read",
    "operations:read",
    "templates:write",
    "setup:write",
  ]),
  allowedHostIds: "allOwned",
  allowedRevisionIds: "allOwned",
  allowedPoolIds: "allUsable",
};
const template = { hostId: "host", imageRef: "a".repeat(64), slug: "tpl", label: "T" };
beforeEach(() => {
  dispatch.mockReset();
});

it("registers a JSON schema in which every tool input property is described", () => {
  for (const tool of MCP_TOOLS) {
    const schema = describedInput(tool)["~standard"].jsonSchema.input({
      target: "draft-2020-12",
    }) as { properties?: Record<string, { description?: string }> };
    for (const [property, value] of Object.entries(schema.properties ?? {}))
      expect(value.description, `${tool.name}.${property}`).toEqual(expect.any(String));
  }
  // Validation stays the zod schema's, run by callMcpTool: the SDK's validator passes input through.
  const create = MCP_TOOLS.find((tool) => tool.name === "template_create")!;
  expect(describedInput(create)["~standard"].validate({ guestUID: 1 })).toEqual({
    value: { guestUID: 1 },
  });
});

it("refuses a misspelt template_create field without echoing its name before dispatch", async () => {
  const refused = await callMcpTool(
    p,
    "template_create",
    { ...template, guestUID: 1, idempotencyKey: "tc-typo" },
    { setupQuota: vi.fn() },
  );
  expect(refused).toMatchObject({
    isError: true,
    structuredContent: { error: { code: "BAD_REQUEST", issues: [{ path: [] }] } },
  });
  expect(JSON.stringify(refused)).not.toContain("guestUID");
  expect(dispatch).not.toHaveBeenCalled();
});

it("a FAILED template_create receipt carries the public errorCode and catalog message", async () => {
  dispatch.mockResolvedValue({ operationId: "op-1", state: "FAILED" });
  const failure = vi.fn(async () => ({
    errorCode: "sandbox.template_image_missing" as const,
    errorMessage: SDK_ERRORS["sandbox.template_image_missing"][1],
  }));
  const result = await callMcpTool(
    p,
    "template_create",
    { ...template, idempotencyKey: "tc-1" },
    { setupQuota: vi.fn(), failure },
  );
  expect(failure).toHaveBeenCalledWith(p, "op-1");
  expect(result).toEqual({
    content: [{ type: "text", text: expect.stringContaining("sandbox.template_image_missing") }],
    structuredContent: {
      result: {
        operationId: "op-1",
        state: "FAILED",
        errorCode: "sandbox.template_image_missing",
        errorMessage: "The exact template image is missing on this host.",
      },
      idempotencyKey: "tc-1",
    },
  });
});

it("looks up no reason for a receipt that did not fail, and keeps a receipt whose lookup fails", async () => {
  const failure = vi.fn(async () => {
    throw new Error("database down");
  });
  dispatch.mockResolvedValue({ operationId: "op-2", state: "QUEUED", sandboxId: "sbx" });
  const queued = await callMcpTool(
    p,
    "sandbox_create",
    { template: "base", poolId: "pool" },
    { createQuota: vi.fn(), failure },
  );
  expect(failure).not.toHaveBeenCalled();
  expect(queued).toMatchObject({
    structuredContent: { result: { operationId: "op-2", state: "QUEUED", sandboxId: "sbx" } },
  });
  dispatch.mockResolvedValue({ operationId: "op-3", state: "FAILED" });
  const failed = await callMcpTool(
    p,
    "sandbox_create",
    { template: "base", poolId: "pool" },
    { createQuota: vi.fn(), failure },
  );
  expect(failure).toHaveBeenCalledWith(p, "op-3");
  expect(failed).toMatchObject({
    structuredContent: { result: { operationId: "op-3", state: "FAILED" } },
  });
  expect(failed).not.toHaveProperty("isError");
});

it("adds the catalog message to an operation_get result with an errorCode, and nothing else", async () => {
  const failure = vi.fn();
  dispatch.mockResolvedValue({ id: "op-4", state: "FAILED", errorCode: "sandbox.host_draining" });
  expect(await callMcpTool(p, "operation_get", { operationId: "op-4" }, { failure })).toMatchObject(
    {
      structuredContent: {
        result: {
          errorCode: "sandbox.host_draining",
          errorMessage: SDK_ERRORS["sandbox.host_draining"][1],
        },
      },
    },
  );
  // An operation-only code (no catalog entry) stays as it is.
  dispatch.mockResolvedValue({ id: "op-5", state: "FAILED", errorCode: "guest_unavailable" });
  const plain = await callMcpTool(p, "operation_get", { operationId: "op-5" }, { failure });
  expect(plain).toMatchObject({
    structuredContent: { result: { errorCode: "guest_unavailable" } },
  });
  expect(JSON.stringify(plain)).not.toContain("errorMessage");
  expect(failure).not.toHaveBeenCalled();
  expect(dispatch.mock.calls[0]![2]).toEqual({ operationId: "op-4", waitMs: 60_000 });
});

it("hides operation_get without operations:read exactly like an unknown tool", async () => {
  const noRead = { ...p, scopes: new Set([...p.scopes].filter((s) => s !== "operations:read")) };
  expect(await callMcpTool(noRead, "operation_get", { operationId: "op" })).toEqual({
    content: [{ type: "text", text: "Tool operation_get not found" }],
    isError: true,
  });
  expect(dispatch).not.toHaveBeenCalled();
});

it("never looks up a reason for an id the caller chose (file continuation, nested operation)", async () => {
  const failure = vi.fn();
  const reader: ServicePrincipal = { ...p, scopes: new Set(["files:read" as const]) };
  dispatch.mockResolvedValue({ operationId: "caller-chosen" });
  await callMcpTool(
    reader,
    "file_read",
    { id: "sbx", path: "/f", operationId: "caller-chosen" },
    {
      failure,
    },
  );
  dispatch.mockResolvedValue({ operationId: "caller-chosen", operation: { state: "FAILED" } });
  expect(
    await callMcpTool(
      reader,
      "file_list",
      { id: "sbx", path: "/", operationId: "caller-chosen" },
      {
        failure,
      },
    ),
  ).toMatchObject({
    structuredContent: { result: { operationId: "caller-chosen", operation: { state: "FAILED" } } },
  });
  expect(failure).not.toHaveBeenCalled();
});
