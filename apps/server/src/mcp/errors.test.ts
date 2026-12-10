import { ORPCError } from "@orpc/server";
import { expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));

import { mcpError, mcpQuotaResponse } from "./errors";

it("retains retryable capacity reasons and emits delay only for retryable refusals", () => {
  const error = (retryable: boolean) =>
    new ORPCError("CONFLICT", {
      data: { code: "sandbox.host_capacity", reason: "ram", retryable },
    });
  expect(mcpError(error(true), "stable")).toMatchObject({
    isError: true,
    structuredContent: {
      error: {
        code: "sandbox.host_capacity",
        reason: "ram",
        retryable: true,
        retryAfterSeconds: 5,
        idempotencyKey: "stable",
      },
    },
  });
  expect(mcpError(error(false)).structuredContent.error).not.toHaveProperty("retryAfterSeconds");
});
it("preserves a typed nested host file reason and refuses arbitrary internal reasons", () => {
  expect(
    mcpError(
      new ORPCError("BAD_REQUEST", {
        data: { code: "host.file_error", data: { reason: "path_denied" } },
      }),
    ),
  ).toMatchObject({
    structuredContent: { error: { code: "host.file_error", reason: "path_denied" } },
  });
  const response = mcpError(
    new ORPCError("INTERNAL_SERVER_ERROR", {
      message: "private-query",
      data: { reason: "private_internal_identifier" },
    }),
  );
  expect(JSON.stringify(response)).not.toMatch(/private-query|private_internal_identifier/);
});
it("keeps HTTP and structured rate refusal delays consistent and fails infrastructure errors closed", async () => {
  const response = mcpQuotaResponse(
    new ORPCError("TOO_MANY_REQUESTS", { data: { retryAfterSeconds: 7 } }),
  );
  expect(response.status).toBe(429);
  expect(response.headers.get("retry-after")).toBe("7");
  expect(await response.json()).toMatchObject({
    error: { data: { retryable: true, retryAfterSeconds: 7 } },
  });
  expect(mcpQuotaResponse(new Error("private")).status).toBe(503);
});
it("renders retry hints for retryable conflicts and fail-closed stores, never for plain conflicts", () => {
  expect(
    mcpError(new ORPCError("CONFLICT", { data: { retryable: true, retryAfterSeconds: 2 } }))
      .structuredContent.error,
  ).toMatchObject({ code: "CONFLICT", retryable: true, retryAfterSeconds: 2 });
  expect(
    mcpError(new ORPCError("SERVICE_UNAVAILABLE", { data: { retryable: true } })).structuredContent
      .error,
  ).toMatchObject({ code: "SERVICE_UNAVAILABLE", retryable: true, retryAfterSeconds: 1 });
  expect(mcpError(new ORPCError("CONFLICT")).structuredContent.error).not.toHaveProperty(
    "retryAfterSeconds",
  );
});

it.each([undefined, "stable"])(
  "advises replaying an authority-fenced tool call with key %s",
  (key) => {
    const result = mcpError(
      new ORPCError("SERVICE_UNAVAILABLE", {
        data: { code: "key.authority_changed" },
        message: "private result",
      }),
      key,
    );
    expect(result.structuredContent.error).toMatchObject({
      code: "key.authority_changed",
      retryable: true,
      retryAfterSeconds: 1,
    });
    expect(result.structuredContent.error.message).toContain("may have completed");
    expect(result.structuredContent.error.message).toContain("Retry the same tool call");
    expect(result.structuredContent.error.message).toContain("same idempotency key argument");
    expect(result.content[0]?.text).not.toContain("private result");
    if (key) expect(result.structuredContent.error).toHaveProperty("idempotencyKey", key);
  },
);

it("keeps a validated maxTimeoutMs on lease_exceeds_policy, like /v1, and nothing else", () => {
  const refusal = (maxTimeoutMs: unknown, code = "lease_exceeds_policy", retry = {}) =>
    mcpError(
      new ORPCError("BAD_REQUEST", {
        message: "private-lease-detail",
        data: {
          code,
          maxTimeoutMs,
          internal: "private-field",
          reason: "private-reason",
          ...retry,
        },
      }),
      "lease-key",
    );
  const internal = {
    code: "INTERNAL_SERVER_ERROR",
    message: "Internal server error",
    idempotencyKey: "lease-key",
  };
  const valid = refusal(600_000);
  const expected = {
    code: "lease_exceeds_policy",
    message: valid.structuredContent.error.message,
    maxTimeoutMs: 600_000,
    idempotencyKey: "lease-key",
  };
  expect(expected.message).toEqual(expect.stringMatching(/\S/));
  expect(valid).toEqual({
    content: [{ type: "text", text: JSON.stringify({ error: expected }) }],
    structuredContent: { error: expected },
    isError: true,
  });
  // Like /v1: a refusal without a valid maximum is an internal error, with nothing copied.
  for (const bad of [undefined, "600000", -1])
    expect(refusal(bad, "lease_exceeds_policy", { retryable: true, retryAfterSeconds: 9 })).toEqual(
      {
        content: [{ type: "text", text: JSON.stringify({ error: internal }) }],
        structuredContent: { error: internal },
        isError: true,
      },
    );
  expect(refusal(600_000, "sandbox.host_capacity").structuredContent.error).not.toHaveProperty(
    "maxTimeoutMs",
  );
  expect(JSON.stringify(valid)).not.toMatch(/private/);
});
it("only renders typed issues within the shared contract bounds", async () => {
  const { RequestInputError } = await import("@wssp/api/lib/request-input");
  const { SDK_VALIDATION_ISSUE_LIMIT, sdkValidationIssuesSchema } = await import(
    "@wssp/sandbox-contracts"
  );
  const issues = Array.from({ length: 30 }, () => ({
    path: ["x".repeat(500), 1],
    message: "m".repeat(1000),
  }));
  const typed = new RequestInputError(issues);
  expect(typed.data.issues).toHaveLength(SDK_VALIDATION_ISSUE_LIMIT);
  expect(sdkValidationIssuesSchema.safeParse(typed.data.issues).success).toBe(true);
  expect(mcpError(typed).structuredContent.error).toMatchObject({ issues: typed.data.issues });
  expect(typed.data.issues[0]).toEqual({ path: [], message: "m".repeat(160) });
  for (const code of ["BAD_REQUEST", "CONFLICT"]) {
    expect(
      mcpError(new ORPCError(code, { data: { issues } })).structuredContent.error,
    ).not.toHaveProperty("issues");
    expect(
      mcpError(new ORPCError(code, { data: { issues: [{ path: [null], message: 1 }] } }))
        .structuredContent.error,
    ).not.toHaveProperty("issues");
  }
});

it("names a host capability refusal's capability and fix, and drops an unknown one", () => {
  const refusal = (capability: string) =>
    mcpError(
      new ORPCError("CONFLICT", {
        data: { code: "sandbox.host_capability_missing", capability, fix: "upgrade_host" },
      }),
    );
  expect(refusal("image.bootIdentity").structuredContent.error).toMatchObject({
    code: "sandbox.host_capability_missing",
    capability: "image.bootIdentity",
    fix: "upgrade_host",
  });
  const unknown = refusal("private_internal_identifier").structuredContent.error;
  expect(unknown).toMatchObject({ code: "sandbox.host_capability_missing" });
  expect(unknown).not.toHaveProperty("capability");
  expect(unknown).not.toHaveProperty("fix");
});
