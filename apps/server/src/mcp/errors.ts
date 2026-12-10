import { ORPCError } from "@orpc/server";
import { AGENT_TOKEN_NO_EXPIRY_BLOCKED_CODE } from "@wssp/config/agent-token-limits";
import { env } from "@wssp/env/server";
import {
  CAPTURE_UNSUPPORTED_REASONS,
  capacityReasonSchema,
  egressRefusalReasonSchema,
  hostCapabilitySchema,
  hostFileErrorReasonSchema,
  isRetryableRefusalCode,
  isSdkErrorCode,
  leaseMaxTimeoutMsSchema,
  nestedVirtRefusalReasonSchema,
  poolFullReasonSchema,
  SDK_ERRORS,
} from "@wssp/sandbox-contracts";
import { SdkRequestValidationError } from "../sandbox-api/errors.js";

const MAX_ISSUES = 20;
const MAX_ISSUE_MESSAGE = 300;
/**
 * The field paths and zod messages of a refused tool call (the input's own
 * argument names, never its values), bounded so a huge input cannot grow the reply.
 */
function badRequestIssues(value: unknown): { path: (string | number)[]; message: string }[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, MAX_ISSUES).flatMap((issue) => {
    if (typeof issue !== "object" || issue === null) return [];
    const { path, message } = issue as { path?: unknown; message?: unknown };
    if (!Array.isArray(path) || typeof message !== "string") return [];
    if (!path.every((part) => typeof part === "string" || typeof part === "number")) return [];
    return [
      {
        path: path.map((part) => (typeof part === "string" ? part.slice(0, 128) : part)),
        message: message.slice(0, MAX_ISSUE_MESSAGE),
      },
    ];
  });
}
export function mcpError(error: unknown, idempotencyKey?: string) {
  let code = "INTERNAL_SERVER_ERROR",
    message = "Internal server error";
  const extras: Record<string, unknown> = {};
  // A dispatch-level re-parse refused the arguments (`requestInput`): a 400
  // with the same sanitized field issues /v1 answers, never an internal error.
  if (error instanceof SdkRequestValidationError) {
    code = "BAD_REQUEST";
    message = SDK_ERRORS.BAD_REQUEST[1];
    const issues = badRequestIssues(error.issues);
    if (issues.length) extras.issues = issues;
  } else if (error instanceof ORPCError) {
    const data =
      error.data && typeof error.data === "object" ? (error.data as Record<string, unknown>) : {};
    code = isSdkErrorCode(data.code) ? data.code : isSdkErrorCode(error.code) ? error.code : code;
    message = isSdkErrorCode(code) ? SDK_ERRORS[code][1] : message;
    const reasonSchema =
      code === "host.file_error"
        ? hostFileErrorReasonSchema
        : code === "sandbox.host_capacity"
          ? capacityReasonSchema
          : code === "sandbox.pool_full"
            ? poolFullReasonSchema
            : code === "UNSUPPORTED_CAPABILITY"
              ? egressRefusalReasonSchema
              : null;
    const nestedReason =
      data.data && typeof data.data === "object" && "reason" in data.data
        ? data.data.reason
        : undefined;
    const parsedReason = reasonSchema?.safeParse(
      code === "host.file_error" ? (nestedReason ?? data.reason) : data.reason,
    );
    if (parsedReason?.success) extras.reason = parsedReason.data;
    if (code === "sandbox.unsupported_capability") {
      const parsed = nestedVirtRefusalReasonSchema.safeParse(data.reason);
      if (parsed.success) extras.reason = parsed.data;
    }
    if (code === "sandbox.host_capability_missing") {
      const parsed = hostCapabilitySchema.safeParse(data.capability);
      if (parsed.success) {
        extras.capability = parsed.data;
        extras.fix = "upgrade_host";
      }
    }
    if (
      code === "sandbox.capture_unsupported" &&
      CAPTURE_UNSUPPORTED_REASONS.some((reason) => reason === data.reason)
    )
      extras.reason = data.reason;
    // The allowed lease, validated exactly as /v1 does (sandbox_create, sandbox_set_timeout).
    const maxTimeoutMs =
      code === "lease_exceeds_policy" ? leaseMaxTimeoutMsSchema.safeParse(data.maxTimeoutMs) : null;
    if (maxTimeoutMs?.success) extras.maxTimeoutMs = maxTimeoutMs.data;
    if (code === "BAD_REQUEST") {
      const issues = badRequestIssues(data.issues);
      if (issues.length) extras.issues = issues;
    }
    if (typeof data.retryable === "boolean") extras.retryable = data.retryable;
    if (isRetryableRefusalCode(code) && extras.retryable === true)
      extras.retryAfterSeconds = env.CAPACITY_RETRY_AFTER_SECONDS;
    if (code === "host.agent_access_off") extras.retryable = false;
    // In-flight idempotent duplicates and fail-closed stores carry their own retry hint.
    const retryableTransient =
      (code === "CONFLICT" || code === "SERVICE_UNAVAILABLE") && data.retryable === true;
    if (code === "host.node_offline" || code === "TOO_MANY_REQUESTS" || retryableTransient) {
      extras.retryable = true;
      extras.retryAfterSeconds =
        typeof data.retryAfterSeconds === "number" &&
        Number.isFinite(data.retryAfterSeconds) &&
        data.retryAfterSeconds > 0
          ? Math.ceil(data.retryAfterSeconds)
          : 1;
    }
  }
  if (code === "key.authority_changed") {
    message =
      "This key's authority changed while the tool call ran; it may have completed. Retry the same tool call" +
      (idempotencyKey
        ? " with the same idempotency key argument."
        : " with the same idempotency key argument if it takes one; otherwise read the resource to see whether it took effect first.");
    extras.retryable = true;
    extras.retryAfterSeconds = 1;
  }
  if (extras.retryable === false) delete extras.retryAfterSeconds;
  // Like /v1, a lease refusal without a valid maximum is an internal error with no extras.
  if (code === "lease_exceeds_policy" && extras.maxTimeoutMs === undefined) {
    code = "INTERNAL_SERVER_ERROR";
    message = "Internal server error";
    for (const field of Object.keys(extras)) delete extras[field];
  }
  const result = { code, message, ...extras, ...(idempotencyKey ? { idempotencyKey } : {}) };
  return {
    content: [{ type: "text" as const, text: JSON.stringify({ error: result }) }],
    structuredContent: { error: result },
    isError: true,
  };
}
export function mcpUnauthorized(resource: string) {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32000, message: "Unauthorized" } }),
    {
      status: 401,
      headers: {
        "content-type": "application/json",
        "WWW-Authenticate": `Bearer resource_metadata="${new URL("/.well-known/oauth-protected-resource/mcp", resource)}"`,
      },
    },
  );
}

/** An existing no-expiry agent token while the deployment disallows them: 401
 * with a stable machine code, so an agent can tell "re-mint with an expiry"
 * apart from a wrong or revoked token. The token itself is not revoked. */
export function mcpAgentTokenPolicyBlocked(resource: string) {
  const message =
    "This agent token has no expiry, and this deployment no longer allows no-expiry tokens. Mint a token with an expiry, or ask the operator to allow no-expiry tokens.";
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32000,
        message: "Unauthorized",
        data: { code: AGENT_TOKEN_NO_EXPIRY_BLOCKED_CODE, message, retryable: false },
      },
    }),
    {
      status: 401,
      headers: {
        "content-type": "application/json",
        "WWW-Authenticate": `Bearer error="invalid_token", error_description="${AGENT_TOKEN_NO_EXPIRY_BLOCKED_CODE}", resource_metadata="${new URL("/.well-known/oauth-protected-resource/mcp", resource)}"`,
      },
    },
  );
}

/** Preserve machine retry details and HTTP Retry-After at pre-transport budget boundaries. */
export function mcpQuotaResponse(error: unknown): Response {
  const details = mcpError(error).structuredContent.error;
  return Response.json(
    { jsonrpc: "2.0", id: null, error: { code: -32000, message: details.message, data: details } },
    {
      status: details.code === "TOO_MANY_REQUESTS" ? 429 : 503,
      headers: {
        "Retry-After": String("retryAfterSeconds" in details ? details.retryAfterSeconds : 5),
      },
    },
  );
}

/** Enforce stateless non-cacheable headers and strip session/cookie headers on every /mcp response. */
export function applyMcpResponseHeaders(headers: Headers): void {
  headers.delete("set-cookie");
  headers.delete("mcp-session-id");
  const contentType = headers.get("content-type")?.toLowerCase() ?? "";
  headers.set(
    "cache-control",
    contentType.includes("text/event-stream")
      ? "private, no-store, no-cache, no-transform"
      : "private, no-store",
  );
}

export function withMcpResponseHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  applyMcpResponseHeaders(headers);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
