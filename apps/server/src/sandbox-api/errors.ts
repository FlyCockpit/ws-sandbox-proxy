import { ORPCError } from "@orpc/server";
import { isTransientDatabaseOverload } from "@wssp/api/sandbox/sensitive-errors";
import {
  TEMPLATE_IMAGE_REF_MESSAGE,
  TEMPLATE_IMAGE_TARGET_MESSAGE,
  TEMPLATE_VERIFICATION_TARGET_MESSAGE,
} from "@wssp/api/sandbox/template-input";
import { displayTextIssueCodePoint, displayTextMessage } from "@wssp/config/display-text";
import { env } from "@wssp/env/server";
import {
  CAPACITY_QUEUE_SCOPES,
  CAPTURE_UNSUPPORTED_REASONS,
  type CapacityReason,
  COMMAND_PAYLOAD_MAX_BYTES,
  type ConnectRefusalReason,
  capacityReasonSchema,
  capacityWaitMaxSchema,
  connectRefusalReasonSchema,
  credentialValueInvalidTextSchema,
  type EgressRefusalReason,
  egressRefusalReasonSchema,
  type ForbiddenData,
  forbiddenDataSchema,
  HOST_FILE_ERROR_REASONS,
  type HostCapability,
  hostCapabilitySchema,
  IMAGE_QUOTA_SCOPES,
  isRetryableRefusalCode,
  isSdkErrorCode,
  isTemplateBuildErrorExtrasCode,
  type KeyLimitReachedData,
  keyLimitReachedDataSchema,
  leaseMaxTimeoutMsSchema,
  nestedVirtRefusalReasonSchema,
  type PoolFullReason,
  poolFullReasonSchema,
  SDK_ERRORS,
  SDK_VALIDATION_ISSUE_LIMIT,
  SDK_VALIDATION_PATH_LIMIT,
  type SdkErrorCode,
  type SkippedHostReason,
  sdkErrorEnvelopeSchema,
  type sdkValidationIssuesSchema,
  skippedHostReasonsSchema,
  TEMPLATE_BUILD_ERROR_EXTRAS,
  TEMPLATE_IMAGE_UNAVAILABLE_REASONS,
  type TunnelRefusalReason,
  tunnelRefusalReasonSchema,
} from "@wssp/sandbox-contracts";
import type { Context } from "hono";
import { z } from "zod";

/** Public HTTP catalog, owned by @wssp/sandbox-contracts (OpenAPI and SDK consume it too). */
export { SDK_ERRORS } from "@wssp/sandbox-contracts";

type SandboxApiError = {
  error: {
    code: SdkErrorCode;
    message: string;
    requestId: string;
    retryAfterSeconds?: number;
    resource?: "memory" | "vcpu" | "disk";
    reason?:
      | PoolFullReason
      | CapacityReason
      | (typeof CAPTURE_UNSUPPORTED_REASONS)[number]
      | EgressRefusalReason
      | TunnelRefusalReason
      | ConnectRefusalReason
      | "nested_virt";
    maxTimeoutMs?: number;
    skipped?: SkippedHostReason[];
    maxWaitMs?: number;
    scope?: (typeof CAPACITY_QUEUE_SCOPES)[number] | (typeof IMAGE_QUOTA_SCOPES)[number];
    retryable?: boolean;
    issues?: z.infer<typeof sdkValidationIssuesSchema>;
  } & Record<string, unknown>;
};

const isCode = isSdkErrorCode;
/** Retry-After of `429 TRANSFER_QUOTA`. */
const TRANSFER_QUOTA_RETRY_AFTER_SECONDS = 5;
/** Retry-After of `503 sandbox.host_reconnecting`. */
const HOST_RECONNECTING_RETRY_AFTER_SECONDS = 1;
/** A stale post-body authority ticket may follow a committed write. */
const AUTHORITY_CHANGED_RETRY_AFTER_SECONDS = 1;

/**
 * Public request validation only. The raw Zod issue message, input, and
 * dynamic field names can contain private values. Use the path segments the
 * schema itself declares (object keys, walked through optional/nullable/
 * default wrappers, and array indexes) and a reason built from schema bounds;
 * the walk stops at the first segment the schema does not declare (a record
 * key, a union branch), so an input-derived key is never echoed.
 */
export class SdkRequestValidationError extends Error {
  readonly issues: z.infer<typeof sdkValidationIssuesSchema>;

  constructor(schema: z.ZodType, error: z.ZodError) {
    super(SDK_ERRORS.BAD_REQUEST[1]);
    this.issues = error.issues.slice(0, SDK_VALIDATION_ISSUE_LIMIT).map((issue) => ({
      path: declaredPath(schema, issue.path),
      message: validationReason(issue),
    }));
  }
}

/**
 * THE handler-level request-input chokepoint (I1). A /v1 handler or MCP tool
 * dispatch that re-parses request input with a service input schema (stricter
 * than the public contract, e.g. cross-field rules) goes through here, so a
 * refusal is a sanitized 400 BAD_REQUEST with field issues. A bare `.parse()`
 * there would throw a ZodError, which the /v1 route treats as an internal
 * parse failure (500). `errors.request-input.test.ts` keeps those files free of it.
 */
export function requestInput<S extends z.ZodType>(schema: S, value: unknown): z.output<S> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new SdkRequestValidationError(schema, parsed.error);
  return parsed.data as z.output<S>;
}

/**
 * Constant, value-free messages of service input refinements that tell a
 * caller how to fix the request; any other custom message stays generic.
 */
const PUBLIC_REFINE_MESSAGES: ReadonlySet<string> = new Set([
  TEMPLATE_IMAGE_TARGET_MESSAGE,
  TEMPLATE_IMAGE_REF_MESSAGE,
  TEMPLATE_VERIFICATION_TARGET_MESSAGE,
  "Choose exactly one placement target.",
  "Choose at most one restore target.",
  "Each login may be named once.",
  "Empty stdin requires EOF.",
  "Set name, offload or both.",
]);

/** The schema-declared prefix of a zod issue path (at most SDK_VALIDATION_PATH_LIMIT segments). */
function declaredPath(schema: z.ZodType, issuePath: readonly PropertyKey[]): (string | number)[] {
  const path: (string | number)[] = [];
  let current: z.ZodType | undefined = schema;
  for (const part of issuePath.slice(0, SDK_VALIDATION_PATH_LIMIT)) {
    current = current && unwrapped(current);
    if (
      typeof part === "string" &&
      current instanceof z.ZodObject &&
      Object.hasOwn(current.shape, part)
    ) {
      path.push(part);
      current = current.shape[part] as z.ZodType;
    } else if (
      typeof part === "number" &&
      Number.isSafeInteger(part) &&
      part >= 0 &&
      path.length > 0
    ) {
      // Indexes are never private; past a non-array the walk keeps only indexes.
      path.push(part);
      current = current instanceof z.ZodArray ? (current.element as z.ZodType) : undefined;
    } else break;
  }
  return path;
}

/** The schema inside optional/nullable/default/readonly/catch wrappers and pipes. */
function unwrapped(schema: z.ZodType): z.ZodType {
  let current = schema;
  for (let depth = 0; depth < 16; depth += 1) {
    if (
      current instanceof z.ZodOptional ||
      current instanceof z.ZodNullable ||
      current instanceof z.ZodDefault ||
      current instanceof z.ZodReadonly ||
      current instanceof z.ZodCatch ||
      current instanceof z.ZodNonOptional
    )
      current = current.unwrap() as z.ZodType;
    else if (current instanceof z.ZodPipe) current = current.in as z.ZodType;
    else break;
  }
  return current;
}

/**
 * Issues a service attached to a `BAD_REQUEST` for the shared name rule
 * (`{ path, displayTextCodePoint }`, e.g. a login definition's `displayName`).
 * Only identifier-shaped path segments and a validated code point pass; the
 * message is rebuilt here, so no service text or input value is echoed.
 */
function serviceDisplayTextIssues(
  data: unknown,
): z.infer<typeof sdkValidationIssuesSchema> | undefined {
  if (!data || typeof data !== "object" || !("issues" in data) || !Array.isArray(data.issues))
    return undefined;
  const issues = data.issues.slice(0, SDK_VALIDATION_ISSUE_LIMIT).flatMap((issue: unknown) => {
    if (!issue || typeof issue !== "object") return [];
    // The service carries the code point under the same key zod issues use.
    const codePoint = displayTextIssueCodePoint({ params: issue });
    const path = (issue as { path?: unknown }).path;
    if (
      !codePoint ||
      !Array.isArray(path) ||
      path.length > SDK_VALIDATION_PATH_LIMIT ||
      !path.every((part) => typeof part === "string" && /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(part))
    )
      return [];
    return [{ path: path as string[], message: displayTextMessage(codePoint) }];
  });
  return issues.length > 0 ? issues : undefined;
}

function validationReason(issue: z.core.$ZodIssue): string {
  switch (issue.code) {
    case "invalid_type":
      return `expected ${issue.expected}`;
    case "too_big":
    case "too_small": {
      const [comparison, limit] =
        issue.code === "too_big"
          ? [issue.inclusive ? "at most" : "less than", issue.maximum]
          : [issue.inclusive ? "at least" : "more than", issue.minimum];
      if (issue.origin === "string") return `must contain ${comparison} ${limit} characters`;
      if (issue.origin === "array") return `must contain ${comparison} ${limit} items`;
      return `must be ${comparison} ${limit}`;
    }
    case "unrecognized_keys":
      return "unknown fields are not allowed";
    case "invalid_value":
      return "choose a supported value";
    case "invalid_format":
      return "invalid format";
    case "custom": {
      if (issue.message === "sandbox.command_too_large")
        return `command payload exceeds ${COMMAND_PAYLOAD_MAX_BYTES} bytes`;
      if (issue.message === "Provide exactly one of argv or script.")
        return "provide exactly one of argv or script";
      if (PUBLIC_REFINE_MESSAGES.has(issue.message)) return issue.message;
      // Names and labels: the refused character's code point, never the value.
      const codePoint = displayTextIssueCodePoint(issue);
      if (codePoint) return displayTextMessage(codePoint);
      return "does not meet the field constraints";
    }
    default:
      return "invalid value";
  }
}

export function sdkErrorResponse(c: Context, error: unknown): Response {
  let code: SdkErrorCode = "INTERNAL_SERVER_ERROR";
  let retryAfterSeconds: number | undefined;
  let resource: SandboxApiError["error"]["resource"];
  let reason: SandboxApiError["error"]["reason"];
  let maxTimeoutMs: number | undefined;
  let skipped: SkippedHostReason[] | undefined;
  let maxWaitMs: number | undefined;
  let scope: SandboxApiError["error"]["scope"];
  /** `sandbox.template_image_unavailable`: rebuild-on-miss reason and hint. */
  let image: Record<string, string> | undefined;
  /** `credential.value_invalid`: the refused entry and file path (non-secret, E1-B-09). */
  let valueInvalid: { entry?: string; path?: string } | undefined;
  /** The documented fields of a `template.build_*` refusal (validated). */
  let buildExtras: Record<string, unknown> | undefined;
  /** Capacity/quota/pool refusals (`RETRYABLE_REFUSAL_CODES`): required. */
  let retryable: boolean | undefined;
  let hostFileData: { reason: (typeof HOST_FILE_ERROR_REASONS)[number] } | undefined;
  /** `sandbox.key_limit_reached`: the key's limit and its live creates. */
  let keyLimitData: KeyLimitReachedData | undefined;
  let forbiddenData: ForbiddenData | undefined;
  /** `sandbox.host_capability_missing`: the capability no eligible host has. */
  let hostCapability: HostCapability | undefined;
  /** A service-level name refusal (`BAD_REQUEST`): field path and code point only. */
  let displayTextIssues: z.infer<typeof sdkValidationIssuesSchema> | undefined;
  if (error instanceof SdkRequestValidationError) {
    code = "BAD_REQUEST";
  } else if (error instanceof ORPCError) {
    const data = error.data;
    const domain = data && typeof data === "object" && "code" in data ? data.code : undefined;
    code = isCode(domain) ? domain : isCode(error.code) ? error.code : code;
    if (code === "BAD_REQUEST") displayTextIssues = serviceDisplayTextIssues(data);
    if (
      isRetryableRefusalCode(code) &&
      data &&
      typeof data === "object" &&
      "retryable" in data &&
      typeof data.retryable === "boolean"
    )
      retryable = data.retryable;
    if (
      (code === "sandbox.host_capacity" || code === "sandbox.pool_full") &&
      data &&
      typeof data === "object" &&
      "reason" in data
    ) {
      // `reserved` is a pool-only reason; host capacity keeps the shared set.
      const parsed = (
        code === "sandbox.pool_full" ? poolFullReasonSchema : capacityReasonSchema
      ).safeParse(data.reason);
      if (parsed.success) reason = parsed.data;
    }
    if (
      code === "sandbox.capture_unsupported" &&
      data &&
      typeof data === "object" &&
      "reason" in data
    ) {
      const parsed = z.enum(CAPTURE_UNSUPPORTED_REASONS).safeParse(data.reason);
      if (parsed.success) reason = parsed.data;
    }
    if (code === "UNSUPPORTED_CAPABILITY" && data && typeof data === "object" && "reason" in data) {
      const parsed = egressRefusalReasonSchema
        .or(tunnelRefusalReasonSchema)
        .or(connectRefusalReasonSchema)
        .safeParse(data.reason);
      if (parsed.success) reason = parsed.data;
    }
    if (
      code === "sandbox.unsupported_capability" &&
      data &&
      typeof data === "object" &&
      "reason" in data
    )
      reason = nestedVirtRefusalReasonSchema.safeParse(data.reason).data;
    if (
      code === "sandbox.host_capability_missing" &&
      data &&
      typeof data === "object" &&
      "capability" in data
    )
      hostCapability = hostCapabilitySchema.safeParse(data.capability).data;
    if (
      code === "sandbox.image_quota_exceeded" &&
      data &&
      typeof data === "object" &&
      "scope" in data
    ) {
      const parsed = z.enum(IMAGE_QUOTA_SCOPES).safeParse(data.scope);
      if (parsed.success) scope = parsed.data;
    }
    if (
      (code === "sandbox.pool_full" ||
        code === "sandbox.pool_unavailable" ||
        code === "sandbox.share_quota" ||
        code === "sandbox.member_quota") &&
      data &&
      typeof data === "object" &&
      "skipped" in data
    ) {
      const parsed = skippedHostReasonsSchema.safeParse(data.skipped);
      if (parsed.success) skipped = parsed.data;
    }
    if (
      (code === "sandbox.share_quota" || code === "sandbox.member_quota") &&
      data &&
      typeof data === "object" &&
      "resource" in data
    ) {
      if (
        data.resource === "memory" ||
        data.resource === "vcpu" ||
        (code === "sandbox.share_quota" && data.resource === "disk")
      )
        resource = data.resource;
    }
    if (
      code === "lease_exceeds_policy" &&
      data &&
      typeof data === "object" &&
      "maxTimeoutMs" in data
    ) {
      const parsed = leaseMaxTimeoutMsSchema.safeParse(data.maxTimeoutMs);
      if (parsed.success) maxTimeoutMs = parsed.data;
    }
    if (
      code === "capacity_wait_exceeds_policy" &&
      data &&
      typeof data === "object" &&
      "maxWaitMs" in data
    ) {
      const parsed = capacityWaitMaxSchema.safeParse(data.maxWaitMs);
      if (parsed.success) maxWaitMs = parsed.data;
    }
    if (
      code === "sandbox.capacity_queue_full" &&
      data &&
      typeof data === "object" &&
      "scope" in data
    )
      scope = CAPACITY_QUEUE_SCOPES.find((value) => value === data.scope);
    if (code === "sandbox.template_image_unavailable" && data && typeof data === "object") {
      const imageReason =
        "reason" in data
          ? TEMPLATE_IMAGE_UNAVAILABLE_REASONS.find((value) => value === data.reason)
          : undefined;
      image = {
        ...(imageReason ? { reason: imageReason } : {}),
        ...("hint" in data && data.hint === "rebuild_required" ? { hint: "rebuild_required" } : {}),
      };
    }
    if (code === "credential.value_invalid" && data && typeof data === "object") {
      const text = credentialValueInvalidTextSchema;
      const entry = "entry" in data ? text.safeParse(data.entry) : undefined;
      const path = "path" in data ? text.safeParse(data.path) : undefined;
      valueInvalid = {
        ...(entry?.success ? { entry: entry.data } : {}),
        ...(path?.success ? { path: path.data } : {}),
      };
    }
    if (code === "FORBIDDEN" && data && typeof data === "object" && "missingScopes" in data) {
      // Only validated public scope names: a malformed list is dropped.
      const parsed = forbiddenDataSchema.safeParse({ missingScopes: data.missingScopes });
      if (parsed.success) forbiddenData = parsed.data;
    }
    if (code === "sandbox.key_limit_reached" && data && typeof data === "object") {
      const parsed = keyLimitReachedDataSchema.safeParse({
        maxLiveSandboxes: "maxLiveSandboxes" in data ? data.maxLiveSandboxes : undefined,
        liveSandboxes: "liveSandboxes" in data ? data.liveSandboxes : undefined,
      });
      if (parsed.success) keyLimitData = parsed.data;
    }
    if (code === "host.agent_access_off") retryable = false;
    if (code === "host.node_offline") {
      retryable = true;
      retryAfterSeconds = 1;
    }
    if (code === "host.file_error" && data && typeof data === "object" && "reason" in data) {
      const parsed = z.enum(HOST_FILE_ERROR_REASONS).safeParse(data.reason);
      if (parsed.success) hostFileData = { reason: parsed.data };
    }
    if (isTemplateBuildErrorExtrasCode(code) && data && typeof data === "object") {
      const { code: _code, ...fields } = data as Record<string, unknown>;
      // Only the documented fields: anything else in the data is dropped.
      const parsed = z.object(TEMPLATE_BUILD_ERROR_EXTRAS[code].shape).safeParse(fields);
      if (parsed.success) buildExtras = parsed.data;
    }
    if (
      code === "TOO_MANY_REQUESTS" &&
      data &&
      typeof data === "object" &&
      "retryAfterSeconds" in data
    ) {
      const seconds = data.retryAfterSeconds;
      if (
        typeof seconds === "number" &&
        Number.isSafeInteger(seconds) &&
        seconds > 0 &&
        seconds <= 86400
      ) {
        retryAfterSeconds = seconds;
      }
    }
  } else if (isTransientDatabaseOverload(error)) {
    // A raw expired/unstartable transaction that bypassed the service mapping.
    code = "SERVICE_UNAVAILABLE";
  }
  const requested = code;
  if (code === "host.file_error" && !hostFileData) code = "INTERNAL_SERVER_ERROR";
  if (code === "sandbox.key_limit_reached" && !keyLimitData) code = "INTERNAL_SERVER_ERROR";
  if ((code === "sandbox.host_capacity" || code === "sandbox.pool_full") && reason === undefined)
    code = "INTERNAL_SERVER_ERROR";
  if ((code === "sandbox.share_quota" || code === "sandbox.member_quota") && !resource)
    code = "INTERNAL_SERVER_ERROR";
  if (code === "lease_exceeds_policy" && maxTimeoutMs === undefined) code = "INTERNAL_SERVER_ERROR";
  if (code === "sandbox.capture_unsupported" && reason === undefined)
    code = "INTERNAL_SERVER_ERROR";
  if (code === "sandbox.image_quota_exceeded" && scope === undefined)
    code = "INTERNAL_SERVER_ERROR";
  if (code === "capacity_wait_exceeds_policy" && maxWaitMs === undefined)
    code = "INTERNAL_SERVER_ERROR";
  if (code === "sandbox.capacity_queue_full" && !scope) code = "INTERNAL_SERVER_ERROR";
  // A capacity refusal never goes out unclassified (the harness falls back on
  // `retryable: false` and backs off on `true`).
  if (isRetryableRefusalCode(code) && retryable === undefined) code = "INTERNAL_SERVER_ERROR";
  // A build refusal never goes out without its documented fields.
  if (isTemplateBuildErrorExtrasCode(code) && !buildExtras) code = "INTERNAL_SERVER_ERROR";
  if (code !== requested) {
    // A degraded refusal carries none of the fields gathered for the code it
    // was (e.g. `skipped` of a share_quota without its resource).
    reason = resource = scope = maxTimeoutMs = maxWaitMs = undefined;
    skipped = image = valueInvalid = buildExtras = retryAfterSeconds = retryable = undefined;
    keyLimitData = forbiddenData = hostCapability = undefined;
  }
  // Backoff advice only for a refusal current usage or state can clear; a
  // permanent (`retryable: false`) refusal never carries Retry-After.
  if (isRetryableRefusalCode(code))
    retryAfterSeconds = retryable === true ? env.CAPACITY_RETRY_AFTER_SECONDS : undefined;
  if (code === "SERVICE_UNAVAILABLE") retryAfterSeconds = 5;
  // A full transfer store frees a slot as soon as a transfer settles (E-17/E-18):
  // tell clients to back off briefly rather than re-POST at their poll interval.
  if (code === "TRANSFER_QUOTA") retryAfterSeconds = TRANSFER_QUOTA_RETRY_AFTER_SECONDS;
  // The journal key ACK follows a hello within one round trip.
  if (code === "sandbox.host_reconnecting")
    retryAfterSeconds = HOST_RECONNECTING_RETRY_AFTER_SECONDS;
  if (code === "key.authority_changed") retryAfterSeconds = AUTHORITY_CHANGED_RETRY_AFTER_SECONDS;
  const [status, message] = SDK_ERRORS[code];
  const requestId: string = c.get("requestId");
  if (status >= 500 && code !== "key.authority_changed") {
    // Class and machine code only (e.g. PrismaClientKnownRequestError P2028):
    // never the message, which can carry request data.
    const kind =
      error instanceof Error
        ? `${error.constructor.name}${"code" in error && typeof error.code === "string" ? ` ${error.code}` : ""}`
        : typeof error;
    // The service layer's values-free cause (`safeErrorLog`): what really failed.
    const cause = error instanceof ORPCError ? loggedCause(error.cause) : undefined;
    console.error(
      `[sandbox-api] [${requestId}] ${code} (${kind.slice(0, 80)}${cause ? ` <- ${cause}` : ""})`,
    );
  }
  const body = contractEnvelope(
    {
      error: {
        code,
        message,
        requestId,
        ...(error instanceof SdkRequestValidationError
          ? { issues: error.issues }
          : displayTextIssues
            ? { issues: displayTextIssues }
            : {}),
        ...(code === "host.file_error" && hostFileData ? { data: hostFileData } : {}),
        ...(code === "sandbox.key_limit_reached" && keyLimitData ? { data: keyLimitData } : {}),
        ...(code === "FORBIDDEN" && forbiddenData ? { data: forbiddenData } : {}),
        ...(buildExtras && isTemplateBuildErrorExtrasCode(code) ? buildExtras : {}),
        ...(image && code === "sandbox.template_image_unavailable" ? image : {}),
        ...(hostCapability && code === "sandbox.host_capability_missing"
          ? { capability: hostCapability, fix: "upgrade_host" }
          : {}),
        ...(valueInvalid && code === "credential.value_invalid" ? valueInvalid : {}),
        ...(reason ? { reason } : {}),
        ...(resource ? { resource } : {}),
        ...(scope ? { scope } : {}),
        ...(maxTimeoutMs === undefined ? {} : { maxTimeoutMs }),
        ...(skipped ? { skipped } : {}),
        ...(maxWaitMs === undefined ? {} : { maxWaitMs }),
        ...(retryable === undefined ? {} : { retryable }),
        ...(retryAfterSeconds === undefined ? {} : { retryAfterSeconds }),
      },
    } satisfies SandboxApiError,
    requestId,
  );
  const sent = body.error.code;
  const [sentStatus] = SDK_ERRORS[sent];
  if (sentStatus === 401) c.header("WWW-Authenticate", 'Bearer realm="wssp"');
  const sentRetry = body.error.retryAfterSeconds;
  if (sentRetry !== undefined) c.header("Retry-After", String(sentRetry));
  // A refused WebSocket upgrade (`/v1/sandboxes/{id}/connect`) loses its body:
  // @hono/node-server answers it with `Content-Length: 0` and the headers only.
  // The code and reason (catalog constants, never request data) ride headers
  // too, so the CLI can tell a stopped sandbox from a lost host.
  if (c.req.header("upgrade")?.toLowerCase() === "websocket") {
    c.header("X-Wssp-Error-Code", sent);
    if (body.error.reason) c.header("X-Wssp-Error-Reason", body.error.reason);
  }
  return c.json(body, sentStatus);
}

/** `safeErrorLog`'s `{ errorClass, code }`, or nothing for any other cause. */
function loggedCause(cause: unknown): string | undefined {
  if (!cause || typeof cause !== "object") return undefined;
  const { errorClass, code } = cause as { errorClass?: unknown; code?: unknown };
  if (typeof errorClass !== "string" || typeof code !== "string") return undefined;
  return `${errorClass} ${code}`.slice(0, 80);
}

/** Stands in for the request id when checking an envelope's fields. */
const CONTRACT_PROBE_REQUEST_ID = "00000000-0000-4000-8000-000000000000";
/**
 * The public contract is strict and every SDK parses it strictly: an
 * undeclared or malformed field would turn a typed refusal into an untyped
 * `invalid_response` on every client (E2-B-01). The envelope goes out only
 * when it parses; otherwise its extras are dropped and the code kept when
 * the bare envelope is valid, else a bare 500. The parity test in
 * errors.test.ts keeps this fallback unreachable.
 */
function contractEnvelope(body: SandboxApiError, requestId: string): SandboxApiError {
  const valid = (candidate: SandboxApiError) =>
    sdkErrorEnvelopeSchema.safeParse({
      error: { ...candidate.error, requestId: CONTRACT_PROBE_REQUEST_ID },
    }).success;
  if (valid(body)) return body;
  const { code, message, retryAfterSeconds, retryable } = body.error;
  console.error(
    `[sandbox-api] [${requestId}] ${code}: envelope fields outside the contract dropped`,
  );
  const bare: SandboxApiError = {
    error: {
      code,
      message,
      requestId,
      ...(retryable === undefined ? {} : { retryable }),
      ...(retryAfterSeconds === undefined ? {} : { retryAfterSeconds }),
    },
  };
  if (valid(bare)) return bare;
  const [, internalMessage] = SDK_ERRORS.INTERNAL_SERVER_ERROR;
  return { error: { code: "INTERNAL_SERVER_ERROR", message: internalMessage, requestId } };
}
