import { ORPCError, ValidationError } from "@orpc/server";
import { displayTextIssueCodePoint, displayTextMessage } from "@wssp/config/display-text";
import {
  COMMAND_PAYLOAD_MAX_BYTES,
  SDK_ERRORS,
  SDK_VALIDATION_ISSUE_LIMIT,
  SDK_VALIDATION_PATH_LIMIT,
} from "@wssp/sandbox-contracts";
import { z } from "zod";
import {
  TEMPLATE_IMAGE_REF_MESSAGE,
  TEMPLATE_IMAGE_TARGET_MESSAGE,
  TEMPLATE_VERIFICATION_TARGET_MESSAGE,
} from "../sandbox/template-input";

/**
 * J1/J2/J3/J6: Only request-derived failures use this boundary. Every refusal
 * has bounded, nonempty issues; paths use declared names and safe indexes,
 * reasons never echo values. Manual paths/reasons must be reviewed constants,
 * never caller-chosen names. Stored-data/output failures never gain request issues.
 */
export type RequestIssue = { path: (string | number)[]; message: string };

/**
 * Public request validation only. The raw Zod issue message, input, and
 * dynamic field names can contain private values. Use the path segments the
 * schema itself declares (object keys, walked through optional/nullable/
 * default wrappers, and array indexes) and a reason built from schema bounds.
 * Union keys must be declared in every option; record keys are never echoed.
 */
export class RequestInputError extends ORPCError<"BAD_REQUEST", { issues: RequestIssue[] }> {
  constructor(issues: RequestIssue[], options?: { message?: string; cause?: unknown }) {
    super("BAD_REQUEST", {
      message: options?.message ?? SDK_ERRORS.BAD_REQUEST[1],
      cause: options?.cause,
      data: {
        issues: issues.length
          ? issues.slice(0, SDK_VALIDATION_ISSUE_LIMIT).map((issue) => ({
              path: boundedPath(issue.path),
              message: issue.message.slice(0, 160) || "invalid value",
            }))
          : [{ path: [], message: "invalid value" }],
      },
    });
  }
}

/** The wire contract bounds every producer, including fixed manual refusals. */
function boundedPath(input: readonly (string | number)[]): (string | number)[] {
  const path: (string | number)[] = [];
  for (const part of input.slice(0, SDK_VALIDATION_PATH_LIMIT)) {
    if (
      typeof part === "string"
        ? part.length < 1 || part.length > 64
        : !Number.isSafeInteger(part) || part < 0
    )
      break;
    path.push(part);
  }
  return path;
}

export function requestIssues(
  schema: z.ZodType,
  issues: readonly z.core.$ZodIssue[],
  prefix: readonly (string | number)[] = [],
): RequestIssue[] {
  return issues.slice(0, SDK_VALIDATION_ISSUE_LIMIT).map((issue) => ({
    path: boundedPath([...prefix, ...declaredPath(schema, issue.path)]),
    message: validationReason(issue),
  }));
}

export function parseRequestInput<S extends z.ZodType>(
  schema: S,
  value: unknown,
  message?: string,
  prefix: readonly (string | number)[] = [],
  inputSource: "request" | "stored" = "request",
): z.output<S> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    // J3: shared native services also consume frozen build/login inputs.
    if (inputSource === "stored") throw new ORPCError("BAD_REQUEST", { message });
    throw new RequestInputError(requestIssues(schema, parsed.error.issues, prefix), { message });
  }
  return parsed.data;
}

/** Paths/reasons are constants or schema-declared names (J6). Shared callers
 * must pass provenance: stored values retain their existing plain error (J3). */
export function requestInputRefusal(
  path: (string | number)[],
  message: string,
  options?: { message?: string; cause?: unknown },
): RequestInputError;
export function requestInputRefusal(
  path: (string | number)[],
  message: string,
  options: { message?: string; cause?: unknown } | undefined,
  inputSource: "request" | "stored",
): ORPCError<"BAD_REQUEST", unknown>;
export function requestInputRefusal(
  path: (string | number)[],
  message: string,
  options?: { message?: string; cause?: unknown },
  inputSource: "request" | "stored" = "request",
): ORPCError<"BAD_REQUEST", unknown> {
  if (inputSource === "stored") return new ORPCError("BAD_REQUEST", options);
  return new RequestInputError([{ path, message }], options);
}

/** oRPC client interceptors wrap middleware: launch domain mapping sees raw issues first. */
export async function requestInputInterceptor(options: {
  procedure: { "~orpc": { inputSchema?: unknown } };
  path: readonly string[];
  next: () => Promise<unknown>;
}): Promise<unknown> {
  try {
    return await options.next();
  } catch (error) {
    const schema = options.procedure["~orpc"].inputSchema;
    if (
      error instanceof ORPCError &&
      error.code === "BAD_REQUEST" &&
      error.cause instanceof ValidationError
    ) {
      // A zod standard-schema validator returns its raw Zod issues in the cause.
      throw new RequestInputError(
        schema instanceof z.ZodType
          ? requestIssues(schema, error.cause.issues as readonly z.core.$ZodIssue[])
          : [{ path: [], message: "invalid value" }],
        { message: error.message, cause: error.cause },
      );
    }
    // Only typed request-input issues reach the wire. Domain-coded definition
    // issues have their own contract and translated UI reader.
    if (
      error instanceof ORPCError &&
      !(error instanceof RequestInputError) &&
      error.code === "BAD_REQUEST" &&
      error.data &&
      typeof error.data === "object" &&
      "issues" in error.data &&
      !(
        "code" in error.data &&
        typeof error.data.code === "string" &&
        error.data.code !== "BAD_REQUEST"
      )
    ) {
      const { issues: _issues, ...data } = error.data;
      throw new ORPCError("BAD_REQUEST", {
        status: error.status,
        message: error.message,
        data,
        cause: error.cause,
      });
    }
    throw error;
  }
}

/**
 * Constant, value-free messages of service input refinements that tell a
 * caller how to fix the request; any other custom message stays generic.
 */
export const PUBLIC_REFINE_MESSAGES: ReadonlySet<string> = new Set([
  TEMPLATE_IMAGE_TARGET_MESSAGE,
  TEMPLATE_IMAGE_REF_MESSAGE,
  TEMPLATE_VERIFICATION_TARGET_MESSAGE,
  "Choose exactly one placement target.",
  "Choose at most one restore target.",
  "Each login may be named once.",
  "Empty stdin requires EOF.",
  "Set name, offload or both.",
  "Reserved idempotency key namespace.",
]);

/** The schema-declared prefix of a zod issue path (at most SDK_VALIDATION_PATH_LIMIT segments). */
function declaredPath(schema: z.ZodType, issuePath: readonly PropertyKey[]): (string | number)[] {
  const path: (string | number)[] = [];
  let current: z.ZodType | undefined = schema;
  for (const part of issuePath.slice(0, SDK_VALIDATION_PATH_LIMIT)) {
    current = current && unwrapped(current);
    const child: z.ZodType | undefined =
      typeof part === "string" && current ? declaredChild(current, part) : undefined;
    if (typeof part === "string" && child) {
      path.push(part);
      current = child;
    } else if (
      typeof part === "number" &&
      Number.isSafeInteger(part) &&
      part >= 0 &&
      path.length > 0
    ) {
      // Indexes are never private; past a non-array the walk keeps only indexes.
      path.push(part);
      current = current ? declaredChild(current, part) : undefined;
    } else if (typeof part === "string" && current instanceof z.ZodRecord) {
      // Drop the caller-chosen key, but retain any following numeric indexes.
      current = undefined;
    } else break;
  }
  return path;
}

/** A union key must be declared by every option; an intersection may declare it on either side. */
function declaredChild(schema: z.ZodType, key: string | number, depth = 0): z.ZodType | undefined {
  if (depth >= 16) return undefined;
  const current = unwrapped(schema);
  if (current instanceof z.ZodObject && typeof key === "string")
    return Object.hasOwn(current.shape, key) ? (current.shape[key] as z.ZodType) : undefined;
  if (current instanceof z.ZodArray && typeof key === "number") return current.element as z.ZodType;
  if (current instanceof z.ZodUnion) {
    const children = current.options.map((option) =>
      declaredChild(option as z.ZodType, key, depth + 1),
    );
    if (children.some((child) => child === undefined)) return undefined;
    const declared = children.filter((child): child is z.ZodType => child !== undefined);
    return declared.length ? z.union(declared) : undefined;
  }
  if (current instanceof z.ZodIntersection) {
    const left = declaredChild(current.def.left as z.ZodType, key, depth + 1);
    const right = declaredChild(current.def.right as z.ZodType, key, depth + 1);
    return left && right ? z.intersection(left, right) : (left ?? right);
  }
  return undefined;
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
      if (issue.message === "Invalid pagination cursor") return "invalid cursor";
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
