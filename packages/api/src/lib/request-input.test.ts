import { ORPCError } from "@orpc/server";
import { displayText } from "@wssp/config/display-text";
import {
  SDK_ERRORS,
  SDK_VALIDATION_ISSUE_LIMIT,
  SDK_VALIDATION_PATH_LIMIT,
  sdkValidationIssuesSchema,
} from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { TEMPLATE_IMAGE_TARGET_MESSAGE } from "../sandbox/template-input";
import {
  parseRequestInput,
  RequestInputError,
  requestInputRefusal,
  requestIssues,
} from "./request-input";

function refused(schema: z.ZodType, input: unknown) {
  const parsed = schema.safeParse(input);
  if (parsed.success) throw new Error("expected a refusal");
  return requestIssues(schema, parsed.error.issues);
}

const privateText = "PRIVATE_SUBMITTED_VALUE";
const object = z.object({ rows: z.array(z.object({ label: z.string() })) });

describe("request input sanitization (J1/J2/J3/J6)", () => {
  it.each([
    ["declared nested fields", object, { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    ["optional", object.optional(), { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    ["nullable", object.nullable(), { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    ["default", object.default({ rows: [] }), { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    ["readonly", object.readonly(), { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    ["pipe", object.pipe(object), { rows: [{ label: 7 }] }, ["rows", 0, "label"]],
    [
      "record keys are private",
      z.object({ envs: z.record(z.string(), z.string()) }),
      { envs: { [privateText]: 7 } },
      ["envs"],
    ],
    ["unknown property names are private", z.strictObject({}), { [privateText]: 7 }, []],
  ] satisfies [string, z.ZodType, unknown, (string | number)[]][])(
    "%s",
    (_name, schema, input, path) => {
      const issues = refused(schema, input);
      expect(issues[0]?.path).toEqual(path);
      expect(sdkValidationIssuesSchema.safeParse(issues).success).toBe(true);
      expect(JSON.stringify(issues)).not.toContain(privateText);
    },
  );

  it.each([
    [z.object({ v: z.string().min(3) }), { v: "x" }, "must contain at least 3 characters"],
    [
      z.object({ v: z.array(z.string()).max(1) }),
      { v: ["x", "y"] },
      "must contain at most 1 items",
    ],
    [z.object({ v: z.number().max(5) }), { v: 6 }, "must be at most 5"],
    [z.object({ v: z.enum(["a", "b"]) }), { v: privateText }, "choose a supported value"],
    [z.strictObject({}), { [privateText]: 1 }, "unknown fields are not allowed"],
  ] satisfies [z.ZodType, unknown, string][])(
    "derives a reason from schema bounds",
    (schema, input, reason) => {
      expect(refused(schema, input)[0]?.message).toBe(reason);
    },
  );

  it("walks only keys common to every union option, and either intersection side", () => {
    const left = z.object({ kind: z.literal("left"), shared: object, leftOnly: z.string() });
    const right = z.object({ kind: z.literal("right"), shared: object, rightOnly: z.string() });
    for (const schema of [z.union([left, right]), z.discriminatedUnion("kind", [left, right])]) {
      const paths = requestIssues(schema, [
        { code: "custom", path: ["shared", "rows", 2, "label"], message: privateText },
        { code: "custom", path: ["leftOnly"], message: privateText },
      ]);
      expect(paths).toEqual([
        { path: ["shared", "rows", 2, "label"], message: "does not meet the field constraints" },
        { path: [], message: "does not meet the field constraints" },
      ]);
    }
    const intersection = z.intersection(z.object({ a: object }), z.object({ b: z.string() }));
    expect(
      requestIssues(intersection, [
        { code: "custom", path: ["a", "rows", 1, "label"], message: privateText },
        { code: "custom", path: ["b"], message: privateText },
      ]).map((issue) => issue.path),
    ).toEqual([["a", "rows", 1, "label"], ["b"]]);
  });

  it("keeps indexes after a dropped record key, but no names from that record", () => {
    const schema = z.object({ envs: z.record(z.string(), z.array(z.string())) });
    expect(
      requestIssues(schema, [
        { code: "custom", path: ["envs", privateText, 3], message: privateText },
        { code: "custom", path: ["envs", 3, "value"], message: privateText },
      ]),
    ).toEqual([
      { path: ["envs", 3], message: "does not meet the field constraints" },
      { path: ["envs", 3], message: "does not meet the field constraints" },
    ]);
  });

  it("stops at tuples and lazy schemas; catch and nonoptional wrappers expose declared keys", () => {
    for (const schema of [z.tuple([object]), z.lazy(() => object)]) {
      expect(
        requestIssues(schema, [
          { code: "custom", path: ["rows", 0, "label"], message: privateText },
        ])[0]?.path,
      ).toEqual([]);
    }
    for (const schema of [object.catch({ rows: [] }), object.optional().nonoptional()]) {
      expect(
        requestIssues(schema, [
          { code: "custom", path: ["rows", 0, "label"], message: privateText },
        ])[0]?.path,
      ).toEqual(["rows", 0, "label"]);
    }
  });

  it("allows fixed refinement hints and code points, never an arbitrary refinement message", () => {
    const schema = z.object({ imageRef: z.string() });
    expect(
      requestIssues(schema, [
        { code: "custom", path: ["imageRef"], message: TEMPLATE_IMAGE_TARGET_MESSAGE },
        { code: "custom", path: ["imageRef"], message: privateText },
      ]),
    ).toEqual([
      { path: ["imageRef"], message: TEMPLATE_IMAGE_TARGET_MESSAGE },
      { path: ["imageRef"], message: "does not meet the field constraints" },
    ]);
    const issues = refused(z.object({ name: displayText(160) }), { name: `${privateText}\u202e` });
    expect(issues).toEqual([
      {
        path: ["name"],
        message:
          "Line breaks, control characters and text-direction controls are not allowed (found U+202E).",
      },
    ]);
    expect(JSON.stringify(issues)).not.toContain(privateText);
  });

  it("bounds issues and paths, including manual refusals, and supplies a nonempty fallback", () => {
    const raw: z.core.$ZodIssue[] = Array.from({ length: SDK_VALIDATION_ISSUE_LIMIT + 2 }, () => ({
      code: "custom",
      path: ["rows", ...Array.from({ length: 20 }, () => 0)],
      message: privateText,
    }));
    const issues = requestIssues(object, raw);
    expect(issues).toHaveLength(SDK_VALIDATION_ISSUE_LIMIT);
    expect(issues[0]?.path).toHaveLength(SDK_VALIDATION_PATH_LIMIT);
    expect(sdkValidationIssuesSchema.safeParse(issues).success).toBe(true);
    const fallback = new RequestInputError([]);
    expect(fallback).toBeInstanceOf(ORPCError);
    expect(fallback.message).toBe(SDK_ERRORS.BAD_REQUEST[1]);
    expect(fallback.data.issues).toEqual([{ path: [], message: "invalid value" }]);
    expect(
      requestInputRefusal(["cursor"], "invalid cursor", { message: "Original message" }),
    ).toMatchObject({
      code: "BAD_REQUEST",
      status: 400,
      message: "Original message",
      data: { issues: [{ path: ["cursor"], message: "invalid cursor" }] },
    });
  });

  it("returns valid parsed/defaulted data, and keeps internal .parse failures as ZodErrors", () => {
    expect(parseRequestInput(z.object({ limit: z.number().default(20) }), {})).toEqual({
      limit: 20,
    });
    expect(() => parseRequestInput(z.string(), 7, "Original message")).toThrow(
      expect.objectContaining({
        message: "Original message",
        data: { issues: [{ path: [], message: "expected string" }] },
      }),
    );
    expect(() => z.string().parse(7)).toThrow(z.ZodError);
  });
});

it("enforces all wire bounds at the constructor, dropping paths at the first invalid segment", () => {
  for (const bad of ["", "x".repeat(65), -1, 1.5, Number.NaN]) {
    const error = new RequestInputError([
      { path: ["parent", bad, "child"], message: "m".repeat(161) },
      { path: ["x".repeat(64)], message: "" },
    ]);
    expect(error.data.issues).toEqual([
      { path: ["parent"], message: "m".repeat(160) },
      { path: ["x".repeat(64)], message: "invalid value" },
    ]);
    expect(sdkValidationIssuesSchema.safeParse(error.data.issues).success).toBe(true);
  }
});

it.each([
  ["process-controls: locate process", ["process"]],
  ["process-controls: locate operation", ["operationId"]],
  ["process-controls: validate process ref", ["process"]],
  ["process-controls: receipt key", ["idempotencyKey"]],
  ["process-controls: stdin", ["contentBase64"]],
  ["process-signals: signal", ["signal"]],
  ["host-commands: command id", ["commandId"]],
  ["mcp-consent: choices", ["choices"]],
  ["device-code-transitions: grant", ["grant"]],
  ["/v1: key header", ["Idempotency-Key"]],
  ["transfers: key header", ["Idempotency-Key"]],
  ["MCP: key argument", ["idempotencyKey"]],
] as const)("prefixes sub-value paths before bounding: %s", (_site, prefix) => {
  const schema = z.object({ nested: z.string() });
  expect(() => parseRequestInput(schema, { nested: 7 }, "Original", prefix)).toThrow(
    expect.objectContaining({
      data: { issues: [{ path: [...prefix, "nested"], message: "expected string" }] },
    }),
  );
  expect(parseRequestInput(schema, { nested: "ok" }, "Original", prefix)).toEqual({ nested: "ok" });
  const deep = new RequestInputError(
    requestIssues(
      schema,
      [{ code: "custom", path: ["nested"], message: "private" }],
      Array.from({ length: 8 }, () => "parent"),
    ),
  );
  expect(deep.data.issues[0]?.path).toEqual(Array.from({ length: 8 }, () => "parent"));
});

it("keeps the reserved idempotency namespace hint value-free", () => {
  expect(
    requestIssues(z.string(), [
      { code: "custom", path: [], message: "Reserved idempotency key namespace." },
    ]),
  ).toEqual([{ path: [], message: "Reserved idempotency key namespace." }]);
});

it("every sub-value call site retains its constant prefix (paired with the parser table)", async () => {
  const { readFileSync } = await import("node:fs");
  const sites = [
    ["sandbox/process-controls.ts", 'processRefSchema, input.process, "Bad Request", ["process"]'],
    [
      "sandbox/process-controls.ts",
      'resourceIdSchema, input.operationId, "Bad Request", ["operationId"]',
    ],
    ["sandbox/process-controls.ts", 'processRefSchema, ref, "Bad Request", ["process"]'],
    [
      "sandbox/process-controls.ts",
      'idempotencyKey, input.idempotencyKey, "Bad Request", ["idempotencyKey"]',
    ],
    [
      "sandbox/process-controls.ts",
      'stdinBase64Schema, stdin.contentBase64, "Bad Request", ["contentBase64"]',
    ],
    ["sandbox/process-signals.ts", 'processSignalSchema, input.signal, "Bad Request", ["signal"]'],
    [
      "sandbox/services/host-commands.ts",
      'hostCommandIdSchema, input.commandId, "Bad Request", ["commandId"]',
    ],
    [
      "lib/device-code-transitions.ts",
      'userLoginGrantSchema, raw, "Invalid login grant.", ["grant"]',
    ],
    ["sandbox/services/mcp-consent.ts", '"Bad Request", ["choices"]'],
  ];
  for (const [file, call] of sites) {
    const text = readFileSync(new URL(`../${file}`, import.meta.url), "utf8").replace(/\s+/g, " ");
    // Formatting may wrap the final argument and add a trailing comma.
    expect(text.replace(/,\s*\)/g, ")"), file).toContain(call!);
  }
});

it("explicit stored parsing/refusal never adds issues and preserves valid parses", () => {
  const schema = z.object({ argv: z.array(z.string()) });
  for (const source of ["request", "stored"] as const) {
    expect(
      parseRequestInput(schema, { argv: ["true"] }, "Invalid command payload.", [], source),
    ).toEqual({ argv: ["true"] });
    try {
      parseRequestInput(schema, { argv: 7 }, "Invalid command payload.", [], source);
      throw new Error("expected invalid command");
    } catch (error) {
      expect(error).toMatchObject({ code: "BAD_REQUEST", message: "Invalid command payload." });
      expect(error instanceof RequestInputError).toBe(source === "request");
      if (source === "stored") expect(error).not.toHaveProperty("data.issues");
    }
    const error = requestInputRefusal(
      ["poolIds"],
      "invalid selection",
      { message: "Original" },
      source,
    );
    expect(error instanceof RequestInputError).toBe(source === "request");
    expect(error.message).toBe("Original");
    if (source === "stored") expect(error).not.toHaveProperty("data.issues");
  }
});

it("shared stored/re-entry producers keep their explicit provenance at every handoff", async () => {
  const { readFileSync } = await import("node:fs");
  const sites = [
    ["sandbox/services/sdk-keys.ts", '},"request");'],
    ["lib/user-login-credential-access.ts", '},"stored");'],
    ["sandbox/services/sandboxes.ts", "target:(input:RunCommandInput,owner:Principal)"],
    ["sandbox/services/sandboxes.ts", "commandInputSource(owner)"],
    ["sandbox/services/sandboxes.ts", "validateRequestLeaseTimeout(spec.rearmLease.timeoutMs)"],
    [
      "sandbox/services/sandboxes.ts",
      "if(buildIdOf(owner)===null)validateRequestLeaseTimeout(input.timeoutMs)",
    ],
    [
      "sandbox/services/sandboxes.ts",
      "if(buildId===null)validateRequestLeaseTimeout(input.timeoutMs)",
    ],
    ["sandbox/capacity-queue.ts", 'sandbox.originalSelector,"stored"'],
    ["sandbox/capacity-queue.ts", 'inputSource:"stored"'],
    ["sandbox/pool-placement.ts", 'options.inputSource??"request"'],
    ["sandbox/process-controls.ts", 'operationId:prior.targetOperationId},"stored"'],
    ["sandbox/direct-placement.ts", "resolveTemplateRevision(tx,owner,selector,inputSource)"],
    ["template-builds/placement-view.ts", 'buildId,"stored"'],
    [
      "sandbox/disk-offload/restore-admit.ts",
      "validateRequestLeaseTimeout(input.request.timeoutMs)",
    ],
    [
      "sandbox/disk-offload/restore-admit.ts",
      'authorizeRestoreIntent(principal,intentShape(request),"stored")',
    ],
  ] as const;
  for (const [file, call] of sites) {
    const source = readFileSync(new URL(`../${file}`, import.meta.url), "utf8")
      .replace(/\s+/g, "")
      .replace(/,([)}])/g, "$1");
    expect(source, file).toContain(call);
  }
});
