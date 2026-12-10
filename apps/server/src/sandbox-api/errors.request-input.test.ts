import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { ZodError } from "zod";

vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));
vi.mock("@wssp/db", () => ({ default: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));

const { requestInput, SdkRequestValidationError } = await import("./errors.js");
const contracts = await import("@wssp/api/sandbox/contracts");
const templates = await import("@wssp/api/sandbox/template-input");
const pools = await import("@wssp/api/sandbox/pool-input");
const { poolCapacityQuerySchema, resolveVmSize, updateTunnelPortsBodySchema } = await import(
  "@wssp/sandbox-contracts"
);

/**
 * I1: every handler-level re-parse of request input with a service input
 * schema goes through `requestInput`, so a refusal is a 400 with issues and
 * never a ZodError (which the /v1 route reports as an internal 500).
 */
describe("request-input chokepoint", () => {
  it("no request-handling file parses with a bare .parse() outside the allowlist", () => {
    const here = fileURLToPath(new URL(".", import.meta.url));
    const files = [
      ...readdirSync(here)
        .filter((name) => name.endsWith(".ts") && !name.includes(".test."))
        .map((name) => `${here}${name}`),
      ...[
        "../mcp/tool-dispatch.ts",
        "../sandbox-transfers/upload-routes.ts",
        "../sandbox-transfers/download-routes.ts",
        "../sandbox-transfers/dashboard-routes.ts",
        "../template-builds/context-routes.ts",
      ].map((path) => fileURLToPath(new URL(path, import.meta.url))),
    ];
    // Internal parses only: a raw JSON body, a store result, the response contract.
    const internal = new Set(["JSON", "templateBuildContextSchema", "route.response.schema"]);
    const offenders = files.flatMap((file) => {
      const text = readFileSync(file, "utf8");
      return [...text.matchAll(/([\w$.]+)\s*\.\s*parse(?:Async)?\s*\(/g)]
        .filter((match) => !internal.has(match[1]!))
        .map((match) => `${file}:${text.slice(0, match.index).split("\n").length} ${match[1]}`);
    });
    expect(offenders).toEqual([]);
  });

  const fingerprint = `sha256:${"a".repeat(64)}`;
  const id = "sbx1";
  const idempotencyKey = "key-1";
  // Every schema a handler or MCP dispatch re-parses with, and an input it refuses.
  const table: [string, import("zod").ZodType, unknown][] = [
    [
      "createTemplateInput (host + fingerprint)",
      contracts.createTemplateInput,
      { hostId: "host1", slug: "base", label: "Base", imageRef: fingerprint },
    ],
    [
      "createTemplateInput (pool member + alias)",
      contracts.createTemplateInput,
      { poolId: "pool1", memberId: "m1", slug: "base", label: "Base", imageRef: "images:x" },
    ],
    [
      "appendRevisionInput (host + fingerprint)",
      templates.appendRevisionInput,
      { templateId: "t1", hostId: "host1", imageRef: fingerprint },
    ],
    [
      "associateAvailabilityInput (two targets)",
      templates.associateAvailabilityInput,
      { templateId: "t1", revisionId: "r1", hostId: "h1", poolId: "p1", memberId: "m1" },
    ],
    ["createSandboxInput", contracts.createSandboxInput, { idempotencyKey, timeoutMs: -1 }],
    ["killSandboxInput", contracts.killSandboxInput, { id: 7, idempotencyKey }],
    ["stopSandboxInput", contracts.stopSandboxInput, { id: 7, idempotencyKey }],
    ["reconnectSandboxInput", contracts.reconnectSandboxInput, { id, mode: "x", idempotencyKey }],
    ["setSandboxTimeoutInput", contracts.setSandboxTimeoutInput, { id, idempotencyKey }],
    ["runCommandInput", contracts.runCommandInput, { id, idempotencyKey }],
    ["writeStdinInput", contracts.writeStdinInput, { operationId: "op1", contentBase64: "" }],
    ["listProcessesInput", contracts.listProcessesInput, { id: 7, idempotencyKey }],
    ["listDirInput", contracts.listDirInput, { id, idempotencyKey }],
    ["statPathInput", contracts.statPathInput, { id, idempotencyKey }],
    ["mkdirInput", contracts.mkdirInput, { id, idempotencyKey }],
    ["movePathInput", contracts.movePathInput, { id, path: "/a", idempotencyKey }],
    ["removePathInput", contracts.removePathInput, { id, idempotencyKey }],
    ["readFileInput", contracts.readFileInput, { id, idempotencyKey }],
    ["updateTunnelPortsBodySchema", updateTunnelPortsBodySchema, { add: "x" }],
    ["createPoolInput", pools.createPoolInput, { label: 7 }],
    ["updatePoolInput", pools.updatePoolInput, { id: 7 }],
    ["poolIdInput", pools.poolIdInput, { id: 7 }],
    ["addPoolMemberInput", pools.addPoolMemberInput, { poolId: "p1" }],
    ["updatePoolMemberInput", pools.updatePoolMemberInput, { poolId: "p1" }],
    ["poolMemberInput", pools.poolMemberInput, { poolId: "p1" }],
    ["poolCapacityInput (memory step)", pools.poolCapacityInput, { id: "p1", memoryMiB: 600 }],
  ];

  it.each(table)(
    "%s refuses as a sanitized validation error, never a ZodError",
    (_, schema, input) => {
      let thrown: unknown;
      try {
        requestInput(schema, input);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(SdkRequestValidationError);
      expect(thrown).not.toBeInstanceOf(ZodError);
      const issues = (thrown as InstanceType<typeof SdkRequestValidationError>).issues;
      expect(issues.length).toBeGreaterThan(0);
      // Paths are schema-declared names only; messages never echo the input.
      expect(JSON.stringify(issues)).not.toContain(fingerprint);
    },
  );

  it("names the field and the fix for the template image rule (F1)", () => {
    for (const input of [table[0]![2], table[1]![2]]) {
      let thrown: unknown;
      try {
        requestInput(contracts.createTemplateInput, input);
      } catch (error) {
        thrown = error;
      }
      expect((thrown as InstanceType<typeof SdkRequestValidationError>).issues).toContainEqual({
        path: ["imageRef"],
        message: templates.TEMPLATE_IMAGE_TARGET_MESSAGE,
      });
    }
  });

  it("returns the parsed value when the input is valid", () => {
    expect(
      requestInput(contracts.createTemplateInput, {
        hostId: "host1",
        slug: "base",
        label: "Base",
        imageRef: "local:ubuntu-dev",
      }),
    ).toMatchObject({ imageRef: "local:ubuntu-dev", architecture: "x86_64" });
  });

  // Pool capacity (/v1 query and oRPC input): every size either schema accepts
  // is one the capacity service's `resolveVmSize` accepts, so a size is a 400
  // at the boundary, never a ZodError (500) inside the service.
  it.each([
    ["cpuCount", ["1", "32", "33", "99"]],
    ["memoryMiB", ["100", "511", "512", "600", "65536", "65792", "999999"]],
    ["diskGiB", ["1", "2048", "2049", "9999"]],
  ] as const)("capacity %s boundaries agree with the service", (field, values) => {
    for (const value of values) {
      const query = poolCapacityQuerySchema.safeParse({ [field]: value });
      const input = pools.poolCapacityInput.safeParse({ id: "p1", [field]: Number(value) });
      const service = (() => {
        try {
          resolveVmSize({ cpuCount: 1, memoryMiB: 1024, diskGiB: 32 }, { [field]: Number(value) });
          return true;
        } catch {
          return false;
        }
      })();
      expect([value, query.success]).toEqual([value, service]);
      expect([value, input.success]).toEqual([value, service]);
    }
  });
});
