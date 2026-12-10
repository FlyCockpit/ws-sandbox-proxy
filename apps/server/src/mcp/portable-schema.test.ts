import {
  CLIENT_CAPABILITIES_META_KEY,
  CLIENT_INFO_META_KEY,
  PROTOCOL_VERSION_META_KEY,
} from "@modelcontextprotocol/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { SERVICE_SCOPES } from "@wssp/api/lib/service-scopes";
import { MCP_TOOLS } from "@wssp/api/mcp/tool-contracts";
import { describe, expect, it, vi } from "vitest";

vi.mock("./tool-dispatch.js", () => ({ dispatchMcpTool: vi.fn() }));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
  consumeMcpSetupQuota: vi.fn(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/env/server", () => ({ env: { CAPACITY_RETRY_AFTER_SECONDS: 5 } }));
vi.mock("@wssp/db", () => ({ default: {} }));

import { createMcpTransport } from "./handler";
import { normalizePortableInput, portableMcpSchema } from "./portable-schema";
import { portableInput } from "./tools";

type Json = Record<string, unknown>;
/**
 * The keywords every model provider accepts in a tool's parameters (see
 * portable-schema.ts). Anything else, including `$schema`, `const`, `oneOf`,
 * `$ref`, `default`, `propertyNames`, `x-*` and open maps, breaks some provider
 * for every request that carries the tool list.
 */
const PORTABLE_KEYWORDS = new Set([
  "type",
  "properties",
  "required",
  "items",
  "enum",
  "description",
  "anyOf",
  "additionalProperties",
  "minimum",
  "maximum",
  "minLength",
  "maxLength",
  "pattern",
  "minItems",
  "maxItems",
  "format",
]);
const TYPES = new Set(["object", "array", "string", "integer", "number", "boolean", "null"]);
const TOOL_NAME = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;
const PROPERTY_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Every way `schema` leaves the portable subset, as `path: problem` lines. */
function portabilityProblems(schema: unknown, path = "", depth = 0): string[] {
  if (typeof schema !== "object" || schema === null || Array.isArray(schema))
    return [`${path}: not a schema object`];
  const node = schema as Json;
  const problems: string[] = [];
  const add = (problem: string) => problems.push(`${path || "<root>"}: ${problem}`);
  if (depth > 6) add("nested deeper than 6 levels");
  for (const key of Object.keys(node))
    if (!PORTABLE_KEYWORDS.has(key)) add(`keyword ${JSON.stringify(key)}`);
  if ("anyOf" in node) {
    if (Object.keys(node).some((key) => key !== "anyOf" && key !== "description"))
      add("anyOf beside keywords other than description");
    if (!Array.isArray(node.anyOf) || node.anyOf.length < 2) add("anyOf needs two branches");
    else
      for (const [index, branch] of node.anyOf.entries())
        problems.push(...portabilityProblems(branch, `${path}/anyOf[${index}]`, depth + 1));
    return problems;
  }
  if (typeof node.type !== "string" || !TYPES.has(node.type))
    add(`type must be one JSON type name, got ${JSON.stringify(node.type)}`);
  if ("enum" in node) {
    if (node.type !== "string") add("enum on a non-string type");
    if (!Array.isArray(node.enum) || node.enum.length === 0) add("empty enum");
    else if (!node.enum.every((value) => typeof value === "string")) add("non-string enum value");
  }
  if ("format" in node && node.format !== "date-time") add(`format ${String(node.format)}`);
  if (node.type === "object") {
    if (node.additionalProperties !== false) add("object without additionalProperties: false");
    const properties = node.properties;
    if (typeof properties !== "object" || properties === null || Array.isArray(properties))
      add("object without properties (an open map)");
    else {
      if (Object.keys(properties).length === 0) add("object with no properties");
      for (const [name, value] of Object.entries(properties)) {
        if (!PROPERTY_NAME.test(name)) add(`property name ${JSON.stringify(name)}`);
        problems.push(...portabilityProblems(value, `${path}.${name}`, depth + 1));
      }
      const required = node.required;
      if (required !== undefined) {
        if (!Array.isArray(required) || required.length === 0) add("empty or invalid required");
        else
          for (const name of required)
            if (!(String(name) in properties)) add(`required ${String(name)} is not a property`);
      }
    }
  } else {
    for (const key of ["properties", "required", "additionalProperties"])
      if (key in node) add(`${key} on a non-object type`);
  }
  if (node.type === "array") {
    if (!("items" in node)) add("array without items");
    else problems.push(...portabilityProblems(node.items, `${path}[]`, depth + 1));
  } else if ("items" in node) add("items on a non-array type");
  return problems;
}

describe("advertised MCP tool schemas", () => {
  it("stay inside the portable subset every model provider accepts", () => {
    const problems = MCP_TOOLS.flatMap((tool) =>
      portabilityProblems(portableInput(tool).schema).map((line) => `${tool.name}${line}`),
    );
    expect(problems).toEqual([]);
  });

  it("have provider-safe unique names and real descriptions", () => {
    const names = MCP_TOOLS.map((tool) => tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const tool of MCP_TOOLS) {
      expect(tool.name, tool.name).toMatch(TOOL_NAME);
      expect(tool.description.length, tool.name).toBeGreaterThanOrEqual(40);
      expect(tool.description.toLowerCase(), tool.name).not.toBe(tool.name.replace(/_/g, " "));
      const schema = portableInput(tool).schema as { properties: Record<string, Json> };
      for (const [property, value] of Object.entries(schema.properties))
        expect(value.description, `${tool.name}.${property}`).toEqual(expect.any(String));
    }
  });

  it("is exactly what tools/list serves", async () => {
    const principal: ServicePrincipal = {
      kind: "sdkKey",
      credentialKind: "AGENT_TOKEN",
      keyId: "key",
      ownerId: "owner",
      expiresAt: null,
      resourceMode: "ALL_OWNED",
      ownSandboxesOnly: true,
      scopes: new Set(SERVICE_SCOPES),
      allowedHostIds: "allOwned",
      allowedRevisionIds: "allOwned",
      allowedPoolIds: "allUsable",
    };
    const transport = createMcpTransport();
    try {
      const response = await transport.fetch(
        new Request("https://example.test/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "mcp-method": "tools/list",
            "mcp-protocol-version": "2026-07-28",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/list",
            params: {
              _meta: {
                [PROTOCOL_VERSION_META_KEY]: "2026-07-28",
                [CLIENT_INFO_META_KEY]: { name: "lint", version: "1" },
                [CLIENT_CAPABILITIES_META_KEY]: {},
              },
            },
          }),
        }),
        {
          authInfo: {
            token: "fixture",
            clientId: "key",
            scopes: [...SERVICE_SCOPES],
            extra: { principal },
          },
        },
      );
      const body = (await response.json()) as {
        result: { tools: { name: string; inputSchema: Json }[] };
      };
      expect(body.result.tools.map((tool) => tool.name)).toEqual(
        MCP_TOOLS.map((tool) => tool.name),
      );
      for (const listed of body.result.tools)
        expect(listed.inputSchema, listed.name).toEqual(
          portableInput(MCP_TOOLS.find((tool) => tool.name === listed.name)!).schema,
        );
    } finally {
      await transport.close();
    }
  });

  it("advertise string maps as name/value lists", () => {
    const create = portableInput(MCP_TOOLS.find((tool) => tool.name === "sandbox_create")!);
    expect(create.mapProperties).toEqual(["envs", "metadata"]);
    const list = MCP_TOOLS.find((tool) => tool.name === "sandbox_list")!;
    expect(portableInput(list).mapProperties).toEqual(["metadata"]);
  });

  it.each(["sandbox_create", "template_create"])("advertises optional nesting on %s", (name) => {
    const tool = MCP_TOOLS.find((tool) => tool.name === name)!;
    const schema = portableInput(tool).schema as {
      properties: Record<string, Json>;
      required?: string[];
    };
    expect(schema.properties.nestedVirt).toEqual({
      type: "boolean",
      description: expect.any(String),
    });
    expect(schema.required ?? []).not.toContain("nestedVirt");
  });

  it("advertises capture sizing as portable scalars and validates memory increments", () => {
    const tool = MCP_TOOLS.find((entry) => entry.name === "sandbox_capture")!;
    expect(portableInput(tool).schema).toMatchObject({
      type: "object",
      properties: { defaultCpu: { type: "integer" }, defaultMemoryGiB: { type: "number" } },
    });
    expect(
      tool.input.safeParse({ id: "sandbox", defaultCpu: 4, defaultMemoryGiB: 8.25 }).success,
    ).toBe(true);
    expect(tool.input.safeParse({ id: "sandbox", defaultMemoryGiB: 8.1 }).success).toBe(false);
    expect(
      tool.input.safeParse({
        id: "sandbox",
        templateId: "template",
        newTemplate: { slug: "new", label: "New" },
      }).success,
    ).toBe(false);
  });
});

describe("portableMcpSchema", () => {
  it("lowers zod's generator output to the portable subset", () => {
    const lowered = portableMcpSchema({
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        envs: {
          type: "object",
          propertyNames: { type: "string", pattern: "^[A-Z]+$" },
          additionalProperties: { type: "string" },
          maxProperties: 4,
          "x-wssp-maxKeyBytes": 128,
          description: "Variables.",
        },
        mode: { type: "string", const: "skip" },
        generation: { type: "integer", exclusiveMinimum: 0 },
        ratio: { type: "number", exclusiveMaximum: 1 },
        count: { type: "integer", default: 3, multipleOf: 2, maximum: Number.MAX_SAFE_INTEGER },
        policy: {
          oneOf: [
            {
              type: "object",
              properties: { kind: { type: "string", const: "now" } },
              required: ["kind"],
              additionalProperties: false,
            },
            {
              type: "object",
              properties: {
                kind: { type: "string", const: "later" },
                afterMs: { type: "integer" },
              },
              required: ["kind", "afterMs"],
              additionalProperties: false,
            },
          ],
          description: "When.",
        },
        nested: {
          type: "object",
          properties: { ingress: { type: "object", properties: {}, additionalProperties: false } },
        },
        kept: {
          type: "object",
          properties: { ack: { type: "object", properties: {}, additionalProperties: false } },
          required: ["ack"],
        },
        clash: {
          oneOf: [
            {
              type: "object",
              properties: { kind: { type: "string", const: "a" }, n: { type: "integer" } },
              required: ["kind"],
            },
            {
              type: "object",
              properties: { kind: { type: "string", const: "b" }, n: { type: "string" } },
              required: ["kind"],
            },
          ],
        },
        page: { type: "integer", default: 50, description: "Most items (default 50)." },
      },
    });
    expect(lowered.mapProperties).toEqual(["envs"]);
    expect(lowered.schema).toEqual({
      type: "object",
      additionalProperties: false,
      properties: {
        envs: {
          type: "array",
          maxItems: 4,
          description: "Variables. Pass a list of {name, value} pairs; each name at most once.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", pattern: "^[A-Z]+$" },
              value: { type: "string" },
            },
            required: ["name", "value"],
            additionalProperties: false,
          },
        },
        mode: { type: "string", enum: ["skip"] },
        generation: { type: "integer", minimum: 1 },
        ratio: { type: "number", description: "Less than 1." },
        count: { type: "integer", description: "A multiple of 2. Default: 3." },
        policy: {
          type: "object",
          description: "When.",
          properties: {
            kind: { type: "string", enum: ["now", "later"] },
            afterMs: {
              type: "integer",
              description: "Only with kind `later` (required there); omit otherwise.",
            },
          },
          required: ["kind"],
          additionalProperties: false,
        },
        nested: { type: "object", properties: {}, additionalProperties: false },
        kept: {
          type: "object",
          properties: { ack: { type: "object", properties: {}, additionalProperties: false } },
          required: ["ack"],
          additionalProperties: false,
        },
        clash: {
          anyOf: [
            {
              type: "object",
              properties: { kind: { type: "string", enum: ["a"] }, n: { type: "integer" } },
              required: ["kind"],
              additionalProperties: false,
            },
            {
              type: "object",
              properties: { kind: { type: "string", enum: ["b"] }, n: { type: "string" } },
              required: ["kind"],
              additionalProperties: false,
            },
          ],
        },
        page: { type: "integer", description: "Most items (default 50)." },
      },
    });
  });
});

describe("normalizePortableInput", () => {
  const stringMap = { type: "object", additionalProperties: { type: "string" } };
  const portable = portableMcpSchema({
    type: "object",
    properties: {
      envs: stringMap,
      metadata: stringMap,
      other: { type: "array", items: { type: "object", properties: { name: { type: "string" } } } },
    },
  });

  it("turns name/value lists back into maps and leaves maps and other shapes to zod", () => {
    const normalized = normalizePortableInput(
      {
        envs: [
          { name: "A", value: "1" },
          { name: "B", value: "2" },
        ],
        metadata: { team: "x" },
        other: [{ name: "A", value: "1" }],
      },
      portable,
    );
    expect(normalized.input).toEqual({
      envs: { A: "1", B: "2" },
      metadata: { team: "x" },
      other: [{ name: "A", value: "1" }],
    });
    expect(normalized.issues).toEqual([]);
    // A zod issue on a map entry points back at the list position that was sent.
    expect(normalized.listPath(["envs", "B"])).toEqual(["envs", 1]);
    expect(normalized.listPath(["metadata", "team"])).toEqual(["metadata", "team"]);
    const invalidValue = normalizePortableInput({ envs: [{ name: "A", value: 1 }] }, portable);
    expect(invalidValue.input).toEqual({ envs: { A: 1 } });
    expect(invalidValue.listPath(["envs", "A"])).toEqual(["envs", 0]);
    // Malformed list structure stays for the input schema to refuse.
    const wrong = { envs: [{ name: 1, value: "A" }] };
    expect(normalizePortableInput(wrong, portable).input).toEqual(wrong);
  });

  it("refuses a repeated name with its path and keeps a prototype name as data", () => {
    expect(
      normalizePortableInput(
        {
          envs: [
            { name: "A", value: "1" },
            { name: "A", value: "2" },
          ],
        },
        portable,
      ).issues,
    ).toEqual([{ path: ["envs", 1, "name"], message: "Each name may appear once." }]);
    const { input } = normalizePortableInput(
      JSON.parse('{"envs": [{"name": "__proto__", "value": "x"}], "__proto__": {"polluted": 1}}'),
      portable,
    );
    const envs = (input as { envs: Json }).envs;
    expect(Object.hasOwn(envs, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(envs)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(input)).toBe(Object.prototype);
    expect(Object.hasOwn(input as Json, "__proto__")).toBe(true);
  });

  it("reads a strict-mode client's null for an optional field as omitted", () => {
    const tool = (name: string) => portableInput(MCP_TOOLS.find((entry) => entry.name === name)!);
    // Every optional sandbox_list filter sent as null, as an OpenAI/Anthropic strict client does.
    const list = tool("sandbox_list");
    const nulls = Object.fromEntries(
      Object.keys(list.schema.properties as Json).map((property) => [property, null]),
    );
    expect(normalizePortableInput(nulls, list).input).toEqual({});
    // Nested objects too; a required null is left for zod to refuse.
    expect(
      normalizePortableInput(
        {
          template: null,
          poolId: "pool",
          sandboxHostId: null,
          envs: null,
          offload: { mode: "on_stop", afterMs: null },
          network: { tunnelPorts: null },
          credentials: [{ credentialId: "c", accountId: null }],
        },
        tool("sandbox_create"),
      ).input,
    ).toEqual({
      template: null,
      poolId: "pool",
      offload: { mode: "on_stop" },
      network: {},
      credentials: [{ credentialId: "c" }],
    });
    // A declared null keeps its meaning (pool_update: null removes the limit).
    expect(
      normalizePortableInput({ poolId: "p", maxLeaseMs: null, label: null }, tool("pool_update"))
        .input,
    ).toMatchObject({ maxLeaseMs: null, label: null });
  });
});
