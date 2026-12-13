import { hostAgentAccessSchema, poolMemberPageSchema } from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { parseServerData } from "./response-parse";

const a = z.strictObject({ kind: z.literal("a"), value: z.number() });
const b = z.strictObject({ kind: z.literal("b"), value: z.number(), note: z.string() });
const schema = z.strictObject({
  items: z.array(z.union([b, a])),
  nested: z.strictObject({ state: z.enum(["ON", "OFF"]) }),
});

describe("parseServerData", () => {
  it("drops unknown keys inside arrays, unions and nested objects", () => {
    const parsed = parseServerData(schema, {
      items: [
        { kind: "a", value: 1, extra: true },
        { kind: "b", value: 2, note: "n", extra: { deep: 1 } },
      ],
      nested: { state: "ON", since: "now" },
      added: 1,
    });
    expect(parsed).toEqual({
      success: true,
      data: {
        items: [
          { kind: "a", value: 1 },
          { kind: "b", value: 2, note: "n" },
        ],
        nested: { state: "ON" },
      },
    });
  });

  describe("a plain union never loses a field another option declares", () => {
    const NOW = "2026-01-01T00:00:00.000Z";
    const owned = {
      id: "member",
      poolId: "pool",
      hostId: "host",
      enabled: true,
      createdAt: NOW,
      updatedAt: NOW,
      host: { id: "host", slug: "node", label: "Node", draining: false, status: "CONNECTED" },
    };
    const page = (item: unknown) => ({ items: [item], nextCursor: null });

    it("keeps an owned member whole when its host gains fields", () => {
      const added = { ...owned, host: { ...owned.host, a: 1, b: 2, c: 3, d: 4, e: 5, f: 6 } };
      expect(parseServerData(poolMemberPageSchema, page(added))).toEqual({
        success: true,
        data: page(owned),
      });
    });

    it("drops a field added to an opaque member", () => {
      const parsed = parseServerData(poolMemberPageSchema, page({ id: "m", poolId: "p", tier: 1 }));
      expect(parsed).toEqual({ success: true, data: page({ id: "m", poolId: "p" }) });
    });

    it.each([
      ["a wrong type", { ...owned, enabled: "yes" }],
      ["a missing owned field", { ...owned, enabled: undefined }],
      ["an owned field on an opaque member", { id: "m", poolId: "p", hostId: "hidden" }],
    ])("fails on %s instead of degrading to the opaque shape", (_label, item) => {
      expect(parseServerData(poolMemberPageSchema, page(item)).success).toBe(false);
    });
  });

  it("drops a field the discriminated option does not declare", () => {
    expect(parseServerData(hostAgentAccessSchema, { owned: false, hostCommands: true })).toEqual({
      success: true,
      data: { owned: false },
    });
  });

  it.each([
    ["a wrong type", { items: [], nested: { state: 1 }, added: 1 }],
    ["a missing required field", { items: [{ kind: "b", value: 2 }], nested: { state: "ON" } }],
    ["an unknown enum value", { items: [], nested: { state: "IDLE" } }],
  ])("still fails on %s", (_label, input) => {
    expect(parseServerData(schema, input).success).toBe(false);
  });

  it("does not modify the caller's value", () => {
    const input = { items: [], nested: { state: "OFF", since: "now" } };
    expect(parseServerData(schema, input)).toEqual({
      success: true,
      data: { items: [], nested: { state: "OFF" } },
    });
    expect(input.nested).toHaveProperty("since");
  });
});
