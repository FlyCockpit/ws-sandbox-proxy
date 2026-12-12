import { describe, expect, it, vi } from "vitest";

const findFirst = vi.hoisted(() => vi.fn());
vi.mock("@wssp/db", () => ({ default: { sdkKey: { findFirst } } }));
vi.mock("@wssp/env/server", () => ({ env: {}, ADMIN_EMAILS: new Set<string>() }));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));

import { assertMintableGrant, rethrowSdkKeyMintError, revokeOwnedKey } from "./sdk-key-mint";

describe("credential-specific refusals", () => {
  it.each([
    ["API", "Could not mint SDK key."],
    ["AGENT_TOKEN", "Could not mint agent token."],
  ] as const)("uses the %s name for mint conflicts", (kind, message) => {
    expect(() => rethrowSdkKeyMintError({ code: "P2002" }, kind)).toThrow(message);
  });
  it.each([
    ["API", "SDK key not found."],
    ["AGENT_TOKEN", "Agent token not found."],
  ] as const)("uses the %s name when no active credential exists", async (kind, message) => {
    findFirst.mockResolvedValueOnce(null);
    await expect(revokeOwnedKey("owner", { id: "missing", kind })).rejects.toThrow(message);
  });
});

describe("mint grant provenance", () => {
  const grant = {
    resourceMode: "ALL_OWNED",
    poolMode: "ALL_USABLE",
    hostIds: [],
    poolIds: [],
    credentialIds: [],
  } as const;
  it.each(["request", "stored"] as const)(
    "requires all usable pools for %s pool writes",
    (source) => {
      const scopes = ["pools:read", "pools:write"] as const;
      expect(() =>
        assertMintableGrant(
          [...scopes],
          { ...grant, poolMode: "SELECTED", poolIds: ["pool"] },
          source,
        ),
      ).toThrow(
        expect.objectContaining({
          code: "BAD_REQUEST",
          message: "pools:write needs a key with access to all usable pools.",
        }),
      );
      expect(() => assertMintableGrant([...scopes], grant, source)).not.toThrow();
    },
  );
  it.each([
    [
      "credentialIds",
      { credentialIds: ["login"] },
      "ALL_OWNED credential keys cannot select logins.",
    ],
    ["poolIds", { poolIds: ["pool"] }, "ALL_USABLE keys cannot select pools."],
  ] as const)(
    "only request %s gets issues; stored approved grants keep their plain error",
    async (field, invalid, message) => {
      const { RequestInputError } = await import("../lib/request-input");
      for (const source of ["request", "stored"] as const) {
        try {
          assertMintableGrant(["sandboxes:read"], { ...grant, ...invalid }, source);
          throw new Error("expected grant refusal");
        } catch (error) {
          expect(error).toMatchObject({ code: "BAD_REQUEST", message });
          if (source === "request") {
            expect(error).toBeInstanceOf(RequestInputError);
            expect(error).toMatchObject({ data: { issues: [{ path: [field], message }] } });
          } else {
            expect(error).not.toBeInstanceOf(RequestInputError);
            expect(error).not.toHaveProperty("data.issues");
          }
        }
      }
    },
  );
  it.each(["request", "stored"] as const)(
    "retains valid %s grants and domain scope refusals",
    async (source) => {
      const { RequestInputError } = await import("../lib/request-input");
      expect(() => assertMintableGrant(["sandboxes:read"], grant, source)).not.toThrow();
      expect(() =>
        assertMintableGrant(
          ["sandboxes:read"],
          { ...grant, poolMode: "SELECTED", poolIds: ["pool"] },
          source,
        ),
      ).not.toThrow();
      try {
        assertMintableGrant(["hosts:execute"], { ...grant, resourceMode: "ALLOWLIST" }, source);
        throw new Error("expected domain refusal");
      } catch (error) {
        expect(error).not.toBeInstanceOf(RequestInputError);
        expect(error).toMatchObject({
          code: "BAD_REQUEST",
          data: { code: "sdk_key.host_scopes_need_host" },
        });
      }
    },
  );
});
