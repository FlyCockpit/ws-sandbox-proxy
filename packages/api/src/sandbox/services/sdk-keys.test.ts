import { describe, expect, it, vi } from "vitest";
import { sessionPrincipal } from "../contracts";
import { createAgentTokenInput } from "./agent-tokens";
import { createSdkKey, createSdkKeyInput, mintCredentialKey } from "./sdk-keys";

vi.mock("@wssp/env/server", () => ({
  env: { RATE_LIMIT_SDK_KEY_MAX_POINTS: 3000 },
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: await (await import("../../test/mock-prisma")).createMockPrisma(),
}));
vi.mock("../budgets", () => ({
  consumeSandboxWriteBudget: vi.fn(() => {
    throw new Error("Refused mints must stop before the write budget");
  }),
}));

const owner = sessionPrincipal("owner-id", "session-id");
const input = {
  name: "Control plane",
  resourceMode: "ALL_OWNED",
  scopes: ["sandboxes:read"],
  hostIds: [],
  templateRevisionIds: [],
} as const;

describe("API key mint limits", () => {
  it("accepts omitted, null and finite values with the expected bounds", () => {
    expect(createSdkKeyInput.parse(input)).not.toHaveProperty("requestsPerMinute");
    expect(createSdkKeyInput.parse(input)).not.toHaveProperty("maxLiveSandboxes");
    for (const value of [null, 1, 1000])
      expect(createSdkKeyInput.parse({ ...input, maxLiveSandboxes: value })).toMatchObject({
        maxLiveSandboxes: value,
      });
    for (const value of [null, 1, 3000])
      expect(createSdkKeyInput.parse({ ...input, requestsPerMinute: value })).toMatchObject({
        requestsPerMinute: value,
      });
    for (const value of [0, 1.5, 1001])
      expect(createSdkKeyInput.safeParse({ ...input, maxLiveSandboxes: value }).success).toBe(
        false,
      );
    for (const value of [0, -1, 1.5])
      expect(createSdkKeyInput.safeParse({ ...input, requestsPerMinute: value }).success).toBe(
        false,
      );
  });

  it("rejects an above-max rate before the mint touches state", async () => {
    await expect(
      createSdkKey(owner, { ...createSdkKeyInput.parse(input), requestsPerMinute: 3001 }),
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      data: { code: "sdk_key.rate_limit_above_max", maxRequestsPerMinute: 3000 },
    });
  });

  it("refuses explicit API budget input at both agent token mint boundaries", async () => {
    const agent = { ...input, expiresAt: new Date("2030-01-01") };
    expect(createAgentTokenInput.safeParse(agent).success).toBe(true);
    for (const value of [null, 1]) {
      expect(createAgentTokenInput.safeParse({ ...agent, requestsPerMinute: value }).success).toBe(
        false,
      );
      await expect(
        mintCredentialKey(
          owner,
          { ...createSdkKeyInput.parse(agent), requestsPerMinute: value },
          "AGENT_TOKEN",
        ),
      ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    }
  });
});
