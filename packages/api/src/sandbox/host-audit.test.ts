import { beforeEach, expect, it, vi } from "vitest";
import { type DeepMockProxy, mockReset } from "vitest-mock-extended";

vi.mock("@wssp/db", async () => {
  const { mockDeep } = await import("vitest-mock-extended");
  return { default: mockDeep<typeof import("@wssp/db").default>() };
});
vi.mock("@wssp/db/credential-security", () => ({ hmacDigestForProductPurpose: () => "x" }));

const { default: prisma } = await import("@wssp/db");
const { CREDENTIAL_NAME_MAX, credentialDisplayName, hostCredentialLabels } = await import(
  "./host-audit"
);
const db = () => prisma as unknown as DeepMockProxy<typeof prisma>;
beforeEach(() => mockReset(db()));

it("keeps markup as plain text and strips control, bidi and zero-width characters", () => {
  expect(credentialDisplayName('<img src=x onerror="alert(1)">')).toBe(
    '<img src=x onerror="alert(1)">',
  );
  expect(credentialDisplayName("Claude\u202Eedoc\u200B Code\n\t\u0007")).toBe("Claude edoc Code");
  expect(credentialDisplayName("a\u2028b\u2029c")).toBe("a b c");
  expect(credentialDisplayName(" \u200B\u202E\n")).toBeNull();
  // Default-ignorable but not a format character: a grapheme joiner, a Hangul filler.
  expect(credentialDisplayName("\u034F\u3164\uFE0F")).toBeNull();
  expect(credentialDisplayName("Claude\u034FCode")).toBe("Claude Code");
  // A combining-mark stack keeps at most three marks.
  expect(credentialDisplayName(`q${"\u0301".repeat(500)}x`)).toBe("q\u0301\u0301\u0301x");
  expect(credentialDisplayName(null)).toBeNull();
  expect(credentialDisplayName(undefined)).toBeNull();
});

it("caps long names by grapheme with an ellipsis", () => {
  expect(credentialDisplayName("x".repeat(CREDENTIAL_NAME_MAX))).toBe("x".repeat(64));
  const long = credentialDisplayName("y".repeat(5000));
  expect(long).toBe(`${"y".repeat(CREDENTIAL_NAME_MAX - 1)}…`);
  // A flag is one grapheme of two code points: never split in half.
  const flags = credentialDisplayName("🇲🇽".repeat(100)) ?? "";
  expect(Array.from(new Intl.Segmenter().segment(flags))).toHaveLength(CREDENTIAL_NAME_MAX);
  expect(flags.endsWith("🇲🇽…")).toBe(true);
});

it("labels an OAuth grant with its client's registered name and others with their own name", async () => {
  db().sdkKey.findMany.mockResolvedValue([
    { id: "grant", kind: "OAUTH_GRANT", name: "MCP application", McpGrant: { clientId: "c1" } },
    { id: "bare", kind: "OAUTH_GRANT", name: "MCP application", McpGrant: { clientId: "c2" } },
    { id: "token", kind: "AGENT_TOKEN", name: "ci-bot", McpGrant: null },
  ] as never);
  db().oauthClient.findMany.mockResolvedValue([
    { clientId: "c1", name: `Claude Code\u202E${"z".repeat(200)}` },
    { clientId: "c2", name: "  " },
  ] as never);
  const labels = await hostCredentialLabels("owner", ["grant", "bare", "token", null, "grant"]);
  expect(db().sdkKey.findMany).toHaveBeenCalledWith(
    expect.objectContaining({
      where: { id: { in: ["grant", "bare", "token"] }, userId: "owner" },
      take: 3,
    }),
  );
  expect(db().oauthClient.findMany).toHaveBeenCalledWith(
    expect.objectContaining({ where: { clientId: { in: ["c1", "c2"] } }, take: 2 }),
  );
  expect(labels.get("grant")).toEqual({
    kind: "OAUTH_GRANT",
    name: `Claude Code ${"z".repeat(CREDENTIAL_NAME_MAX - 13)}…`,
  });
  // No usable registered name: the dashboard shows its own localized fallback.
  expect(labels.get("bare")).toEqual({ kind: "OAUTH_GRANT", name: null });
  expect(labels.get("token")).toEqual({ kind: "AGENT_TOKEN", name: "ci-bot" });
  expect(labels.size).toBe(3);
});

it("makes no query when no row names a credential", async () => {
  expect((await hostCredentialLabels("owner", [null, null])).size).toBe(0);
  expect(db().sdkKey.findMany).not.toHaveBeenCalled();
});
