import { describe, expect, it } from "vitest";

import { cursorToken, entityId, longText, pathOnlyUrl, shortText } from "./schemas";

describe("pathOnlyUrl", () => {
  it("accepts same-origin paths", () => {
    expect(pathOnlyUrl.parse("/")).toBe("/");
    expect(pathOnlyUrl.parse("/dashboard")).toBe("/dashboard");
    expect(pathOnlyUrl.parse("/en-US/settings?tab=push")).toBe("/en-US/settings?tab=push");
  });

  it("rejects absolute and protocol-relative URLs", () => {
    expect(pathOnlyUrl.safeParse("https://evil.example/phish").success).toBe(false);
    expect(pathOnlyUrl.safeParse("http://evil.example").success).toBe(false);
    expect(pathOnlyUrl.safeParse("//evil.example/phish").success).toBe(false);
    expect(pathOnlyUrl.safeParse("dashboard").success).toBe(false);
  });

  it("rejects backslash and control-character smuggling", () => {
    // The WHATWG URL parser normalizes `\` to `/`, so `/\evil.example`
    // resolves to the protocol-relative `//evil.example`.
    expect(pathOnlyUrl.safeParse("/\\evil.example").success).toBe(false);
    expect(pathOnlyUrl.safeParse("/\\/evil.example").success).toBe(false);
    // Browsers strip C0 control chars (incl. tab/newline) before parsing, which
    // can turn `/\t/evil.example` into a protocol-relative URL.
    expect(pathOnlyUrl.safeParse("/\t/evil.example").success).toBe(false);
    expect(pathOnlyUrl.safeParse("/\n/evil.example").success).toBe(false);
  });
});

describe("bounded strings", () => {
  it("caps entityId / shortText / longText / cursorToken", () => {
    expect(entityId.safeParse("").success).toBe(false);
    expect(entityId.safeParse("a".repeat(65)).success).toBe(false);
    expect(shortText.safeParse("a".repeat(201)).success).toBe(false);
    expect(longText.safeParse("a".repeat(10_001)).success).toBe(false);
  });

  it("rejects blank text schemas and trims what they keep", () => {
    expect(shortText.safeParse("").success).toBe(false);
    expect(shortText.safeParse("   ").success).toBe(false);
    expect(longText.safeParse("").success).toBe(false);
    expect(longText.safeParse("\n\t ").success).toBe(false);
    expect(shortText.parse("  Title  ")).toBe("Title");
    expect(longText.parse("  Body  ")).toBe("Body");
    expect(cursorToken.safeParse("").success).toBe(false);
    expect(cursorToken.safeParse("   ").success).toBe(false);
    expect(cursorToken.safeParse("a".repeat(129)).success).toBe(false);
  });
});

it.each(Array.from({ length: 32 }, (_, code) => code))(
  "shortText rejects C0 code %i before trim",
  (code) => {
    const control = String.fromCharCode(code);
    for (const value of [`${control}name`, `na${control}me`, `name${control}`]) {
      expect(shortText.safeParse(value).success).toBe(false);
    }
  },
);

it("credential names and host/template labels use the same control-character boundary", async () => {
  const { createHostInput, updateHostInput, createHostTokenInput, createTemplateInput } =
    await import("../sandbox/contracts");
  expect(createHostInput.safeParse({ slug: "host", label: "bad\u0000" }).success).toBe(false);
  expect(updateHostInput.safeParse({ id: "host-1", label: "bad\u0001" }).success).toBe(false);
  expect(createHostTokenInput.safeParse({ hostId: "host-1", name: "bad\u0000" }).success).toBe(
    false,
  );
  expect(createTemplateInput.shape.label.safeParse("bad\u0001").success).toBe(false);
});

// The shared display-text rule (@wssp/config/display-text) behind every
// stored name, label and title: C1, line/paragraph separators and bidi
// controls fail like C0, ZWJ/ZWNJ and right-to-left text pass, and the
// message names the character.
it("every API name schema refuses C1, LS/PS and bidi controls and names the code point", async () => {
  const { createHostInput, updateHostInput, createHostTokenInput, createTemplateInput } =
    await import("../sandbox/contracts");
  const { createPoolInput } = await import("../sandbox/pool-input");
  const { credentialNameSchema } = await import("@wssp/sandbox-contracts");
  const { userLoginGrantSchema } = await import("@wssp/config/user-device-login");
  const fields: Array<
    [string, (value: string) => { success: boolean; error?: { issues: { message: string }[] } }]
  > = [
    ["shortText", (v) => shortText.safeParse(v)],
    ["host label", (v) => createHostInput.safeParse({ slug: "host", label: v })],
    ["host label update", (v) => updateHostInput.safeParse({ id: "host-1", label: v })],
    ["host token name", (v) => createHostTokenInput.safeParse({ hostId: "host-1", name: v })],
    ["template label", (v) => createTemplateInput.shape.label.safeParse(v)],
    ["template guestVersion", (v) => createTemplateInput.shape.guestVersion.safeParse(v)],
    ["pool label", (v) => createPoolInput.shape.label.safeParse(v)],
    // SDK keys and agent tokens use shortText.max(keyName); logins, accounts,
    // instances (and login-session names) use credentialNameSchema.
    ["login, account and instance names", (v) => credentialNameSchema.safeParse(v)],
    ["wssp login key name", (v) => userLoginGrantSchema.shape.name.safeParse(v)],
  ];
  for (const [what, parse] of fields) {
    for (const [bad, codePoint] of [
      ["a\u0085b", "U+0085"],
      ["a\u2028b", "U+2028"],
      ["a\u202eb", "U+202E"],
      ["a\u2067b\u2069", "U+2067"],
      ["a\u2060b", "U+2060"],
      ["a\ufeffb", "U+FEFF"],
      ["a\u200bb", "U+200B"],
      ["a\r\nb", "U+000D"],
    ] as const) {
      const result = parse(bad);
      expect(result.success, `${what} ${JSON.stringify(bad)}`).toBe(false);
      expect(result.error?.issues.map((issue) => issue.message).join(" ")).toContain(
        `(found ${codePoint})`,
      );
    }
    if (what === "template guestVersion") continue;
    expect(parse("Team\u200dmate \u05e9\u05dc\u05d5\u05dd\u200f").success, what).toBe(true);
  }
});
