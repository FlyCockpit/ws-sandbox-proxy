import {
  DISPLAY_TEXT_SQL_CLASS,
  displayText,
  displayTextProblem,
  isDisplayText,
  normalizeDisplayText,
  optionalDisplayText,
} from "@wssp/config/display-text";
import { describe, expect, it } from "vitest";
import { createCredentialBodySchema, updateCredentialInstanceBodySchema } from "./credentials";
import { templateBodySchema, templateIdentitySchema } from "./mutations";
import { communityTemplateCreateBodySchema } from "./template-builds";
import { createWebhookEndpointBodySchema } from "./webhooks";

const cp = (n: number) => String.fromCodePoint(n);

// Every forbidden code point, one by one: C0, DEL + C1, ZWSP, LS/PS,
// LRE..RLO, WJ + invisible operators, LRI..PDI, BOM.
const FORBIDDEN = [
  ...Array.from({ length: 0x20 }, (_, i) => i),
  ...Array.from({ length: 0x9f - 0x7f + 1 }, (_, i) => 0x7f + i),
  0x200b,
  0x2028,
  0x2029,
  0x202a,
  0x202b,
  0x202c,
  0x202d,
  0x202e,
  0x2060,
  0x2061,
  0x2062,
  0x2063,
  0x2064,
  0x2066,
  0x2067,
  0x2068,
  0x2069,
  0xfeff,
];

// Neighbours that stay allowed: space, tilde, NBSP, ZWNJ/ZWJ, the bidi marks
// ALM/LRM/RLM (right-to-left keyboards insert them), the code points just
// outside each forbidden range, emoji with ZWJ, RTL and CJK text.
const ALLOWED = [
  "a b",
  "~",
  `a${cp(0xa0)}b`,
  `a${cp(0x200c)}b`,
  `a${cp(0x200d)}b`,
  `a${cp(0x061c)}b`,
  `a${cp(0x200e)}${cp(0x200f)}b`,
  `a${cp(0x200a)}${cp(0x2010)}b`,
  `a${cp(0x2027)}${cp(0x202f)}b`,
  `a${cp(0x205f)}${cp(0x2065)}${cp(0x206a)}b`,
  `a${cp(0xfefe)}${cp(0xff00)}b`,
  "\u{1f469}\u200d\u{1f4bb} team",
  "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd\u200f",
  "\u0645\u0631\u062d\u0628\u0627\u061c",
  "\u65e5\u672c\u8a9e",
  "e\u0301clair",
];

const hex = (n: number) => `U+${n.toString(16).toUpperCase().padStart(4, "0")}`;

describe("displayTextProblem", () => {
  it.each(FORBIDDEN)("rejects code point %i anywhere in the value", (n) => {
    for (const value of [`${cp(n)}ab`, `a${cp(n)}b`, `ab${cp(n)}`]) {
      expect(displayTextProblem(value)).toBe(hex(n));
      expect(isDisplayText(value)).toBe(false);
    }
  });

  it.each(ALLOWED)("accepts %j", (value) => {
    expect(displayTextProblem(value)).toBeUndefined();
  });

  it("rejects lone surrogates and accepts paired ones", () => {
    expect(displayTextProblem("a\ud800b")).toBe("U+D800");
    expect(displayTextProblem("a\udc00")).toBe("U+DC00");
    expect(displayTextProblem("😀")).toBeUndefined();
  });

  it("names CR, LF and RLO in the message", () => {
    for (const [value, code] of [
      ["a\rb", "U+000D"],
      ["a\nb", "U+000A"],
      ["a\u202eb", "U+202E"],
    ] as const) {
      const result = displayText(80).safeParse(value);
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toBe(
        `Line breaks, control characters and text-direction controls are not allowed (found ${code}).`,
      );
    }
  });
});

describe("displayText schemas", () => {
  it("checks before trimming, then trims and bounds", () => {
    expect(displayText(5).safeParse("\nabc").success).toBe(false);
    expect(displayText(5).safeParse("abc\t").success).toBe(false);
    expect(displayText(5).parse("  abc  ")).toBe("abc");
    expect(displayText(5).safeParse("   ").success).toBe(false);
    expect(displayText(5).safeParse("abcdef").success).toBe(false);
    expect(optionalDisplayText(5).parse("")).toBe("");
    expect(optionalDisplayText(5).safeParse("a\u2028").success).toBe(false);
  });

  it("every contract name field refuses CR/LF/bidi and names the field", () => {
    const cases: Array<[string, (bad: string) => { success: boolean; error?: unknown }, string]> = [
      [
        "credential name",
        (v) => createCredentialBodySchema.safeParse({ name: v, definitionId: "def_1" }),
        "name",
      ],
      ["instance name", (v) => updateCredentialInstanceBodySchema.safeParse({ name: v }), "name"],
      [
        "template label",
        (v) => templateIdentitySchema.safeParse({ slug: "base", label: v }),
        "label",
      ],
      [
        "community label",
        (v) =>
          communityTemplateCreateBodySchema.safeParse({
            source: "ubuntu-26.04",
            poolId: "pool_1",
            label: v,
          }),
        "label",
      ],
      [
        "webhook description",
        (v) =>
          createWebhookEndpointBodySchema.safeParse({
            url: "https://example.com/hook",
            description: v,
            events: ["sandbox.created"],
          }),
        "description",
      ],
      [
        "guest version",
        (v) =>
          templateBodySchema.safeParse({
            slug: "base",
            label: "Base",
            imageRef: "images:x",
            hostId: "h",
            guestVersion: v,
          }),
        "guestVersion",
      ],
    ];
    for (const [what, parse, field] of cases) {
      for (const bad of ["a\nb", "a\r\nb", "a\u202eb", "a\u2066b\u2069", "a\u0085b"]) {
        const result = parse(bad) as {
          success: boolean;
          error?: { issues: { path: PropertyKey[] }[] };
        };
        expect(result.success, `${what} ${JSON.stringify(bad)}`).toBe(false);
        expect(
          result.error?.issues.some((issue) => issue.path.includes(field)),
          `${what} names ${field}`,
        ).toBe(true);
      }
    }
  });
});

describe("DISPLAY_TEXT_SQL_CLASS", () => {
  it("is the same set as the JavaScript rule, without U+0000", () => {
    expect(DISPLAY_TEXT_SQL_CLASS).toBe(
      "[\\u0001-\\u001f\\u007f-\\u009f\\u200b\\u2028-\\u2029\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff]",
    );
    const asJs = new RegExp(DISPLAY_TEXT_SQL_CLASS, "u");
    for (let n = 1; n <= 0xffff; n += 1) {
      if (n >= 0xd800 && n <= 0xdfff) continue;
      expect(asJs.test(cp(n)), hex(n)).toBe(displayTextProblem(cp(n)) !== undefined);
    }
  });
});

describe("normalizeDisplayText (third-party names, same repair as the migration)", () => {
  it("turns each run of forbidden characters into one space and trims the ends", () => {
    expect(normalizeDisplayText("Agent\r\n\u202eX")).toBe("Agent X");
    // Outer spaces are trimmed after the runs become spaces (U+0020 only).
    expect(normalizeDisplayText("\ufeff\u2066Tool\u2069 ")).toBe("Tool");
    expect(normalizeDisplayText("\u00a0Tool\n")).toBe("\u00a0Tool");
    expect(normalizeDisplayText("\n\t")).toBe("");
    expect(normalizeDisplayText("a\ud800b")).toBe("a b");
  });

  it("leaves display text, ZWJ and bidi marks byte for byte", () => {
    for (const value of ["  padded  ", "Team\u200dmate", "\u05e9\u200f", "\u{1f600}"])
      expect(normalizeDisplayText(value)).toBe(value);
  });
});
