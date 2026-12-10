import { describe, expect, it } from "vitest";
import { isolateDisplayText } from "@/i18n/interpolation";
import { confirmedToken } from "./confirm-token";

describe("confirmedToken", () => {
  it.each([
    ["the exact token", "work", "work"],
    [
      "an RTL name copied from its prompt",
      "\u05e9\u05dc\u05d5\u05dd",
      isolateDisplayText("\u05e9\u05dc\u05d5\u05dd"),
    ],
    [
      "an LRI name copied from its prompt (two closing marks)",
      "\u2066box",
      isolateDisplayText("\u2066box"),
    ],
    [
      "a maximum-length RTL name copied from its prompt",
      "\u05e9\u05dc\u05d5\u05dd".repeat(20),
      isolateDisplayText("\u05e9\u05dc\u05d5\u05dd".repeat(20)),
    ],
  ])("%s confirms and yields the raw token", (_case, token, typed) => {
    expect(confirmedToken(typed, token)).toBe(token);
  });

  it.each([
    ["a near miss", "work", "works"],
    ["an empty field", "work", ""],
    ["an empty token", "", ""],
    ["a token with a line break, typed without it", "a\nb", "ab"],
    ["a token with CRLF, typed without it", "a\r\nb", "ab"],
    ["a plain token, typed with an escape", "ab", "a\\nb"],
    ["marks the token really has, left out", "\u2068box\u2069", "box"],
    ["case differences", "Work", "work"],
  ])("%s does not confirm", (_case, token, typed) => {
    expect(confirmedToken(typed, token)).toBeNull();
  });

  it("a token with its own marks confirms only with them", () => {
    expect(confirmedToken("\u2068box\u2069", "\u2068box\u2069")).toBe("\u2068box\u2069");
  });
});
