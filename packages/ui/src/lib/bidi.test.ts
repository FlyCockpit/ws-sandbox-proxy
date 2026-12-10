import { describe, expect, it } from "vitest";
import { balanceBidiControls, FSI, isolateText, PDI } from "./bidi";

const LRI = "\u2066";
const RLI = "\u2067";
const RLO = "\u202e";
const LRE = "\u202a";
const PDF = "\u202c";

/** Depth of open isolates after `text`, or -1 if a PDI ever closes more than it opened. */
function isolateDepth(text: string): number {
  let depth = 0;
  for (const char of text) {
    if (char === LRI || char === RLI || char === FSI) depth += 1;
    else if (char === PDI) {
      if (depth === 0) return -1;
      depth -= 1;
    }
  }
  return depth;
}

describe("balanceBidiControls", () => {
  it.each([
    ["plain", "quiet-otter", "quiet-otter"],
    ["empty", "", ""],
    ["lone PDI", `a${PDI}b`, "ab"],
    ["PDI then RLO (break-out attempt)", `${PDI}${RLO}evil`, `${RLO}evil`],
    ["unclosed RLI", `${RLI}abc`, `${RLI}abc${PDI}`],
    ["unclosed LRI and FSI", `${LRI}a${FSI}b`, `${LRI}a${FSI}b${PDI}${PDI}`],
    ["balanced nested isolates", `${RLI}a${LRI}b${PDI}c${PDI}`, `${RLI}a${LRI}b${PDI}c${PDI}`],
    ["extra PDI after a balanced pair", `${LRI}a${PDI}${PDI}x`, `${LRI}a${PDI}x`],
    ["RLO without PDF stays (the wrapper PDI ends it)", `${RLO}abc`, `${RLO}abc`],
    ["stray PDF stays (cannot pop an isolate)", `abc${PDF}`, `abc${PDF}`],
    ["embedding stays", `${LRE}abc${PDF}`, `${LRE}abc${PDF}`],
    [
      "an isolate never stays open across a paragraph separator",
      `${LRI}a\u2029${PDI}${RLO}b`,
      `${LRI}a${PDI}\u2029${RLO}b`,
    ],
    ["CRLF closes once", `${RLI}a\r\n${PDI}b`, `${RLI}a${PDI}\r\nb`],
    [
      "a PDI after a separator cannot close an isolate from before it",
      `${FSI}x\n${PDI}`,
      `${FSI}x${PDI}\n`,
    ],
    ["astral characters survive", `😀${PDI}שלום${RLI}`, `😀שלום${RLI}${PDI}`],
  ])("%s", (_name, input, expected) => {
    const out = balanceBidiControls(input);
    expect(out).toBe(expected);
    // Balanced within every paragraph (a separator resets the bidi state).
    for (const paragraph of out.split(/\r\n|[\n\r\u2029]/)) {
      expect(isolateDepth(paragraph)).toBe(0);
    }
  });
});

describe("isolateText", () => {
  it("leaves text with nothing bidi-active byte-identical", () => {
    for (const value of [
      "quiet-otter_2 (copy) #1",
      "",
      "producci\u00f3n",
      "a \u00b7 b \u2014 c\u2026",
      "10:36\u202fAM",
      "\u6f22\u5b57 \u{1f600}",
    ]) {
      expect(isolateText(value)).toBe(value);
    }
  });

  it("wraps right-to-left text and every direction control in one balanced isolate", () => {
    for (const value of [
      "\u05e9\u05dc\u05d5\u05dd-1",
      "\u0627\u0644\u0639\u0631\u0628\u064a\u0629",
      "\u0661\u0662",
      `${RLO}evil`,
      `${PDI}${RLO}x`,
      `${RLI}open`,
      "x\u200fy",
      "\u{10900}",
    ]) {
      const out = isolateText(value);
      expect(out.startsWith(FSI)).toBe(true);
      expect(out.endsWith(PDI)).toBe(true);
      // The wrapper's FSI is matched only by the wrapper's PDI: no prefix of the
      // output returns to depth 0 before the end.
      const chars = Array.from(out);
      for (let end = 1; end < chars.length; end += 1) {
        expect(isolateDepth(chars.slice(0, end).join(""))).toBeGreaterThan(0);
      }
      expect(isolateDepth(out)).toBe(0);
    }
  });

  it.each([
    ["newline", "\n"],
    ["CRLF", "\r\n"],
    ["paragraph separator", "\u2029"],
    ["NEL", "\u0085"],
  ])("closes the isolate at a %s, so a control after it cannot escape", (_name, sep) => {
    const out = isolateText(`a${sep}${RLO}evil`);
    expect(out).toBe(`${FSI}a${PDI}${sep}${FSI}${RLO}evil${PDI}`);
    // Each paragraph on its own is balanced: the break resets the bidi state.
    for (const paragraph of out.split(sep)) expect(isolateDepth(paragraph)).toBe(0);
  });

  it("does not pair an isolate opened before a break with a PDI after it", () => {
    expect(isolateText(`${RLI}a\n${PDI}${RLO}b`)).toBe(
      `${FSI}${RLI}a${PDI}${PDI}\n${FSI}${RLO}b${PDI}`,
    );
  });

  it("wraps any non-empty value when the surrounding text may be right-to-left", () => {
    expect(isolateText("quiet-otter", { always: true })).toBe(`${FSI}quiet-otter${PDI}`);
    expect(isolateText("", { always: true })).toBe("");
  });
});
