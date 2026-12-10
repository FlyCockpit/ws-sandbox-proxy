import { describe, expect, it } from "vitest";
import { refuseInvalidUserName } from "./user-name-policy";

describe("refuseInvalidUserName", () => {
  it.each([
    ["Line\nbreak", "U+000A"],
    ["Carriage\rreturn", "U+000D"],
    ["Next\u0085line", "U+0085"],
    ["Para\u2029graph", "U+2029"],
    ["Spoof\u202eed", "U+202E"],
    ["Iso\u2066late", "U+2066"],
  ])("refuses %j with a 400 naming %s", (name, codePoint) => {
    expect(() => refuseInvalidUserName({ name })).toThrowError(
      expect.objectContaining({
        statusCode: 400,
        body: expect.objectContaining({
          code: "INVALID_NAME",
          message: `Line breaks, control characters and text-direction controls are not allowed (found ${codePoint}).`,
        }),
      }),
    );
  });

  it("refuses a name over 100 characters and a non-string name", () => {
    expect(() => refuseInvalidUserName({ name: "x".repeat(101) })).toThrow(/at most 100/);
    expect(() => refuseInvalidUserName({ name: 5 })).toThrow(/text/);
  });

  it("accepts ordinary names, ZWJ/ZWNJ, RTL text and updates without a name", () => {
    for (const name of ["Ada Lovelace", "שרה", "Team\u200dmate\u200c", "x".repeat(100)])
      expect(() => refuseInvalidUserName({ name })).not.toThrow();
    expect(() => refuseInvalidUserName({})).not.toThrow();
  });
});
