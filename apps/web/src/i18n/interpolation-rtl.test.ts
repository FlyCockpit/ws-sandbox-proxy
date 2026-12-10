import { describe, expect, it, vi } from "vitest";

// The same module with a right-to-left locale among the supported ones: the
// switch that turns isolation on for every string value (invariant I5).
vi.mock("./config", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./config")>()),
  SUPPORTED_LOCALES: ["en-US", "es-MX", "ar-EG"],
}));

const { ALL_LOCALES_LTR, isolateDisplayList, isolateDisplayText, isolateInterpolatedValue } =
  await import("./interpolation");

describe("with a right-to-left locale supported", () => {
  it("isolates every non-empty string, ASCII included", () => {
    expect(ALL_LOCALES_LTR).toBe(false);
    expect(isolateDisplayText("quiet-otter (2)")).toBe("\u2068quiet-otter (2)\u2069");
    expect(isolateInterpolatedValue("quiet-otter")).toBe("\u2068quiet-otter\u2069");
    expect(isolateDisplayList(["a", "b"], ", ")).toBe("\u2068a\u2069, \u2068b\u2069");
    expect(isolateDisplayText("")).toBe("");
  });

  it("still leaves numbers alone, so number-only labels stay typeable", () => {
    expect(isolateInterpolatedValue(2)).toBe("2");
  });
});
