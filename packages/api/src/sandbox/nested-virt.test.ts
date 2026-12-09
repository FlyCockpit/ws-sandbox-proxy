import { expect, it } from "vitest";
import { hostAdmitsNestedVirt, resolveNestedVirt } from "./nested-virt";

it("only explicit admitted booleans grant nesting; foreign consent never grants it alone", () => {
  for (const features of [null, {}, [], { nestedVirt: "true" }, { nestedVirtForOthers: true }]) {
    expect(hostAdmitsNestedVirt(features, false)).toBe(false);
    expect(hostAdmitsNestedVirt(features, true)).toBe(false);
  }
  expect(hostAdmitsNestedVirt({ nestedVirt: true }, false)).toBe(true);
  expect(hostAdmitsNestedVirt({ nestedVirt: true }, true)).toBe(false);
  expect(hostAdmitsNestedVirt({ nestedVirt: true, nestedVirtForOthers: "true" }, true)).toBe(false);
  expect(hostAdmitsNestedVirt({ nestedVirt: true, nestedVirtForOthers: true }, true)).toBe(true);
});

it("omission inherits the revision while either explicit boolean overrides it", () => {
  expect(resolveNestedVirt(undefined, false)).toBe(false);
  expect(resolveNestedVirt(undefined, true)).toBe(true);
  expect(resolveNestedVirt(false, true)).toBe(false);
  expect(resolveNestedVirt(true, false)).toBe(true);
});
