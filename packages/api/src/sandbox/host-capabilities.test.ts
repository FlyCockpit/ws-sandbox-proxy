import { expect, it } from "vitest";
import { knownHostCapabilities, publishedImageCapabilities } from "./host-capabilities";

it("keeps the public requirement for published guest images", () => {
  expect(publishedImageCapabilities()).toEqual(["image.bootIdentity"]);
  expect(knownHostCapabilities(["image.bootIdentity", "image.future"])).toEqual([
    "image.bootIdentity",
  ]);
});
