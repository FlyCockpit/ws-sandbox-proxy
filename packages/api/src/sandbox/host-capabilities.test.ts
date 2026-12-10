import { HOST_CAPABILITIES, templateRevisionSchema } from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import {
  admittedHostCapabilities,
  hostCapabilitiesSql,
  knownHostCapabilities,
  missingHostCapability,
  publishedImageCapabilities,
} from "./host-capabilities";

describe("missingHostCapability (imgcap I2/I3)", () => {
  it("requires nothing of every host when the revision requires nothing", () => {
    for (const features of [null, {}, [], "x", { bootIdentity: 1 }])
      expect(missingHostCapability(features, [])).toBeNull();
  });

  it("admits only the admitted numeric version, never the hello stash or other shapes", () => {
    const need = ["image.bootIdentity"];
    expect(missingHostCapability({ bootIdentity: 1 }, need)).toBeNull();
    expect(missingHostCapability({ bootIdentity: 2 }, need)).toBeNull();
    for (const features of [
      null,
      {},
      { bootIdentity: 0 },
      { bootIdentity: true },
      { bootIdentity: "1" },
      { bootIdentity: 1.5 },
      { helloBootIdentity: 1 },
      [{ bootIdentity: 1 }],
    ])
      expect(missingHostCapability(features, need)).toBe("image.bootIdentity");
  });

  it("fails closed on a requirement it does not know", () => {
    expect(missingHostCapability({ bootIdentity: 1 }, ["image.future"])).toBe("image.future");
    expect(knownHostCapabilities(["image.future", "image.bootIdentity"])).toEqual([
      "image.bootIdentity",
    ]);
  });

  it("lists the capabilities a host view shows", () => {
    expect(admittedHostCapabilities({ bootIdentity: 1 })).toEqual(["image.bootIdentity"]);
    expect(admittedHostCapabilities({ helloBootIdentity: 1 })).toEqual([]);
  });
});

describe("hostCapabilitiesSql", () => {
  it("is TRUE without a requirement and reads only constant keys", () => {
    expect(hostCapabilitiesSql([]).sql).toBe("TRUE");
    const admitted = hostCapabilitiesSql(["image.bootIdentity"]);
    expect(admitted.sql).toContain(`h."daemonFeatures"->'bootIdentity'`);
    expect(admitted.sql).not.toContain("helloBootIdentity");
    expect(admitted.values).toEqual([1]);
    const pending = hostCapabilitiesSql(["image.bootIdentity"], { pending: true });
    expect(pending.sql).toContain("helloBootIdentity");
    expect(pending.sql).toContain(`h."admissionEpoch" IS DISTINCT FROM h."connectionEpoch"`);
    expect(pending.sql).toContain(`h."daemonRuntime" IN ('FAKE', 'INCUS_KVM')`);
    expect(hostCapabilitiesSql(["image.future"]).sql).toContain("FALSE");
  });
});

describe("published images (imgcap I1)", () => {
  it("every capture or build requires image.bootIdentity, a known capability", () => {
    expect(publishedImageCapabilities()).toEqual(["image.bootIdentity"]);
    for (const capability of publishedImageCapabilities())
      expect(HOST_CAPABILITIES).toContain(capability);
  });

  it("the revision DTO accepts only known capabilities", () => {
    const shape = templateRevisionSchema.shape.requiredCapabilities;
    expect(shape.safeParse(["image.bootIdentity"]).success).toBe(true);
    expect(shape.safeParse(["image.future"]).success).toBe(false);
  });
});
