import { HOST_CAPABILITIES, templateRevisionSchema } from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import {
  admittedHostCapabilities,
  admittedHostCapabilityEvidence,
  helloHasBootIdentity,
  helloHostCapabilities,
  helloHostCapabilityEvidence,
  hostCapabilitiesSql,
  knownHostCapabilities,
  missingHostCapability,
  publishedImageCapabilities,
  runtimeBootsGuests,
  withoutHostCapabilityEvidence,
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

describe("hello capability evidence has one derivation", () => {
  it("recognizes exactly the guest-booting admission runtimes", () => {
    for (const runtime of ["fake", "incus_kvm"]) expect(runtimeBootsGuests(runtime)).toBe(true);
    for (const runtime of ["unsupported", "incus", "", "future"])
      expect(runtimeBootsGuests(runtime)).toBe(false);
  });

  it("derives advertisements and final release floors, with the hello runtime veto", () => {
    for (const runtimeKind of ["fake", "incus_kvm", undefined]) {
      for (const daemon of [
        { version: "1.4.1", capabilities: { runtimeKind, bootIdentity: 1 } },
        { version: "1.5.0", capabilities: { runtimeKind } },
      ]) {
        expect(helloHostCapabilities(daemon)).toEqual(["image.bootIdentity"]);
        expect(helloHostCapabilityEvidence(daemon)).toEqual({ helloBootIdentity: 1 });
      }
    }
    const unsupported = {
      version: "1.5.0",
      capabilities: { runtimeKind: "unsupported", bootIdentity: 1 },
    };
    expect(helloHostCapabilities(unsupported)).toEqual([]);
    expect(helloHostCapabilityEvidence(unsupported)).toEqual({});
    for (const version of ["1.4.1", "1.5.0-rc.1", "1.5.0+build", "garbage", undefined]) {
      const daemon = { version, capabilities: { runtimeKind: "incus_kvm" } };
      expect(helloHostCapabilities(daemon)).toEqual([]);
      expect(helloHostCapabilityEvidence(daemon)).toEqual({});
    }
  });

  it("admits only this hello's numeric evidence on a guest-booting runtime", () => {
    for (const runtime of ["fake", "incus_kvm"]) {
      expect(admittedHostCapabilityEvidence({ helloBootIdentity: 1 }, runtime)).toEqual({
        bootIdentity: 1,
      });
      for (const evidence of [null, {}, { bootIdentity: 1 }, { helloBootIdentity: "1" }])
        expect(admittedHostCapabilityEvidence(evidence, runtime)).toEqual({});
    }
    for (const runtime of ["unsupported", "future", ""])
      expect(admittedHostCapabilityEvidence({ helloBootIdentity: 1 }, runtime)).toEqual({});
  });
});

describe("helloHasBootIdentity (released 1.5.0+ daemons or the advertisement)", () => {
  const hello = (version: string | null | undefined, bootIdentity?: number) =>
    helloHasBootIdentity({ version, capabilities: { bootIdentity } });

  it("admits final releases from 1.5.0 without the advertisement", () => {
    for (const version of ["1.5.0", "1.5.1", "1.6.0", "1.10.0", "2.0.0", "10.0.0"])
      expect(hello(version), version).toBe(true);
  });

  it("refuses releases before 1.5.0 and every pre-release or non-release string", () => {
    for (const version of [
      "1.4.1",
      "1.4.99",
      "1.0.0",
      "0.9.9",
      "1.5.0-dev",
      "1.5.0-rc.1",
      "1.6.0-dev",
      "1.5.0+abc",
      "v1.5.0",
      " 1.5.0",
      "1.5.0\n",
      "1.5",
      "1.05.0",
      "01.5.0",
      "1.5.0.0",
      "99999999999.0.0",
      "",
      null,
      undefined,
    ])
      expect(hello(version), String(version)).toBe(false);
  });

  it("admits any version that advertises the capability, and only version 1", () => {
    for (const version of ["1.6.0-dev", "1.4.1", null]) expect(hello(version, 1)).toBe(true);
    expect(hello("1.4.1", 2)).toBe(false);
    expect(hello("1.4.1", 0)).toBe(false);
  });
});

describe("withoutHostCapabilityEvidence (one epoch's evidence)", () => {
  it("drops every capability's admitted and hello keys and keeps the rest", () => {
    expect(
      withoutHostCapabilityEvidence({
        bootIdentity: 1,
        helloBootIdentity: 1,
        incusVersion: "6.0.1",
        guestSudo: true,
      }),
    ).toEqual({ incusVersion: "6.0.1", guestSudo: true });
    for (const features of [null, undefined, [], "x"])
      expect(withoutHostCapabilityEvidence(features)).toEqual({});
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
