import enTemplates from "@wssp/locales/src/en-US/templates.json";
import esTemplates from "@wssp/locales/src/es-MX/templates.json";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_TEMPLATE_DRAFT,
  envRowsToDraft,
  nextTemplateStateChangeAt,
  parseNewTemplateSearch,
  parseTemplateDraft,
  parseTemplatesSearch,
  registrationHostState,
  slugFromName,
  type TemplateDraft,
  type TemplateHost,
  templateDraftInput,
  templateDraftProblems,
  templateProblem,
  templateUsability,
} from "./template-rules";

const NOW = Date.parse("2026-09-26T12:00:00Z");

function host(overrides: Partial<TemplateHost> = {}): TemplateHost {
  return {
    id: "h1",
    slug: "alpha",
    label: "Alpha",
    status: "CONNECTED",
    lastConnectedAt: new Date(NOW - 60_000),
    lastHeartbeatAt: new Date(NOW - 1_000),
    deletionRequestedAt: null,
    draining: false,
    ...overrides,
  };
}

const draft = (overrides: Partial<TemplateDraft> = {}): TemplateDraft => ({
  ...DEFAULT_TEMPLATE_DRAFT,
  hostId: "h1",
  slug: "ubuntu-dev",
  label: "Ubuntu dev",
  imageRef: "local:ubuntu-dev",
  ...overrides,
});

describe("registration form schema (the server's createTemplateInput)", () => {
  it("accepts the default guest identity and builds the exact input", () => {
    expect(templateDraftProblems(draft(), [host()], NOW)).toEqual([]);
    expect(parseTemplateDraft(draft({ guestVersion: " 2026-09 " }))).toEqual({
      hostId: "h1",
      envs: {},
      slug: "ubuntu-dev",
      label: "Ubuntu dev",
      imageRef: "local:ubuntu-dev",
      architecture: "x86_64",
      cpuCount: 1,
      memoryMiB: 1024,
      defaultDiskGiB: 32,
      guestUid: 1000,
      guestGid: 1000,
      guestHome: "/home/user",
      guestShell: "/bin/bash",
      guestVersion: "2026-09",
    });
    // An empty guest version is omitted, not sent as "".
    expect(templateDraftInput(draft())).not.toHaveProperty("guestVersion");
    // A blank minimum is omitted (the server takes the default as the floor).
    expect(templateDraftInput(draft())).not.toHaveProperty("minDiskGiB");
    expect(parseTemplateDraft(draft({ minDiskGiB: "8" }))).toMatchObject({
      defaultDiskGiB: 32,
      minDiskGiB: 8,
    });
  });

  it.each([
    [{ cpuCount: "" }, "cpuCount"],
    [{ cpuCount: "0" }, "cpuCount"],
    [{ cpuCount: "33" }, "cpuCount"],
    [{ cpuCount: "1.5" }, "cpuCount"],
    [{ cpuCount: "1e1" }, "cpuCount"],
    [{ memoryMiB: "" }, "memoryMiB"],
    [{ memoryMiB: "511" }, "memoryMiB"],
    [{ memoryMiB: "1025" }, "memoryMiB"],
    [{ memoryMiB: "65792" }, "memoryMiB"],
    [{ defaultDiskGiB: "" }, "defaultDiskGiB"],
    [{ defaultDiskGiB: "2049" }, "defaultDiskGiB"],
    [{ minDiskGiB: "0" }, "minDiskGiB"],
    [{ minDiskGiB: "64" }, "minDiskGiB"],
    [{ slug: "Bad_Slug" }, "slug"],
    [{ slug: "" }, "slug"],
    [{ label: "   " }, "label"],
    [{ label: "x".repeat(161) }, "label"],
    [{ imageRef: `sha256:${"a".repeat(64)}` }, "imageRef"],
    [{ imageRef: "--project=default" }, "imageRef"],
    [{ imageRef: "" }, "imageRef"],
    [{ guestUid: "0" }, "guestUid"],
    [{ guestUid: "65535" }, "guestUid"],
    [{ guestUid: "1e3" }, "guestUid"],
    [{ guestGid: "-1" }, "guestGid"],
    [{ guestHome: "relative" }, "guestHome"],
    [{ guestHome: "/home/../root" }, "guestHome"],
    [{ guestShell: "bash" }, "guestShell"],
    [{ guestVersion: "v".repeat(65) }, "guestVersion"],
  ] as const)("refuses %j as %s", (overrides, problem) => {
    expect(templateDraftProblems(draft(overrides), [host()], NOW)).toEqual([problem]);
  });

  it("needs a known host that can answer the image check now", () => {
    expect(templateDraftProblems(draft({ hostId: "" }), [host()], NOW)).toEqual(["noHost"]);
    expect(templateDraftProblems(draft({ hostId: "gone" }), [host()], NOW)).toEqual([
      "unknownHost",
    ]);
    expect(
      templateDraftProblems(draft(), [host({ deletionRequestedAt: new Date(NOW) })], NOW),
    ).toEqual(["unknownHost"]);
    expect(templateDraftProblems(draft(), [host({ status: "DISCONNECTED" })], NOW)).toEqual([
      "hostUnavailable",
    ]);
    expect(
      templateDraftProblems(draft(), [host({ lastHeartbeatAt: new Date(NOW - 60_000) })], NOW),
    ).toEqual(["hostUnavailable"]);
    expect(templateDraftProblems(draft(), [host({ draining: true })], NOW)).toEqual([
      "hostDraining",
    ]);
    expect(registrationHostState(host(), NOW)).toBe("ready");
  });

  it("every draft problem has copy in both locales", () => {
    for (const problem of [
      "noHost",
      "unknownHost",
      "hostUnavailable",
      "hostDraining",
      "slug",
      "label",
      "imageRef",
      "architecture",
      "guestUid",
      "guestGid",
      "guestHome",
      "guestShell",
      "guestVersion",
    ] as const) {
      expect(enTemplates.draft[problem]).toBeTruthy();
      expect(esTemplates.draft[problem]).toBeTruthy();
    }
  });
});

describe("a template is shown usable only on an active, reachable, admitting host", () => {
  it.each([
    [{ retiredAt: new Date(NOW), host: null }, "archived"],
    [{ retiredAt: null, host: null }, "archived"],
    [{ retiredAt: null, host: host() }, "usable"],
    [{ retiredAt: null, host: host({ draining: true }) }, "hostDraining"],
    [{ retiredAt: null, host: host({ deletionRequestedAt: new Date(NOW) }) }, "hostDeleting"],
    [{ retiredAt: null, host: host({ status: "REVOKED" }) }, "hostRevoked"],
    [{ retiredAt: null, host: host({ status: "STALE" }) }, "hostStale"],
    [{ retiredAt: null, host: host({ lastHeartbeatAt: new Date(NOW - 31_000) }) }, "hostStale"],
    [{ retiredAt: null, host: host({ status: "DISCONNECTED" }) }, "hostOffline"],
    [
      { retiredAt: null, host: host({ status: "DISCONNECTED", lastConnectedAt: null }) },
      "hostOffline",
    ],
  ] as const)("%j → %s", (template, expected) => {
    expect(templateUsability(template, NOW)).toBe(expected);
  });

  it("a silent host turns the template unusable when its heartbeat goes stale", () => {
    const template = { retiredAt: null, host: host({ lastHeartbeatAt: new Date(NOW) }) };
    const at = nextTemplateStateChangeAt([template], NOW);
    expect(at).toBe(NOW + 30_001);
    expect(templateUsability(template, (at as number) - 1)).toBe("usable");
    expect(templateUsability(template, at as number)).toBe("hostStale");
    expect(nextTemplateStateChangeAt([{ host: null }], NOW)).toBeNull();
  });
});

describe("server refusals", () => {
  it.each([
    ["sandbox.template_image_rejected", "BAD_REQUEST", "imageRejected"],
    ["sandbox.host_unavailable", "CONFLICT", "hostUnavailable"],
    ["sandbox.host_draining", "CONFLICT", "hostDraining"],
    ["sandbox.host_delete_conflict", "CONFLICT", "hostDeleting"],
    ["sandbox.template_revision_tagged", "CONFLICT", "revisionTagged"],
    ["sandbox.template_revision_exists", "CONFLICT", "revisionExists"],
    ["sandbox.template_slug_exists", "CONFLICT", "slugExists"],
    ["sandbox.template_not_archived", "CONFLICT", "notArchived"],
    ["sandbox.template_in_use", "CONFLICT", "inUse"],
    ["sandbox.template_not_found", "NOT_FOUND", "notFound"],
    ["sandbox.host_not_found", "NOT_FOUND", "notFound"],
  ] as const)("%s maps to %s", (code, orpc, expected) => {
    expect(templateProblem({ code: orpc, data: { code } })).toBe(expected);
    expect(enTemplates.problem[expected]).toBeTruthy();
    expect(esTemplates.problem[expected]).toBeTruthy();
  });

  it("falls back on the transport code", () => {
    expect(templateProblem({ code: "CONFLICT" })).toBe("changed");
    expect(templateProblem({ code: "BAD_REQUEST" })).toBe("invalid");
    expect(templateProblem({ status: 403 })).toBe("forbidden");
    expect(templateProblem(new Error("offline"))).toBe("generic");
  });
});

it("maps exact image absence to the missing-image explanation", () => {
  expect(
    templateProblem({ code: "CONFLICT", data: { code: "sandbox.template_image_missing" } }),
  ).toBe("imageMissing");
});

describe("new template pages", () => {
  it("keeps only plain ids in the search, and from only with a template", () => {
    expect(parseNewTemplateSearch({})).toEqual({});
    expect(parseNewTemplateSearch({ template: "tpl_1", from: "rev-2" })).toEqual({
      template: "tpl_1",
      from: "rev-2",
    });
    expect(parseNewTemplateSearch({ from: "rev-2" })).toEqual({});
    expect(parseNewTemplateSearch({ template: "../x", from: 3 })).toEqual({});
  });

  it("?new=true on Templates opens the chooser; anything else is dropped", () => {
    expect(parseTemplatesSearch({ new: true })).toEqual({ new: true });
    expect(parseTemplatesSearch({ new: "true" })).toEqual({ new: true });
    expect(parseTemplatesSearch({ new: 1 })).toEqual({});
    expect(parseTemplatesSearch({})).toEqual({});
  });

  it("derives a server-valid slug from a display name", () => {
    expect(slugFromName("Ubuntu Dev 26.04")).toBe("ubuntu-dev-26-04");
    expect(slugFromName("  Año nuevo!! ")).toBe("ano-nuevo");
    expect(slugFromName("x".repeat(80))).toHaveLength(63);
    expect(slugFromName("---")).toBe("");
  });

  it("turns environment rows into the draft's JSON map, and none into blank", () => {
    expect(envRowsToDraft({})).toBe("");
    const draft = { ...DEFAULT_TEMPLATE_DRAFT, envs: envRowsToDraft({ APP: "1" }) };
    expect(templateDraftInput(draft).envs).toEqual({ APP: "1" });
  });
});
