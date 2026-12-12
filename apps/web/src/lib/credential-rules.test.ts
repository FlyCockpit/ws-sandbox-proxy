import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import esSdkKeys from "@wssp/locales/src/es-MX/sdkKeys.json";
import { describe, expect, it } from "vitest";

import {
  accessChoiceFor,
  credentialProblem,
  credentialsUseRevealsValues,
  DESCRIBED_SCOPE_GROUPS,
  draftProblemField,
  EXPIRY_PRESETS,
  expiresAtFor,
  hostTokenDraftProblems,
  hostTokenMintInput,
  isTwoFactorRequiredError,
  neverPreselected,
  offeredScopeGroups,
  presetScopes,
  SCOPE_GROUPS,
  SCOPE_PRESETS,
  type SdkKeyDraft,
  SERVICE_SCOPES,
  scopeKey,
  sdkKeyDraftProblems,
  sdkKeyMintInput,
  selectableTemplates,
  unusableScopes,
} from "./credential-rules";

const hosts = [
  { id: "h1", deletionRequestedAt: null },
  { id: "h2", deletionRequestedAt: null },
  { id: "gone", deletionRequestedAt: new Date() },
];
const templates = [
  { id: "t1", availability: [{ hostId: "h1", status: "AVAILABLE" as const }], retiredAt: null },
  { id: "t2", availability: [{ hostId: "h2", status: "AVAILABLE" as const }], retiredAt: null },
  {
    id: "old",
    availability: [{ hostId: "h1", status: "AVAILABLE" as const }],
    retiredAt: new Date(),
  },
];
const draft = (overrides: Partial<SdkKeyDraft> = {}): SdkKeyDraft => ({
  name: "ci",
  scopes: ["sandboxes:read"],
  resourceMode: "ALL_OWNED",
  hostIds: [],
  templateRevisionIds: [],
  expiry: "never",
  ...overrides,
});

describe("scope dependencies", () => {
  it("commands:read permits discovery; operations:cancel needs a mutation scope", () => {
    expect(unusableScopes(["commands:read"])).toEqual([]);
    expect(unusableScopes(["commands:read", "operations:read"])).toEqual([]);
    expect(unusableScopes(["operations:cancel"])).toEqual(["operations:cancel"]);
    expect(unusableScopes(["operations:cancel", "operations:read"])).toEqual(["operations:cancel"]);
    for (const mutation of [
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "commands:execute",
      "files:read",
      "files:write",
    ]) {
      expect(unusableScopes(["operations:cancel", mutation as never])).toEqual([]);
    }
    expect(unusableScopes([...SERVICE_SCOPES])).toEqual([]);
  });

  it("every scope is shown once, and each one that can be unusable has a translated hint", () => {
    const shown = SCOPE_GROUPS.flatMap((group) => group.scopes);
    expect([...shown].sort()).toEqual([...SERVICE_SCOPES].sort());
    const aloneUnusable = SERVICE_SCOPES.filter((scope) => unusableScopes([scope]).length > 0);
    for (const bundle of [enSdkKeys, esSdkKeys]) {
      const needs = Object.entries(bundle.scopeNeeds).flatMap(([group, entries]) =>
        Object.keys(entries).map((action) => `${group}:${action}`),
      );
      expect(needs.sort()).toEqual([...aloneUnusable].sort());
      for (const scope of SERVICE_SCOPES) {
        const [group, action] = scopeKey(scope).split(".") as [string, string];
        expect((bundle.scope as Record<string, Record<string, string>>)[group]?.[action]).toEqual(
          expect.any(String),
        );
      }
    }
  });
});

it("allows pool management only as an explicit API-key scope with all usable pools", () => {
  const scopes = ["pools:read", "pools:write"] as const;
  const offered = (mode: "sdk" | "agent" | "consent") =>
    offeredScopeGroups(mode, scopes).flatMap((group) => group.scopes);
  expect(offered("sdk")).toEqual(scopes);
  expect(offered("agent")).toEqual(["pools:read"]);
  expect(offered("consent")).toEqual(["pools:read"]);
  for (const preset of SCOPE_PRESETS) expect(presetScopes(preset)).not.toContain("pools:write");
  expect(
    sdkKeyDraftProblems(draft({ scopes, poolMode: "SELECTED" }), { hosts, templates }),
  ).toEqual(["poolsWriteNeedsAllUsable"]);
  expect(
    sdkKeyDraftProblems(draft({ scopes, poolMode: "ALL_USABLE" }), { hosts, templates }),
  ).toEqual([]);
  expect(draftProblemField("poolsWriteNeedsAllUsable")).toBe("pools");
});

describe("credentials:use login allowlist", () => {
  const allowlist = {
    scopes: [
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "credentials:use",
    ] as SdkKeyDraft["scopes"],
    resourceMode: "ALLOWLIST" as const,
    hostIds: ["h1"],
    templateRevisionIds: ["t1"],
  };
  it("needs at least one login on an allowlist key with credentials:use", () => {
    expect(sdkKeyDraftProblems(draft(allowlist), { hosts, templates })).toEqual([
      "credentialsUseNeedsLogins",
    ]);
    expect(
      sdkKeyDraftProblems(draft({ ...allowlist, credentialIds: ["cred_1"] }), { hosts, templates }),
    ).toEqual([]);
    expect(
      sdkKeyDraftProblems(
        draft({
          scopes: ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy", "credentials:use"],
        }),
        {
          hosts,
          templates,
        },
      ),
    ).toEqual([]);
  });

  it("sends the login allowlist only for allowlist keys", () => {
    expect(
      sdkKeyMintInput(draft({ ...allowlist, credentialIds: ["c1", "c1", "c2"] }), 0).credentialIds,
    ).toEqual(["c1", "c2"]);
    expect(sdkKeyMintInput(draft({ credentialIds: ["c1"] }), 0)).not.toHaveProperty(
      "credentialIds",
    );
  });

  it("maps the server's mint refusal and discloses use with execute or files:read", () => {
    expect(
      credentialProblem({ status: 400, data: { code: "sdk_key.credentials_use_needs_logins" } }),
    ).toBe("credentialsUseNeedsLogins");
    expect(credentialProblem({ status: 400, data: { code: "agent_token.expiry_policy" } })).toBe(
      "agentExpiryPolicy",
    );
    expect(credentialsUseRevealsValues(["credentials:use", "commands:execute"])).toBe(true);
    expect(credentialsUseRevealsValues(["credentials:use", "files:read"])).toBe(true);
    expect(
      credentialsUseRevealsValues([
        "credentials:use",
        "sandboxes:create",
        "sandboxes:manage",
        "sandboxes:destroy",
      ]),
    ).toBe(false);
    expect(credentialsUseRevealsValues(["commands:execute", "files:read"])).toBe(false);
  });
});

describe("sdk key drafts", () => {
  it("accepts a valid all-owned draft and rejects empty or unusable scopes and names", () => {
    expect(sdkKeyDraftProblems(draft(), { hosts, templates })).toEqual([]);
    expect(sdkKeyDraftProblems(draft({ name: "  ", scopes: [] }), { hosts, templates })).toEqual([
      "nameRequired",
      "noScopes",
    ]);
    expect(
      sdkKeyDraftProblems(draft({ name: "x".repeat(121), scopes: ["commands:read"] }), {
        hosts,
        templates,
      }),
    ).toEqual(["nameTooLong"]);
  });

  it("refuses webhooks:write unless the key covers all owned resources and usable pools", () => {
    expect(
      sdkKeyDraftProblems(draft({ scopes: ["webhooks:write"] }), { hosts, templates }),
    ).toEqual([]);
    expect(
      sdkKeyDraftProblems(
        draft({ scopes: ["webhooks:write"], poolMode: "SELECTED", poolIds: [] }),
        {
          hosts,
          templates,
        },
      ),
    ).toContain("webhooksRequireAllOwned");
    expect(
      credentialProblem({
        code: "BAD_REQUEST",
        data: { code: "sdk_key.webhooks_requires_all_owned" },
      }),
    ).toBe("webhooksRequireAllOwned");
  });

  it("allowlists need hosts and templates, selectable ones, with each template on a selected host", () => {
    const allow = (hostIds: string[], templateRevisionIds: string[]) =>
      sdkKeyDraftProblems(draft({ resourceMode: "ALLOWLIST", hostIds, templateRevisionIds }), {
        hosts,
        templates,
      });
    expect(allow([], [])).toEqual(["noHosts", "noTemplates"]);
    expect(allow(["h1"], ["t1"])).toEqual([]);
    expect(allow(["h1"], ["t2"])).toEqual(["unknownTemplate"]);
    expect(allow(["h1"], ["old"])).toEqual(["unknownTemplate"]);
    expect(allow(["gone"], ["t1"])).toEqual(["unknownHost", "unknownTemplate"]);
    expect(allow(["foreign"], ["t1"])).toEqual(["unknownHost", "unknownTemplate"]);
    expect(selectableTemplates(templates, ["h1", "h2"]).map((t) => t.id)).toEqual(["t1", "t2"]);
  });

  it("builds the exact mint input: canonical scopes, trimmed name, allowlists only when restricted", () => {
    const now = Date.UTC(2026, 0, 1);
    expect(
      sdkKeyMintInput(
        draft({
          name: " ci ",
          scopes: ["operations:read", "commands:read"],
          hostIds: ["h1"],
          templateRevisionIds: ["t1"],
          expiry: "7d",
        }),
        now,
      ),
    ).toEqual({
      name: "ci",
      scopes: ["commands:read", "operations:read"],
      resourceMode: "ALL_OWNED",
      hostIds: [],
      templateRevisionIds: [],
      expiresAt: new Date(now + 7 * 86_400_000),
    });
    expect(
      sdkKeyMintInput(
        draft({ resourceMode: "ALLOWLIST", hostIds: ["h1", "h1"], templateRevisionIds: ["t1"] }),
        now,
      ),
    ).toMatchObject({ hostIds: ["h1"], templateRevisionIds: ["t1"], expiresAt: null });
  });
});

describe("host token drafts", () => {
  it("needs a name and a selectable host", () => {
    expect(hostTokenDraftProblems({ name: "", hostId: "", expiry: "never" }, hosts)).toEqual([
      "nameRequired",
      "noHost",
    ]);
    expect(hostTokenDraftProblems({ name: "a", hostId: "gone", expiry: "never" }, hosts)).toEqual([
      "unknownHost",
    ]);
    expect(hostTokenDraftProblems({ name: "a", hostId: "h1", expiry: "never" }, hosts)).toEqual([]);
    expect(hostTokenMintInput({ name: " a ", hostId: "h1", expiry: "never" }, 0)).toEqual({
      name: "a",
      hostId: "h1",
      expiresAt: null,
    });
  });

  it("expiry presets are absolute times from submit", () => {
    expect(EXPIRY_PRESETS).toEqual(["never", "7d", "30d", "90d", "365d"]);
    expect(expiresAtFor("never", 5)).toBeNull();
    expect(expiresAtFor("365d", 0)?.getTime()).toBe(365 * 86_400_000);
  });
});

describe("errors", () => {
  it("recognizes only the structured forced-2FA refusal", () => {
    expect(
      isTwoFactorRequiredError({ code: "FORBIDDEN", data: { code: "auth.two_factor_required" } }),
    ).toBe(true);
    expect(isTwoFactorRequiredError({ code: "FORBIDDEN", message: "Two-factor" })).toBe(false);
    expect(
      isTwoFactorRequiredError({ code: "NOT_FOUND", data: { code: "auth.two_factor_required" } }),
    ).toBe(false);
    expect(isTwoFactorRequiredError(null)).toBe(false);
  });

  it("maps server refusals to explanations", () => {
    expect(credentialProblem(new TypeError("Failed to fetch"))).toBe("unreachable");
    expect(credentialProblem({ code: "NOT_FOUND" })).toBe("notFound");
    expect(credentialProblem({ code: "CONFLICT" })).toBe("changed");
    expect(credentialProblem({ code: "FORBIDDEN" })).toBe("forbidden");
    expect(credentialProblem({ code: "BAD_REQUEST" })).toBe("invalid");
    expect(credentialProblem({ status: 429 })).toBe("rateLimited");
    expect(credentialProblem(new Error("x"))).toBe("generic");
    // The server's own mint-rule codes (shared definitions in @wssp/api).
    expect(
      credentialProblem({ code: "BAD_REQUEST", data: { code: "sdk_key.unusable_scopes" } }),
    ).toBe("unusableScopes");
    expect(
      credentialProblem({
        code: "BAD_REQUEST",
        data: { code: "sdk_key.template_not_on_selected_host" },
      }),
    ).toBe("templateOffHost");
  });
});

it("pool grants are independent, loaded owner choices; pending revision associations remain mintable", () => {
  const pending = {
    id: "pending",
    retiredAt: null,
    availability: [{ hostId: "h1", status: "PENDING" as const }],
  };
  const input = draft({
    resourceMode: "ALLOWLIST",
    hostIds: ["h1"],
    templateRevisionIds: ["pending"],
    poolIds: ["pool-a"],
  });
  const choices = { hosts, templates: [pending], pools: [{ id: "pool-a" }] };
  expect(sdkKeyDraftProblems(input, choices)).toEqual([]);
  expect(sdkKeyDraftProblems({ ...input, poolIds: ["foreign"] }, choices)).toEqual(["unknownPool"]);
  expect(sdkKeyDraftProblems({ ...input, hostIds: [], poolMode: "SELECTED" }, choices)).toEqual([]);
  expect(sdkKeyDraftProblems({ ...input, templateRevisionIds: [] }, choices)).toEqual([
    "noTemplates",
  ]);
  expect(sdkKeyMintInput(input, 0)).toMatchObject({
    poolIds: ["pool-a"],
    hostIds: ["h1"],
    templateRevisionIds: ["pending"],
  });
});

describe("sandboxes:connect scope", () => {
  it("stands alone in its own described group, offered only on the SDK key form", () => {
    const connect = SCOPE_GROUPS.filter((group) => group.scopes.includes("sandboxes:connect"));
    expect(connect).toEqual([{ id: "connect", scopes: ["sandboxes:connect"] }]);
    const scopesOf = (groups: ReturnType<typeof offeredScopeGroups>) =>
      groups.flatMap((group) => group.scopes);
    expect(scopesOf(offeredScopeGroups("sdk"))).toContain("sandboxes:connect");
    for (const form of ["agent", "consent"] as const) {
      expect(scopesOf(offeredScopeGroups(form))).not.toContain("sandboxes:connect");
      expect(scopesOf(offeredScopeGroups(form, ["sandboxes:read", "sandboxes:connect"]))).toEqual([
        "sandboxes:read",
      ]);
      expect(offeredScopeGroups(form).some((group) => group.id === "connect")).toBe(false);
    }
    for (const bundle of [enSdkKeys, esSdkKeys]) {
      expect(bundle.scopeGroup.connect).toEqual(expect.any(String));
      expect(bundle.scopeGroupHint.connect).toEqual(expect.any(String));
    }
  });
});

describe("setup:write scope (MCP-only)", () => {
  const scopesOf = (groups: ReturnType<typeof offeredScopeGroups>) =>
    groups.flatMap((group) => group.scopes);

  it("stands alone in a described group right after templates", () => {
    const ids = SCOPE_GROUPS.map((group) => group.id);
    expect(ids[ids.indexOf("templates") + 1]).toBe("setup");
    expect(SCOPE_GROUPS.filter((group) => group.scopes.includes("setup:write"))).toEqual([
      { id: "setup", scopes: ["setup:write"] },
    ]);
    expect(DESCRIBED_SCOPE_GROUPS.has("setup")).toBe(true);
    for (const bundle of [enSdkKeys, esSdkKeys]) {
      expect(bundle.scopeGroup.setup).toEqual(expect.any(String));
      expect(bundle.scopeGroupHint.setup).toEqual(expect.any(String));
      expect(bundle.scopeTitle.setup.write).toEqual(expect.any(String));
    }
  });

  it("is offered on the agent and consent forms, never on the SDK key form", () => {
    expect(scopesOf(offeredScopeGroups("sdk"))).not.toContain("setup:write");
    expect(offeredScopeGroups("sdk").some((group) => group.id === "setup")).toBe(false);
    expect(scopesOf(offeredScopeGroups("sdk", ["pools:read", "setup:write"]))).toEqual([
      "pools:read",
    ]);
    for (const form of ["agent", "consent"] as const) {
      expect(scopesOf(offeredScopeGroups(form))).toContain("setup:write");
      expect(scopesOf(offeredScopeGroups(form, ["pools:read", "setup:write"]))).toEqual([
        "pools:read",
        "setup:write",
      ]);
    }
  });

  it("is never preselected and never in a preset", () => {
    expect(neverPreselected("setup:write")).toBe(true);
    expect(neverPreselected("sandboxes:connect")).toBe(true);
    expect(neverPreselected("hosts:read")).toBe(true);
    expect(neverPreselected("pools:read")).toBe(false);
    for (const preset of SCOPE_PRESETS) expect(presetScopes(preset)).not.toContain("setup:write");
  });

  it("is usable only with pools:read or templates:write, as the server rules say", () => {
    expect(unusableScopes(["setup:write"])).toEqual(["setup:write"]);
    expect(unusableScopes(["setup:write", "hosts:read"])).toEqual(["setup:write"]);
    expect(unusableScopes(["setup:write", "pools:read"])).toEqual([]);
    expect(unusableScopes(["setup:write", "templates:write"])).toEqual([]);
    expect(sdkKeyDraftProblems(draft({ scopes: ["setup:write"] }), { hosts, templates })).toEqual([
      "unusableScopes",
    ]);
    expect(
      sdkKeyDraftProblems(draft({ scopes: ["pools:read", "hosts:read", "setup:write"] }), {
        hosts,
        templates,
      }),
    ).toEqual([]);
  });
});

describe("access presets (derived from the scope catalog)", () => {
  // The documented content of each preset. A new scope in SERVICE_SCOPES
  // lands in a preset by its name; this table makes that change visible.
  const DOCUMENTED = {
    readOnly: [
      "pools:read",
      "templates:read",
      "sandboxes:read",
      "commands:read",
      "files:read",
      "operations:read",
      "credentials:read",
    ],
    runSandboxes: [
      "pools:read",
      "templates:read",
      "sandboxes:read",
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "commands:read",
      "commands:execute",
      "files:read",
      "files:write",
      "operations:read",
      "operations:cancel",
    ],
    fullAccess: [
      "pools:read",
      "templates:read",
      "templates:write",
      "templates:build",
      "sandboxes:read",
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "commands:read",
      "commands:execute",
      "files:read",
      "files:write",
      "operations:read",
      "operations:cancel",
      "webhooks:write",
      "credentials:read",
      "credentials:write",
      "credentials:use",
      "sandboxes:tunnel",
    ],
  } as const;

  it("each preset is exactly its documented scope set, in canonical order", () => {
    for (const preset of SCOPE_PRESETS) expect(presetScopes(preset)).toEqual(DOCUMENTED[preset]);
  });

  it("no preset holds host access, an API-key-only or an MCP-only scope", () => {
    for (const preset of SCOPE_PRESETS)
      for (const scope of presetScopes(preset)) {
        expect(scope.startsWith("hosts:")).toBe(false);
        expect(scope).not.toBe("sandboxes:connect");
        expect(scope).not.toBe("templates:retire");
        expect(scope).not.toBe("setup:write");
      }
  });

  it("every preset is a valid all-owned draft (no scope grants nothing)", () => {
    for (const preset of SCOPE_PRESETS) {
      const scopes = presetScopes(preset);
      expect(unusableScopes(scopes)).toEqual([]);
      expect(
        sdkKeyDraftProblems(draft({ scopes, poolMode: "ALL_USABLE" }), { hosts, templates }),
      ).toEqual([]);
    }
  });

  it("recognizes a preset from its scopes, in any order; anything else is custom", () => {
    expect(accessChoiceFor([...presetScopes("readOnly")].reverse())).toBe("readOnly");
    expect(accessChoiceFor(presetScopes("runSandboxes"))).toBe("runSandboxes");
    expect(accessChoiceFor(presetScopes("fullAccess"))).toBe("fullAccess");
    expect(accessChoiceFor(["sandboxes:read"])).toBe("custom");
    expect(accessChoiceFor([])).toBe("custom");
  });

  it("maps each draft problem to the field it is shown under", () => {
    expect(draftProblemField("nameRequired")).toBe("name");
    expect(draftProblemField("nameTooLong")).toBe("name");
    expect(draftProblemField("noScopes")).toBe("scopes");
    expect(draftProblemField("unusableScopes")).toBe("scopes");
    expect(draftProblemField("webhooksRequireAllOwned")).toBe("scopes");
    expect(draftProblemField("noHosts")).toBe("resources");
    expect(draftProblemField("credentialsUseNeedsLogins")).toBe("resources");
    expect(draftProblemField("unknownPool")).toBe("pools");
  });

  it("every scope has a human title in both locales", () => {
    for (const bundle of [enSdkKeys, esSdkKeys])
      for (const scope of SERVICE_SCOPES) {
        const [group, action] = scope.split(":") as [string, string];
        const titles = bundle.scopeTitle as Record<string, Record<string, string>>;
        expect(titles[group]?.[action]).toEqual(expect.any(String));
      }
  });
});
