import { describe, expect, it } from "vitest";
import {
  credentialsUseNeedsLogins,
  isTemplateOnSelectedHosts,
  templatesOffSelectedHosts,
  unusableScopes,
  webhooksScopeNeedsAllOwned,
} from "./sdk-key-rules";
import { SERVICE_SCOPES } from "./service-scopes";

describe("SDK-key mint rules shared by the server and the web form", () => {
  it("every scope alone or with its dependencies is usable; cancel and output need partners", () => {
    expect(unusableScopes([...SERVICE_SCOPES])).toEqual([]);
    expect(unusableScopes(["operations:cancel"])).toEqual(["operations:cancel"]);
    expect(unusableScopes(["commands:read"])).toEqual([]);
    expect(unusableScopes(["commands:read", "operations:read"])).toEqual([]);
    expect(
      unusableScopes([
        "operations:cancel",
        "sandboxes:create",
        "sandboxes:manage",
        "sandboxes:destroy",
      ]),
    ).toEqual([]);
    // `credentials:use` puts a login into a sandbox: it needs `sandboxes:manage`.
    expect(unusableScopes(["credentials:use"])).toEqual(["credentials:use"]);
    expect(
      unusableScopes([
        "credentials:use",
        "sandboxes:create",
        "sandboxes:manage",
        "sandboxes:destroy",
      ]),
    ).toEqual([]);
    // `setup:write` sets up pools (and, with templates:write, templates): it
    // needs `pools:read`, and `hosts:read` for pool hosts.
    expect(unusableScopes(["setup:write"])).toEqual(["setup:write"]);
    expect(unusableScopes(["setup:write", "pools:read"])).toEqual([]);
    expect(unusableScopes(["setup:write", "templates:write"])).toEqual([]);
    // `pools:write` (native pool writes) needs `pools:read` like setup:write.
    expect(unusableScopes(["pools:write"])).toEqual(["pools:write"]);
    expect(unusableScopes(["pools:write", "pools:read"])).toEqual([]);
    for (const scope of SERVICE_SCOPES) {
      if (
        scope === "operations:cancel" ||
        scope === "commands:read" ||
        scope === "credentials:use" ||
        scope === "setup:write" ||
        scope === "pools:write"
      )
        continue;
      expect(unusableScopes([scope])).toEqual([]);
    }
  });

  it("credentials:use on an allowlist key needs at least one allowlisted login", () => {
    const scopes = [
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "credentials:use",
    ] as const;
    expect(credentialsUseNeedsLogins(scopes, "ALLOWLIST", [])).toBe(true);
    expect(credentialsUseNeedsLogins(scopes, "ALLOWLIST", ["cred-1"])).toBe(false);
    expect(credentialsUseNeedsLogins(scopes, "ALL_OWNED", [])).toBe(false);
    expect(credentialsUseNeedsLogins(scopes, "ALL_OWNED", [], "SELECTED")).toBe(true);
    expect(credentialsUseNeedsLogins(scopes, "ALL_OWNED", ["cred-1"], "SELECTED")).toBe(false);
    expect(credentialsUseNeedsLogins(scopes, "ALL_OWNED", [], "ALL_OWNED")).toBe(false);
    expect(
      credentialsUseNeedsLogins(
        ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy"],
        "ALLOWLIST",
        [],
      ),
    ).toBe(false);
  });

  it("webhooks:write is mintable only on ALL_OWNED + ALL_USABLE keys", () => {
    expect(webhooksScopeNeedsAllOwned(["webhooks:write"], "ALL_OWNED", undefined)).toBe(false);
    expect(webhooksScopeNeedsAllOwned(["webhooks:write"], "ALL_OWNED", "ALL_USABLE")).toBe(false);
    expect(webhooksScopeNeedsAllOwned(["webhooks:write"], "ALL_OWNED", "SELECTED")).toBe(true);
    expect(webhooksScopeNeedsAllOwned(["webhooks:write"], "ALLOWLIST", undefined)).toBe(true);
    expect(webhooksScopeNeedsAllOwned(["webhooks:write"], "ALLOWLIST", "ALL_USABLE")).toBe(true);
    expect(webhooksScopeNeedsAllOwned(["sandboxes:read"], "ALLOWLIST", "SELECTED")).toBe(false);
  });

  it("a template must be active and on a selected host", () => {
    const active = {
      id: "t1",
      availability: [{ hostId: "h1", status: "AVAILABLE" as const }],
      retiredAt: null,
    };
    const elsewhere = {
      id: "t2",
      availability: [{ hostId: "h2", status: "AVAILABLE" as const }],
      retiredAt: null,
    };
    const retired = { id: "t3", availability: [], retiredAt: "2026-09-01T00:00:00Z" };
    expect(isTemplateOnSelectedHosts(active, ["h1"])).toBe(true);
    expect(isTemplateOnSelectedHosts(active, new Set(["h1"]))).toBe(true);
    expect(isTemplateOnSelectedHosts(elsewhere, ["h1"])).toBe(false);
    expect(isTemplateOnSelectedHosts(retired, ["h1"])).toBe(false);
    expect(templatesOffSelectedHosts([active, elsewhere, retired], ["h1"])).toEqual(["t2", "t3"]);
    expect(templatesOffSelectedHosts([active, elsewhere], ["h1", "h2"])).toEqual([]);
  });
});

it("host execution/file scopes need a directly owned host grant, not only a pool", async () => {
  const { hostScopesNeedHostGrant } = await import("./sdk-key-rules");
  for (const scope of ["hosts:execute", "hosts:files"] as const) {
    expect(hostScopesNeedHostGrant([scope], "ALLOWLIST", [])).toBe(true);
    expect(hostScopesNeedHostGrant([scope], "ALLOWLIST", ["owned-host"])).toBe(false);
    expect(hostScopesNeedHostGrant([scope], "ALL_OWNED", [])).toBe(false);
  }
  expect(hostScopesNeedHostGrant(["hosts:read"], "ALLOWLIST", [])).toBe(false);
});

it("sandboxes:connect and templates:retire are usable only by kind API keys (never agent tokens or OAuth grants)", async () => {
  const { scopesUnusableForKind, unusableScopes } = await import("./sdk-key-rules");
  // Sufficient on their own for a dashboard key or a CLI login.
  for (const scope of ["sandboxes:connect", "templates:retire"] as const) {
    expect(unusableScopes([scope])).toEqual([]);
    expect(scopesUnusableForKind([scope], "API")).toBe(false);
    expect(scopesUnusableForKind(["sandboxes:read", scope], "AGENT_TOKEN")).toBe(true);
    expect(scopesUnusableForKind([scope], "OAUTH_GRANT")).toBe(true);
  }
  expect(scopesUnusableForKind(["sandboxes:read", "commands:execute"], "AGENT_TOKEN")).toBe(false);
});

it("setup:write is MCP-only: never on a kind API key (SDK key or CLI login)", async () => {
  const { API_KEY_SCOPES, MCP_ONLY_SCOPES, scopesUnusableForKind } = await import(
    "./sdk-key-rules"
  );
  const { userLoginScopes } = await import("@wssp/config/user-device-login");
  const setup = ["pools:read", "hosts:read", "setup:write"] as const;
  expect(MCP_ONLY_SCOPES).toEqual(["setup:write"]);
  expect(scopesUnusableForKind(setup, "API")).toBe(true);
  expect(scopesUnusableForKind(["templates:write", "setup:write"], "API")).toBe(true);
  expect(scopesUnusableForKind(setup, "AGENT_TOKEN")).toBe(false);
  expect(scopesUnusableForKind(setup, "OAUTH_GRANT")).toBe(false);
  // Every other scope stays mintable on an API key.
  expect(scopesUnusableForKind(API_KEY_SCOPES, "API")).toBe(false);
  expect([...API_KEY_SCOPES, ...MCP_ONLY_SCOPES].sort()).toEqual([...SERVICE_SCOPES].sort());
  // All CLI-login variants, including opted-in options, exclude MCP-only scopes.
  for (const scopes of [
    userLoginScopes("read"),
    userLoginScopes("write"),
    userLoginScopes("write", { templates: true }),
    userLoginScopes("write", {
      templates: true,
      templatesRetire: true,
      credentialsRead: true,
      credentialsWrite: true,
      credentialsUse: true,
    }),
  ])
    expect(scopes.some((scope) => (MCP_ONLY_SCOPES as readonly string[]).includes(scope))).toBe(
      false,
    );
});
