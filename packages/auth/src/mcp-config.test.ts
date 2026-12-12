import { API_KEY_ONLY_SCOPES, SDK_SCOPES } from "@wssp/sandbox-contracts";
import { expect, it } from "vitest";
import {
  MCP_CLIENT_REGISTRATION_ALLOWED_EXTRA_SCOPES,
  MCP_CLIENT_REGISTRATION_DEFAULT_SCOPES,
  MCP_RESOURCE_SCOPES,
  MCP_SCOPES,
} from "./mcp-config";

it("excludes every API-key-only scope from OAuth discovery and registration", () => {
  expect(API_KEY_ONLY_SCOPES).toEqual(
    expect.arrayContaining(["sandboxes:connect", "templates:retire", "pools:write"]),
  );
  const resourceScopes = SDK_SCOPES.filter(
    (scope) => !API_KEY_ONLY_SCOPES.some((apiOnly) => apiOnly === scope),
  );
  expect(MCP_RESOURCE_SCOPES).toEqual(resourceScopes);
  expect(MCP_CLIENT_REGISTRATION_ALLOWED_EXTRA_SCOPES).toEqual(resourceScopes);
  expect(MCP_SCOPES).toEqual([...resourceScopes, "offline_access"]);
  for (const scope of API_KEY_ONLY_SCOPES)
    expect(MCP_CLIENT_REGISTRATION_DEFAULT_SCOPES).not.toContain(scope);
});

it("setup:write (MCP-only) is an MCP scope clients may register, never a default", () => {
  expect(MCP_SCOPES).toContain("setup:write");
  expect(MCP_RESOURCE_SCOPES).toContain("setup:write");
  expect(MCP_CLIENT_REGISTRATION_ALLOWED_EXTRA_SCOPES).toContain("setup:write");
  expect(MCP_CLIENT_REGISTRATION_DEFAULT_SCOPES as readonly string[]).not.toContain("setup:write");
});
