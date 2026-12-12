import { expect, it } from "vitest";
import { poolsWriteNeedsAllUsable, scopesUnusableForKind, unusableScopes } from "./sdk-key-rules";

it("pools:write needs a kind-API credential, pools:read and all-usable pool mode", () => {
  const scopes = ["pools:read", "pools:write"] as const;
  expect(unusableScopes(scopes)).toEqual([]);
  expect(unusableScopes(["pools:write"])).toEqual(["pools:write"]);
  expect(scopesUnusableForKind(scopes, "API")).toBe(false);
  expect(scopesUnusableForKind(scopes, "AGENT_TOKEN")).toBe(true);
  expect(scopesUnusableForKind(scopes, "OAUTH_GRANT")).toBe(true);
  expect(poolsWriteNeedsAllUsable(scopes, "SELECTED")).toBe(true);
  expect(poolsWriteNeedsAllUsable(scopes, "ALL_USABLE")).toBe(false);
  expect(poolsWriteNeedsAllUsable(["pools:read"], "SELECTED")).toBe(false);
});
