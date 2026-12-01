import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "https://wssp.example",
    BETTER_AUTH_SECRET: "test-secret-with-at-least-thirty-two-bytes",
  },
}));

// One provider state object per request, like the provider's request state.
const provider = vi.hoisted(() => ({
  state: { query: "client_id=client&scope=sandboxes:read" } as { query: string },
}));
vi.mock("@better-auth/oauth-provider", () => ({
  getOAuthProviderState: async () => provider.state,
}));
vi.mock("better-auth/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("better-auth/api")>()),
  getSessionFromCtx: async () => ({ user: { id: "owner" }, session: { id: "session" } }),
}));

import { consentIssuedCode, mcpConsent, validateConsentScopes } from "./mcp-consent";
import {
  bindMcpGrantServices,
  createMcpPostLoginOptions,
  deriveMcpConsentReferenceId,
  issueMcpGrantClaims,
  withMcpConsentScope,
} from "./mcp-grant";

const active = vi.fn();
/** Every auth request runs in its consent scope (the server's /api/auth handler). */
function scoped<C>(handler: (ctx: C) => Promise<unknown>) {
  return (ctx: C) => withMcpConsentScope(() => handler(ctx));
}
beforeEach(() => {
  active.mockReset();
  bindMcpGrantServices({
    active,
    record: vi.fn(),
    revoked: async () => false,
    current: async (input) => input.referenceId,
  });
});
describe("MCP consent", () => {
  it("only accepts an explicit subset of the signed request", () => {
    expect(
      validateConsentScopes(
        { scope: "sandboxes:read offline_access" },
        "scope=sandboxes:read+hosts:execute+offline_access",
      ),
    ).toEqual(["sandboxes:read", "offline_access"]);
    for (const body of [{ scope: "hosts:execute" }, {}, { scope: "" }, { scope: "mcp:write" }])
      expect(() => validateConsentScopes(body, "scope=sandboxes:read")).toThrow();
  });
  it("recognizes successful code issuance, not error redirects", () => {
    expect(consentIssuedCode({ redirect: true, url: "https://client.example/cb?code=one" })).toBe(
      true,
    );
    expect(
      consentIssuedCode({
        redirect: true,
        url: "https://client.example/cb?code=one&error=invalid_scope",
      }),
    ).toBe(false);
  });
  it("binds an exact consent generation to session and client without revealing the session", () => {
    const base = { secret: "secret", sessionId: "private-session", clientId: "client" };
    const reference = deriveMcpConsentReferenceId(base);
    expect(reference).toMatch(/^[a-f0-9]{64}$/);
    expect(deriveMcpConsentReferenceId({ ...base, clientId: "other" })).not.toBe(reference);
  });
  it("never creates a missing grant while exchanging or refreshing", async () => {
    active.mockResolvedValue(null);
    await expect(
      issueMcpGrantClaims({
        grantType: "refresh_token",
        userId: "user",
        clientId: "client",
        referenceId: "reference",
        secret: "secret",
      }),
    ).rejects.toThrow();
    active.mockResolvedValue("grant");
    await expect(
      issueMcpGrantClaims({
        grantType: "authorization_code",
        userId: "user",
        clientId: "client",
        referenceId: "reference",
        secret: "secret",
      }),
    ).resolves.toEqual({ wssp_grant_id: "grant" });
    await expect(
      issueMcpGrantClaims({
        grantType: "refresh_token",
        userId: "user",
        clientId: "client",
        sessionId: "session",
        secret: "secret",
      }),
    ).rejects.toThrow();
  });
});

it("sanitizes grant storage failures before they reach the provider logger", async () => {
  active.mockRejectedValue(new Error("private query client_id secret"));
  await expect(
    issueMcpGrantClaims({
      grantType: "refresh_token",
      userId: "user",
      clientId: "client",
      referenceId: "reference",
      secret: "secret",
    }),
  ).rejects.toThrow("MCP grant lookup unavailable");
});

it("returns UNAUTHORIZED when the recording transaction rejects a revoked browser session", async () => {
  const record = vi.fn().mockRejectedValue({ code: "UNAUTHORIZED", message: "private details" });
  bindMcpGrantServices({
    active,
    record,
    revoked: async () => false,
    current: async (input) => input.referenceId,
  });
  const hook = scoped(mcpConsent({ secret: "secret" }).hooks.before[0]!.handler);
  await expect(
    hook({
      body: { accept: true, scope: "sandboxes:read", oauth_query: "sig=s&exp=4102444800" },
    } as unknown as Parameters<typeof hook>[0]),
  ).rejects.toMatchObject({ status: "UNAUTHORIZED" });
});

it("binds a consent's code and remembered approval to its own approval, never a later rotation", async () => {
  const base = deriveMcpConsentReferenceId({
    secret: "secret",
    sessionId: "session",
    clientId: "client",
  });
  const current = vi.fn(async () => `${base}.someone-elses`);
  const record = vi.fn(async () => `${base}.mine`);
  bindMcpGrantServices({ active, record, revoked: async () => false, current });
  const options = createMcpPostLoginOptions({ secret: "secret", loginPage: "/login" });
  // Another request (its own provider state) with no approval: the current generation.
  provider.state = { query: "client_id=client&scope=sandboxes:read" };
  expect(
    await options.consentReferenceId({ user: { id: "owner" }, session: { id: "session" } }),
  ).toBe(`${base}.someone-elses`);
  expect(current).toHaveBeenCalledWith({ userId: "owner", clientId: "client", referenceId: base });
  // This request approved: its continuation (same request scope) uses exactly that reference.
  const raw = mcpConsent({ secret: "secret" }).hooks.before[0]!.handler;
  const ctx = {
    body: { accept: true, scope: "sandboxes:read", oauth_query: "sig=s&exp=4102444800" },
  } as unknown as Parameters<typeof raw>[0];
  await withMcpConsentScope(async () => {
    await raw(ctx);
    current.mockClear();
    expect(
      await options.consentReferenceId({ user: { id: "owner" }, session: { id: "session" } }),
    ).toBe(`${base}.mine`);
    expect(current).not.toHaveBeenCalled();
  });
  // A request without the server's consent scope is refused before anything is used.
  record.mockClear();
  await expect(raw(ctx)).rejects.toMatchObject({ status: "INTERNAL_SERVER_ERROR" });
  expect(record).not.toHaveBeenCalled();
});
it("a code or refresh token without its issuance reference never resolves", async () => {
  for (const grantType of ["authorization_code", "refresh_token"])
    await expect(
      issueMcpGrantClaims({
        grantType,
        userId: "owner",
        clientId: "client",
        sessionId: "session",
        secret: "secret",
      }),
    ).rejects.toThrow("MCP consent binding required");
  expect(active).not.toHaveBeenCalled();
});
it("a consent without a verifiable single-use page is a 400, never a 500", async () => {
  const record = vi.fn();
  bindMcpGrantServices({
    active,
    record,
    revoked: async () => false,
    current: async (i) => i.referenceId,
  });
  const hook = scoped(mcpConsent({ secret: "secret" }).hooks.before[0]!.handler);
  for (const oauth_query of [undefined, "exp=4102444800", "sig=a&sig=b&exp=4102444800", "sig=a"])
    await expect(
      hook({
        body: { accept: true, scope: "sandboxes:read", oauth_query },
      } as unknown as Parameters<typeof hook>[0]),
    ).rejects.toMatchObject({ status: "BAD_REQUEST" });
  expect(record).not.toHaveBeenCalled();
});
