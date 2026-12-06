import { createHash } from "node:crypto";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "https://wssp.example",
    BETTER_AUTH_SECRET: "test-secret-with-at-least-thirty-two-bytes",
  },
}));

import { bindMcpGrantServices, withMcpConsentScope } from "./mcp-grant";
import { resolveMcpPlugins } from "./mcp-plugins";

const BASE = "https://wssp.example",
  RESOURCE = `${BASE}/mcp`,
  CALLBACK = "https://client.example/callback";
const verifier = "v".repeat(43);
const record = vi.fn(),
  active = vi.fn();
beforeEach(() => {
  vi.clearAllMocks();
  record.mockResolvedValue(undefined);
  active.mockResolvedValue("grant-one");
  bindMcpGrantServices({
    record,
    active,
    revoked: async () => false,
    current: async (input) => input.referenceId,
  });
});
function fixture() {
  const memory: Record<string, Record<string, unknown>[]> = {
    user: [],
    session: [],
    account: [],
    verification: [],
    oauthAccessToken: [],
    oauthRefreshToken: [],
    oauthConsent: [],
    oauthClientAssertion: [],
    jwks: [],
    oauthResource: [
      {
        id: "resource",
        identifier: RESOURCE,
        disabled: false,
        allowedScopes: null,
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    ],
    oauthClientResource: [
      { id: "link", clientId: "client", resourceId: RESOURCE, createdAt: new Date() },
    ],
    oauthClient: [
      {
        id: "client-row",
        clientId: "client",
        tokenEndpointAuthMethod: "none",
        redirectUris: [CALLBACK],
        grantTypes: ["authorization_code", "refresh_token"],
        responseTypes: ["code"],
        scopes: ["sandboxes:read", "hosts:execute", "offline_access"],
        skipConsent: false,
        requirePKCE: true,
        disabled: false,
      },
    ],
  };
  const auth = betterAuth({
    baseURL: BASE,
    secret: "test-secret-with-at-least-thirty-two-bytes",
    database: memoryAdapter(memory),
    logger: { disabled: true },
    emailAndPassword: {
      enabled: true,
      password: {
        hash: async (p) => `test:${p}`,
        verify: async ({ hash, password }) => hash === `test:${password}`,
      },
    },
    advanced: { disableOriginCheck: false },
    plugins: [...resolveMcpPlugins({ enabled: true, baseUrl: BASE })],
  });
  const send = (
    path: string,
    body: Record<string, string | boolean | string[]>,
    cookie?: string,
    json = false,
  ) =>
    withMcpConsentScope(() =>
      auth.handler(
        new Request(BASE + path, {
          method: "POST",
          headers: {
            "content-type": json ? "application/json" : "application/x-www-form-urlencoded",
            origin: BASE,
            ...(cookie ? { cookie } : {}),
          },
          body: json ? JSON.stringify(body) : new URLSearchParams(body as Record<string, string>),
        }),
      ),
    );
  async function consentQuery() {
    const signup = await auth.api.signUpEmail({
      body: { name: "User", email: "user@example.test", password: "strong-test-password" },
      asResponse: true,
    });
    const cookie = signup.headers
      .getSetCookie()
      .map((value) => value.split(";")[0])
      .join("; ");
    const response = await send(
      "/api/auth/oauth2/authorize",
      {
        response_type: "code",
        client_id: "client",
        redirect_uri: CALLBACK,
        scope: "sandboxes:read hosts:execute offline_access",
        resource: RESOURCE,
        code_challenge_method: "S256",
        code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      },
      cookie,
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!, BASE);
    expect(location.pathname).toBe("/en-US/mcp-consent");
    return { cookie, oauth_query: location.search.slice(1) };
  }
  return { auth, send, consentQuery, memory };
}
it("keeps the kill switch, token lifetimes, PKCE, registration and service scope policy pinned", () => {
  expect(resolveMcpPlugins({ enabled: false, baseUrl: BASE })).toEqual([]);
  const plugins = resolveMcpPlugins({ enabled: true, baseUrl: BASE });
  const provider = plugins.find((plugin) => plugin.id === "oauth-provider")!;
  expect(provider.options).toMatchObject({
    accessTokenExpiresIn: 600,
    refreshTokenExpiresIn: 259200,
    refreshTokenReuseInterval: 30,
    clientRegistrationRequirePKCE: true,
    allowDynamicClientRegistration: true,
    allowUnauthenticatedClientRegistration: true,
    grantTypes: ["authorization_code", "refresh_token"],
    clientRegistrationDefaultScopes: ["sandboxes:read", "hosts:read", "offline_access"],
  });
});
it("records the chosen scopes/resources before returning the code, then stamps wssp_grant_id at exchange", async () => {
  const f = fixture(),
    { cookie, oauth_query } = await f.consentQuery();
  const response = await f.send(
    "/api/auth/oauth2/consent",
    {
      accept: true,
      scope: "sandboxes:read offline_access",
      resourceMode: "ALL_OWNED",
      ownSandboxesOnly: true,
      oauth_query,
    },
    cookie,
    true,
  );
  expect(response.status).toBe(200);
  expect(record).toHaveBeenCalledWith(
    expect.objectContaining({
      clientId: "client",
      sessionId: expect.any(String),
      referenceId: expect.stringMatching(/^[a-f0-9]{64}$/),
      choices: expect.objectContaining({
        scopes: ["sandboxes:read"],
        resourceMode: "ALL_OWNED",
        ownSandboxesOnly: true,
      }),
    }),
  );
  const { url } = await response.json();
  const code = new URL(url).searchParams.get("code")!;
  const token = await f.send("/api/auth/oauth2/token", {
    grant_type: "authorization_code",
    client_id: "client",
    code,
    code_verifier: verifier,
    redirect_uri: CALLBACK,
  });
  expect(token.status).toBe(200);
  const result = await token.json();
  const claims = JSON.parse(
    Buffer.from(result.access_token.split(".")[1], "base64url").toString("utf8"),
  );
  expect(claims.wssp_grant_id).toBe("grant-one");
  expect(claims.exp - claims.iat).toBe(600);
  expect(claims.scope).toBe("sandboxes:read offline_access");
  expect(result.refresh_token).toBeTruthy();
  active.mockResolvedValue(null);
  const refresh = await f.send("/api/auth/oauth2/token", {
    grant_type: "refresh_token",
    client_id: "client",
    refresh_token: result.refresh_token,
  });
  expect(refresh.status).toBeGreaterThanOrEqual(400);
});
it("rejects scope widening and withholds codes if persisting consent fails", async () => {
  const f = fixture(),
    { cookie, oauth_query } = await f.consentQuery();
  const widened = await f.send(
    "/api/auth/oauth2/consent",
    { accept: true, scope: "files:write", resourceMode: "ALL_OWNED", oauth_query },
    cookie,
    true,
  );
  expect(widened.status).toBe(400);
  expect(record).not.toHaveBeenCalled();
  record.mockRejectedValue(new Error("storage unavailable"));
  const failed = await f.send(
    "/api/auth/oauth2/consent",
    { accept: true, scope: "sandboxes:read", resourceMode: "ALL_OWNED", oauth_query },
    cookie,
    true,
  );
  expect(failed.status).toBe(500);
  expect(f.memory.oauthConsent).toEqual([]);
});

it("refuses a stale/revoked session before the provider changes remembered approval", async () => {
  const f = fixture(),
    { cookie, oauth_query } = await f.consentQuery();
  const approved = await f.send(
    "/api/auth/oauth2/consent",
    {
      accept: true,
      scope: "sandboxes:read",
      resourceMode: "ALL_OWNED",
      oauth_query,
    },
    cookie,
    true,
  );
  expect(approved.status).toBe(200);
  const remembered = structuredClone(f.memory.oauthConsent);
  record.mockRejectedValue(new Error("durable session revoked"));
  const response = await f.send(
    "/api/auth/oauth2/consent",
    {
      accept: true,
      scope: "sandboxes:read hosts:execute",
      resourceMode: "ALL_OWNED",
      oauth_query,
    },
    cookie,
    true,
  );
  expect(response.status).toBe(500);
  expect(f.memory.oauthConsent).toEqual(remembered);
  expect(record).toHaveBeenCalledWith(expect.objectContaining({ sessionId: expect.any(String) }));
  expect(JSON.stringify(await response.json())).not.toContain("durable session");
});

it("passes the signed page's signature and turns every consent refusal into a 4xx with its reason", async () => {
  const f = fixture(),
    { cookie, oauth_query } = await f.consentQuery();
  const signed = new URLSearchParams(oauth_query);
  const cases: [unknown, number, string, string][] = [
    [
      { code: "FORBIDDEN", data: { reason: "consent_stale" } },
      403,
      "access_denied",
      "consent_stale",
    ],
    [
      { code: "FORBIDDEN", data: { reason: "grant_revoked" } },
      403,
      "access_denied",
      "grant_revoked",
    ],
    [
      { code: "FORBIDDEN", data: { reason: "account_not_ready" } },
      403,
      "access_denied",
      "account_not_ready",
    ],
    [{ code: "UNAUTHORIZED" }, 401, "access_denied", "session_expired"],
    [{ code: "FORBIDDEN" }, 400, "invalid_request", "selection_invalid"],
    [
      { code: "FORBIDDEN", data: { reason: "made_up" } },
      400,
      "invalid_request",
      "selection_invalid",
    ],
    [{ code: "BAD_REQUEST" }, 400, "invalid_request", "selection_invalid"],
    [{ code: "NOT_FOUND" }, 400, "invalid_request", "selection_invalid"],
    [{ code: "CONFLICT" }, 409, "invalid_request", "consent_busy"],
  ];
  for (const [error, status, oauthError, reason] of cases) {
    record.mockRejectedValueOnce(Object.assign(new Error("refused"), error));
    const response = await f.send(
      "/api/auth/oauth2/consent",
      { accept: true, scope: "sandboxes:read", resourceMode: "ALL_OWNED", oauth_query },
      cookie,
      true,
    );
    expect(response.status, reason).toBe(status);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ error: oauthError, reason });
    expect(f.memory.oauthConsent).toEqual([]);
  }
  // The verified page's signature and expiry make each approval page single-use.
  expect(record).toHaveBeenLastCalledWith(
    expect.objectContaining({
      query: {
        signature: signed.get("sig"),
        expiresAt: new Date(Number(signed.get("exp")) * 1000),
      },
    }),
  );
});

it("binds the remembered approval and the code to the reference this consent's own approval returned", async () => {
  const f = fixture(),
    { cookie, oauth_query } = await f.consentQuery();
  record.mockResolvedValue("approved-reference");
  const response = await f.send(
    "/api/auth/oauth2/consent",
    { accept: true, scope: "sandboxes:read", resourceMode: "ALL_OWNED", oauth_query },
    cookie,
    true,
  );
  expect(response.status).toBe(200);
  expect(f.memory.oauthConsent.map((row) => row.referenceId)).toEqual(["approved-reference"]);
  const body = await response.json();
  expect(body).toMatchObject({ redirect: true, url: expect.stringContaining("code=") });
  const code = new URL(body.url).searchParams.get("code")!;
  const token = await f.send("/api/auth/oauth2/token", {
    grant_type: "authorization_code",
    client_id: "client",
    code,
    code_verifier: verifier,
    redirect_uri: CALLBACK,
  });
  expect(token.status).toBe(200);
  expect(active).toHaveBeenLastCalledWith(
    expect.objectContaining({ referenceId: "approved-reference" }),
  );
});

it("cross-client /oauth2/revoke of a revoked or live token leaves both clients' refresh families intact (Better Auth 1.7.29)", async () => {
  const f = fixture();
  f.memory.oauthClient.push({
    id: "other-client-row",
    clientId: "other-client",
    tokenEndpointAuthMethod: "none",
    redirectUris: [CALLBACK],
    grantTypes: ["authorization_code", "refresh_token"],
    responseTypes: ["code"],
    scopes: ["sandboxes:read", "offline_access"],
    skipConsent: false,
    requirePKCE: true,
    disabled: false,
  });
  f.memory.oauthClientResource.push({
    id: "other-link",
    clientId: "other-client",
    resourceId: RESOURCE,
    createdAt: new Date(),
  });

  // Issue live refresh family for client A ("client"), then rotate once so
  // tokenA1 is an already-revoked refresh token owned by client A while
  // tokenA2 remains live.
  const { cookie, oauth_query: queryA } = await f.consentQuery();
  record.mockResolvedValue("approved-ref-a");
  const consentA = await f.send(
    "/api/auth/oauth2/consent",
    {
      accept: true,
      scope: "sandboxes:read offline_access",
      resourceMode: "ALL_OWNED",
      oauth_query: queryA,
    },
    cookie,
    true,
  );
  expect(consentA.status).toBe(200);
  const codeA = new URL((await consentA.json()).url).searchParams.get("code")!;
  const issuedA = await f.send("/api/auth/oauth2/token", {
    grant_type: "authorization_code",
    client_id: "client",
    code: codeA,
    code_verifier: verifier,
    redirect_uri: CALLBACK,
  });
  expect(issuedA.status).toBe(200);
  const { refresh_token: tokenA1 } = (await issuedA.json()) as { refresh_token?: string };
  expect(tokenA1).toBeTruthy();

  const rotatedA = await f.send("/api/auth/oauth2/token", {
    grant_type: "refresh_token",
    client_id: "client",
    refresh_token: tokenA1!,
  });
  expect(rotatedA.status).toBe(200);
  const { refresh_token: tokenA2 } = (await rotatedA.json()) as { refresh_token?: string };
  expect(tokenA2).toBeTruthy();
  expect(tokenA2).not.toBe(tokenA1);

  // Issue live refresh family for client B ("other-client") for the same user.
  const authB = await f.send(
    "/api/auth/oauth2/authorize",
    {
      response_type: "code",
      client_id: "other-client",
      redirect_uri: CALLBACK,
      scope: "sandboxes:read offline_access",
      resource: RESOURCE,
      code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    },
    cookie,
  );
  expect(authB.status).toBe(302);
  const queryB = new URL(authB.headers.get("location")!, BASE).search.slice(1);
  record.mockResolvedValue("approved-ref-b");
  const consentB = await f.send(
    "/api/auth/oauth2/consent",
    {
      accept: true,
      scope: "sandboxes:read offline_access",
      resourceMode: "ALL_OWNED",
      oauth_query: queryB,
    },
    cookie,
    true,
  );
  expect(consentB.status).toBe(200);
  const codeB = new URL((await consentB.json()).url).searchParams.get("code")!;
  const issuedB = await f.send("/api/auth/oauth2/token", {
    grant_type: "authorization_code",
    client_id: "other-client",
    code: codeB,
    code_verifier: verifier,
    redirect_uri: CALLBACK,
  });
  expect(issuedB.status).toBe(200);
  const { refresh_token: tokenB } = (await issuedB.json()) as { refresh_token?: string };
  expect(tokenB).toBeTruthy();

  // Client B submits client A's ALREADY-REVOKED token (the 1.7.18 cross-client
  // family-invalidation bug) and client A's LIVE token: neither may revoke B's
  // or A's live refresh family.
  for (const stolenToken of [tokenA1!, tokenA2!]) {
    const crossRevoke = await f.send("/api/auth/oauth2/revoke", {
      client_id: "other-client",
      token: stolenToken,
      token_type_hint: "refresh_token",
    });
    expect([200, 400]).toContain(crossRevoke.status);
  }

  // Both clients' live refresh families survive and exchange cleanly.
  const refreshedB = await f.send("/api/auth/oauth2/token", {
    grant_type: "refresh_token",
    client_id: "other-client",
    refresh_token: tokenB!,
  });
  expect(refreshedB.status).toBe(200);

  const refreshedA = await f.send("/api/auth/oauth2/token", {
    grant_type: "refresh_token",
    client_id: "client",
    refresh_token: tokenA2!,
  });
  expect(refreshedA.status).toBe(200);
});
