import { ORPCError } from "@orpc/server";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { beforeEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  claims: {} as Record<string, unknown>,
  options: {} as Record<string, unknown>,
  verified: 0,
}));
vi.mock("@better-auth/mcp", () => ({
  requireMcpAuth: (
    _auth: unknown,
    handler: (request: Request, claims: Record<string, unknown>) => Promise<Response>,
    options: Record<string, unknown>,
  ) => {
    state.options = options;
    return (request: Request) => {
      state.verified++;
      expect(request.headers.get("cookie")).toBeNull();
      expect(request.url).toBe("https://public.example/mcp");
      if (
        request.headers.get("authorization")?.startsWith("DPoP") &&
        request.headers.get("dpop") !== "verified-proof"
      )
        return new Response(null, { status: 401 });
      return handler(request, state.claims);
    };
  },
}));
vi.mock("@wssp/api/lib/sdk-key-access", async () => {
  const { ORPCError } = await import("@orpc/server");
  return {
    AgentTokenPolicyBlockedError: class AgentTokenPolicyBlockedError extends Error {
      readonly code = "agent_token.no_expiry_blocked";
    },
    authenticateAgentTokenSecret: vi.fn(),
    principalForMcpGrant: vi.fn(),
    recheckServicePrincipal: vi.fn(),
    authorityMoved: () =>
      new ORPCError("SERVICE_UNAVAILABLE", { data: { code: "key.authority_changed" } }),
    isAuthorityMoved: (error: unknown) =>
      error instanceof ORPCError &&
      (error.data as { code?: unknown } | undefined)?.code === "key.authority_changed",
  };
});
const dispatchMock = vi.hoisted(() =>
  vi.fn<
    (_principal: unknown, _name: unknown, _input: unknown, signal?: AbortSignal) => Promise<unknown>
  >(async () => ({ items: [] })),
);
vi.mock("./tool-dispatch.js", () => ({ dispatchMcpTool: dispatchMock }));
vi.mock("../mcp-rate-limit.js", () => ({
  consumeMcpCredentialQuota: vi.fn(),
  consumeMcpCreateQuota: vi.fn(),
  consumeMcpHostCommandQuota: vi.fn(),
}));
vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_URL: "https://public.example", CAPACITY_RETRY_AFTER_SECONDS: 5 },
}));

import { AgentTokenPolicyBlockedError } from "@wssp/api/lib/sdk-key-access";
import { withAuthorityChange, withGlobalAuthorityChange } from "@wssp/db/authority";
import { createMcpAuthenticator, releaseWhenBodyEnds } from "./auth";
import { createMcpTransport } from "./handler";

const p: ServicePrincipal = {
  kind: "sdkKey",
  credentialKind: "AGENT_TOKEN",
  keyId: "key",
  ownerId: "owner",
  expiresAt: null,
  resourceMode: "ALL_OWNED",
  ownSandboxesOnly: true,
  scopes: new Set(["sandboxes:read", "hosts:execute"]),
  allowedHostIds: "allOwned",
  allowedRevisionIds: "allOwned",
  allowedPoolIds: "allUsable",
};
const agent = vi.fn(),
  grant = vi.fn(),
  recheck = vi.fn(),
  fetch = vi.fn(),
  quota = vi.fn();
const moved = () =>
  new ORPCError("SERVICE_UNAVAILABLE", { data: { code: "key.authority_changed" } });
const authenticate = createMcpAuthenticator({
  authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
  transport: { fetch },
  authenticateAgent: agent,
  grantPrincipal: grant,
  recheckPrincipal: recheck,
  quota,
});
function request(authorization?: string, extra: Record<string, string> = {}) {
  return new Request("http://public.example/mcp", {
    method: "POST",
    headers: {
      host: "public.example",
      cookie: "never-read",
      ...(authorization ? { authorization } : {}),
      ...extra,
    },
    body: "{}",
  });
}
beforeEach(() => {
  vi.clearAllMocks();
  state.verified = 0;
  state.claims = {
    sub: "owner",
    client_id: "client",
    wssp_grant_id: "grant",
    scope: "sandboxes:read files:write",
  };
  agent.mockResolvedValue(p);
  grant.mockResolvedValue({ ...p, credentialKind: "OAUTH_GRANT" });
  // The durable re-read after a matching commit: revoked unless a test says otherwise.
  recheck.mockResolvedValue({ verdict: "inactive" });
  fetch.mockResolvedValue(new Response("{}"));
  quota.mockResolvedValue(undefined);
});
it("rejects cookie-only requests and every other product credential plane before JWT verification", async () => {
  for (const auth of [
    undefined,
    "Bearer wssp_sdk_other",
    "Bearer wssp_host_other",
    "Bearer wssp_device_other",
  ]) {
    const response = await authenticate(request(auth));
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toContain("oauth-protected-resource/mcp");
  }
  expect(state.verified).toBe(0);
  expect(fetch).not.toHaveBeenCalled();
});
it("authenticates agent tokens, strips cookies, and preserves the stored credential authority", async () => {
  expect((await authenticate(request("Bearer wssp_agent_token"))).status).toBe(200);
  expect(agent).toHaveBeenCalledWith("wssp_agent_token");
  const sent = fetch.mock.calls[0]!;
  expect(sent[0].url).toBe("https://public.example/mcp");
  expect(sent[0].headers.get("cookie")).toBeNull();
  // A copy: service authorization refreshes it in place, never the admitted grant.
  expect(sent[1].authInfo.extra.principal).toEqual(p);
  expect(sent[1].authInfo.extra.principal).not.toBe(p);
  expect(quota).toHaveBeenCalledWith("key");
});
it("audience-binds OAuth verification and intersects token scopes with the live stored grant", async () => {
  await authenticate(request("Bearer jwt"));
  expect(state.options).toMatchObject({
    resource: "https://public.example/mcp",
    issuer: "https://public.example/api/auth",
  });
  expect(grant).toHaveBeenCalledWith("grant", "owner", "client");
  expect([...fetch.mock.calls[0]![1].authInfo.extra.principal.scopes]).toEqual(["sandboxes:read"]);
  grant.mockResolvedValue(null);
  expect((await authenticate(request("Bearer jwt"))).status).toBe(401);
});
it("forwards DPoP proofs with canonical htu and refuses missing proofs", async () => {
  expect((await authenticate(request("DPoP jwt"))).status).toBe(401);
  expect(
    (
      await authenticate(
        request("DPoP jwt", { dpop: "verified-proof", "x-forwarded-host": "attacker.example" }),
      )
    ).status,
  ).toBe(200);
});
it("fails closed for missing grant binding and returns Retry-After on per-credential budget refusal", async () => {
  state.claims = { sub: "owner", client_id: "client" };
  expect((await authenticate(request("Bearer jwt"))).status).toBe(401);
  quota.mockRejectedValue(new ORPCError("TOO_MANY_REQUESTS", { data: { retryAfterSeconds: 11 } }));
  const response = await authenticate(request("Bearer wssp_agent_token"));
  expect(response.status).toBe(429);
  expect(response.headers.get("retry-after")).toBe("11");
  expect(await response.json()).toMatchObject({
    error: { data: { retryable: true, retryAfterSeconds: 11 } },
  });
});

it("refuses a policy-blocked no-expiry agent token with a typed 401, never reaching the transport", async () => {
  agent.mockRejectedValue(new AgentTokenPolicyBlockedError());
  const response = await authenticate(request("Bearer wssp_agent_token"));
  expect(response.status).toBe(401);
  expect(response.headers.get("www-authenticate")).toContain(
    'error_description="agent_token.no_expiry_blocked"',
  );
  const body = (await response.json()) as { error: { data: { code: string; retryable: boolean } } };
  expect(body.error.data).toMatchObject({
    code: "agent_token.no_expiry_blocked",
    retryable: false,
  });
  expect(fetch).not.toHaveBeenCalled();
  expect(quota).not.toHaveBeenCalled();
  // Switch back on: the same token is admitted again.
  agent.mockResolvedValue(p);
  expect((await authenticate(request("Bearer wssp_agent_token"))).status).toBe(200);
});

it("enforces stateless response headers and strips set-cookie and mcp-session-id", async () => {
  fetch.mockResolvedValueOnce(
    new Response("{}", {
      status: 200,
      headers: {
        "content-type": "application/json",
        "set-cookie": "session=leaked",
        "mcp-session-id": "session-123",
      },
    }),
  );
  const response = await authenticate(request("Bearer wssp_agent_token"));
  expect(response.headers.get("set-cookie")).toBeNull();
  expect(response.headers.get("mcp-session-id")).toBeNull();
  expect(response.headers.get("cache-control")).toBe("private, no-store");
  await response.text();
});

it("enforces legacy 2025-06-18 auth, grant scopes, revocation, batch rejection, and quota parity on the real transport", async () => {
  const realTransport = createMcpTransport();
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    quota,
  });
  const legacyReq = (
    body: unknown,
    authorization?: string,
    extra: Record<string, string> = { "mcp-protocol-version": "2025-06-18" },
  ) =>
    new Request("http://public.example/mcp", {
      method: "POST",
      headers: {
        host: "public.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(authorization ? { authorization } : {}),
        ...extra,
      },
      body: JSON.stringify(body),
    });

  try {
    // No token -> 401 before batch parsing.
    const unauthBatch = await realAuth(
      legacyReq([{ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }]),
    );
    expect(unauthBatch.status).toBe(401);
    expect(unauthBatch.headers.get("www-authenticate")).toContain("oauth-protected-resource/mcp");

    // The endpoint calls auth with a consumed body and its bounded bytes.
    const batch = legacyReq(
      [{ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }],
      "Bearer wssp_agent_token",
    );
    const authBatch = await realAuth(batch, new Uint8Array(await batch.arrayBuffer()));
    expect(authBatch.status).toBe(400);
    expect(await authBatch.json()).toMatchObject({ error: { code: -32600 } });

    // Valid agent token: initialize -> initialized -> tools/list -> tools/call.
    const initRequest = legacyReq(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "codex-mcp-client", version: "0.172.0" },
        },
      },
      "Bearer wssp_agent_token",
      {},
    );
    const init = await realAuth(initRequest, new Uint8Array(await initRequest.arrayBuffer()));
    expect(init.status).toBe(200);
    expect(init.headers.get("cache-control")).toBe("private, no-store, no-cache, no-transform");
    expect(init.headers.get("mcp-session-id")).toBeNull();
    expect(await init.text()).toContain('"protocolVersion":"2025-06-18"');

    const notif = await realAuth(
      legacyReq({ jsonrpc: "2.0", method: "notifications/initialized" }, "Bearer wssp_agent_token"),
    );
    expect(notif.status).toBe(202);
    expect(notif.headers.get("cache-control")).toBe("private, no-store");

    // Valid OAuth grant intersects token scopes with stored grant scopes on legacy tools/list & tools/call.
    state.claims = {
      sub: "owner",
      client_id: "client",
      wssp_grant_id: "grant",
      scope: "sandboxes:read",
    };
    const oauthList = await realAuth(
      legacyReq({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, "Bearer jwt"),
    );
    expect(oauthList.status).toBe(200);
    const listText = await oauthList.text();
    expect(listText).toContain('"sandbox_list"');
    expect(listText).not.toContain('"host_command_run"');

    // Calling a tool outside the OAuth grant's intersected scopes is refused identically to unknown.
    dispatchMock.mockClear();
    const deniedTool = await realAuth(
      legacyReq(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "host_command_run", arguments: { hostId: "h", script: "true" } },
        },
        "Bearer jwt",
      ),
    );
    expect(await deniedTool.text()).toContain("Tool host_command_run not found");
    expect(dispatchMock).not.toHaveBeenCalled();

    // Revoked agent token & revoked OAuth grant -> 401.
    agent.mockResolvedValueOnce(null);
    expect(
      (
        await realAuth(
          legacyReq(
            { jsonrpc: "2.0", id: 4, method: "tools/list", params: {} },
            "Bearer wssp_agent_token",
          ),
        )
      ).status,
    ).toBe(401);
    grant.mockResolvedValueOnce(null);
    expect(
      (
        await realAuth(
          legacyReq({ jsonrpc: "2.0", id: 5, method: "tools/list", params: {} }, "Bearer jwt"),
        )
      ).status,
    ).toBe(401);

    // Credential rate limit applies identically to legacy requests.
    quota.mockRejectedValueOnce(
      new ORPCError("TOO_MANY_REQUESTS", { data: { retryAfterSeconds: 9 } }),
    );
    const limited = await realAuth(
      legacyReq(
        { jsonrpc: "2.0", id: 6, method: "tools/list", params: {} },
        "Bearer wssp_agent_token",
      ),
    );
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("9");
  } finally {
    await realTransport.close();
  }
});

it("keeps authority-commit cancellation active for the full legacy SSE stream and cleans up on abort and completion", async () => {
  const realTransport = createMcpTransport({ keepAliveMs: 0 });
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    quota,
  });

  const startPendingLegacyCall = () => {
    let toolStarted!: (signal: AbortSignal | undefined) => void;
    const started = new Promise<AbortSignal | undefined>((resolve) => {
      toolStarted = resolve;
    });
    let finishTool!: (value: unknown) => void;
    dispatchMock.mockImplementationOnce(
      (_principal: unknown, _name: unknown, _input: unknown, signal?: AbortSignal) => {
        toolStarted(signal);
        return new Promise((resolve) => {
          finishTool = resolve;
        });
      },
    );
    const req = new Request("http://public.example/mcp", {
      method: "POST",
      headers: {
        host: "public.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: "Bearer wssp_agent_token",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 77,
        method: "tools/call",
        params: { name: "host_command_run", arguments: { hostId: "h1", script: "sleep 60" } },
      }),
    });
    return { req, started, finishTool: (v: unknown) => finishTool(v) };
  };

  try {
    // 1. Credential revocation, owner-wide commit, and global commit each abort an
    //    in-flight legacy SSE tool call when the re-read finds the credential revoked.
    for (const commit of [
      () => withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {}),
      () => withAuthorityChange({ ownerId: p.ownerId }, async () => {}),
      () => withGlobalAuthorityChange(async () => {}),
    ]) {
      const pending = startPendingLegacyCall();
      const response = await realAuth(pending.req);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/event-stream");
      const signal = await pending.started;
      expect(signal).toBeDefined();
      expect(signal?.aborted).toBe(false);

      await commit();
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      expect(signal?.aborted).toBe(true);
      await expect(response.text()).rejects.toThrow();
      pending.finishTool({ state: "cancelled" });
    }

    // 2. Cancelling the legacy SSE response body aborts the in-flight tool's signal immediately.
    const cancelled = startPendingLegacyCall();
    const cancelledResponse = await realAuth(cancelled.req);
    const cancelledSignal = await cancelled.started;
    expect(cancelledSignal?.aborted).toBe(false);
    await cancelledResponse.body?.cancel("client-closed");
    expect(cancelledSignal?.aborted).toBe(true);
    cancelled.finishTool({ state: "cancelled" });

    // 3. Normal completion delivers the SSE payload cleanly and detaches the authority listener.
    const normal = startPendingLegacyCall();
    const normalResponse = await realAuth(normal.req);
    const normalSignal = await normal.started;
    expect(normalSignal?.aborted).toBe(false);
    normal.finishTool({ state: "ok" });
    expect(await normalResponse.text()).toContain('"state":"ok"');
    await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
    await Promise.resolve();
    expect(normalSignal?.aborted).toBe(false);

    // 4. Authority commit during credential lookup denies the request before touching transport.
    agent.mockImplementationOnce(async () => {
      await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
      await Promise.resolve();
      return p;
    });
    dispatchMock.mockClear();
    const raced = await realAuth(
      new Request("http://public.example/mcp", {
        method: "POST",
        headers: {
          host: "public.example",
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: "Bearer wssp_agent_token",
          "mcp-protocol-version": "2025-06-18",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 78, method: "tools/list", params: {} }),
      }),
    );
    expect(raced.status).toBe(401);
    expect(dispatchMock).not.toHaveBeenCalled();
    expect(recheck).toHaveBeenCalledWith(p);
  } finally {
    await realTransport.close();
  }
});

it("a tool call's own authority commit never aborts its request; another request's commit still does", async () => {
  const realTransport = createMcpTransport({ keepAliveMs: 0 });
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    quota,
  });
  const call = (id: number) =>
    new Request("http://public.example/mcp", {
      method: "POST",
      headers: {
        host: "public.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: "Bearer wssp_agent_token",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        // Any tool: the dispatch mock stands in for a pool write's own commit.
        params: { name: "host_command_run", arguments: { hostId: "h1", script: "true" } },
      }),
    });
  try {
    // 1. The tool's own pool write commits an owner change (as withSharingAuthorityChange
    //    does) and resolves: the request completes with the tool's result.
    let ownSignal: AbortSignal | undefined;
    // Its own commit moved the owner's ticket: the response is held for one
    // re-read of the credential, which is unchanged.
    recheck.mockResolvedValueOnce({ verdict: "same", principal: p });
    dispatchMock.mockImplementationOnce(async (_p, _n, _i, signal) => {
      ownSignal = signal;
      await withAuthorityChange({ ownerId: p.ownerId }, async () => undefined);
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      return { id: "pool-1", label: "Renamed" };
    });
    const own = await realAuth(call(81));
    expect(own.status).toBe(200);
    expect(await own.text()).toContain('"label":"Renamed"');
    expect(ownSignal?.aborted).toBe(false);

    // 2. After its own commit the request still aborts on a commit made elsewhere.
    let started!: (signal: AbortSignal | undefined) => void;
    const startedSignal = new Promise<AbortSignal | undefined>((resolve) => {
      started = resolve;
    });
    let finish!: (value: unknown) => void;
    dispatchMock.mockImplementationOnce(async (_p, _n, _i, signal) => {
      await withAuthorityChange({ ownerId: p.ownerId }, async () => undefined);
      started(signal);
      return new Promise((resolve) => {
        finish = resolve;
      });
    });
    const pending = await realAuth(call(82));
    expect(pending.status).toBe(200);
    const signal = await startedSignal;
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    expect(signal?.aborted).toBe(false);
    await withAuthorityChange({ ownerId: p.ownerId }, async () => undefined);
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
    expect(signal?.aborted).toBe(true);
    await expect(pending.text()).rejects.toThrow();
    finish({ state: "cancelled" });

    // 3. Its own commit that names its credential (or is global) still aborts it.
    for (const commit of [
      () => withAuthorityChange({ ownerId: p.ownerId, credentialId: p.keyId }, async () => {}),
      () => withGlobalAuthorityChange(async () => {}),
    ]) {
      let selfSignal: AbortSignal | undefined;
      let release!: (value: unknown) => void;
      dispatchMock.mockImplementationOnce(async (_p, _n, _i, signal) => {
        selfSignal = signal;
        await commit();
        return new Promise((resolve) => {
          release = resolve;
        });
      });
      const response = await realAuth(call(83));
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      expect(selfSignal?.aborted).toBe(true);
      await response.text().catch(() => undefined);
      release({ state: "cancelled" });
    }
  } finally {
    await realTransport.close();
  }
});

it("releaseWhenBodyEnds invokes onDone immediately for null bodies and runs cancel/error hooks once", async () => {
  const doneNull = vi.fn();
  releaseWhenBodyEnds(new Response(null, { status: 202 }), doneNull);
  expect(doneNull).toHaveBeenCalledOnce();

  const doneCancel = vi.fn();
  const abortCancel = vi.fn();
  const stream = new ReadableStream<Uint8Array>({ start() {} });
  const wrapped = releaseWhenBodyEnds(new Response(stream), doneCancel, undefined, abortCancel);
  expect(doneCancel).not.toHaveBeenCalled();
  expect(abortCancel).not.toHaveBeenCalled();
  await wrapped.body?.cancel("client-closed");
  expect(abortCancel).toHaveBeenCalledOnce();
  expect(doneCancel).toHaveBeenCalledOnce();

  const doneErr = vi.fn();
  const abortErr = vi.fn();
  const failing = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.error(new Error("upstream-failed"));
    },
  });
  const wrappedErr = releaseWhenBodyEnds(new Response(failing), doneErr, undefined, abortErr);
  await expect(wrappedErr.text()).rejects.toThrow("upstream-failed");
  expect(abortErr).toHaveBeenCalledOnce();
  expect(doneErr).toHaveBeenCalledOnce();
});

it("releaseWhenBodyEnds never prefetches past a consumer read and re-asks the gate right before each enqueue", async () => {
  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
  let pulls = 0;
  const source = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        pulls++;
        controller.enqueue(new TextEncoder().encode(`c${pulls}`));
        if (pulls === 3) controller.close();
      },
    },
    { highWaterMark: 0 },
  );
  const asked: number[] = [];
  let confirmedNow = false;
  const gate = vi.fn((attempt: number) => {
    asked.push(attempt);
    if (confirmedNow) return null;
    // The awaited re-check confirms; the chunk still waits for a synchronous
    // re-ask before it is enqueued.
    confirmedNow = true;
    return Promise.resolve();
  });
  const done = vi.fn();
  const reader = releaseWhenBodyEnds(
    new Response(source),
    done,
    undefined,
    undefined,
    gate,
  ).body!.getReader();
  await tick();
  expect(gate).not.toHaveBeenCalled();
  const first = await reader.read();
  expect(new TextDecoder().decode(first.value)).toBe("c1");
  expect(asked).toEqual([0, 1]);
  await tick();
  await tick();
  // No second chunk was pulled and queued ahead of the consumer.
  expect(gate).toHaveBeenCalledTimes(2);
  expect(pulls).toBe(1);

  // A gate that withholds ends the body without delivering the chunk.
  confirmedNow = false;
  gate.mockImplementationOnce(() => Promise.reject(new Error("withheld")));
  await expect(reader.read()).rejects.toThrow("withheld");
  expect(done).toHaveBeenCalledOnce();
});

it("an authority change that leaves the credential intact never aborts the tool call; a moved ticket comes back as the retryable tool error", async () => {
  const realTransport = createMcpTransport({ keepAliveMs: 0 });
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    quota,
  });
  const call = (id: number) =>
    new Request("http://public.example/mcp", {
      method: "POST",
      headers: {
        host: "public.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: "Bearer wssp_agent_token",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "host_command_run", arguments: { hostId: "h1", script: "true" } },
      }),
    });
  const pendingCall = async (id: number) => {
    let started!: (signal: AbortSignal | undefined) => void;
    const startedSignal = new Promise<AbortSignal | undefined>((resolve) => {
      started = resolve;
    });
    let settle!: { resolve: (value: unknown) => void; reject: (error: unknown) => void };
    dispatchMock.mockImplementationOnce(
      (_p, _n, _i, signal) =>
        new Promise((resolve, reject) => {
          settle = { resolve, reject };
          started(signal);
        }),
    );
    const response = await realAuth(call(id));
    const signal = await startedSignal;
    return { response, signal, settle };
  };
  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
  try {
    // 1. An unrelated admin write (global) while the tool runs: the credential
    //    re-reads as unchanged, the stream stays open, and the service's moved
    //    ticket reaches the agent as `key.authority_changed` with retry advice.
    recheck.mockResolvedValue({ verdict: "same", principal: p });
    const live = await pendingCall(91);
    await withGlobalAuthorityChange(async () => {});
    await tick();
    expect(recheck).toHaveBeenCalledWith(p);
    expect(live.signal?.aborted).toBe(false);
    live.settle.reject(moved());
    const text = await live.response.text();
    expect(text).toContain('"id":91');
    expect(text).toContain("key.authority_changed");
    expect(text).toContain('\\"retryable\\":true');
    expect(text).toContain('\\"retryAfterSeconds\\":1');

    // 2. A change still in flight (committed nothing) holds nothing back.
    const { holdAuthorityChange } = await import("@wssp/db/authority");
    recheck.mockClear();
    const inFlight = await pendingCall(92);
    const hold = holdAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId });
    try {
      inFlight.settle.resolve({ state: "ok" });
      expect(await inFlight.response.text()).toContain('"state":"ok"');
      expect(recheck).not.toHaveBeenCalled();
    } finally {
      hold.settle(false);
    }

    // 3. A different grant (narrowed), a revocation, or a re-read that fails end it.
    for (const outcome of [
      () => recheck.mockResolvedValueOnce({ verdict: "changed", principal: p }),
      () => recheck.mockResolvedValueOnce({ verdict: "inactive" }),
      () => recheck.mockRejectedValueOnce(new Error("db down")),
    ]) {
      outcome();
      const ended = await pendingCall(93);
      await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
      await tick();
      expect(ended.signal?.aborted).toBe(true);
      await expect(ended.response.text()).rejects.toThrow();
      ended.settle.resolve({ state: "cancelled" });
    }
  } finally {
    await realTransport.close();
  }
});

it("a re-check read that never answers ends the exchange instead of holding the result", async () => {
  const realTransport = createMcpTransport({ keepAliveMs: 0 });
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    recheckTimeoutMs: 50,
    quota,
  });
  try {
    recheck.mockImplementation(() => new Promise(() => undefined));
    let finish!: (value: unknown) => void;
    let toolSignal: AbortSignal | undefined;
    dispatchMock.mockImplementationOnce(async (_p, _n, _i, signal) => {
      toolSignal = signal;
      return new Promise((resolve) => {
        finish = resolve;
      });
    });
    const response = await realAuth(
      new Request("http://public.example/mcp", {
        method: "POST",
        headers: {
          host: "public.example",
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: "Bearer wssp_agent_token",
          "mcp-protocol-version": "2025-06-18",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 120,
          method: "tools/call",
          params: { name: "host_command_run", arguments: { hostId: "h1", script: "true" } },
        }),
      }),
    );
    await vi.waitFor(() => expect(finish).toBeDefined());
    // An unrelated admin write starts a re-read that stalls.
    await withGlobalAuthorityChange(async () => {});
    finish({ state: "done" });
    await expect(response.text()).rejects.toThrow();
    expect(toolSignal?.aborted).toBe(true);
  } finally {
    recheck.mockReset();
    await realTransport.close();
  }
});

it("a stalled admission re-read ends the request and its authority listener", async () => {
  const stalled = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: { fetch },
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    recheckTimeoutMs: 50,
    quota,
  });
  const { authorityCommitListenerCount } = await import("@wssp/db/authority");
  const listeners = authorityCommitListenerCount();
  let late!: (value: unknown) => void;
  recheck.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        late = resolve;
      }),
  );
  agent.mockImplementationOnce(async () => {
    await withGlobalAuthorityChange(async () => {});
    return p;
  });
  const response = await stalled(request("Bearer wssp_agent_token"));
  expect(response.status).toBe(500);
  expect(fetch).not.toHaveBeenCalled();
  expect(authorityCommitListenerCount()).toBe(listeners);
  // A late answer of the abandoned read is swallowed.
  late({ verdict: "same", principal: p });
});

it("answers a valid credential whose authority is still moving at admission with a retryable 503, never 401", async () => {
  const expectAuthorityChanged = async (response: Response) => {
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("1");
    const body = (await response.json()) as {
      error: { data: { code: string; retryable: boolean; retryAfterSeconds: number } };
    };
    expect(body.error.data).toMatchObject({
      code: "key.authority_changed",
      retryable: true,
      retryAfterSeconds: 1,
    });
  };
  // Authentication itself exhausted its bounded re-check (agent token and OAuth).
  agent.mockRejectedValueOnce(moved());
  await expectAuthorityChanged(await authenticate(request("Bearer wssp_agent_token")));
  grant.mockRejectedValueOnce(moved());
  await expectAuthorityChanged(await authenticate(request("Bearer oauth.jwt.token")));
  expect(fetch).not.toHaveBeenCalled();
  // An OAuth token that expired while its grant was re-checked, or while
  // admission waited, is refused (401), never answered as retryable.
  const claims = state.claims;
  state.claims = { ...claims, exp: Date.now() / 1000 - 1 };
  grant.mockRejectedValueOnce(moved());
  const expiredWhileMoving = await authenticate(request("Bearer oauth.jwt.token"));
  expect(expiredWhileMoving.status).toBe(401);
  expect(expiredWhileMoving.headers.get("retry-after")).toBeNull();
  const expiredAtAdmission = await authenticate(request("Bearer oauth.jwt.token"));
  expect(expiredAtAdmission.status).toBe(401);
  expect(fetch).not.toHaveBeenCalled();
  state.claims = claims;

  // A matching change committed while the credential authenticated.
  const racing = async () => {
    await withGlobalAuthorityChange(async () => {});
    await Promise.resolve();
    return p;
  };
  expect(fetch).not.toHaveBeenCalled();
  // A grant that changed meanwhile is admitted as it is now (never a 503).
  const narrowed = { ...p, scopes: new Set(["sandboxes:read" as const]) };
  agent.mockImplementationOnce(racing);
  recheck.mockResolvedValueOnce({ verdict: "changed", principal: narrowed });
  fetch.mockResolvedValueOnce(new Response("{}"));
  const readmitted = await authenticate(request("Bearer wssp_agent_token"));
  expect(readmitted.status).toBe(200);
  // Ends the exchange (and its authority listener).
  await readmitted.text();
  expect(fetch.mock.calls[0]![1].authInfo.scopes).toEqual(["sandboxes:read"]);
  fetch.mockClear();
  // Re-read unchanged: admitted.
  agent.mockImplementationOnce(racing);
  recheck.mockResolvedValueOnce({ verdict: "same", principal: p });
  const admitted = await authenticate(request("Bearer wssp_agent_token"));
  expect(admitted.status).toBe(200);
  expect(fetch).toHaveBeenCalledOnce();
  // Revoked meanwhile: refused, never retryable.
  agent.mockImplementationOnce(racing);
  recheck.mockResolvedValueOnce({ verdict: "inactive" });
  const refused = await authenticate(request("Bearer wssp_agent_token"));
  expect(refused.status).toBe(401);
  expect(refused.headers.get("retry-after")).toBeNull();

  // Matching commits keep landing under every re-read: the bounded admission
  // answers 503, unless its last read finds the credential revoked (401).
  for (const last of ["same", "inactive", "expired"] as const) {
    recheck.mockReset();
    let reads = 0;
    recheck.mockImplementation(async () => {
      reads++;
      if (reads > 3)
        switch (last) {
          case "same":
            return { verdict: "same", principal: p };
          case "expired":
            // The credential's own expiry passed under the last read.
            return { verdict: "same", principal: { ...p, expiresAt: new Date(Date.now() - 1) } };
          case "inactive":
            return { verdict: last };
        }
      await withGlobalAuthorityChange(async () => {});
      return { verdict: "same", principal: p };
    });
    agent.mockImplementationOnce(racing);
    fetch.mockClear();
    const exhausted = await authenticate(request("Bearer wssp_agent_token"));
    expect(reads).toBe(4);
    if (last === "same") await expectAuthorityChanged(exhausted);
    else {
      expect(exhausted.status).toBe(401);
      expect(exhausted.headers.get("retry-after")).toBeNull();
    }
    expect(fetch).not.toHaveBeenCalled();
  }
  recheck.mockReset();
});

it("holds response bytes while the credential is re-read, and withholds them when it was revoked", async () => {
  const { holdAuthorityChange } = await import("@wssp/db/authority");
  const realTransport = createMcpTransport({ keepAliveMs: 0 });
  const realAuth = createMcpAuthenticator({
    authInstance: {} as Parameters<typeof createMcpAuthenticator>[0]["authInstance"],
    transport: realTransport,
    authenticateAgent: agent,
    grantPrincipal: grant,
    recheckPrincipal: recheck,
    quota,
  });
  const call = (id: number, authorization = "Bearer wssp_agent_token") =>
    new Request("http://public.example/mcp", {
      method: "POST",
      headers: {
        host: "public.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization,
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "host_command_run", arguments: { hostId: "h1", script: "true" } },
      }),
    });
  const deferred = <T>() => {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };
  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
  const pending = async (id: number, authorization?: string) => {
    const started = deferred<unknown>();
    const result = deferred<unknown>();
    let toolPrincipal: ServicePrincipal | undefined;
    dispatchMock.mockImplementationOnce(async (principal) => {
      toolPrincipal = principal as ServicePrincipal;
      started.resolve(undefined);
      return result.promise;
    });
    const response = await realAuth(call(id, authorization));
    await started.promise;
    return { response, result, toolPrincipal: () => toolPrincipal! };
  };
  try {
    // 1. The tool finishes while the re-read of a revocation is still running:
    //    nothing is delivered, and the revocation then ends the exchange.
    for (const verdict of ["inactive", "same"] as const) {
      const reread = deferred<{ verdict: "inactive" } | { verdict: "same"; principal: typeof p }>();
      recheck.mockImplementationOnce(() => reread.promise);
      const live = await pending(verdict === "inactive" ? 101 : 102);
      await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
      await tick();
      live.result.resolve({ state: "fetched-before-revocation" });
      let delivered = false;
      const body = live.response.text().then(
        (text) => {
          delivered = true;
          return text;
        },
        (error: unknown) => {
          delivered = true;
          throw error;
        },
      );
      body.catch(() => undefined);
      await tick();
      await tick();
      expect(delivered).toBe(false);
      reread.resolve(verdict === "inactive" ? { verdict } : { verdict, principal: p });
      if (verdict === "inactive") await expect(body).rejects.toThrow();
      else expect(await body).toContain("fetched-before-revocation");
    }

    // 2. A change of this credential that settled without a commit report
    //    reaching the listener (a rollback reports none): the result is held
    //    until a read after it confirms the credential.
    recheck.mockClear();
    recheck.mockResolvedValue({ verdict: "same", principal: p });
    const held = await pending(103);
    holdAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }).settle(false);
    held.result.resolve({ state: "ok" });
    expect(await held.response.text()).toContain('"state":"ok"');
    expect(recheck).toHaveBeenCalledOnce();

    // 3. The listener compares against the admitted grant, never the tool's
    //    principal that service authorization refreshes in place.
    recheck.mockReset();
    recheck.mockResolvedValue({ verdict: "changed", principal: p });
    const snap = await pending(104);
    Object.assign(snap.toolPrincipal(), { scopes: new Set(["sandboxes:read"]) });
    await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
    await tick();
    expect(recheck.mock.calls[0]![0]).toEqual(p);
    snap.result.resolve({ state: "late" });
    await expect(snap.response.text()).rejects.toThrow();

    // 4. Matching commits that keep settling under every re-read never hang
    //    a finished result: the re-check worker and the delivery gate are
    //    both bounded, and an unconfirmed result is withheld.
    recheck.mockReset();
    recheck.mockImplementation(async () => {
      await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
      return { verdict: "same", principal: p };
    });
    const churn = await pending(105);
    await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
    churn.result.resolve({ state: "unconfirmed" });
    await expect(churn.response.text()).rejects.toThrow();
    // Worker bound (3 reads) per run: the listener's run plus five gate runs.
    expect(recheck.mock.calls.length).toBeLessThanOrEqual(3 * 6);
    recheck.mockReset();

    // 5-7 control the clock: only Date is faked (timers stay real), so an
    //    admission never outlives a deadline however slow the host is, and a
    //    deadline passes only once the test moves the clock after admission.
    const now = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now });
    const pass = (deadline: number) => vi.setSystemTime(deadline + 1);

    // 5. Time alone settles no change: a result consumed after the
    //    credential expired is withheld without any authority commit.
    agent.mockResolvedValueOnce({ ...p, expiresAt: new Date(now + 150) });
    const expiring = await pending(106);
    pass(now + 150);
    expiring.result.resolve({ state: "late" });
    await expect(expiring.response.text()).rejects.toThrow();
    expect(recheck).not.toHaveBeenCalled();

    // 6. The same for the presented OAuth access token's own expiry (its
    //    backing grant key has none).
    vi.setSystemTime(now);
    state.claims = {
      sub: "owner",
      client_id: "client",
      wssp_grant_id: "grant",
      scope: [...p.scopes].join(" "),
      exp: (now + 150) / 1000,
    };
    const oauthExpiring = await pending(107, "Bearer jwt");
    pass(now + 150);
    oauthExpiring.result.resolve({ state: "late" });
    await expect(oauthExpiring.response.text()).rejects.toThrow();
    // Before its expiry, the same token's result is delivered.
    vi.setSystemTime(now);
    const oauthLive = await pending(108, "Bearer jwt");
    oauthLive.result.resolve({ state: "on-time" });
    expect(await oauthLive.response.text()).toContain("on-time");

    // 7. Owner forced-2FA enrollment grace deadline passing mid-stream
    //    withholds delivery with no authority commit; enrolling in 2FA before
    //    the deadline clears the grace cap on re-check so delivery succeeds.
    recheck.mockReset();
    vi.setSystemTime(now);
    agent.mockResolvedValueOnce({ ...p, twoFactorGraceEndsAt: new Date(now + 150) });
    const graceExpiring = await pending(109);
    pass(now + 150);
    graceExpiring.result.resolve({ state: "after-grace" });
    await expect(graceExpiring.response.text()).rejects.toThrow();
    expect(recheck).not.toHaveBeenCalled();

    vi.setSystemTime(now);
    agent.mockResolvedValueOnce({ ...p, twoFactorGraceEndsAt: new Date(now + 150) });
    recheck.mockResolvedValueOnce({ verdict: "same", principal: p });
    const graceEnrolled = await pending(110);
    await withAuthorityChange({ ownerId: p.ownerId }, async () => {});
    await tick();
    expect(recheck).toHaveBeenCalledOnce();
    // The re-read cleared the grace cap: past the old deadline, it delivers.
    pass(now + 150);
    graceEnrolled.result.resolve({ state: "enrolled-in-time" });
    expect(await graceEnrolled.response.text()).toContain("enrolled-in-time");
  } finally {
    vi.useRealTimers();
    await realTransport.close();
  }
});

it.each(["same", "changed"] as const)(
  "a committed pool subtraction discards an in-flight comparison against the old baseline (%s)",
  async (verdict) => {
    const selected = { ...p, allowedPoolIds: new Set(["deleted", "remaining"]) };
    const adjusted = { ...p, allowedPoolIds: new Set(["remaining"]) };
    agent.mockResolvedValue(selected);
    let resolveOld!: (result: { verdict: "changed"; principal: ServicePrincipal }) => void;
    const oldRead = new Promise<{ verdict: "changed"; principal: ServicePrincipal }>((resolve) => {
      resolveOld = resolve;
    });
    recheck.mockReturnValueOnce(oldRead).mockResolvedValueOnce({ verdict, principal: adjusted });
    fetch.mockImplementationOnce(async (_request, options) => {
      await withAuthorityChange({ credentialId: p.keyId, ownerId: p.ownerId }, async () => {});
      expect(recheck).toHaveBeenCalledExactlyOnceWith(selected);
      options.authInfo.extra.onCommittedPoolDelete("deleted");
      resolveOld({ verdict: "changed", principal: adjusted });
      return new Response("acknowledgement");
    });
    const response = await authenticate(request("Bearer wssp_agent_token"));
    if (verdict === "same") await expect(response.text()).resolves.toBe("acknowledgement");
    else await expect(response.text()).rejects.toThrow();
    expect(recheck.mock.calls).toEqual([[selected], [adjusted]]);
    expect(selected.allowedPoolIds).toEqual(new Set(["deleted", "remaining"]));
  },
);

it("(b) a selected host's deletion settling before its commit report withholds a paused result", async () => {
  const { holdAuthorityChange } = await import("@wssp/db/authority");
  const selected: ServicePrincipal = {
    ...p,
    resourceMode: "ALLOWLIST",
    allowedHostIds: new Set(["h1"]),
    allowedRevisionIds: new Set(),
  };
  agent.mockResolvedValue(selected);
  // The durable re-read after the deletion: the cascade removed the host grant.
  recheck.mockResolvedValue({
    verdict: "changed",
    principal: { ...selected, allowedHostIds: new Set() },
  });
  let produce!: ReadableStreamDefaultController<Uint8Array>;
  let pulled!: () => void;
  const upstreamRead = new Promise<void>((resolve) => {
    pulled = resolve;
  });
  fetch.mockResolvedValueOnce(
    new Response(
      new ReadableStream<Uint8Array>(
        {
          start(controller) {
            produce = controller;
          },
          pull() {
            pulled();
          },
        },
        { highWaterMark: 0 },
      ),
    ),
  );
  // Admission read the grant; the tool result is still pending.
  const response = await authenticate(request("Bearer wssp_agent_token"));
  const first = response.body!.getReader().read();
  first.catch(() => undefined);
  // The delivery side is waiting on the upstream read.
  await upstreamRead;
  expect(recheck).not.toHaveBeenCalled();
  // The result is ready before the host finalization's commit report (a
  // microtask) reaches the listener: only the settle mark can hold it.
  produce.enqueue(new TextEncoder().encode("result-under-the-old-host-grant"));
  holdAuthorityChange({ ownerId: p.ownerId, hostId: "h1" }).settle();
  await expect(first).rejects.toThrow();
  expect(recheck).toHaveBeenCalledWith(selected);
});
