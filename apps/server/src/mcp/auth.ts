import { requireMcpAuth } from "@better-auth/mcp";
import {
  AgentTokenPolicyBlockedError,
  authenticateAgentTokenSecret,
  authorityMoved,
  isAuthorityMoved,
  principalForMcpGrant,
  recheckServicePrincipal,
  type ServicePrincipal,
} from "@wssp/api/lib/sdk-key-access";
import {
  canonicalMcpIssuer,
  canonicalMcpResource,
  MCP_RESOURCE_SCOPES,
  parseMcpScopes,
} from "@wssp/auth/mcp-config";
import {
  authoritySettleMark,
  type CommittedAuthorityScope,
  onAuthorityCommitted,
  withAuthorityOrigin,
} from "@wssp/db/authority";
import { env } from "@wssp/env/server";
import { consumeMcpCredentialQuota } from "../mcp-rate-limit.js";
import { cloneRequestOntoPublicOrigin } from "../public-request-url.js";
import {
  mcpAgentTokenPolicyBlocked,
  mcpQuotaResponse,
  mcpUnauthorized,
  withMcpResponseHeaders,
} from "./errors.js";
import type { McpTransport } from "./handler.js";

export type McpAuthInstance = Parameters<typeof requireMcpAuth>[0];

/** EARLY_RECHECKS: how often admission re-reads a principal whose authority
 * kept changing while it authenticated before answering 503. */
const EARLY_RECHECKS = 3;
/** How often a response re-reads a credential whose authority keeps settling
 * changes under each read before it is withheld (fail closed). */
const DELIVERY_RECHECKS = 5;
/** How many reads one re-check run makes while matching commits keep
 * arriving under it; the delivery gate re-runs it at most DELIVERY_RECHECKS
 * times, so a held response always ends (delivered or withheld). */
const WORKER_RECHECKS = 3;
/** A re-check read that has not answered by then ends the exchange (fail
 * closed) instead of holding a finished response forever. */
const RECHECK_TIMEOUT_MS = 5_000;

/** The earlier of two deadlines; null is none. */
function earliest(a: Date | null, b: Date | null): Date | null {
  if (a === null) return b;
  if (b === null) return a;
  return a.getTime() <= b.getTime() ? a : b;
}

/**
 * Earliest time-only expiry of an admitted MCP exchange: the credential's own
 * expiry, an unenrolled owner's forced-2FA enrollment grace deadline, and the
 * presented OAuth access token's `exp`.
 */
function principalDeadline(principal: ServicePrincipal, tokenExpiry: Date | null): Date | null {
  return earliest(
    earliest(principal.expiresAt, principal.twoFactorGraceEndsAt ?? null),
    tokenExpiry,
  );
}

/** True once a deadline (null: none) has passed. */
function passed(deadline: Date | null): boolean {
  return deadline !== null && deadline.getTime() <= Date.now();
}

/** `work`, or a rejection once `ms` passed; a late outcome is swallowed. */
function withinDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
  work.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("MCP authority re-check timed out")), ms);
  });
  return Promise.race([work, expired]).finally(() => clearTimeout(timer));
}

/** A valid credential whose authority was still moving: retryable 503
 * `key.authority_changed` with Retry-After, never 401. */
function mcpAuthorityChanged(): Response {
  return mcpQuotaResponse(authorityMoved());
}
function extractPresentedCredential(header: string | null) {
  const match = /^(Bearer|DPoP) ([A-Za-z0-9._~-]+)$/i.exec(header ?? "");
  return match ? { scheme: match[1]!.toLowerCase(), token: match[2]! } : null;
}

function matchesAuthorityScope(
  scope: CommittedAuthorityScope,
  principal: ServicePrincipal,
): boolean {
  return (
    scope.kind === "global" ||
    scope.credentialId === principal.keyId ||
    (scope.ownerId === principal.ownerId && !scope.credentialId)
  );
}

/**
 * Hold `onDone` until the response body completes, errors, or is cancelled.
 * When `endOn` aborts (revocation, ban, or client disconnect), the body is
 * ended immediately and `onDone` runs at once so long SSE tool calls cannot
 * outlive their authority listener. `deliveryGate` holds each chunk until
 * the authority it was produced under is confirmed: it returns null when the
 * chunk may leave now (checked synchronously right before it is enqueued),
 * else a promise to await before asking again with the next attempt number.
 * The body never prefetches (high-water mark 0), so no chunk is queued ahead
 * of a consumer read and its gate.
 */
export function releaseWhenBodyEnds(
  response: Response,
  onDone: () => void,
  endOn?: AbortSignal,
  onCancelOrError?: () => void,
  /** Asked before each chunk is delivered; a rejection ends the body. */
  deliveryGate?: (attempt: number) => Promise<void> | null,
): Response {
  if (response.body === null) {
    onDone();
    return response;
  }
  const reader = response.body.getReader();
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    endOn?.removeEventListener("abort", end);
    onDone();
  };
  let end = () => {};
  const body = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        end = () => {
          if (done) return;
          onCancelOrError?.();
          try {
            controller.error(endOn?.reason ?? new Error("MCP exchange ended"));
          } catch {
            // Already closed or errored.
          }
          void reader.cancel(endOn?.reason).catch(() => undefined);
          finish();
        };
        if (endOn?.aborted) end();
        else endOn?.addEventListener("abort", end, { once: true });
      },
      async pull(controller) {
        try {
          const chunk = await reader.read();
          if (chunk.done) {
            controller.close();
            finish();
            return;
          }
          for (let attempt = 0; ; attempt++) {
            const gate = deliveryGate?.(attempt) ?? null;
            if (gate === null) break;
            await gate;
            if (done) return;
          }
          if (done) return;
          controller.enqueue(chunk.value);
        } catch (error) {
          if (!done) onCancelOrError?.();
          controller.error(error);
          finish();
        }
      },
      async cancel(reason) {
        if (!done) onCancelOrError?.();
        finish();
        await reader.cancel(reason).catch(() => undefined);
      },
    },
    { highWaterMark: 0 },
  );
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

export function createMcpAuthenticator(options: {
  authInstance: McpAuthInstance;
  transport: Pick<McpTransport, "fetch">;
  authenticateAgent?: typeof authenticateAgentTokenSecret;
  grantPrincipal?: typeof principalForMcpGrant;
  recheckPrincipal?: typeof recheckServicePrincipal;
  recheckTimeoutMs?: number;
  quota?: (key: string) => Promise<void>;
}) {
  const recheck = options.recheckPrincipal ?? recheckServicePrincipal;
  const recheckTimeoutMs = options.recheckTimeoutMs ?? RECHECK_TIMEOUT_MS;
  return async (request: Request, bufferedBody?: Uint8Array<ArrayBuffer>): Promise<Response> => {
    const resource = canonicalMcpResource(env.BETTER_AUTH_URL);
    let canonical: Request;
    try {
      // The endpoint has consumed the body stream. Keep its request authority,
      // headers and signal here and hand the bounded bytes to the transport.
      const envelope = bufferedBody
        ? new Request(request.url, {
            method: request.method,
            headers: request.headers,
            signal: request.signal,
          })
        : request;
      canonical = cloneRequestOntoPublicOrigin(envelope);
    } catch {
      return withMcpResponseHeaders(new Response(null, { status: 400 }));
    }
    // Cookie authentication is never consulted on this plane, including inside the verifier.
    const headers = new Headers(canonical.headers);
    headers.delete("cookie");
    canonical = new Request(canonical, { headers });
    const presented = extractPresentedCredential(headers.get("authorization"));
    if (!presented) return withMcpResponseHeaders(mcpUnauthorized(resource));

    const controller = new AbortController();
    // The admitted grant, frozen at admission: the principal handed to the
    // tool is refreshed in place by every service authorization, so the
    // listener must never compare against that one.
    let activePrincipal: ServicePrincipal | undefined;
    const earlyCommits: CommittedAuthorityScope[] = [];
    // This request's identity for its own authority changes. A tool call that
    // commits an owner change (a pool write holds the owner's sharing
    // authority) must not abort the very request that made it: that write was
    // authorized in its transaction under the credential's key lock, and the
    // request's later service calls still re-check their tickets. Only that
    // case is exempt: a commit by anyone else, or one of its own that names a
    // credential or is global, is re-checked.
    const origin = {};
    // A matching commit re-reads the credential: the exchange is ended when
    // it no longer authenticates or holds a different grant. A change that
    // leaves it intact (an unrelated admin write moves every ticket) ends
    // nothing: the tool call's own service checks answer a moved ticket with
    // the retryable `key.authority_changed` tool error. Response bytes are
    // held while a re-check runs, and whenever a change of the credential,
    // its owner or global policy settled since the last confirmed read (see
    // `deliveryGate`). A change still in flight has committed nothing and
    // holds nothing back.
    let confirmed: () => boolean = () => false;
    // The earliest of the confirmed credential's expiry, an unenrolled owner's
    // forced-2FA grace deadline, and the presented OAuth access token's `exp`:
    // time alone settles no change, so the gate checks it before every chunk.
    let validUntil: Date | null = null;
    let tokenExpiresAt: Date | null = null;
    let recheckRun: Promise<void> | null = null;
    let recheckAgain = false;
    let deletedPoolId: string | undefined;
    const runRecheck = (): Promise<void> => {
      const principal = activePrincipal;
      if (principal === undefined || controller.signal.aborted) return Promise.resolve();
      if (recheckRun) {
        recheckAgain = true;
        return recheckRun;
      }
      recheckRun = (async () => {
        try {
          for (let reads = 0; reads < WORKER_RECHECKS; reads++) {
            recheckAgain = false;
            // Sampled before the read: every change settled after it re-reads.
            const mark = authoritySettleMark({
              ownerId: principal.ownerId,
              credentialId: principal.keyId,
            });
            const deletion = deletedPoolId;
            const baseline =
              deletion !== undefined && principal.allowedPoolIds !== "allUsable"
                ? {
                    ...principal,
                    allowedPoolIds: new Set(
                      [...principal.allowedPoolIds].filter((id) => id !== deletion),
                    ),
                  }
                : principal;
            const result = await withinDeadline(recheck(baseline), recheckTimeoutMs);
            if (deletion !== deletedPoolId) continue;
            if (result.verdict !== "same") {
              controller.abort();
              return;
            }
            confirmed = mark;
            validUntil = principalDeadline(result.principal, tokenExpiresAt);
            if (!recheckAgain || controller.signal.aborted) break;
          }
          // Still re-armed after the bound: `confirmed` stays behind the
          // latest settle, so delivery re-runs (bounded) or withholds.
        } catch {
          // Fail closed: a re-check that cannot read ends the exchange.
          controller.abort();
        } finally {
          recheckRun = null;
        }
      })();
      return recheckRun;
    };
    // Before any response byte leaves: no re-check pending and no change of
    // this credential, its owner or global policy settled since the last
    // confirmed read (one whose commit notification has not run yet included).
    const deliveryGate = (attempt: number): Promise<void> | null => {
      // An expired credential delivers nothing more, re-read or not.
      if (validUntil !== null && validUntil.getTime() <= Date.now()) controller.abort();
      if (!controller.signal.aborted) {
        if (!recheckRun && confirmed()) return null;
        if (attempt < DELIVERY_RECHECKS) return recheckRun ?? runRecheck();
        // No confirmed read within the bound: withhold, fail closed.
        controller.abort();
      }
      return Promise.reject(controller.signal.reason ?? new Error("MCP exchange ended"));
    };
    const off = onAuthorityCommitted((scope) => {
      if (scope.origin === origin && scope.kind === "scoped" && scope.credentialId === undefined)
        return;
      if (activePrincipal === undefined) earlyCommits.push(scope);
      else if (matchesAuthorityScope(scope, activePrincipal)) void runRecheck();
    });
    let handedOff = false;

    async function admitted(
      principal: ServicePrincipal | null,
      tokenScopes?: string[],
      tokenExpiry: Date | null = null,
    ) {
      if (!principal || canonical.signal.aborted) return mcpUnauthorized(resource);
      let verified = principal;
      // Changes that committed while the credential authenticated: re-read it
      // (bounded) and admit what it holds now. A credential that no longer
      // authenticates is refused; one whose authority is still moving gets the
      // retryable 503, never a 401.
      for (let rechecks = 0; earlyCommits.some((s) => matchesAuthorityScope(s, verified)); ) {
        earlyCommits.length = 0;
        if (rechecks++ >= EARLY_RECHECKS) {
          // Budget spent: one last read, so a refusal that committed under
          // the previous one still answers 401 rather than the retryable 503.
          const last = await withinDeadline(recheck(verified), recheckTimeoutMs);
          if (
            last.verdict === "inactive" ||
            canonical.signal.aborted ||
            passed(principalDeadline(last.principal, tokenExpiry))
          ) {
            controller.abort();
            return mcpUnauthorized(resource);
          }
          return mcpAuthorityChanged();
        }
        const result = await withinDeadline(recheck(verified), recheckTimeoutMs);
        if (result.verdict === "inactive" || canonical.signal.aborted) {
          controller.abort();
          return mcpUnauthorized(resource);
        }
        verified = result.principal;
      }
      earlyCommits.length = 0;
      const admittedPrincipal = verified;
      // The presented token, credential, or owner 2FA grace expired while admission waited.
      if (passed(principalDeadline(admittedPrincipal, tokenExpiry))) {
        controller.abort();
        return mcpUnauthorized(resource);
      }
      activePrincipal = structuredClone(admittedPrincipal);
      tokenExpiresAt = tokenExpiry;
      validUntil = principalDeadline(admittedPrincipal, tokenExpiresAt);
      // Authentication read the rows; a change that settled since reports its
      // commit to the listener (not yet run at this point) or moves this mark.
      confirmed = authoritySettleMark({
        ownerId: admittedPrincipal.ownerId,
        credentialId: admittedPrincipal.keyId,
      });
      const scopedPrincipal: ServicePrincipal = {
        ...structuredClone(admittedPrincipal),
        ...(tokenScopes
          ? {
              scopes: new Set(
                [...admittedPrincipal.scopes].filter((scope) => tokenScopes.includes(scope)),
              ),
            }
          : {}),
      };
      try {
        await (options.quota ?? consumeMcpCredentialQuota)(scopedPrincipal.keyId);
      } catch (error) {
        return mcpQuotaResponse(error);
      }
      if (canonical.signal.aborted || controller.signal.aborted)
        return new Response(null, { status: 499 });
      const activeSignal = AbortSignal.any([canonical.signal, controller.signal]);
      const activeRequest = new Request(canonical, { signal: activeSignal });
      const response = await withAuthorityOrigin(origin, () =>
        options.transport.fetch(
          activeRequest,
          {
            authInfo: {
              token: presented!.token,
              clientId: scopedPrincipal.keyId,
              scopes: [...scopedPrincipal.scopes],
              resource: new URL(resource),
              extra: {
                principal: scopedPrincipal,
                onCommittedPoolDelete: (id: string) => {
                  if (
                    deletedPoolId === undefined &&
                    admittedPrincipal.allowedPoolIds !== "allUsable" &&
                    admittedPrincipal.allowedPoolIds.has(id)
                  ) {
                    deletedPoolId = id;
                    confirmed = () => false;
                  }
                },
              },
            },
          },
          ...(bufferedBody ? ([bufferedBody] as const) : []),
        ),
      );
      if (activeSignal.aborted && response.body === null)
        return new Response(null, { status: 499 });
      const sanitized = withMcpResponseHeaders(response);
      const wrapped = releaseWhenBodyEnds(
        sanitized,
        off,
        activeSignal,
        () => controller.abort(),
        deliveryGate,
      );
      handedOff = true;
      return wrapped;
    }
    try {
      if (presented.token.startsWith("wssp_agent_")) {
        if (presented.scheme !== "bearer") return withMcpResponseHeaders(mcpUnauthorized(resource));
        let p: ServicePrincipal | null;
        try {
          p = await (options.authenticateAgent ?? authenticateAgentTokenSecret)(presented.token);
        } catch (error) {
          if (error instanceof AgentTokenPolicyBlockedError)
            return withMcpResponseHeaders(mcpAgentTokenPolicyBlocked(resource));
          if (isAuthorityMoved(error)) return withMcpResponseHeaders(mcpAuthorityChanged());
          throw error;
        }
        const response = await admitted(p?.credentialKind === "AGENT_TOKEN" ? p : null);
        return handedOff ? response : withMcpResponseHeaders(response);
      }
      if (/^wssp_(?:sdk|host|device)_/.test(presented.token))
        return withMcpResponseHeaders(mcpUnauthorized(resource));
      const response = await requireMcpAuth(
        options.authInstance,
        async (_request, claims) => {
          if (
            typeof claims.sub !== "string" ||
            typeof claims.client_id !== "string" ||
            typeof claims.wssp_grant_id !== "string"
          )
            return mcpUnauthorized(resource);
          const tokenExpiry = typeof claims.exp === "number" ? new Date(claims.exp * 1000) : null;
          let p: ServicePrincipal | null;
          try {
            p = await (options.grantPrincipal ?? principalForMcpGrant)(
              claims.wssp_grant_id,
              claims.sub,
              claims.client_id,
            );
          } catch (error) {
            // A token that expired while its grant was re-checked is refused,
            // never answered as retryable.
            if (isAuthorityMoved(error))
              return passed(tokenExpiry) ? mcpUnauthorized(resource) : mcpAuthorityChanged();
            throw error;
          }
          const scope =
            typeof claims.scope === "string"
              ? claims.scope
              : Array.isArray(claims.scope) && claims.scope.every((s) => typeof s === "string")
                ? (claims.scope as string[])
                : [];
          return admitted(
            p?.credentialKind === "OAUTH_GRANT" ? p : null,
            parseMcpScopes(scope),
            tokenExpiry,
          );
        },
        {
          issuer: canonicalMcpIssuer(env.BETTER_AUTH_URL),
          resource,
          requiredScopes: [],
          challengeScopes: [...MCP_RESOURCE_SCOPES],
        },
      )(canonical);
      return handedOff ? response : withMcpResponseHeaders(response);
    } catch {
      return withMcpResponseHeaders(
        Response.json(
          { jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } },
          { status: 500 },
        ),
      );
    } finally {
      if (!handedOff) off();
    }
  };
}
