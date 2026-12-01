import { getOAuthProviderState } from "@better-auth/oauth-provider";
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthMiddleware, getSessionFromCtx } from "better-auth/api";
import { MCP_SCOPES, parseMcpScopes } from "./mcp-config";
import { isMcpConsentRefusalReason, type McpConsentRefusalReason } from "./mcp-consent-reasons";
import {
  bindApprovedMcpReference,
  deriveMcpConsentReferenceId,
  hasMcpConsentScope,
  mcpGrantServices,
} from "./mcp-grant";

export const MCP_CONSENT_ENDPOINT_PATH = "/oauth2/consent";
export function consentBody(body: unknown): Record<string, unknown> {
  return typeof body === "object" && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : {};
}
export function validateConsentScopes(body: unknown, query: string): string[] {
  const record = consentBody(body);
  if (typeof record.scope !== "string")
    throw new APIError("BAD_REQUEST", { error: "invalid_scope" });
  const scopes = parseMcpScopes(record.scope);
  const requested = new Set(parseMcpScopes(new URLSearchParams(query).get("scope")));
  if (
    !scopes.length ||
    scopes.some(
      (scope) => !requested.has(scope) || !(MCP_SCOPES as readonly string[]).includes(scope),
    )
  )
    throw new APIError("BAD_REQUEST", { error: "invalid_scope" });
  return scopes;
}
export function consentIssuedCode(returned: unknown): boolean {
  const record = consentBody(returned);
  if (record.redirect !== true || typeof record.url !== "string") return false;
  try {
    const params = new URL(record.url).searchParams;
    return params.has("code") && !params.has("error");
  } catch {
    return false;
  }
}
/** The `sig` and expiry of the consent query mcp()'s before-hook verified. */
export function signedConsentQuery(oauthQuery: unknown): { signature: string; expiresAt: Date } {
  const params = new URLSearchParams(typeof oauthQuery === "string" ? oauthQuery : "");
  const signature = params.get("sig");
  const exp = Number(params.get("exp"));
  if (!signature || params.getAll("sig").length !== 1 || !Number.isSafeInteger(exp) || exp <= 0)
    throw new APIError("BAD_REQUEST", { error: "invalid_request" });
  return { signature, expiresAt: new Date(exp * 1000) };
}
/** A refusal from the grant services becomes a 4xx OAuth error; only an
 * unexpected failure is a 500 `server_error`. */
export function consentRefusal(error: unknown): APIError {
  const record = consentBody(error);
  const data = consentBody(record.data);
  const known = isMcpConsentRefusalReason(data.reason) ? data.reason : null;
  const deny = (status: "UNAUTHORIZED" | "FORBIDDEN", reason: McpConsentRefusalReason) =>
    new APIError(status, { error: "access_denied", error_description: reason, reason });
  switch (record.code) {
    case "UNAUTHORIZED":
      return deny("UNAUTHORIZED", "session_expired");
    case "FORBIDDEN":
      // Without a reason, a FORBIDDEN names a selected host, template, pool or
      // login the person cannot grant (not owned, not usable).
      return known ? deny("FORBIDDEN", known) : invalidSelection();
    case "BAD_REQUEST":
    case "NOT_FOUND":
      return invalidSelection();
    case "CONFLICT":
      return new APIError("CONFLICT", {
        error: "invalid_request",
        error_description: "consent_busy",
        reason: "consent_busy",
      });
    default:
      return new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
  }
}
function invalidSelection(): APIError {
  return new APIError("BAD_REQUEST", {
    error: "invalid_request",
    error_description: "selection_invalid",
    reason: "selection_invalid",
  });
}
/** The signed oauth_query is verified by mcp()'s earlier before-hook. */
export function mcpConsent({ secret }: { secret: string }) {
  return {
    id: "wssp-mcp-consent",
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === MCP_CONSENT_ENDPOINT_PATH,
          handler: createAuthMiddleware(async (ctx) => {
            if (consentBody(ctx.body).accept !== true) return;
            const query = (await getOAuthProviderState())?.query;
            const session = await getSessionFromCtx(ctx);
            const clientId = query ? new URLSearchParams(query).get("client_id") : null;
            if (!query || !session || !clientId)
              throw new APIError("BAD_REQUEST", { error: "invalid_request" });
            const scopes = validateConsentScopes(ctx.body, query);
            const signed = signedConsentQuery(consentBody(ctx.body).oauth_query);
            // Without its request scope the code could not be bound to this
            // approval: a server wiring fault, refused before anything is used.
            if (!hasMcpConsentScope())
              throw new APIError("INTERNAL_SERVER_ERROR", { error: "server_error" });
            let approved: string;
            try {
              // Runs before the provider remembers approval or creates an authorization code.
              // The cookie cache identifies the session; the recording transaction validates it.
              approved = await mcpGrantServices().record({
                userId: session.user.id,
                sessionId: session.session.id,
                clientId,
                referenceId: deriveMcpConsentReferenceId({
                  secret,
                  sessionId: session.session.id,
                  clientId,
                }),
                requestedScopes: parseMcpScopes(new URLSearchParams(query).get("scope")),
                // The verified query's signature names this approval page: each
                // page approves once, so a replay can never widen or restore.
                query: signed,
                choices: {
                  ...consentBody(ctx.body),
                  scopes: scopes.filter((scope) => scope !== "offline_access"),
                },
              });
            } catch (error) {
              throw consentRefusal(error);
            }
            // The provider then remembers approval and issues the code for
            // exactly this approval's reference (see consentReferenceId).
            bindApprovedMcpReference(approved);
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}
