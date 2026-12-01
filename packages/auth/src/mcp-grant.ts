import { AsyncLocalStorage } from "node:async_hooks";
import { createHmac } from "node:crypto";
import { getOAuthProviderState } from "@better-auth/oauth-provider";

export const MCP_GRANT_ID_CLAIM = "wssp_grant_id";
export function deriveMcpConsentReferenceId(input: {
  secret: string;
  sessionId: string;
  clientId: string;
}) {
  return createHmac("sha256", input.secret)
    .update(`mcp-consent-reference-v1\0${input.sessionId}\0${input.clientId}`)
    .digest("hex");
}
/** Bound by the server to credential services, avoiding an auth/API import cycle. */
export type McpGrantServices = {
  record(input: {
    userId: string;
    sessionId: string;
    clientId: string;
    referenceId: string;
    choices: unknown;
    requestedScopes: string[];
    /** The verified signed consent query: each one approves at most once. */
    query: { signature: string; expiresAt: Date };
  }): Promise<string>;
  /** The generation's current reference: every later approval rotates it. */
  current(input: { userId: string; clientId: string; referenceId: string }): Promise<string>;
  revoked(input: { userId: string; clientId: string; referenceId: string }): Promise<boolean>;
  active(input: { userId: string; clientId: string; referenceId: string }): Promise<string | null>;
};
let services: McpGrantServices | undefined;
/**
 * One slot per auth HTTP request (see {@link withMcpConsentScope}): the
 * reference that request's own approval transaction bound. The provider's
 * continuation in the same request (remembered approval, the code) uses it,
 * never a reference a concurrent approval rotated to afterwards. The
 * provider's own request state is replaced mid-request, so it cannot carry it.
 */
const consentScope = new AsyncLocalStorage<{ approvedReference?: string }>();
/** Wraps every `/api/auth/*` request handed to Better Auth. */
export function withMcpConsentScope<T>(run: () => T): T {
  return consentScope.run({}, run);
}
export function hasMcpConsentScope(): boolean {
  return consentScope.getStore() !== undefined;
}
export function bindApprovedMcpReference(referenceId: string) {
  const slot = consentScope.getStore();
  if (!slot) throw new Error("MCP consent scope unavailable");
  slot.approvedReference = referenceId;
}
export function bindMcpGrantServices(value: McpGrantServices) {
  services = value;
}
export function mcpGrantServices(): McpGrantServices {
  if (!services) throw new Error("MCP grant services unavailable");
  return services;
}
/**
 * Codes and refresh tokens carry the exact reference their approval bound
 * (rotated by every later approval); one without a reference never resolves
 * to whatever the session's generation is now.
 */
export async function issueMcpGrantClaims(input: {
  grantType?: string;
  userId?: string;
  clientId: string;
  referenceId?: string;
  sessionId?: string | null;
  secret: string;
}): Promise<Record<string, unknown>> {
  if (!input.userId || !input.referenceId) throw new Error("MCP consent binding required");
  let id: string | null;
  try {
    id = await mcpGrantServices().active({
      userId: input.userId,
      clientId: input.clientId,
      referenceId: input.referenceId,
    });
  } catch {
    // The provider logs thrown errors; never forward database/query details.
    throw new Error("MCP grant lookup unavailable");
  }
  if (!id) throw new Error("MCP consent inactive");
  return { [MCP_GRANT_ID_CLAIM]: id };
}
export function createMcpPostLoginOptions({
  secret,
  loginPage,
}: {
  secret: string;
  loginPage: string;
}) {
  return {
    page: loginPage,
    consentReferenceId: async (context: {
      user?: { id?: string } | null;
      session?: { id?: string } | null;
    }): Promise<string> => {
      const query = (await getOAuthProviderState())?.query;
      const clientId = query ? new URLSearchParams(query).get("client_id") : null;
      const sessionId = context.session?.id;
      const userId = context.user?.id;
      if (!sessionId || !clientId || !userId) throw new Error("MCP consent binding unavailable");
      const approved = consentScope.getStore()?.approvedReference;
      if (approved) return approved;
      const referenceId = deriveMcpConsentReferenceId({ secret, sessionId, clientId });
      try {
        // Remembered approval, new codes and the consent page bind to the
        // generation's current (possibly rotated) reference.
        return await mcpGrantServices().current({ userId, clientId, referenceId });
      } catch {
        throw new Error("MCP grant lookup unavailable");
      }
    },
    shouldRedirect: async (context: {
      user?: { id?: string } | null;
      session?: { id?: string } | null;
    }) => {
      const query = (await getOAuthProviderState())?.query;
      const clientId = query ? new URLSearchParams(query).get("client_id") : null;
      if (!clientId || !context.user?.id || !context.session?.id) return false;
      try {
        return await mcpGrantServices().revoked({
          userId: context.user.id,
          clientId,
          referenceId: deriveMcpConsentReferenceId({
            secret,
            sessionId: context.session.id,
            clientId,
          }),
        });
      } catch {
        throw new Error("MCP grant lookup unavailable");
      }
    },
  };
}
