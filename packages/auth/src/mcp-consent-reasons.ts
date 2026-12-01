/**
 * Machine-readable reason on a refused MCP consent (`reason` in the OAuth
 * error body), so the consent page can say exactly what to do next. Pure
 * constants: the web app imports this file.
 */
export const MCP_CONSENT_REFUSAL_REASONS = [
  /** This consent page (signed query) was already used: each approves once. */
  "consent_stale",
  /** This connection was revoked: signing in again starts a new one. */
  "grant_revoked",
  /** The account must finish its security setup (2FA, new password) first. */
  "account_not_ready",
  /** The browser session ended. */
  "session_expired",
  /** A selected host, template, pool or login cannot be granted. */
  "selection_invalid",
  /** Something changed concurrently; Allow again. */
  "consent_busy",
] as const;
export type McpConsentRefusalReason = (typeof MCP_CONSENT_REFUSAL_REASONS)[number];
export function isMcpConsentRefusalReason(value: unknown): value is McpConsentRefusalReason {
  return (MCP_CONSENT_REFUSAL_REASONS as readonly unknown[]).includes(value);
}
