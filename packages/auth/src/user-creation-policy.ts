import { AsyncLocalStorage } from "node:async_hooks";
import type { Prisma } from "@wssp/db";

type UserCreationMode = "admin-bootstrap" | "admin-invite" | "pool-invite";

const userCreationModeStorage = new AsyncLocalStorage<UserCreationMode>();

// Single source of truth for the signup-disabled rejection message. The
// Better-Auth database hook throws it, the admin-invite error translation in
// packages/api matches on it — keep the wording stable.
export const SIGNUP_DISABLED_MESSAGE =
  "Sign-up is currently disabled. Contact an admin if you need access.";

/** Verification-row prefix of a `SETUP_KEY` first-admin setup link (`setup-admin:<sha256>`). */
export const SETUP_TOKEN_PREFIX = "setup-admin:";

/**
 * Singleton `Verification.identifier` holding the SHA-256 digest of the
 * boot-log one-time first-admin bootstrap token (never stored in plaintext).
 * Shared between `packages/api/src/lib/admin-bootstrap.ts` (issuance + claim)
 * and `packages/auth/src/password-reset-adapter.ts` (atomic lock + cleanup on
 * verified Better-Auth admin creation/activation).
 */
export const BOOTSTRAP_TOKEN_IDENTIFIER = "bootstrap-admin:active";

/** Call under admin governance when activation supersedes first-admin setup. */
export async function deleteBootstrapSetupTokens(tx: {
  verification: {
    deleteMany(args: { where: Prisma.VerificationWhereInput }): Promise<Prisma.BatchPayload>;
  };
}): Promise<void> {
  await tx.verification.deleteMany({ where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER } });
  await tx.verification.deleteMany({ where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } } });
}

const bootstrapTokenInvalidationListeners = new Set<() => void>();

/**
 * Subscribe to committed in-process invalidations of first-admin bootstrap
 * tokens (e.g. Better-Auth SMTP admin activation). Returns an unsubscribe handle.
 */
export function onBootstrapTokensInvalidated(listener: () => void): () => void {
  bootstrapTokenInvalidationListeners.add(listener);
  return () => {
    bootstrapTokenInvalidationListeners.delete(listener);
  };
}

/** Notify listeners that first-admin bootstrap tokens were invalidated on commit. */
export function notifyBootstrapTokensInvalidated(): void {
  for (const listener of bootstrapTokenInvalidationListeners) {
    try {
      listener();
    } catch {
      // Never let a listener error break a committed auth transaction.
    }
  }
}

// Pure signup-disabled decision: returns the rejection message when user
// creation is blocked, null when it is allowed. Takes its inputs as params
// (instead of reading env) so it is unit-testable without env mocking; the
// Better-Auth hook and the server signup gate both delegate to it.
export function getUserCreationBlockReason(opts: { signupEnabled: boolean }): string | null {
  if (!opts.signupEnabled && !getAllowedUserCreationMode()) {
    return SIGNUP_DISABLED_MESSAGE;
  }
  return null;
}

export function getAllowedUserCreationMode(): UserCreationMode | undefined {
  return userCreationModeStorage.getStore();
}

export function runWithAllowedUserCreation<T>(
  mode: UserCreationMode,
  fn: () => T | Promise<T>,
): T | Promise<T> {
  return userCreationModeStorage.run(mode, fn);
}
