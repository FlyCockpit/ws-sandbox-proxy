import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { BOOTSTRAP_TOKEN_IDENTIFIER, SETUP_TOKEN_PREFIX } from "@wssp/auth/user-creation-policy";
import { DEFAULT_LOCALE, isSupportedLocale, type Locale } from "@wssp/config/locales";
import prisma, { type Prisma } from "@wssp/db";
import { hasActiveAdministrator, lockAdminGovernance } from "@wssp/db/admin-governance";
import { ADMIN_EMAILS, env } from "@wssp/env/server";
import { isPrismaUniqueViolation } from "./prisma-errors";

/**
 * First-admin bootstrap for `SETUP_KEY`: `bootstrapFirstAdmin` (called by
 * apps/server/src/setup-routes.ts) hands out a one-time setup link;
 * `claimFirstAdmin` (the public `setup.claimFirstAdmin` procedure, spent from
 * the web reset-password page) creates the first admin with its password.
 *
 * "An administrator exists" means what the admin governance means
 * (`hasActiveAdministrator`, packages/db/src/admin-governance.ts): a verified,
 * unbanned, non-deleting user holding the admin role. That is the set the
 * governance keeps non-empty (`assertAdminRemains` refuses removing the last
 * one), so once it is non-empty the key is closed for good, and it agrees with
 * the server's startup hint (apps/server/src/admin-setup-log.ts).
 *
 * The rule the whole design rests on: no user row exists until the link is
 * spent. Issuing a link writes only a `setup-admin:<sha256(token)>`
 * verification row whose value is the address; the claim then creates the
 * admin user and its credential account in one transaction. So nothing
 * Better-Auth does (a reset, a sign-up, the admin plugin) can race the
 * bootstrap into promoting an account someone else holds: there is no account
 * until the claim commits it together with its password.
 *
 * The link is not a Better-Auth reset token and only its hash is stored, so no
 * Better-Auth endpoint can read or spend it. There is one live link at a time:
 * issuing a new one (for any address) replaces it.
 *
 * Concurrency. Issuing and claiming both take the admin governance lock — the
 * lock every admin role, ban, delete and settings write already takes — and
 * re-check "no administrator exists" under it, and Better-Auth admin creation
 * and email verification (`packages/auth/src/password-reset-adapter.ts`) take
 * the exact same lock around inserting/activating an admin user and purging
 * `BOOTSTRAP_TOKEN_IDENTIFIER` + `setup-admin:*`. Two claims, a claim and a
 * re-issue, a claim and an admin role change, or an SMTP `ADMIN_EMAILS` signup
 * and a claim therefore strictly serialize. A non-admin sign-up racing a claim
 * for the same address is settled by the unique email: the claim then rolls
 * back and never promotes that account. A claim is one transaction (token
 * check, user, account, link deletion), so a timeout or crash leaves nothing
 * half done.
 */

export { BOOTSTRAP_TOKEN_IDENTIFIER, SETUP_TOKEN_PREFIX };

/** How long a boot-log `[bootstrap]` token stays valid before requiring a restart. */
export const BOOTSTRAP_TOKEN_TTL_SECONDS = 30 * 60;

/** Upper bound on presented bootstrap tokens before hashing (real token = 43 base64url chars). */
export const BOOTSTRAP_TOKEN_MAX_LENGTH = 256;

const BOOTSTRAP_TOKEN_BYTES = 32;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
// Compared against whenever no valid digest is present, so `timingSafeEqual`
// always compares two 32-byte digests along the same code path.
const PLACEHOLDER_DIGEST = createHash("sha256").update(randomBytes(BOOTSTRAP_TOKEN_BYTES)).digest();

/** Better-Auth's id for an email/password account (`Account.providerId`). */
const CREDENTIAL_PROVIDER_ID = "credential";

/**
 * The outcome of a bootstrap call. Only `ready` hands out a link.
 *
 * - `admin_exists`: an administrator exists. The bootstrap is over.
 * - `email_taken`: an account already uses the address. The bootstrap never
 *   promotes an existing account — whoever created it may hold its password,
 *   sessions, credentials or second factor.
 * - `ready`: `url` is a fresh one-time setup link for the address; every
 *   earlier link stops working.
 */
export type AdminBootstrapResult =
  | { kind: "admin_exists" }
  | { kind: "email_taken" }
  | { kind: "ready"; url: string; expiresAt: Date };

/** The display name a bootstrap admin starts with: the address's local part. */
export function bootstrapAdminName(email: string): string {
  const local = email.split("@")[0]?.trim() ?? "";
  return (local || "Admin").slice(0, 100);
}

/** The stored identifier for a raw setup token: only its hash is kept. */
export function setupTokenIdentifier(token: string): string {
  return `${SETUP_TOKEN_PREFIX}${createHash("sha256").update(token).digest("base64url")}`;
}

/**
 * The setup link: the web app's reset-password page in setup mode. Absolute
 * against the web origin (CORS_ORIGIN on split deployments), like the invite
 * links, so it lands on the app, not the API host.
 */
export function setupLinkUrl(token: string): string {
  const url = new URL(`/${DEFAULT_LOCALE}/reset-password`, env.CORS_ORIGIN || env.BETTER_AUTH_URL);
  url.searchParams.set("setup", "1");
  url.searchParams.set("token", token);
  return url.toString();
}

type Tx = Prisma.TransactionClient;

async function emailTaken(tx: Tx, email: string): Promise<boolean> {
  return (await tx.user.findUnique({ where: { email }, select: { id: true } })) !== null;
}

function deleteSetupLinks(tx: Tx) {
  return tx.verification.deleteMany({ where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } } });
}

function deleteBootstrapTokens(tx: Tx) {
  return tx.verification.deleteMany({ where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER } });
}

function sha256Digest(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

/**
 * Constant-time check of a presented boot-log bootstrap token against its
 * stored SHA-256 hex digest. Both sides are 32-byte buffers, so
 * `timingSafeEqual` runs unconditionally regardless of input length or
 * whether an active token exists.
 */
export function verifyBootstrapTokenDigest(
  candidate: unknown,
  storedHex: string | null | undefined,
): boolean {
  const presented =
    typeof candidate === "string" &&
    candidate.length > 0 &&
    candidate.length <= BOOTSTRAP_TOKEN_MAX_LENGTH
      ? candidate
      : "";
  const expected =
    typeof storedHex === "string" && SHA256_HEX_PATTERN.test(storedHex)
      ? Buffer.from(storedHex, "hex")
      : null;
  const equal = timingSafeEqual(sha256Digest(presented), expected ?? PLACEHOLDER_DIGEST);
  return equal && expected !== null && presented !== "";
}

/** Absolute URL of the browser first-admin setup page (`/$lang/setup`). */
export function bootstrapSetupUrl(locale: Locale = DEFAULT_LOCALE): string {
  return new URL(`/${locale}/setup`, env.CORS_ORIGIN || env.BETTER_AUTH_URL).toString();
}

/** Whether an unexpired boot-log `[bootstrap]` token currently exists. */
export async function hasActiveBootstrapToken(now = new Date()): Promise<boolean> {
  const row = await prisma.verification.findFirst({
    where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER, expiresAt: { gt: now } },
    orderBy: { createdAt: "desc" },
    select: { id: true },
  });
  return row !== null;
}

export type IssueBootstrapTokenResult =
  | { kind: "admin_exists" }
  | { kind: "issued"; expiresAt: Date };

/**
 * Startup step: when no active administrator exists, issue a short-lived
 * single-use `[bootstrap]` setup token, store ONLY its SHA-256 digest in
 * `Verification`, and print the plaintext token ONCE to stdout under the
 * `[bootstrap]` prefix.
 *
 * Replaces any earlier boot-log token (restarting the container while no
 * active admin exists prints a fresh token). Once an active admin exists,
 * purges any stale token and prints nothing.
 */
export async function issueBootstrapTokenIfNeeded(
  opts: {
    ttlSeconds?: number;
    now?: Date;
    setupUrl?: string;
    log?: (message: string) => void;
  } = {},
): Promise<IssueBootstrapTokenResult> {
  const ttlSeconds = opts.ttlSeconds ?? BOOTSTRAP_TOKEN_TTL_SECONDS;
  const now = opts.now ?? new Date();
  const log = opts.log ?? ((message: string) => console.info(message));

  const outcome = await prisma.$transaction(async (tx) => {
    await lockAdminGovernance(tx);
    if (await hasActiveAdministrator(tx)) {
      await deleteBootstrapTokens(tx);
      return { kind: "admin_exists" as const };
    }
    const token = randomBytes(BOOTSTRAP_TOKEN_BYTES).toString("base64url");
    const digestHex = sha256Digest(token).toString("hex");
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
    await deleteBootstrapTokens(tx);
    await tx.verification.create({
      data: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER, value: digestHex, expiresAt },
      select: { id: true },
    });
    return { kind: "issued" as const, token, expiresAt };
  });

  if (outcome.kind === "admin_exists") return outcome;

  const minutes = Math.max(1, Math.round(ttlSeconds / 60));
  const url = opts.setupUrl ?? bootstrapSetupUrl();
  log(
    [
      "[bootstrap] No administrator account exists yet. One-time first-admin setup token:",
      `[bootstrap]   ${outcome.token}`,
      `[bootstrap] Open ${url} in your browser and paste this token to create the first administrator.`,
      `[bootstrap] Valid for ${minutes} minutes, single-use, closed as soon as an admin exists, and replaced on every restart.`,
    ].join("\n"),
  );
  return { kind: "issued", expiresAt: outcome.expiresAt };
}

export type ClaimBootstrapAdminResult =
  | { kind: "claimed"; userId: string }
  | { kind: "invalid_token" }
  | { kind: "email_not_allowed" }
  | { kind: "email_taken" }
  | { kind: "password_too_short" | "password_too_long" };

/**
 * Spend the boot-log `[bootstrap]` token from the browser `/setup` page to
 * create the first administrator (email verified) with a password.
 *
 * Security invariants:
 *   - Constant-time SHA-256 digest check runs BEFORE password hashing, admin
 *     existence checks, allowlist checks, or email-taken checks, so a caller
 *     without the 256-bit token cannot burn scrypt CPU or probe emails/state.
 *   - Re-verifies the token, expiry, and `!hasActiveAdministrator` under
 *     `lockAdminGovernance`, then creates `User` + credential `Account` and
 *     deletes both boot-log and `SETUP_KEY` tokens in one transaction.
 *   - When `ADMIN_EMAILS` is non-empty, restricts the first admin to listed
 *     addresses (defense-in-depth when an operator explicitly set the allowlist);
 *     when empty (e.g. one-click Dokploy deploys), any valid email is accepted.
 *   - Never promotes an existing account (`email_taken`), and does not burn the
 *     token on fixable operator errors (`email_not_allowed`, `email_taken`,
 *     password policy).
 */
export async function claimBootstrapAdmin({
  token,
  name,
  email,
  password,
  locale,
  adminEmails = ADMIN_EMAILS,
  clock = () => new Date(),
}: {
  token: string;
  name: string;
  email: string;
  password: string;
  locale?: string;
  adminEmails?: ReadonlySet<string>;
  clock?: () => Date;
}): Promise<ClaimBootstrapAdminResult> {
  const live = await prisma.verification.findFirst({
    where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
    orderBy: { createdAt: "desc" },
    select: { value: true, expiresAt: true },
  });
  const tokenValid = verifyBootstrapTokenDigest(token, live?.value);
  if (!tokenValid || !live || live.expiresAt <= clock()) {
    return { kind: "invalid_token" };
  }

  // Imported on use: the router graph (and every test that loads it) must not
  // construct Better-Auth just because this module is reachable.
  const { auth } = await import("@wssp/auth");
  const authContext = await auth.$context;
  const { minPasswordLength, maxPasswordLength } = authContext.password.config;
  if (password.length < minPasswordLength) return { kind: "password_too_short" };
  if (password.length > maxPasswordLength) return { kind: "password_too_long" };

  // Hash outside the governance lock so scrypt never holds a DB lock.
  const passwordHash = await authContext.password.hash(password);
  const normalizedEmail = email.trim().toLowerCase();
  const trimmedName = name.trim().slice(0, 100);
  const resolvedLocale: Locale = isSupportedLocale(locale) ? locale : DEFAULT_LOCALE;

  try {
    return await prisma.$transaction(async (tx): Promise<ClaimBootstrapAdminResult> => {
      await lockAdminGovernance(tx);
      const current = await tx.verification.findFirst({
        where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
        orderBy: { createdAt: "desc" },
        select: { value: true, expiresAt: true },
      });
      const stillValid = verifyBootstrapTokenDigest(token, current?.value);
      if (!stillValid || !current || current.expiresAt <= clock()) {
        return { kind: "invalid_token" };
      }
      if (await hasActiveAdministrator(tx)) {
        await deleteBootstrapTokens(tx);
        await deleteSetupLinks(tx);
        return { kind: "invalid_token" };
      }
      if (adminEmails.size > 0 && !adminEmails.has(normalizedEmail)) {
        return { kind: "email_not_allowed" };
      }
      if (await emailTaken(tx, normalizedEmail)) {
        return { kind: "email_taken" };
      }
      const user = await tx.user.create({
        data: {
          email: normalizedEmail,
          name: trimmedName,
          emailVerified: true,
          role: "admin",
          locale: resolvedLocale,
        },
        select: { id: true },
      });
      await tx.account.create({
        data: {
          userId: user.id,
          providerId: CREDENTIAL_PROVIDER_ID,
          accountId: user.id,
          password: passwordHash,
        },
        select: { id: true },
      });
      await deleteBootstrapTokens(tx);
      await deleteSetupLinks(tx);
      return { kind: "claimed", userId: user.id };
    });
  } catch (err) {
    if (isPrismaUniqueViolation(err)) return { kind: "email_taken" };
    throw err;
  }
}

/**
 * Hand out a one-time setup link for `email`, replacing any earlier link.
 * `email` must already be normalized (trimmed, lowercased, validated) by the
 * caller. Writes no user: the admin is created when the link is spent.
 */
export async function bootstrapFirstAdmin(
  email: string,
  { ttlSeconds, now = new Date() }: { ttlSeconds: number; now?: Date },
): Promise<AdminBootstrapResult> {
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
  // 32 random bytes, URL-safe: the token rides in a URL.
  const token = randomBytes(32).toString("base64url");
  const outcome = await prisma.$transaction(async (tx) => {
    await lockAdminGovernance(tx);
    if (await hasActiveAdministrator(tx)) return "admin_exists" as const;
    if (await emailTaken(tx, email)) return "email_taken" as const;
    await deleteSetupLinks(tx);
    await tx.verification.create({
      data: { identifier: setupTokenIdentifier(token), value: email, expiresAt },
      select: { id: true },
    });
    return "issued" as const;
  });
  if (outcome !== "issued") return { kind: outcome };
  return { kind: "ready", url: setupLinkUrl(token), expiresAt };
}

export type ClaimFirstAdminResult =
  | { kind: "claimed"; userId: string }
  | { kind: "invalid_token" }
  | { kind: "password_too_short" | "password_too_long" };

/**
 * Spend a setup link: create the first admin (email verified) with its
 * password. Refused (`invalid_token`) for an unknown, expired or replaced
 * link, once an administrator exists, and when the address has been taken
 * since the link was issued.
 *
 * The password is checked against Better-Auth's length policy and hashed with
 * Better-Auth's own hasher, then written as the credential account Better-Auth
 * itself would create (`accountId` = user id), so sign-in, password change and
 * forgot-password all work on it as on any other account. The token is looked
 * up before hashing, so a caller without a live link cannot make the server
 * hash anything. Expiry is checked again with a fresh clock once the lock is
 * held. The new admin then enrols two-factor authentication on first sign-in
 * like every admin (FORCE_2FA_DEFAULTS).
 */
export async function claimFirstAdmin({
  token,
  newPassword,
  clock = () => new Date(),
}: {
  token: string;
  newPassword: string;
  clock?: () => Date;
}): Promise<ClaimFirstAdminResult> {
  const identifier = setupTokenIdentifier(token);
  const live = await prisma.verification.findFirst({
    where: { identifier, expiresAt: { gt: clock() } },
    select: { id: true },
  });
  if (!live) return { kind: "invalid_token" };

  // Imported on use: the router graph (and every test that loads it) must not
  // construct Better-Auth just because this module is reachable.
  const { auth } = await import("@wssp/auth");
  const authContext = await auth.$context;
  const { minPasswordLength, maxPasswordLength } = authContext.password.config;
  if (newPassword.length < minPasswordLength) return { kind: "password_too_short" };
  if (newPassword.length > maxPasswordLength) return { kind: "password_too_long" };
  // Hashed before the transaction: the slow step never holds the lock.
  const passwordHash = await authContext.password.hash(newPassword);

  try {
    return await prisma.$transaction(async (tx): Promise<ClaimFirstAdminResult> => {
      await lockAdminGovernance(tx);
      const link = await tx.verification.findFirst({
        where: { identifier, expiresAt: { gt: clock() } },
        select: { value: true },
      });
      if (!link) return { kind: "invalid_token" };
      const email = link.value;
      if ((await hasActiveAdministrator(tx)) || (await emailTaken(tx, email))) {
        return { kind: "invalid_token" };
      }
      const user = await tx.user.create({
        data: { email, name: bootstrapAdminName(email), emailVerified: true, role: "admin" },
        select: { id: true },
      });
      await tx.account.create({
        data: {
          userId: user.id,
          providerId: CREDENTIAL_PROVIDER_ID,
          accountId: user.id,
          password: passwordHash,
        },
        select: { id: true },
      });
      await deleteBootstrapTokens(tx);
      await deleteSetupLinks(tx);
      return { kind: "claimed", userId: user.id };
    });
  } catch (err) {
    // A sign-up for the same address committed after the check above.
    if (isPrismaUniqueViolation(err)) return { kind: "invalid_token" };
    throw err;
  }
}
