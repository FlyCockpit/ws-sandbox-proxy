import { isAdminRole } from "./roles";

/**
 * The shared, dependency-free core of the forced-2FA policy.
 *
 * Both enforcement sides import from here so they cannot drift:
 *  - server: `packages/api/src/lib/two-factor-policy.ts` (adds the DB read +
 *    TTL cache, and is what `requireRequiredTwoFactor` and the shared admin
 *    gate `isAdminSessionAuthorized` consult).
 *  - client: `apps/web/src/utils/two-factor-policy.ts` (adds the
 *    `settings.getAll` map, and is what the `_auth` route guard, the admin
 *    2FA nudge, and the admin navigation mirror consult). The `/admin` route
 *    guard asks the server gate itself.
 *
 * Nothing here touches Prisma or the network — it is pure so both sides can
 * unit-test the same rules.
 */

/**
 * `data.code` of the FORBIDDEN error a sensitive browser procedure throws when
 * the caller must enroll in 2FA first. The web app keys its "go enroll"
 * redirect on this code, never on the message text.
 */
export const TWO_FACTOR_REQUIRED_ERROR_CODE = "auth.two_factor_required";

/**
 * `data.code` of the FORBIDDEN error a sensitive browser procedure throws while
 * the account still has an admin-set temporary password (`mustChangePassword`).
 * Takes precedence over {@link TWO_FACTOR_REQUIRED_ERROR_CODE}.
 */
export const PASSWORD_CHANGE_REQUIRED_ERROR_CODE = "auth.password_change_required";

export const FORCE_2FA_PUBLIC_USERS_SETTING_KEY = "force2faPublicUsers";
export const FORCE_2FA_INTERNAL_USERS_SETTING_KEY = "force2faInternalUsers";

export const FORCE_2FA_SETTING_KEYS = [
  FORCE_2FA_PUBLIC_USERS_SETTING_KEY,
  FORCE_2FA_INTERNAL_USERS_SETTING_KEY,
] as const;

export type ForceTwoFactorSettingKey = (typeof FORCE_2FA_SETTING_KEYS)[number];

/**
 * Effective value when the AppSetting row is ABSENT — the single source of
 * truth for "what does a freshly deployed app do".
 *
 * Internal (admin) users default to **required**: the admin account is the
 * whole security boundary, so a phishable password alone must not own the
 * deployment. Public users default to unforced; requiring a second factor of
 * every visitor is a product decision, not a safe default.
 *
 * Writing the row explicitly always wins — `"false"` turns enforcement off.
 * Do not weaken the internal default without an explicit user request (see
 * AGENTS.md § Agent Safety Rules).
 */
export const FORCE_2FA_DEFAULTS = {
  [FORCE_2FA_PUBLIC_USERS_SETTING_KEY]: false,
  [FORCE_2FA_INTERNAL_USERS_SETTING_KEY]: true,
} as const satisfies Record<ForceTwoFactorSettingKey, boolean>;

/**
 * Enrollment grace window, measured from `User.createdAt`.
 *
 * Because the internal default is "required", the very first admin to sign up
 * would otherwise be locked out of the dashboard before they ever saw the
 * enrollment screen. Inside this window an admin without a second factor still
 * passes the forced-2FA check (and is nudged, loudly, with the deadline);
 * outside it the ordinary rejection applies.
 *
 * The grace covers the forced-2FA check ONLY. Email verification and role
 * checks are never graced.
 */
export const TWO_FACTOR_ENROLLMENT_GRACE_MS = 24 * 60 * 60 * 1000;

/**
 * Passwordless TOTP enrollment is off: every account is email/password, so
 * Better Auth must confirm the credential password before issuing TOTP
 * secrets. Do not flip this on without a passwordless sign-in path.
 */
export const TWO_FACTOR_ALLOW_PASSWORDLESS_ENROLLMENT = false;

const TWO_FACTOR_IMAGE_PATH = "/pwa-512x512.png";

/**
 * Normalize the deployment display name for the TOTP `otpauth://` issuer and
 * label prefix.
 *
 * Authenticator apps match brand names and icons on the issuer string (a short
 * slug like "wssp" collides with unrelated organizations), so callers pass the
 * deployment's configured display name (`resolveAppName()`), never a slug. The
 * Key URI format uses `:` to separate `<issuer>:<account>` in the path label,
 * so colons and control characters are normalized away.
 */
export function resolveTwoFactorIssuer(displayName: string, fallback = "WS Sandbox Proxy"): string {
  const normalized = displayName
    .replace(/[:\p{Cc}]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  return normalized || fallback;
}

/**
 * Resolve the absolute logo PNG URL (`<origin>/pwa-512x512.png`) for the
 * `otpauth://` `image` query parameter. Prefers the public web origin
 * (`CORS_ORIGIN` on split-origin deploys) over `BETTER_AUTH_URL`, matching
 * `deviceVerificationUri`.
 */
export function resolveTwoFactorImageUrl(
  apiOrigin: string,
  webOrigin?: string,
): string | undefined {
  const base = webOrigin?.trim() || apiOrigin.trim();
  if (!base) return undefined;
  try {
    const parsed = new URL(TWO_FACTOR_IMAGE_PATH, base);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Attach (or replace) the `image` query parameter on an `otpauth://totp/...`
 * URI in one shared place, preserving `%20` percent-encoding for spaces across
 * every query parameter instead of `URLSearchParams`'s `+` form encoding.
 */
export function withTwoFactorTotpImage(totpURI: string, imageUrl: string | undefined): string {
  if (!imageUrl) return totpURI;
  let normalizedImage: string;
  try {
    const parsedImage = new URL(imageUrl);
    if (parsedImage.protocol !== "https:" && parsedImage.protocol !== "http:") return totpURI;
    normalizedImage = parsedImage.href;
  } catch {
    return totpURI;
  }
  try {
    const parsed = new URL(totpURI);
    if (parsed.protocol !== "otpauth:" || parsed.host !== "totp") return totpURI;
    parsed.searchParams.set("image", normalizedImage);
    const query = [...parsed.searchParams.entries()]
      .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
      .join("&");
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}?${query}${parsed.hash}`;
  } catch {
    return totpURI;
  }
}

export function forcedTwoFactorSettingKeyForRole(role: unknown): ForceTwoFactorSettingKey {
  return isAdminRole(role)
    ? FORCE_2FA_INTERNAL_USERS_SETTING_KEY
    : FORCE_2FA_PUBLIC_USERS_SETTING_KEY;
}

/** Resolve a stored AppSetting value, falling back to {@link FORCE_2FA_DEFAULTS}. */
export function isForcedTwoFactorEnabled(
  key: ForceTwoFactorSettingKey,
  storedValue: string | undefined | null,
): boolean {
  if (storedValue === undefined || storedValue === null) return FORCE_2FA_DEFAULTS[key];
  return storedValue === "true";
}

export type TwoFactorPolicyUser = {
  twoFactorEnabled?: boolean | null;
  /** `User.createdAt` — a Date, an ISO string, or epoch milliseconds. */
  createdAt?: Date | string | number | null;
};

function toEpochMs(value: Date | string | number | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  const ms = value instanceof Date ? value.getTime() : new Date(value).getTime();
  return Number.isFinite(ms) ? ms : null;
}

/**
 * End of the enrollment grace window, or `null` when `createdAt` is missing or
 * unreadable. A null result is treated as "no grace" everywhere — the
 * fail-closed direction.
 */
export function twoFactorEnrollmentGraceEndsAt(
  createdAt: Date | string | number | null | undefined,
): number | null {
  const createdAtMs = toEpochMs(createdAt);
  return createdAtMs === null ? null : createdAtMs + TWO_FACTOR_ENROLLMENT_GRACE_MS;
}

export function isWithinTwoFactorEnrollmentGrace(
  createdAt: Date | string | number | null | undefined,
  now: number = Date.now(),
): boolean {
  const endsAt = twoFactorEnrollmentGraceEndsAt(createdAt);
  return endsAt !== null && now < endsAt;
}

/**
 * The rule itself: an enrolled user always passes; an unenrolled one passes
 * only when the policy does not apply to them, or while they are still inside
 * the enrollment grace window.
 */
export function isTwoFactorRequirementSatisfied(
  user: TwoFactorPolicyUser,
  forced: boolean,
  now: number = Date.now(),
): boolean {
  if (user.twoFactorEnabled) return true;
  if (!forced) return true;
  return isWithinTwoFactorEnrollmentGrace(user.createdAt, now);
}
