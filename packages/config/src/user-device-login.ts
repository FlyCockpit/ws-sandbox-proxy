import { z } from "zod";

/**
 * `wssp login` (user login) device authorization scope: the `user-login` token,
 * optionally followed by what the CLI requests (`wssp login --access write
 * --pools build,gpu --own-only --limit 3 --expires 90`), one space-separated
 * token each: `access:read|write`, `pools:<ref>[,<ref>…]` (pool ids or slugs),
 * `templates` (write access only), `own-only`, `limit:<n>`, `expires:<days>`.
 *
 * A request only pre-selects the approval page. The approver may narrow it;
 * a grant wider than the request needs the approver's explicit confirmation
 * (`userLoginGrantWidening`, enforced at approve). The minted key is always
 * exactly the approved grant.
 */
export const USER_DEVICE_LOGIN_SCOPE = "user-login";

/** Select both legacy and extended user-login device codes. */
export const userDeviceLoginScopeWhere = {
  OR: [
    { scope: USER_DEVICE_LOGIN_SCOPE },
    { scope: { startsWith: `${USER_DEVICE_LOGIN_SCOPE} ` } },
  ],
};

/** At most this many pools in one `wssp login --pools` request. */
export const USER_LOGIN_REQUEST_POOLS_MAX = 50;

/** A pool id or slug as `wssp login --pools` sends it. */
const POOL_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,190}$/;

export type UserLoginExpiryDays = (typeof USER_LOGIN_EXPIRY_DAYS)[number];

/** What `wssp login` asked for; every field is optional (absent: no request). */
export type UserLoginRequest = {
  access?: UserLoginAccess;
  templates?: true;
  /** Pool ids or slugs, distinct, in the CLI's order. */
  pools?: string[];
  ownSandboxesOnly?: true;
  maxLiveSandboxes?: number;
  expiresInDays?: UserLoginExpiryDays;
};

export function isUserLoginPoolRef(ref: string): boolean {
  return POOL_REF_PATTERN.test(ref);
}

function isExpiryDays(days: number): days is UserLoginExpiryDays {
  return (USER_LOGIN_EXPIRY_DAYS as readonly number[]).includes(days);
}

function wholeNumber(text: string): number | null {
  return /^[1-9]\d{0,5}$/.test(text) ? Number(text) : null;
}

/**
 * The request a stored `user-login` scope carries, or `null` when the scope is
 * not a well-formed user login (unknown or repeated token, bad value, extra
 * whitespace). `user-login` alone is the empty request.
 */
export function parseUserDeviceLoginScope(
  scope: string | null | undefined,
): UserLoginRequest | null {
  if (typeof scope !== "string") return null;
  const [head, ...tokens] = scope.split(" ");
  if (head !== USER_DEVICE_LOGIN_SCOPE) return null;
  const request: UserLoginRequest = {};
  const seen = new Set<string>();
  for (const token of tokens) {
    const separator = token.indexOf(":");
    const key = separator === -1 ? token : token.slice(0, separator);
    const value = separator === -1 ? null : token.slice(separator + 1);
    if (seen.has(key)) return null;
    seen.add(key);
    if (key === "own-only" && value === null) request.ownSandboxesOnly = true;
    else if (key === "templates" && value === null) request.templates = true;
    else if (key === "access" && (value === "read" || value === "write")) request.access = value;
    else if (key === "pools" && value !== null) {
      const pools = value.split(",");
      if (
        pools.length > USER_LOGIN_REQUEST_POOLS_MAX ||
        !pools.every(isUserLoginPoolRef) ||
        new Set(pools).size !== pools.length
      )
        return null;
      request.pools = pools;
    } else if (key === "limit" && value !== null) {
      const limit = wholeNumber(value);
      if (limit === null || limit > USER_LOGIN_MAX_LIVE_SANDBOXES) return null;
      request.maxLiveSandboxes = limit;
    } else if (key === "expires" && value !== null) {
      const days = wholeNumber(value);
      if (days === null || !isExpiryDays(days)) return null;
      request.expiresInDays = days;
    } else return null;
  }
  if (request.templates && request.access !== "write") return null;
  return request;
}

/** The scope `wssp login` sends for a request (inverse of `parseUserDeviceLoginScope`). */
export function userDeviceLoginScope(request: UserLoginRequest): string {
  const tokens = [USER_DEVICE_LOGIN_SCOPE];
  if (request.access) tokens.push(`access:${request.access}`);
  if (request.templates) tokens.push("templates");
  if (request.pools?.length) tokens.push(`pools:${request.pools.join(",")}`);
  if (request.ownSandboxesOnly) tokens.push("own-only");
  if (request.maxLiveSandboxes !== undefined) tokens.push(`limit:${request.maxLiveSandboxes}`);
  if (request.expiresInDays !== undefined) tokens.push(`expires:${request.expiresInDays}`);
  return tokens.join(" ");
}

export function isUserDeviceLoginScope(scope: string | null | undefined): boolean {
  return parseUserDeviceLoginScope(scope) !== null;
}

/** Active (unrevoked, unexpired) CLI-login keys one owner may hold. */
export const USER_LOGIN_ACTIVE_KEY_LIMIT = 20;
export const USER_LOGIN_EXPIRY_DAYS = [1, 7, 30, 90] as const;
export const USER_LOGIN_DEFAULT_EXPIRY_DAYS = 30;
export const USER_LOGIN_DEFAULT_NAME = "wssp login";
export const USER_LOGIN_MAX_LIVE_SANDBOXES = 1000;
export const USER_LOGIN_POOL_IDS_MAX = 200;

/** `read`: list and read sandboxes, command output and files; no writes. */
export const USER_LOGIN_READ_SCOPES = [
  "hosts:read",
  "pools:read",
  "templates:read",
  "sandboxes:read",
  "commands:read",
  "files:read",
  "operations:read",
] as const;

/**
 * `write`: read plus sandbox lifecycle, commands, file writes, cancellation,
 * preview tunnels and CLI shells (`sandboxes:connect`). Template writes/builds
 * only when the approver opts in. Never host access, webhooks or CLI-login
 * (`credentials:*`) scopes.
 */
export const USER_LOGIN_WRITE_SCOPES = [
  ...USER_LOGIN_READ_SCOPES,
  "sandboxes:create",
  "sandboxes:manage",
  "sandboxes:destroy",
  "commands:execute",
  "files:write",
  "operations:cancel",
  "sandboxes:tunnel",
  "sandboxes:connect",
] as const;

export type UserLoginAccess = "read" | "write";

/** Optional template authoring, granted only with write access and approver opt-in. */
export const USER_LOGIN_TEMPLATE_SCOPES = ["templates:write", "templates:build"] as const;

export function userLoginScopes(access: UserLoginAccess, templates: boolean): readonly string[] {
  if (access === "read") return USER_LOGIN_READ_SCOPES;
  return templates
    ? [...USER_LOGIN_WRITE_SCOPES, ...USER_LOGIN_TEMPLATE_SCOPES]
    : USER_LOGIN_WRITE_SCOPES;
}

/** The grant an approver chose, stored on `DeviceCode.loginGrant` and re-validated at mint. */
export const userLoginGrantSchema = z
  .object({
    access: z.enum(["read", "write"]),
    templates: z.boolean().default(false),
    poolMode: z.enum(["ALL_USABLE", "SELECTED"]),
    poolIds: z.array(z.string().min(1).max(191)).max(USER_LOGIN_POOL_IDS_MAX),
    ownSandboxesOnly: z.boolean(),
    maxLiveSandboxes: z.number().int().min(1).max(USER_LOGIN_MAX_LIVE_SANDBOXES).nullable(),
    expiresInDays: z.union([z.literal(1), z.literal(7), z.literal(30), z.literal(90)]),
    name: z.string().trim().min(1).max(120),
  })
  .strict()
  .superRefine((grant, ctx) => {
    if (grant.templates && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["templates"],
        message: "Template authoring requires write access.",
      });
    if (grant.poolMode === "ALL_USABLE" && grant.poolIds.length > 0)
      ctx.addIssue({
        code: "custom",
        path: ["poolIds"],
        message: "All-usable logins cannot select pools.",
      });
    if (grant.poolMode === "SELECTED" && grant.poolIds.length === 0)
      ctx.addIssue({
        code: "custom",
        path: ["poolIds"],
        message: "Select at least one pool.",
      });
    if (new Set(grant.poolIds).size !== grant.poolIds.length)
      ctx.addIssue({ code: "custom", path: ["poolIds"], message: "Pools must be distinct." });
  });

export type UserLoginGrant = z.infer<typeof userLoginGrantSchema>;

/** A part of a grant that gives more than `wssp login` asked for. */
export type UserLoginWidening =
  | "access"
  | "templates"
  | "pools"
  | "ownSandboxesOnly"
  | "maxLiveSandboxes"
  | "expiresInDays";

/**
 * Where `grant` gives more than `request`. `requestedPoolIds`: the ids the
 * request's pool refs resolved to for this approver (`null` when the request
 * named no pools). Template authoring always needs confirmation when not
 * requested; other fields left out never count as widened.
 */
export function userLoginGrantWidening(
  request: UserLoginRequest,
  grant: UserLoginGrant,
  requestedPoolIds: readonly string[] | null,
): UserLoginWidening[] {
  const widened: UserLoginWidening[] = [];
  if (grant.templates && !request.templates) widened.push("templates");
  if (request.access === "read" && grant.access === "write") widened.push("access");
  if (
    request.pools !== undefined &&
    (grant.poolMode === "ALL_USABLE" ||
      grant.poolIds.some((id) => !(requestedPoolIds ?? []).includes(id)))
  )
    widened.push("pools");
  if (request.ownSandboxesOnly && !grant.ownSandboxesOnly) widened.push("ownSandboxesOnly");
  if (
    request.maxLiveSandboxes !== undefined &&
    (grant.maxLiveSandboxes === null || grant.maxLiveSandboxes > request.maxLiveSandboxes)
  )
    widened.push("maxLiveSandboxes");
  if (request.expiresInDays !== undefined && grant.expiresInDays > request.expiresInDays)
    widened.push("expiresInDays");
  return widened;
}
