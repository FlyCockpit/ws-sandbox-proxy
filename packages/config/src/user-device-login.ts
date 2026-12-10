import { z } from "zod";
import { DISPLAY_NAME_MAX, displayText } from "./display-text";

/**
 * `wssp login` (user login) device authorization scope: the `user-login` token,
 * optionally followed by what the CLI requests (`wssp login --access write
 * --pools build,gpu --own-only --limit 3 --expires 90`), one space-separated
 * token each: `access:read|write`, `pools:<ref>[,<ref>…]` (pool ids or slugs),
 * `templates` (write access only), `templates-retire` (write access only),
 * `credentials:<perm>[,<perm>…]` (`read`, `write`; write access only),
 * `credentials-use:<ref>[,<ref>…]` or `credentials-use-all` (write access only),
 * `own-only`, `limit:<n>`, `expires:<days>`.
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

/** At most this many logins in one `wssp login --credentials use:<login>…` request. */
export const USER_LOGIN_REQUEST_CREDENTIALS_MAX = 50;

/** A pool id or slug as `wssp login --pools` sends it. */
const POOL_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,190}$/;

export type UserLoginExpiryDays = (typeof USER_LOGIN_EXPIRY_DAYS)[number];

export const USER_LOGIN_CREDENTIAL_ACCESS = ["read", "write"] as const;
export type UserLoginCredentialAccess = (typeof USER_LOGIN_CREDENTIAL_ACCESS)[number];

export const USER_LOGIN_CREDENTIAL_USE_MODES = ["none", "selected", "all"] as const;
export type UserLoginCredentialUseMode = (typeof USER_LOGIN_CREDENTIAL_USE_MODES)[number];

/** What `wssp login` asked for; every field is optional (absent: no request). */
export type UserLoginRequest = {
  access?: UserLoginAccess;
  templates?: true;
  templatesRetire?: true;
  /** Distinct metadata/management credential permissions requested (`read`, `write`). */
  credentials?: UserLoginCredentialAccess[];
  /** Requested `credentials:use` scope: explicit `"all"` or distinct login ids/names. */
  credentialsUse?: "all" | string[];
  /** Pool ids or slugs, distinct, in the CLI's order. */
  pools?: string[];
  ownSandboxesOnly?: true;
  maxLiveSandboxes?: number;
  expiresInDays?: UserLoginExpiryDays;
};

function isCredentialAccess(value: string): value is UserLoginCredentialAccess {
  return (USER_LOGIN_CREDENTIAL_ACCESS as readonly string[]).includes(value);
}

export function isUserLoginPoolRef(ref: string): boolean {
  return POOL_REF_PATTERN.test(ref);
}

/** A login id or name as `wssp login --credentials use:<login>` names it. */
export function isUserLoginCredentialRef(ref: string): boolean {
  if (ref.length === 0 || ref.length > 191 || ref.trim() !== ref) return false;
  for (let i = 0; i < ref.length; i += 1) {
    const code = ref.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

function encodeCredentialRef(ref: string): string {
  return encodeURIComponent(ref).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function decodeCredentialRef(raw: string): string | null {
  if (raw.length === 0) return null;
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) return null;
  }
  try {
    const decoded = decodeURIComponent(raw);
    return isUserLoginCredentialRef(decoded) ? decoded : null;
  } catch {
    return null;
  }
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
    else if (key === "templates-retire" && value === null) request.templatesRetire = true;
    else if (key === "credentials" && value !== null) {
      const perms = value.split(",");
      if (
        perms.length === 0 ||
        perms.length > USER_LOGIN_CREDENTIAL_ACCESS.length ||
        !perms.every(isCredentialAccess) ||
        new Set(perms).size !== perms.length
      )
        return null;
      request.credentials = perms;
    } else if (key === "credentials-use-all" && value === null) {
      if (request.credentialsUse !== undefined) return null;
      request.credentialsUse = "all";
    } else if (key === "credentials-use" && value !== null) {
      if (request.credentialsUse !== undefined) return null;
      const rawRefs = value.split(",");
      if (rawRefs.length === 0 || rawRefs.length > USER_LOGIN_REQUEST_CREDENTIALS_MAX) return null;
      const refs: string[] = [];
      for (const raw of rawRefs) {
        const decoded = decodeCredentialRef(raw);
        if (decoded === null) return null;
        refs.push(decoded);
      }
      if (new Set(refs).size !== refs.length) return null;
      request.credentialsUse = refs;
    } else if (key === "access" && (value === "read" || value === "write")) request.access = value;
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
  if (
    (request.templates ||
      request.templatesRetire ||
      request.credentials?.length ||
      request.credentialsUse !== undefined) &&
    request.access !== "write"
  )
    return null;
  return request;
}

/** The scope `wssp login` sends for a request (inverse of `parseUserDeviceLoginScope`). */
export function userDeviceLoginScope(request: UserLoginRequest): string {
  const tokens = [USER_DEVICE_LOGIN_SCOPE];
  if (request.access) tokens.push(`access:${request.access}`);
  if (request.templates) tokens.push("templates");
  if (request.templatesRetire) tokens.push("templates-retire");
  if (request.credentials?.length) {
    const ordered = USER_LOGIN_CREDENTIAL_ACCESS.filter((perm) =>
      request.credentials?.includes(perm),
    );
    if (ordered.length > 0) tokens.push(`credentials:${ordered.join(",")}`);
  }
  if (request.credentialsUse === "all") tokens.push("credentials-use-all");
  else if (request.credentialsUse?.length)
    tokens.push(`credentials-use:${request.credentialsUse.map(encodeCredentialRef).join(",")}`);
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
export const USER_LOGIN_CREDENTIAL_IDS_MAX = 200;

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
 * preview tunnels and CLI shells (`sandboxes:connect`). Template authoring,
 * template retirement, and CLI-login (`credentials:*`) scopes are granted only
 * when the approver opts in. Never host access or webhooks.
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

/** Optional template archive/retire/delete, granted only with write access and approver opt-in. */
export const USER_LOGIN_TEMPLATE_RETIRE_SCOPES = ["templates:retire"] as const;

/** Optional CLI-login scopes, each granted separately only with write access and approver opt-in. */
export const USER_LOGIN_CREDENTIAL_SCOPES = {
  read: "credentials:read",
  write: "credentials:write",
  use: "credentials:use",
} as const;

export type UserLoginScopeOptions = {
  templates?: boolean;
  templatesRetire?: boolean;
  credentialsRead?: boolean;
  credentialsWrite?: boolean;
  credentialsUse?: boolean | UserLoginCredentialUseMode;
};

export function userLoginScopes(
  access: UserLoginAccess,
  options: UserLoginScopeOptions | boolean = {},
): readonly string[] {
  if (access === "read") return USER_LOGIN_READ_SCOPES;
  const opts: UserLoginScopeOptions =
    typeof options === "boolean" ? { templates: options } : options;
  const scopes: string[] = [...USER_LOGIN_WRITE_SCOPES];
  if (opts.templates) scopes.push(...USER_LOGIN_TEMPLATE_SCOPES);
  if (opts.templatesRetire) scopes.push(...USER_LOGIN_TEMPLATE_RETIRE_SCOPES);
  if (opts.credentialsRead) scopes.push(USER_LOGIN_CREDENTIAL_SCOPES.read);
  if (opts.credentialsWrite) scopes.push(USER_LOGIN_CREDENTIAL_SCOPES.write);
  if (opts.credentialsUse && opts.credentialsUse !== "none")
    scopes.push(USER_LOGIN_CREDENTIAL_SCOPES.use);
  return scopes;
}

/** The grant an approver chose, stored on `DeviceCode.loginGrant` and re-validated at mint. */
export const userLoginGrantSchema = z
  .object({
    access: z.enum(["read", "write"]),
    templates: z.boolean().default(false),
    templatesRetire: z.boolean().default(false),
    credentialsRead: z.boolean().default(false),
    credentialsWrite: z.boolean().default(false),
    credentialsUse: z.enum(USER_LOGIN_CREDENTIAL_USE_MODES).default("none"),
    credentialIds: z
      .array(z.string().min(1).max(191))
      .max(USER_LOGIN_CREDENTIAL_IDS_MAX)
      .default([]),
    poolMode: z.enum(["ALL_USABLE", "SELECTED"]),
    poolIds: z.array(z.string().min(1).max(191)).max(USER_LOGIN_POOL_IDS_MAX),
    ownSandboxesOnly: z.boolean(),
    maxLiveSandboxes: z.number().int().min(1).max(USER_LOGIN_MAX_LIVE_SANDBOXES).nullable(),
    expiresInDays: z.union([z.literal(1), z.literal(7), z.literal(30), z.literal(90)]),
    name: displayText(DISPLAY_NAME_MAX.keyName),
  })
  .strict()
  .superRefine((grant, ctx) => {
    if (grant.templates && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["templates"],
        message: "Template authoring requires write access.",
      });
    if (grant.templatesRetire && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["templatesRetire"],
        message: "Archiving, retiring and deleting templates requires write access.",
      });
    if (grant.credentialsRead && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["credentialsRead"],
        message: "Credential access requires write access.",
      });
    if (grant.credentialsWrite && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["credentialsWrite"],
        message: "Credential access requires write access.",
      });
    if (grant.credentialsUse !== "none" && grant.access !== "write")
      ctx.addIssue({
        code: "custom",
        path: ["credentialsUse"],
        message: "Credential access requires write access.",
      });
    if (grant.credentialsUse !== "selected" && grant.credentialIds.length > 0)
      ctx.addIssue({
        code: "custom",
        path: ["credentialIds"],
        message: "Selected logins apply only to a login allowlist.",
      });
    if (grant.credentialsUse === "selected" && grant.credentialIds.length === 0)
      ctx.addIssue({
        code: "custom",
        path: ["credentialIds"],
        message: "Select at least one login.",
      });
    if (new Set(grant.credentialIds).size !== grant.credentialIds.length)
      ctx.addIssue({
        code: "custom",
        path: ["credentialIds"],
        message: "Logins must be distinct.",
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
  | "templatesRetire"
  | "credentialsRead"
  | "credentialsWrite"
  | "credentialsUse"
  | "pools"
  | "ownSandboxesOnly"
  | "maxLiveSandboxes"
  | "expiresInDays";

/**
 * Where `grant` gives more than `request`. `requestedPoolIds`: the ids the
 * request's pool refs resolved to for this approver (`null` when the request
 * named no pools). `requestedCredentialIds`: the ids the request's login refs
 * resolved to (`null` when the request did not name specific logins).
 * Write-only opt-ins (template authoring, template retirement and credential
 * scopes) always need confirmation when not requested; other fields left out
 * never count as widened.
 */
export function userLoginGrantWidening(
  request: UserLoginRequest,
  grant: UserLoginGrant,
  requestedPoolIds: readonly string[] | null,
  requestedCredentialIds: readonly string[] | null = null,
): UserLoginWidening[] {
  const widened: UserLoginWidening[] = [];
  if (grant.templates && !request.templates) widened.push("templates");
  if (grant.templatesRetire && !request.templatesRetire) widened.push("templatesRetire");
  if (grant.credentialsRead && !request.credentials?.includes("read"))
    widened.push("credentialsRead");
  if (grant.credentialsWrite && !request.credentials?.includes("write"))
    widened.push("credentialsWrite");
  if (grant.credentialsUse === "all") {
    if (request.credentialsUse !== "all") widened.push("credentialsUse");
  } else if (grant.credentialsUse === "selected") {
    if (
      request.credentialsUse === undefined ||
      (Array.isArray(request.credentialsUse) &&
        grant.credentialIds.some((id) => !(requestedCredentialIds ?? []).includes(id)))
    )
      widened.push("credentialsUse");
  }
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
