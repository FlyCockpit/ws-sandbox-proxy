import {
  isUserLoginCredentialRef,
  isUserLoginPoolRef,
  USER_LOGIN_CREDENTIAL_ACCESS,
  USER_LOGIN_DEFAULT_EXPIRY_DAYS,
  USER_LOGIN_DEFAULT_NAME,
  USER_LOGIN_MAX_LIVE_SANDBOXES,
  USER_LOGIN_REQUEST_CREDENTIALS_MAX,
  USER_LOGIN_REQUEST_POOLS_MAX,
  type UserLoginGrant,
  type UserLoginRequest,
  userLoginGrantSchema,
} from "@wssp/config/user-device-login";

import type { TFunction } from "i18next";
import { z } from "zod";

import { isolateDisplayList } from "@/i18n/interpolation";

/**
 * The `wssp login` approval form's draft. Inputs keep their raw text (the
 * live-sandbox limit and expiry are strings); `userLoginGrantFromDraft` turns
 * the draft into exactly the grant the approve endpoint accepts.
 */
export type UserLoginDraft = {
  name: string;
  access: UserLoginGrant["access"] | "";
  templates: boolean;
  templatesRetire: boolean;
  credentialsRead: boolean;
  credentialsWrite: boolean;
  credentialsUse: UserLoginGrant["credentialsUse"];
  credentialIds: string[];
  poolMode: UserLoginGrant["poolMode"];
  poolIds: string[];
  ownSandboxesOnly: boolean;
  /** Empty means no limit. */
  maxLiveSandboxes: string;
  expiresInDays: string;
};

export const DEFAULT_USER_LOGIN_DRAFT: UserLoginDraft = {
  name: USER_LOGIN_DEFAULT_NAME,
  access: "",
  templates: false,
  templatesRetire: false,
  credentialsRead: false,
  credentialsWrite: false,
  credentialsUse: "none",
  credentialIds: [],
  poolMode: "ALL_USABLE",
  poolIds: [],
  ownSandboxesOnly: false,
  maxLiveSandboxes: "",
  expiresInDays: String(USER_LOGIN_DEFAULT_EXPIRY_DAYS),
};

/** A whole positive decimal number, or `undefined` for anything else. */
function wholeNumber(text: string): number | undefined {
  const trimmed = text.trim();
  return /^\d+$/.test(trimmed) ? Number(trimmed) : undefined;
}

/** `null` for an empty limit, `undefined` for one that is not a whole number. */
export function draftMaxLiveSandboxes(text: string): number | null | undefined {
  return text.trim() === "" ? null : wholeNumber(text);
}

/**
 * The grant a draft asks for, or `null` when it would not parse. Pools are sent
 * only for SELECTED and logins only for `credentialsUse: "selected"` (a hidden
 * selection never leaks into an all-pools or all-logins grant).
 */
export function userLoginGrantFromDraft(draft: UserLoginDraft): UserLoginGrant | null {
  const maxLiveSandboxes = draftMaxLiveSandboxes(draft.maxLiveSandboxes);
  if (maxLiveSandboxes === undefined) return null;
  const parsed = userLoginGrantSchema.safeParse({
    access: draft.access,
    templates: draft.templates,
    templatesRetire: draft.templatesRetire,
    credentialsRead: draft.credentialsRead,
    credentialsWrite: draft.credentialsWrite,
    credentialsUse: draft.credentialsUse,
    credentialIds: draft.credentialsUse === "selected" ? draft.credentialIds : [],
    poolMode: draft.poolMode,
    poolIds: draft.poolMode === "SELECTED" ? draft.poolIds : [],
    ownSandboxesOnly: draft.ownSandboxesOnly,
    maxLiveSandboxes,
    expiresInDays: wholeNumber(draft.expiresInDays),
    name: draft.name,
  });
  return parsed.success ? parsed.data : null;
}

/**
 * Why a chosen-access draft has no grant yet, so the approval summary always
 * says what is missing instead of going blank (an empty "selected" list must
 * never read as "approves nothing" or as "approves everything").
 */
export type UserLoginDraftGap = "credentials" | "pools" | "invalid";

export function userLoginDraftGap(draft: UserLoginDraft): UserLoginDraftGap | null {
  if (draft.access === "" || userLoginGrantFromDraft(draft)) return null;
  if (draft.credentialsUse === "selected" && draft.credentialIds.length === 0) return "credentials";
  if (draft.poolMode === "SELECTED" && draft.poolIds.length === 0) return "pools";
  return "invalid";
}

/** Narrow wire summary, parsed defensively while the router rolls out `requested`. */
const requestedSchema = z.object({
  access: z.enum(["read", "write"]).optional(),
  templates: z.literal(true).optional(),
  templatesRetire: z.literal(true).optional(),
  credentials: z
    .array(z.enum(USER_LOGIN_CREDENTIAL_ACCESS))
    .max(USER_LOGIN_CREDENTIAL_ACCESS.length)
    .refine((items) => new Set(items).size === items.length)
    .optional(),
  credentialsUse: z
    .union([
      z.literal("all"),
      z
        .array(
          z.object({
            ref: z.string().refine(isUserLoginCredentialRef),
            credential: z.object({ id: z.string(), name: z.string() }).nullable(),
          }),
        )
        .max(USER_LOGIN_REQUEST_CREDENTIALS_MAX),
    ])
    .optional(),
  pools: z
    .array(
      z.object({
        ref: z.string().refine(isUserLoginPoolRef),
        pool: z
          .object({
            id: z.string(),
            slug: z.string(),
            label: z.string(),
            ownerName: z.string().nullable(),
          })
          .nullable(),
      }),
    )
    .max(USER_LOGIN_REQUEST_POOLS_MAX)
    .optional(),
  ownSandboxesOnly: z.literal(true).optional(),
  maxLiveSandboxes: z.number().int().min(1).max(USER_LOGIN_MAX_LIVE_SANDBOXES).optional(),
  expiresInDays: z.union([z.literal(1), z.literal(7), z.literal(30), z.literal(90)]).optional(),
});
export type UserLoginRequested = z.infer<typeof requestedSchema>;

export function parseUserLoginRequested(value: unknown): UserLoginRequested | undefined {
  const parsed = requestedSchema.safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

export function resolvedRequestedPoolIds(requested?: UserLoginRequested): string[] | null {
  return requested?.pools
    ? [...new Set(requested.pools.flatMap(({ pool }) => (pool ? [pool.id] : [])))]
    : null;
}

export function resolvedRequestedCredentialIds(requested?: UserLoginRequested): string[] | null {
  return Array.isArray(requested?.credentialsUse)
    ? [
        ...new Set(
          requested.credentialsUse.flatMap(({ credential }) => (credential ? [credential.id] : [])),
        ),
      ]
    : null;
}

export function requestAsUserLoginRequest(requested?: UserLoginRequested): UserLoginRequest {
  const { pools, credentialsUse, ...rest } = requested ?? {};
  return {
    ...rest,
    ...(pools ? { pools: pools.map(({ ref }) => ref) } : {}),
    ...(credentialsUse === "all"
      ? { credentialsUse: "all" as const }
      : credentialsUse
        ? { credentialsUse: credentialsUse.map(({ ref }) => ref) }
        : {}),
  };
}

/**
 * Initial form draft from the CLI request. Template retirement and every
 * credential opt-in are NEVER preselected (owner 12-09): the approver checks
 * each one on the approval page, where the "requested" badge shows what the CLI
 * asked for. Requested logins only prefill the picker, which stays hidden and
 * unsent until the approver chooses "Selected tool sign-ins".
 */
export function draftFromRequest(requested?: UserLoginRequested): UserLoginDraft {
  const write = requested?.access === "write";
  const requestedAllowlist = write && Array.isArray(requested?.credentialsUse);
  return {
    ...DEFAULT_USER_LOGIN_DRAFT,
    access: requested?.access ?? DEFAULT_USER_LOGIN_DRAFT.access,
    templates: write && requested.templates === true,
    credentialIds: requestedAllowlist ? (resolvedRequestedCredentialIds(requested) ?? []) : [],
    poolMode: requested?.pools ? "SELECTED" : "ALL_USABLE",
    poolIds: resolvedRequestedPoolIds(requested) ?? [],
    ownSandboxesOnly: requested?.ownSandboxesOnly ?? false,
    maxLiveSandboxes:
      requested?.maxLiveSandboxes === undefined ? "" : String(requested.maxLiveSandboxes),
    expiresInDays: String(requested?.expiresInDays ?? USER_LOGIN_DEFAULT_EXPIRY_DAYS),
  };
}

/** Shared by the live review and success card so every approved restriction is visible. */
export function userLoginGrantSummary(
  t: TFunction<"auth">,
  grant: UserLoginGrant,
  poolNames: ReadonlyMap<string, string> = new Map(),
  credentialNames: ReadonlyMap<string, string> = new Map(),
): string {
  const pools = grant.poolIds.map((id) => poolNames.get(id) ?? id);
  const logins = grant.credentialIds.map((id) => credentialNames.get(id) ?? id);
  const parts = [
    t(`device.user.access.${grant.access}`),
    t(grant.templates ? "device.user.templates" : "device.user.noTemplates"),
  ];
  if (grant.templatesRetire) parts.push(t("device.user.templatesRetire"));
  if (grant.credentialsRead) parts.push(t("device.user.credentialsRead"));
  if (grant.credentialsWrite) parts.push(t("device.user.credentialsWrite"));
  if (grant.credentialsUse === "selected")
    parts.push(
      t("device.user.summaryCredentialsUseSelected", { logins: isolateDisplayList(logins, ", ") }),
    );
  else if (grant.credentialsUse === "all") parts.push(t("device.user.summaryCredentialsUseAll"));
  parts.push(
    grant.poolMode === "ALL_USABLE"
      ? t("device.user.poolMode.ALL_USABLE")
      : t("device.user.summaryPools", { pools: isolateDisplayList(pools, ", ") }),
    grant.ownSandboxesOnly
      ? t("device.user.ownSandboxesOnly")
      : t("device.user.summaryAllSandboxes"),
    grant.maxLiveSandboxes !== null
      ? t("device.user.requestLimit", { count: grant.maxLiveSandboxes })
      : t("device.user.summaryNoLimit"),
    t("device.user.summaryExpiry", { count: grant.expiresInDays }),
    t("device.user.summaryName", { name: grant.name }),
  );
  return parts.join(" · ");
}
