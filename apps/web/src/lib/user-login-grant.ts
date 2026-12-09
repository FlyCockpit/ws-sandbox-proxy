import {
  isUserLoginPoolRef,
  USER_LOGIN_DEFAULT_EXPIRY_DAYS,
  USER_LOGIN_DEFAULT_NAME,
  USER_LOGIN_MAX_LIVE_SANDBOXES,
  USER_LOGIN_REQUEST_POOLS_MAX,
  type UserLoginGrant,
  type UserLoginRequest,
  userLoginGrantSchema,
} from "@wssp/config/user-device-login";

import type { TFunction } from "i18next";
import { z } from "zod";

/**
 * The `wssp login` approval form's draft. Inputs keep their raw text (the
 * live-sandbox limit and expiry are strings); `userLoginGrantFromDraft` turns
 * the draft into exactly the grant the approve endpoint accepts.
 */
export type UserLoginDraft = {
  name: string;
  access: UserLoginGrant["access"] | "";
  templates: boolean;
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
 * only for SELECTED (a hidden selection never leaks into an all-pools grant).
 */
export function userLoginGrantFromDraft(draft: UserLoginDraft): UserLoginGrant | null {
  const maxLiveSandboxes = draftMaxLiveSandboxes(draft.maxLiveSandboxes);
  if (maxLiveSandboxes === undefined) return null;
  const parsed = userLoginGrantSchema.safeParse({
    access: draft.access,
    templates: draft.templates,
    poolMode: draft.poolMode,
    poolIds: draft.poolMode === "SELECTED" ? draft.poolIds : [],
    ownSandboxesOnly: draft.ownSandboxesOnly,
    maxLiveSandboxes,
    expiresInDays: wholeNumber(draft.expiresInDays),
    name: draft.name,
  });
  return parsed.success ? parsed.data : null;
}

/** Narrow wire summary, parsed defensively while the router rolls out `requested`. */
const requestedSchema = z.object({
  access: z.enum(["read", "write"]).optional(),
  templates: z.literal(true).optional(),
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

export function requestAsUserLoginRequest(requested?: UserLoginRequested): UserLoginRequest {
  return { ...requested, pools: requested?.pools?.map(({ ref }) => ref) };
}

export function draftFromRequest(requested?: UserLoginRequested): UserLoginDraft {
  return {
    ...DEFAULT_USER_LOGIN_DRAFT,
    access: requested?.access ?? DEFAULT_USER_LOGIN_DRAFT.access,
    templates: requested?.access === "write" && requested.templates === true,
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
): string {
  const pools = grant.poolIds.map((id) => poolNames.get(id) ?? id);
  return [
    t(`device.user.access.${grant.access}`),
    t(grant.templates ? "device.user.templates" : "device.user.noTemplates"),
    grant.poolMode === "ALL_USABLE"
      ? t("device.user.poolMode.ALL_USABLE")
      : t("device.user.summaryPools", { pools: pools.join(", ") }),
    grant.ownSandboxesOnly
      ? t("device.user.ownSandboxesOnly")
      : t("device.user.summaryAllSandboxes"),
    grant.maxLiveSandboxes !== null
      ? t("device.user.requestLimit", { count: grant.maxLiveSandboxes })
      : t("device.user.summaryNoLimit"),
    t("device.user.summaryExpiry", { count: grant.expiresInDays }),
    t("device.user.summaryName", { name: grant.name }),
  ].join(" · ");
}
