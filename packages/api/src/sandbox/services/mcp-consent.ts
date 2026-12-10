import { createHash, randomBytes } from "node:crypto";
import { ORPCError } from "@orpc/server";
import type { McpConsentRefusalReason } from "@wssp/auth/mcp-consent-reasons";
import prisma, { type Prisma } from "@wssp/db";
import { AccountDeletionConflictError } from "@wssp/db/account-deletion";
import { withAuthorityChange } from "@wssp/db/authority";
import {
  isOwnerCredentialPolicySatisfied,
  ownerCredentialPolicyUserSelect,
} from "../../lib/owner-credential-policy";
import { parseRequestInput, requestInputRefusal } from "../../lib/request-input";
import {
  credentialsUseNeedsLogins,
  hostScopesNeedHostGrant,
  SDK_KEY_TEMPLATE_NOT_ON_HOST_CODE,
  scopesUnusableForKind,
  unusableScopes,
  webhooksScopeNeedsAllOwned,
} from "../../lib/sdk-key-rules";
import { getForcedTwoFactorSettingsRecord } from "../../lib/two-factor-policy";
import { sessionPrincipal } from "../contracts";
import { lockOwnerPlacement } from "../direct-placement";
import { lockPoolGraph } from "../pool-locks";
import { lockSharingPrincipals, requirePoolUse } from "../sharing-authority";
import { launchableRevisionWhere } from "../template-resolution";
import { createSdkKeyInput } from "./sdk-keys";

/** Runs inside the mint transaction: share-locking the templates makes a
 * concurrent retirement wait for the mint, or the mint see the retirement. */
async function resolveOwnedAllowlists(
  tx: Prisma.TransactionClient,
  ownerId: string,
  hostIds: string[],
  templateRevisionIds: string[],
  poolIds: string[],
  poolMode: "ALL_USABLE" | "SELECTED",
) {
  const uniqueHostIds = [...new Set(hostIds)].sort();
  const uniqueTemplateIds = [...new Set(templateRevisionIds)].sort();

  const uniquePoolIds = poolMode === "SELECTED" ? [...new Set(poolIds)].sort() : [];
  await lockPoolGraph(tx, uniquePoolIds);
  const pools: {
    poolId: string;
    poolOwnerId: string;
    shareId: string | null;
    useWitness: true | null;
  }[] = [];
  for (const poolId of uniquePoolIds) {
    const context = await requirePoolUse(tx, sessionPrincipal(ownerId), poolId);
    pools.push({
      poolId,
      poolOwnerId: context.pool.userId,
      shareId: context.share?.id ?? null,
      useWitness: context.share ? true : null,
    });
  }

  if (uniqueHostIds.length > 0) {
    // Existing H precedes template SHARE and the fresh key/grant inserts. Their
    // FK key-share must reuse H, never seek H after holding a template.
    await tx.$queryRaw`SELECT id FROM sandbox_host WHERE "userId" = ${ownerId} AND id = ANY(${uniqueHostIds}::text[]) ORDER BY id FOR UPDATE`;
    // pagination:audited — bounded by mint input hostIds max 200
    const hosts = await tx.sandboxHost.findMany({
      where: { userId: ownerId, id: { in: uniqueHostIds } },
      take: 200,
      select: { id: true },
    });
    if (hosts.length !== uniqueHostIds.length) {
      throw new ORPCError("FORBIDDEN", {
        message: "One or more hosts are not owned by this user.",
      });
    }
  }

  if (uniqueTemplateIds.length > 0) {
    await tx.$queryRaw`SELECT id FROM sandbox_template_revision WHERE "userId" = ${ownerId} AND id = ANY(${uniqueTemplateIds}::text[]) ORDER BY id FOR SHARE`;
    // pagination:audited — bounded by mint input templateRevisionIds max 200
    const templates = await tx.sandboxTemplateRevision.findMany({
      // Only launchable revisions are grantable (community-base I1).
      where: { userId: ownerId, id: { in: uniqueTemplateIds }, ...launchableRevisionWhere() },
      take: 200,
      select: {
        id: true,
        retiredAt: true,
        Template: { select: { archivedAt: true } },
        Availability: {
          where: {
            userId: ownerId,
            hostId: { in: uniqueHostIds },
            Host: { userId: ownerId },
            status: { in: ["AVAILABLE", "PENDING"] },
          },
          take: 1,
          select: { hostId: true },
        },
      },
    });
    if (templates.length !== uniqueTemplateIds.length) {
      throw new ORPCError("FORBIDDEN", {
        message: "One or more templates are not owned by this user.",
      });
    }
    if (
      templates.some(
        (revision) =>
          revision.retiredAt !== null ||
          revision.Template.archivedAt !== null ||
          (uniqueHostIds.length > 0 && revision.Availability.length === 0),
      )
    ) {
      throw new ORPCError("BAD_REQUEST", {
        message:
          "Every granted revision needs a pending or available association on a selected owned host.",
        data: { code: SDK_KEY_TEMPLATE_NOT_ON_HOST_CODE },
      });
    }
  }

  return { hosts: uniqueHostIds, templates: uniqueTemplateIds, pools };
}

/** Login grants: share-lock the owner's logins (sorted) so a concurrent delete
 * waits for the mint, or the mint sees the delete. */
async function resolveOwnedCredentials(
  tx: Prisma.TransactionClient,
  ownerId: string,
  credentialIds: string[],
): Promise<string[]> {
  const unique = [...new Set(credentialIds)].sort();
  if (unique.length === 0) return unique;
  const rows = await tx.$queryRaw<{ id: string }[]>`SELECT id FROM credential
    WHERE "userId" = ${ownerId} AND id = ANY(${unique}::text[]) AND "deletedAt" IS NULL
    ORDER BY id FOR SHARE`;
  if (rows.length !== unique.length)
    throw new ORPCError("FORBIDDEN", { message: "One or more logins are not owned by this user." });
  return unique;
}

/** The grant row named a different credential under the locks than when the
 * transaction's key lock was chosen (a concurrent first consent): rolled back
 * and retried once, so no key is ever locked after placement. */
class ConsentGrantMoved extends Error {}

/**
 * Why a consent was refused, for the consent page's next step. Every refusal
 * is a 4xx; only an unexpected failure is a 500.
 */
export const MCP_CONSENT_REFUSAL = {
  /** The signed consent query was already used: every approval page is single-use. */
  stale: "consent_stale",
  /** The generation was revoked: a new session (sign in again) starts a new one. */
  revoked: "grant_revoked",
  /** The owner credential policy (2FA, password change, ban) blocks approval. */
  accountNotReady: "account_not_ready",
} as const satisfies Record<string, McpConsentRefusalReason>;
function refused(reason: (typeof MCP_CONSENT_REFUSAL)[keyof typeof MCP_CONSENT_REFUSAL]) {
  return new ORPCError("FORBIDDEN", { data: { reason } });
}

type McpConsentInput = {
  userId: string;
  sessionId: string;
  clientId: string;
  /** The generation's base reference, HMAC(session, client); see {@link mcpGrantGenerationWhere}. */
  referenceId: string;
  choices: unknown;
  requestedScopes: string[];
  /** The verified signed consent query's `sig` and expiry: each query approves once. */
  query: { signature: string; expiresAt: Date };
};

/**
 * One grant row per generation (browser session × client). Its referenceId is
 * the base HMAC until a widening rotates it to `<base>.<random>`: the rotated
 * row has a new id and reference, so authorization codes, refresh tokens and
 * access tokens issued before the widening no longer resolve to any grant.
 */
export function mcpGrantGenerationWhere(input: {
  userId: string;
  clientId: string;
  referenceId: string;
}): Prisma.McpGrantWhereInput {
  const { userId, clientId, referenceId } = input;
  // Only a full base HMAC owns rotated references (no prefix of another base).
  if (!/^[0-9a-f]{64}$/.test(referenceId)) return { userId, clientId, referenceId };
  return {
    userId,
    clientId,
    OR: [{ referenceId }, { referenceId: { startsWith: `${referenceId}.` } }],
  };
}
const CONSUMED_QUERY_PREFIX = "wssp-mcp-consent-query:";
/** Marks outlive their page's expiry by this margin (clock differences between
 * the provider, the database and the worker that reaps expired verifications). */
const CONSUMED_QUERY_RETENTION_MS = 24 * 3600 * 1000;
function consumedQueryIdentifier(signature: string): string {
  return `${CONSUMED_QUERY_PREFIX}${createHash("sha256").update(`mcp-consent-query-v1\0${signature}`).digest("hex")}`;
}

/** Consent is a person-only operation. The auth plugin supplies the verified session identity. */
/** Resolves to the reference this approval bound: the provider must bind the
 * code and remembered approval of THIS consent to it, never to a later one. */
export function recordMcpConsent(input: McpConsentInput): Promise<string> {
  return recordMcpConsentAttempt(input, false);
}

async function recordMcpConsentAttempt(input: McpConsentInput, retried: boolean): Promise<string> {
  const raw =
    input.choices && typeof input.choices === "object"
      ? (input.choices as Record<string, unknown>)
      : {};
  const parsed = parseRequestInput(
    createSdkKeyInput,
    {
      name: "MCP application",
      scopes: raw.scopes,
      resourceMode: raw.resourceMode,
      hostIds: raw.hostIds,
      templateRevisionIds: raw.templateRevisionIds,
      poolIds: raw.poolIds,
      credentialIds: raw.credentialIds,
      poolMode: raw.poolMode,
      ownSandboxesOnly: raw.ownSandboxesOnly ?? true,
    },
    "Bad Request",
    ["choices"],
  );
  const choices = parsed;
  const poolMode =
    choices.poolMode ?? (choices.resourceMode === "ALL_OWNED" ? "ALL_USABLE" : "SELECTED");
  if (
    choices.scopes.some((scope) => !input.requestedScopes.includes(scope)) ||
    unusableScopes(choices.scopes).length ||
    scopesUnusableForKind(choices.scopes, "OAUTH_GRANT") ||
    hostScopesNeedHostGrant(choices.scopes, choices.resourceMode, choices.hostIds) ||
    webhooksScopeNeedsAllOwned(choices.scopes, choices.resourceMode, poolMode) ||
    credentialsUseNeedsLogins(choices.scopes, choices.resourceMode, choices.credentialIds) ||
    (poolMode === "ALL_USABLE" && choices.poolIds.length)
  )
    throw requestInputRefusal([], "invalid consent choices", { message: "Bad Request" });
  const selectedPools = choices.poolIds.length
    ? await prisma.sandboxPool.findMany({
        where: { id: { in: choices.poolIds } },
        take: 200,
        select: { userId: true },
      })
    : [];
  const generation = mcpGrantGenerationWhere(input);
  // A first approval keeps the base reference; a later one rotates it.
  let approvedReference = input.referenceId;
  const prior = await prisma.mcpGrant.findFirst({
    where: generation,
    orderBy: { createdAt: "desc" },
    select: { sdkKeyId: true },
  });
  try {
    await withAuthorityChange(
      { ownerId: input.userId, ...(prior ? { credentialId: prior.sdkKeyId } : {}) },
      () =>
        prisma.$transaction(async (tx) => {
          try {
            await lockSharingPrincipals(tx, [
              input.userId,
              ...selectedPools.map((pool) => pool.userId),
            ]);
          } catch (error) {
            // A pending account deletion: the owner's (account_not_ready) or a
            // selected shared pool's owner's (the selection), never a 500.
            if (!(error instanceof AccountDeletionConflictError)) throw error;
            const owner = await tx.user.findUnique({
              where: { id: input.userId },
              select: { deletionRequestedAt: true },
            });
            throw owner && owner.deletionRequestedAt === null
              ? new ORPCError("BAD_REQUEST")
              : refused(MCP_CONSENT_REFUSAL.accountNotReady);
          }
          // User locks precede session locks, matching terminal/admin session gates.
          // DELETE/revocation must wait until this grant transaction commits, or we see no row.
          await tx.$queryRaw`SELECT id FROM session WHERE id = ${input.sessionId} FOR SHARE`;
          const [clock] = await tx.$queryRaw<
            { now: Date }[]
          >`SELECT clock_timestamp() AT TIME ZONE 'UTC' AS now`;
          const now = clock!.now;
          const session = await tx.session.findFirst({
            where: {
              id: input.sessionId,
              userId: input.userId,
              expiresAt: { gt: now },
              impersonatedBy: null,
            },
            select: { id: true },
          });
          if (!session) throw new ORPCError("UNAUTHORIZED");
          // Lock order owner → credential key → placement(31), as pool writes
          // (which hold this key FOR SHARE, then wait for placement) take them:
          // narrowing an existing grant locks its key before placement. The
          // grant is re-read and checked under these locks below.
          if (prior)
            await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${prior.sdkKeyId} FOR NO KEY UPDATE`;
          await lockOwnerPlacement(tx, input.userId);
          // Re-sampled after every lock wait: the page expiry and the mark
          // pruning below use this clock, never one read before the waits.
          const [lockedClock] = await tx.$queryRaw<
            { now: Date }[]
          >`SELECT clock_timestamp() AT TIME ZONE 'UTC' AS now`;
          const lockedNow = lockedClock!.now;
          const user = await tx.user.findUnique({
            where: { id: input.userId },
            select: ownerCredentialPolicyUserSelect,
          });
          const policy = await getForcedTwoFactorSettingsRecord(tx);
          if (!user || !(await isOwnerCredentialPolicySatisfied(user, now, policy)))
            throw refused(MCP_CONSENT_REFUSAL.accountNotReady);
          // Placement (31) is exclusive per owner: consents of one person are
          // serialized from here, so the single-use check and its mark agree.
          // The page's expiry is judged by the database clock here, after every
          // lock wait, the same clock that prunes used-page marks: a page is
          // either unexpired with its mark still present, or refused.
          const consumed = consumedQueryIdentifier(input.query.signature);
          if (
            input.query.expiresAt.getTime() <= lockedNow.getTime() ||
            (await tx.verification.findFirst({
              where: { identifier: consumed },
              select: { id: true },
            }))
          )
            throw refused(MCP_CONSENT_REFUSAL.stale);
          const existing = await tx.mcpGrant.findFirst({
            where: generation,
            orderBy: { createdAt: "desc" },
            select: {
              id: true,
              createdAt: true,
              referenceId: true,
              sdkKeyId: true,
              revokedAt: true,
              SdkKey: {
                select: {
                  revokedAt: true,
                  scopes: true,
                  resourceMode: true,
                  poolMode: true,
                  ownSandboxesOnly: true,
                  HostAllowlist: { take: 200, select: { sandboxHostId: true } },
                  RevisionAllowlist: { take: 200, select: { templateRevisionId: true } },
                  PoolAllowlist: { take: 200, select: { poolId: true } },
                  CredentialAllowlist: { take: 200, select: { credentialId: true } },
                },
              },
            },
          });
          if ((existing?.sdkKeyId ?? null) !== (prior?.sdkKeyId ?? null))
            throw new ConsentGrantMoved();
          // A revoked generation is never resurrected by a remembered approval or code replay.
          if (existing && (existing.revokedAt || existing.SdkKey.revokedAt))
            throw refused(MCP_CONSENT_REFUSAL.revoked);
          const allow = await resolveOwnedAllowlists(
            tx,
            input.userId,
            choices.hostIds,
            choices.templateRevisionIds,
            choices.poolIds,
            poolMode,
          );
          const credentialIds = await resolveOwnedCredentials(
            tx,
            input.userId,
            choices.credentialIds,
          );
          const data = {
            name: "MCP application",
            kind: "OAUTH_GRANT" as const,
            userId: input.userId,
            lookupPrefix: null,
            secretDigest: null,
            resourceMode: choices.resourceMode,
            poolMode,
            ownSandboxesOnly: choices.ownSandboxesOnly,
            scopes: choices.scopes,
            expiresAt: null,
            HostAllowlist: { create: allow.hosts.map((sandboxHostId) => ({ sandboxHostId })) },
            RevisionAllowlist: {
              create: allow.templates.map((templateRevisionId) => ({ templateRevisionId })),
            },
            PoolAllowlist: { create: allow.pools },
            CredentialAllowlist: {
              create: credentialIds.map((credentialId) => ({ credentialId })),
            },
          };
          if (existing) {
            await tx.sdkKey.update({
              where: { id: existing.sdkKeyId },
              data: {
                ...data,
                HostAllowlist: { deleteMany: {}, ...data.HostAllowlist },
                RevisionAllowlist: { deleteMany: {}, ...data.RevisionAllowlist },
                PoolAllowlist: { deleteMany: {}, ...data.PoolAllowlist },
                CredentialAllowlist: { deleteMany: {}, ...data.CredentialAllowlist },
              },
              select: { id: true },
            });
            {
              // Every approval of an existing generation rotates its identity:
              // access tokens carry the grant id, codes and refresh tokens the
              // reference, so nothing issued before this approval resolves any
              // more, and a racing approval's later provider writes (its code,
              // remembered consent) land on a reference that no longer exists.
              // The provider binds this consent's code to the returned reference.
              const previous = {
                userId: input.userId,
                clientId: input.clientId,
                referenceId: existing.referenceId,
              };
              await tx.mcpGrant.delete({ where: { id: existing.id }, select: { id: true } });
              approvedReference = `${input.referenceId}.${randomBytes(16).toString("hex")}`;
              await tx.mcpGrant.create({
                data: {
                  userId: input.userId,
                  clientId: input.clientId,
                  referenceId: approvedReference,
                  sdkKeyId: existing.sdkKeyId,
                  createdAt: existing.createdAt,
                },
                select: { id: true },
              });
              await tx.oauthAccessToken.deleteMany({ where: previous });
              await tx.oauthRefreshToken.deleteMany({ where: previous });
              await tx.oauthConsent.deleteMany({ where: previous });
            }
          } else {
            const key = await tx.sdkKey.create({ data, select: { id: true } });
            await tx.mcpGrant.create({
              data: {
                userId: input.userId,
                clientId: input.clientId,
                referenceId: input.referenceId,
                sdkKeyId: key.id,
              },
              select: { id: true },
            });
          }
          // This page has now approved once. A mark's own expiry is its page's
          // plus a day, so neither this pruning nor the generic verification
          // reaper (another process's clock) drops it while the page could
          // still be accepted; an expired page is refused above.
          await tx.verification.deleteMany({
            where: {
              identifier: { startsWith: CONSUMED_QUERY_PREFIX },
              expiresAt: { lt: lockedNow },
            },
          });
          await tx.verification.create({
            data: {
              identifier: consumed,
              value: "consumed",
              expiresAt: new Date(input.query.expiresAt.getTime() + CONSUMED_QUERY_RETENTION_MS),
            },
            select: { id: true },
          });
        }),
    );
    return approvedReference;
  } catch (error) {
    if (!(error instanceof ConsentGrantMoved)) throw error;
    if (retried) throw new ORPCError("CONFLICT", { message: "Consent changed concurrently." });
    return recordMcpConsentAttempt(input, true);
  }
}
/** Exact generation only: refresh, introspection and code exchange never invent authority. */
export async function activeMcpConsent(input: {
  userId: string;
  clientId: string;
  referenceId: string;
}): Promise<string | null> {
  const grant = await prisma.mcpGrant.findUnique({
    where: { userId_clientId_referenceId: input },
    select: {
      id: true,
      revokedAt: true,
      SdkKey: { select: { kind: true, revokedAt: true, expiresAt: true } },
    },
  });
  return grant &&
    !grant.revokedAt &&
    grant.SdkKey.kind === "OAUTH_GRANT" &&
    !grant.SdkKey.revokedAt &&
    (!grant.SdkKey.expiresAt || grant.SdkKey.expiresAt > new Date())
    ? grant.id
    : null;
}
export async function revokeMcpOAuthTokens(userId: string, clientId: string): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.oauthAccessToken.deleteMany({ where: { userId, clientId } });
    await tx.oauthRefreshToken.deleteMany({ where: { userId, clientId } });
  });
}

/** The generation's current reference (rotated by widenings), or its base. */
export async function currentMcpConsentReference(input: {
  userId: string;
  clientId: string;
  referenceId: string;
}): Promise<string> {
  const row = await prisma.mcpGrant.findFirst({
    where: mcpGrantGenerationWhere(input),
    orderBy: { createdAt: "desc" },
    select: { referenceId: true },
  });
  return row?.referenceId ?? input.referenceId;
}
/** A revoked generation must reauthenticate, obtaining a new consent reference. */
export async function revokedMcpConsent(input: {
  userId: string;
  clientId: string;
  referenceId: string;
}): Promise<boolean> {
  const row = await prisma.mcpGrant.findFirst({
    where: mcpGrantGenerationWhere(input),
    orderBy: { createdAt: "desc" },
    select: { revokedAt: true, SdkKey: { select: { revokedAt: true } } },
  });
  return !!(row?.revokedAt || row?.SdkKey.revokedAt);
}
