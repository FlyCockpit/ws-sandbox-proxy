import { AsyncLocalStorage } from "node:async_hooks";
import { ORPCError } from "@orpc/server";
import {
  PASSWORD_CHANGE_REQUIRED_ERROR_CODE,
  TWO_FACTOR_REQUIRED_ERROR_CODE,
} from "@wssp/auth/two-factor-policy";
import {
  AGENT_TOKEN_NO_EXPIRY_BLOCKED_CODE,
  agentTokenBlockedByPolicy,
} from "@wssp/config/agent-token-limits";
import prisma, { type Prisma, type SdkKeyCredentialMode, type SdkKeyResourceMode } from "@wssp/db";
import { AccountDeletionConflictError, lockOwnerForAdmission } from "@wssp/db/account-deletion";
import { type AuthorityChangeHold, type AuthorityScope, authorityTicket } from "@wssp/db/authority";
import {
  credentialLookupPrefix,
  generateProductCredentialSecret,
  hmacDigestForProductPurpose,
  parseAgentTokenCredentialSecret,
  parseSdkKeyCredentialSecret,
  verifyProductCredentialDigest,
} from "@wssp/db/credential-security";
import { env } from "@wssp/env/server";
import {
  type AuthorizingPrincipal,
  type Principal,
  type SessionPrincipal,
  sessionPrincipal,
} from "../sandbox/contracts";
import {
  hostNotFound,
  poolNotFound,
  sandboxStateConflict,
  templateNotFound,
} from "../sandbox/errors";
import { guardManagedSandboxTarget } from "../sandbox/managed-sandbox";
import {
  assertNever,
  isBrowserSession,
  managedFlowOf,
  recordedKeyIdOf,
  sessionIdOf,
} from "../sandbox/principal-kinds";
import { hostDatabaseNow, RelayFenceRejected } from "../sandbox/relay-fence";
import { rethrowSensitiveSandboxError } from "../sandbox/sensitive-errors";
import { requireCurrentHostUsability } from "../sandbox/sharing-access";
import { requirePoolUse } from "../sandbox/sharing-authority";
import {
  BUILD_ACTIVE_STATES,
  type BuildRole,
  buildActionClass,
  buildAuthorityLost,
  buildStepAllowed,
  captureOutlivesCancel,
  TEMPLATE_BUILD_SCOPE,
  untargetedCreateRole,
} from "../template-builds/build-authority";
import type { BuildPrincipal } from "../template-builds/principal";
import { authorityMoved, isAuthorityMoved } from "./authority-moved";
import {
  isOwnerCredentialPolicySatisfied,
  isOwnerCredentialPolicySatisfiedWith,
  ownerCredentialPolicyUserSelect,
  ownerTwoFactorGraceDeadline,
} from "./owner-credential-policy";
import { isPrismaForeignKeyViolation } from "./prisma-errors";
import { requestInputRefusal } from "./request-input";
import { isSessionRowLive, sensitiveSessionRefusal } from "./sensitive-session-two-factor-gate";
import {
  mutationScopeForOperationKind,
  parseStoredSdkKeyScopeSet,
  SERVICE_ACTION_REQUIREMENTS,
  type ServiceAction,
  type ServiceActionContext,
  type ServiceScope,
} from "./service-scopes";
import { getForcedTwoFactorSettingsRecord } from "./two-factor-policy";

export type { ServiceAction, ServiceActionContext, ServiceScope } from "./service-scopes";
export {
  mutationScopeForOperationKind,
  parseServiceScopeSet,
  SERVICE_ACTION_REQUIREMENTS,
  SERVICE_ACTIONS,
  SERVICE_SCOPES,
  serviceActionForOperationKind,
} from "./service-scopes";

export type ServicePrincipal = {
  kind: "sdkKey";
  credentialKind: "API" | "AGENT_TOKEN" | "OAUTH_GRANT";
  requestsPerMinute?: number | null;
  ownSandboxesOnly: boolean;
  expiresAt: Date | null;
  keyId: string;
  ownerId: string;
  resourceMode: SdkKeyResourceMode;
  credentialMode?: SdkKeyCredentialMode;
  scopes: ReadonlySet<ServiceScope>;
  allowedHostIds: ReadonlySet<string> | "allOwned";
  allowedRevisionIds: ReadonlySet<string> | "allOwned";
  allowedPoolIds: ReadonlySet<string> | "allUsable";
  /**
   * Logins a SELECTED credential grant names (`SdkKeyCredentialAllowlist`),
   * read with the credential. Login access itself is read live per call
   * (`credentialAccessFilter`); this copy lets the MCP delivery gate compare
   * the grant it admitted with the committed one.
   */
  allowedCredentialIds?: ReadonlySet<string>;
  /**
   * OAuth access tokens: the grant generation (grant row id) the token was
   * issued for. Every consent rotates the generation on the same backing
   * key, so each authorization re-checks this exact row: a token from an
   * earlier generation never uses authority approved after it.
   */
  mcpGrantId?: string;
  /**
   * When the credential's owner is unenrolled under forced 2FA and admitted
   * only by the 24-hour enrollment grace window, the instant that grace ends.
   * Absent/null when 2FA is enrolled or not required for the owner's role.
   */
  twoFactorGraceEndsAt?: Date | null;
};

export const sdkKeyListSelect = {
  id: true,
  name: true,
  resourceMode: true,
  kind: true,
  origin: true,
  maxLiveSandboxes: true,
  requestsPerMinute: true,
  ownSandboxesOnly: true,
  poolMode: true,
  credentialMode: true,
  scopes: true,
  lookupPrefix: true,
  lastUsedAt: true,
  revokedAt: true,
  expiresAt: true,
  createdAt: true,
  // Names as well as ids, so the owner can audit a key's reach from the list
  // (M7-S11). Bounded by the mint input (at most 200 of each).
  HostAllowlist: {
    select: { sandboxHostId: true, SandboxHost: { select: { slug: true, label: true } } },
  },
  PoolAllowlist: { select: { poolId: true, Pool: { select: { slug: true, label: true } } } },
  RevisionAllowlist: {
    select: {
      templateRevisionId: true,
      Revision: { select: { revision: true, Template: { select: { label: true } } } },
    },
  },
  CredentialAllowlist: {
    select: { credentialId: true, Credential: { select: { name: true } } },
  },
} satisfies Prisma.SdkKeySelect;

const sdkKeyCredentialSelect = {
  id: true,
  userId: true,
  resourceMode: true,
  kind: true,
  ownSandboxesOnly: true,
  requestsPerMinute: true,
  poolMode: true,
  credentialMode: true,
  scopes: true,
  lookupPrefix: true,
  secretDigest: true,
  revokedAt: true,
  expiresAt: true,
  HostAllowlist: { select: { sandboxHostId: true, SandboxHost: { select: { userId: true } } } },
  RevisionAllowlist: { select: { templateRevisionId: true } },
  PoolAllowlist: { select: { poolId: true } },
  CredentialAllowlist: { select: { credentialId: true } },
  User: {
    select: ownerCredentialPolicyUserSelect,
  },
} satisfies Prisma.SdkKeySelect;

type SdkKeyCredentialRow = Prisma.SdkKeyGetPayload<{ select: typeof sdkKeyCredentialSelect }>;

// First lookup on every /v1 request: only what the pre-digest gates read. The
// allowlists come from revalidateSdkKey's full select after the ticket.
const sdkKeyLookupSelect = {
  kind: true,
  ownSandboxesOnly: true,
  id: true,
  userId: true,
  scopes: true,
  secretDigest: true,
  revokedAt: true,
  expiresAt: true,
  User: { select: ownerCredentialPolicyUserSelect },
} satisfies Prisma.SdkKeySelect;

/** `lastUsedAt` is advisory: written at most once per this window per key so
 * steady /v1 traffic does not write (and row-lock) the key on every request. */
export const SDK_KEY_LAST_USED_PRECISION_MS = 60_000;

export function sdkKeyLookupPrefix(raw: string): string | null {
  const parsed = parseSdkKeyCredentialSecret(raw);
  return parsed ? credentialLookupPrefix(parsed) : null;
}

export function digestSdkKeySecret(raw: string): string {
  return hmacDigestForProductPurpose({ purpose: "sdkKey", value: raw });
}

export function generateSdkKeySecret() {
  return generateProductCredentialSecret("sdkKey");
}

function isExpired(expiresAt: Date | null | undefined, now: Date): boolean {
  return Boolean(expiresAt && expiresAt <= now);
}

function principalFromRow(
  row: Pick<
    SdkKeyCredentialRow,
    | "id"
    | "userId"
    | "expiresAt"
    | "kind"
    | "ownSandboxesOnly"
    | "resourceMode"
    | "poolMode"
    | "credentialMode"
    | "HostAllowlist"
    | "RevisionAllowlist"
    | "PoolAllowlist"
  > & {
    requestsPerMinute?: number | null;
    CredentialAllowlist?: readonly { credentialId: string }[];
  },
  scopes: ReadonlySet<ServiceScope>,
  twoFactorGraceEndsAt?: Date | null,
): ServicePrincipal {
  const allowedHostIds =
    row.resourceMode === "ALL_OWNED"
      ? ("allOwned" as const)
      : new Set(
          row.HostAllowlist.filter((entry) => entry.SandboxHost.userId === row.userId).map(
            (entry) => entry.sandboxHostId,
          ),
        );
  const allowedRevisionIds =
    row.resourceMode === "ALL_OWNED"
      ? ("allOwned" as const)
      : new Set(row.RevisionAllowlist.map((entry) => entry.templateRevisionId));

  return {
    kind: "sdkKey",
    credentialKind: row.kind,
    ...(row.kind === "API" ? { requestsPerMinute: row.requestsPerMinute } : {}),
    ownSandboxesOnly: row.ownSandboxesOnly,
    expiresAt: row.expiresAt,
    keyId: row.id,
    ownerId: row.userId,
    resourceMode: row.resourceMode,
    credentialMode:
      row.credentialMode ?? (row.resourceMode === "ALL_OWNED" ? "ALL_OWNED" : "SELECTED"),
    scopes,
    allowedHostIds,
    allowedRevisionIds,
    allowedPoolIds:
      row.poolMode === "ALL_USABLE"
        ? "allUsable"
        : new Set((row.PoolAllowlist ?? []).map((entry) => entry.poolId)),
    ...(row.CredentialAllowlist
      ? { allowedCredentialIds: new Set(row.CredentialAllowlist.map((e) => e.credentialId)) }
      : {}),
    ...(twoFactorGraceEndsAt ? { twoFactorGraceEndsAt } : {}),
  };
}

function hostAllowed(principal: ServicePrincipal, hostId: string | null | undefined): boolean {
  if (!hostId) return false;
  if (principal.allowedHostIds === "allOwned") return true;
  if (principal.allowedHostIds.size === 0) return false;
  return principal.allowedHostIds.has(hostId);
}

function templateAllowed(
  principal: ServicePrincipal,
  templateId: string | null | undefined,
): boolean {
  if (!templateId) return false;
  if (principal.allowedRevisionIds === "allOwned") return true;
  if (principal.allowedRevisionIds.size === 0) return false;
  return principal.allowedRevisionIds.has(templateId);
}

/**
 * Templates a credential holds as a whole: every owned template for an
 * all-owned grant; otherwise a template with at least one granted revision
 * and no live revision outside the grant.
 */
function grantedLogicalTemplateFilter(
  principal: ServicePrincipal,
  action?: ServiceAction,
): Prisma.SandboxTemplateWhereInput {
  const owner = { userId: principal.ownerId };
  if (principal.allowedRevisionIds === "allOwned") return owner;
  const granted = [...principal.allowedRevisionIds];
  // Deleting permanently destroys every revision's artifacts/config, so a
  // restricted key must hold every revision (retired or not), not only live ones.
  const allRevisions = action === "templates.delete" || action === "templates.deleteFromAgent";
  return {
    ...owner,
    Revisions: {
      some: { ...owner, id: { in: granted } },
      none: allRevisions ? { id: { notIn: granted } } : { retiredAt: null, id: { notIn: granted } },
    },
  };
}

function hasScopes(principal: ServicePrincipal, required: readonly ServiceScope[]): boolean {
  return required.every((scope) => principal.scopes.has(scope));
}

function forbidden(message = "Insufficient scope.") {
  return new ORPCError("FORBIDDEN", { message });
}

/**
 * Refuse (403) unless the principal holds every scope in `required`. The
 * refusal names exactly the missing scopes (`data.missingScopes`, public scope
 * names only), so a client can say which permission to ask for.
 */
function requireScopes(principal: ServicePrincipal, required: readonly ServiceScope[]): void {
  if (hasScopes(principal, required)) return;
  throw scopeRefusal(required.filter((scope) => !principal.scopes.has(scope)));
}

function scopeRefusal(missingScopes: readonly ServiceScope[]) {
  return new ORPCError("FORBIDDEN", {
    message: `Insufficient scope: needs ${missingScopes.join(", ")}.`,
    data: { missingScopes: [...missingScopes] },
  });
}

export { authorityMoved, isAuthorityMoved };

/** Bounded internal re-check of an entry check whose ticket moved. */
export const AUTHORITY_SETTLE_ATTEMPTS = 3;
const AUTHORITY_SETTLE_WAIT_MS = 750;
const AUTHORITY_SETTLE_POLL_MS = 10;
/** Set while a settling check runs: a nested check runs once and shares the
 * outer bounded budget (connect re-reads have a deadline). */
const settling = new AsyncLocalStorage<true>();

/**
 * Runs a read-only entry check, and while it fails only because an authority
 * ticket moved, waits for the change in flight to settle and runs it again
 * (at most {@link AUTHORITY_SETTLE_ATTEMPTS} runs). Each run re-reads the
 * durable rows, so a revocation that commits meanwhile is refused, never
 * retried. Never inside a transaction: the wait would hold its locks.
 *
 * Once the budget is spent, one terminal run follows at once (no wait)
 * before the moved answer: every durable check (credential, owner, scopes,
 * allowlists, pool and share paths) decides before a moved ticket, so a
 * refusal that committed under the last attempt (after its reads) still
 * wins. A change committing during that terminal run is ordered after this
 * request, and its retry is refused at entry.
 */
async function settleAuthority<T>(
  scope: () => AuthorityScope | null,
  attempt: () => Promise<T>,
): Promise<T> {
  if (settling.getStore()) return attempt();
  return settling.run(true, () => settleAttempts(scope, attempt));
}

async function settleAttempts<T>(
  scope: () => AuthorityScope | null,
  attempt: () => Promise<T>,
): Promise<T> {
  for (let run = 1; ; run++) {
    try {
      return await attempt();
    } catch (error) {
      if (!isAuthorityMoved(error) || run > AUTHORITY_SETTLE_ATTEMPTS) throw error;
    }
    // The terminal run re-reads at once.
    if (run === AUTHORITY_SETTLE_ATTEMPTS) continue;
    const quiet = scope();
    const deadline = Date.now() + AUTHORITY_SETTLE_WAIT_MS;
    do {
      await new Promise((resolve) => setTimeout(resolve, AUTHORITY_SETTLE_POLL_MS));
    } while (Date.now() < deadline && !(quiet ? authorityTicket(quiet)() : true));
  }
}

function authorityScopeOf(principal: Principal): AuthorityScope {
  switch (principal.kind) {
    case "session":
      return { ownerId: principal.ownerId };
    case "sdkKey":
      return { ownerId: principal.ownerId, credentialId: principal.keyId };
    case "build":
      return principal.keyId === null
        ? { ownerId: principal.ownerId }
        : { ownerId: principal.ownerId, credentialId: principal.keyId };
    default:
      return assertNever(principal);
  }
}

/**
 * The refusal of a principal that lacks a scope a service step needs (403
 * FORBIDDEN), naming `missingScopes` when given. Omit them only for a check
 * that is not about a scope the credential could be granted.
 */
export function insufficientScope(
  missingScopes?: readonly ServiceScope[],
): ORPCError<"FORBIDDEN", unknown> {
  return missingScopes && missingScopes.length > 0 ? scopeRefusal(missingScopes) : forbidden();
}

/**
 * Shared SDK authorization gate for HTTP adapters and idempotency replay.
 * Throws `FORBIDDEN` when scope or resource restrictions fail.
 */
/** The same exact retained-grant predicate is used by accept and dispatch.
 * An undefined pool context refuses; explicit null is a direct placement.
 *
 * The retained-creator shortcut (only the key of the CREATE) keeps its
 * meaning only for `RETAINED_CREATOR_ACTIONS` (history reads and cleanup).
 * Another creator's sandbox, and every other action
 * on a stored sandbox context, and every non-cleanup dispatch, first needs
 * `currentCustodyAllowed` for the sandbox's current host and pool. */
function storedGrantsAllowed(
  principal: ServicePrincipal,
  context: ServiceActionContext,
  action: ServiceAction | "dispatch" | "createDispatch",
): boolean {
  if (storedContexts.has(context) && "authorizingKeyId" in context) {
    if (!(!createdOnly(principal) || context.authorizingKeyId === principal.keyId)) return false;
    // A same-key replay returns the stored receipt (history), never new
    // work; a CREATE's own dispatch launches what its acceptance placed
    // (custody governs use of an existing sandbox).
    if (context.retainedReplay || action === "createDispatch") return true;
    // Retained history/cleanup survives grant loss only for a sandbox this
    // very key created; it never widens access to another creator's sandbox
    // (another key's or the dashboard's), which needs current custody.
    if (
      action !== "dispatch" &&
      RETAINED_CREATOR_ACTIONS.has(action) &&
      context.authorizingKeyId === principal.keyId
    )
      return true;
    const custody = custodies.get(context);
    // No sandbox, no custody to hold; a sandbox without one fails closed.
    if (custody === undefined) return !context.sandboxId;
    return currentCustodyAllowed(principal, custody);
  }
  return (
    poolAllowed(principal, context.originPoolId) &&
    (foreignPoolContexts.has(context) || hostAllowed(principal, context.sandboxHostId)) &&
    templateAllowed(principal, context.templateRevisionId)
  );
}

/**
 * Where a sandbox is now: its
 * bound host, else (hostless `OFFLOADED`) the host of its latest placement by
 * generation, the host its disk last lived on. The pool is the current usage pool (the
 * last placement's pool while hostless); null is a direct placement.
 */
export type SandboxCustody = {
  hostId: string | null;
  hostOwnerId: string | null;
  poolId: string | null;
};

const custodySelect = {
  sandboxHostId: true,
  hostOwnerId: true,
  usagePoolId: true,
  originHostId: true,
  originPoolId: true,
  CurrentPlacement: { select: { originHostId: true, originPoolId: true, hostOwnerId: true } },
} satisfies Prisma.SandboxSelect;

export async function readSandboxCustody(
  client: Prisma.TransactionClient,
  ownerId: string,
  sandboxId: string,
): Promise<SandboxCustody | null> {
  const sandbox = await client.sandbox.findFirst({
    where: { id: sandboxId, userId: ownerId },
    select: custodySelect,
  });
  return sandbox ? custodyOf(client, ownerId, sandboxId, sandbox) : null;
}

/** Custody from an already-read sandbox row (`custodySelect` fields). */
async function custodyOf(
  client: Prisma.TransactionClient,
  ownerId: string,
  sandboxId: string,
  sandbox: Partial<Prisma.SandboxGetPayload<{ select: typeof custodySelect }>>,
): Promise<SandboxCustody> {
  // Only a hostless sandbox (OFFLOADED, or never placed) reads its latest
  // placement.
  const placement =
    sandbox.CurrentPlacement ??
    (sandbox.sandboxHostId
      ? null
      : await client.sandboxPlacement.findFirst({
          where: { sandboxId, userId: ownerId },
          orderBy: [{ generation: "desc" }, { acceptedAt: "desc" }],
          select: { originHostId: true, originPoolId: true, hostOwnerId: true },
        }));
  return {
    hostId: sandbox.sandboxHostId ?? placement?.originHostId ?? null,
    hostOwnerId: sandbox.hostOwnerId ?? placement?.hostOwnerId ?? null,
    // Hosted: the current usage pool (null = direct, or an own host's
    // cleared attribution). Hostless: the last placement's pool. Never
    // placed (a queued pool create): the pool it was admitted to, so a
    // selected-pool key's pool leg applies before promotion as after it.
    poolId: sandbox.sandboxHostId
      ? (sandbox.usagePoolId ?? null)
      : placement
        ? placement.originPoolId
        : (sandbox.originPoolId ?? null),
  };
}

/**
 * §5a (W1): a key's use of a sandbox needs the sandbox's current custody,
 * evaluated as two independent legs:
 * - host leg, only for `resourceMode = ALLOWLIST`: the current host is in the
 *   key's host allowlist. A host owned by another account is reachable only
 *   through a pool (as at create), so there it needs a current pool.
 * - pool leg, whenever `poolMode = SELECTED` (an ALL_OWNED key included): the
 *   current pool is selected; null (a direct placement) is allowed.
 */
export function currentCustodyAllowed(
  principal: ServicePrincipal,
  custody: SandboxCustody,
): boolean {
  if (principal.resourceMode === "ALLOWLIST") {
    const foreign = custody.hostOwnerId !== null && custody.hostOwnerId !== principal.ownerId;
    if (foreign ? custody.poolId === null : !hostAllowed(principal, custody.hostId)) return false;
  }
  return principal.allowedPoolIds === "allUsable" || poolAllowed(principal, custody.poolId);
}

/** Per stored context: the custody it was authorized against. */
const custodies = new WeakMap<ServiceActionContext, SandboxCustody>();

function poolAllowed(principal: ServicePrincipal, poolId: string | null | undefined): boolean {
  if (poolId === undefined) return false;
  return (
    poolId === null ||
    principal.allowedPoolIds === "allUsable" ||
    Boolean(principal.allowedPoolIds?.has(poolId))
  );
}

const storedContexts = new WeakSet<ServiceActionContext>();
/**
 * Whole-template contexts (a logical template, no revision) whose template
 * `authorizeCredential` resolved under {@link grantedLogicalTemplateFilter}
 * for this exact context. Only these skip the per-revision allowlist check.
 */
const grantedLogicalTemplateContexts = new WeakSet<ServiceActionContext>();
const foreignPoolContexts = new WeakSet<ServiceActionContext>();
/**
 * Capacity-queue ENTRY only: a pool create that found no fitting host and
 * enters the queue has no host to check yet. Marked solely by the queued
 * branch of `createSandbox`; honoured solely for `sandboxes.create` with a
 * pool and a null host. Scopes, pool selection/use and the revision grant are
 * still checked here, and the placer re-runs the complete
 * `sandboxes.create` authorization against the chosen host before any hold.
 */
const queuedPoolContexts = new WeakSet<ServiceActionContext>();
/**
 * Community verify (review4 U1): the build role an in-transaction build
 * authorization derived for its context. Keyed by the context's identity,
 * like the marks above, so the queued/foreign/stored marks survive (the
 * context is never copied to carry it). Read with `buildRoleOf`.
 */
const buildRoles = new WeakMap<ServiceActionContext, BuildRole>();
/** The build role `authorizeServiceAction` derived for this exact context. */
export function buildRoleOf(context: ServiceActionContext): BuildRole | null {
  return buildRoles.get(context) ?? null;
}
export function queuedPoolContext(context: {
  sandboxHostId: null;
  templateRevisionId: string;
  originPoolId: string;
}): ServiceActionContext {
  queuedPoolContexts.add(context);
  return context;
}
function queuedEntry(action: ServiceAction, context: ServiceActionContext): boolean {
  return (
    action === "sandboxes.create" &&
    queuedPoolContexts.has(context) &&
    !storedContexts.has(context) &&
    context.sandboxHostId === null &&
    typeof context.originPoolId === "string" &&
    context.originPoolId.length > 0
  );
}
type ResultGuard = {
  checks: Map<string, () => Promise<void>>;
  checking: boolean;
  retainedWork: boolean;
  /**
   * Retained authorization only (`authorizeRetainedServiceAction`): the
   * synchronous currency of every bound check (its read ticket and its
   * host/pool-owner path), kept for the life of a connection.
   */
  currents?: (() => boolean)[];
  /** Set by `serviceProcedure`: see {@link renewServiceTicketAfterOwnChange}. */
  renewTicket?: (deletedPoolId?: string) => Promise<void>;
  /**
   * Set by `serviceProcedure`: the body's own authorizations that refused
   * (403/404), re-run from the committed rows when a failed body's exit is
   * stale, so a refusal that still holds is not answered as retryable.
   */
  refused?: (() => Promise<unknown>)[];
};
const resultGuards = new AsyncLocalStorage<ResultGuard>();

/**
 * A service body whose own write moved its owner's authority revision (pool
 * graph writes hold the owner's sharing authority) calls this once that hold
 * settles. The credential is re-authorized from the database (a revocation or
 * ban committed meanwhile refuses) and must carry the same grant it entered
 * with, accounting for its own committed selected-pool deletion. The read
 * ticket and entry result checks are then
 * replaced, so the body's own change is not mistaken for a revocation. Only
 * for bodies that verify their target under their own locks and bind no other
 * result check before the change. Sessions and builds hold no ticket.
 */
export async function renewServiceTicketAfterOwnChange(deletedPoolId?: string): Promise<void> {
  const guard = resultGuards.getStore();
  if (!guard?.renewTicket)
    throw new Error("renewServiceTicketAfterOwnChange outside a service procedure.");
  await guard.renewTicket(deletedPoolId);
}

/**
 * The first lock of a service write that holds its owner's authority change
 * across its transaction (pool graph writes): the shared side of
 * `lockAdminGovernance` (advisory 490049, taken before any user lock, as
 * every admin governance write does). An admin policy write in progress
 * (required 2FA, a ban, a role change) commits before this returns, and one
 * that starts later waits for this transaction; so the policy
 * {@link lockServiceCredential} reads is the policy the write commits under.
 * Scoped browser effects and recorded SDK cleanup also pin this policy.
 */
export async function lockServiceWritePolicy(
  principal: Principal | AuthorizingPrincipal,
  tx: Prisma.TransactionClient,
  scopedSession = false,
): Promise<void> {
  switch (principal.kind) {
    case "session":
      if (!scopedSession) return;
      break;
    case "sdkKey":
      break;
    case "build":
    case "system":
      return;
    default:
      return assertNever(principal, forbidden());
  }
  await tx.$queryRaw`SELECT pg_advisory_xact_lock_shared(490049::bigint)::text`;
}

/** Pin the write credential after owner and applicable idempotency locks. */
export async function lockServiceCredentialRow(
  tx: Prisma.TransactionClient,
  principal: Principal,
): Promise<string | null> {
  const keyId = recordedKeyIdOf(principal);
  const sessionId = sessionIdOf(principal);
  if (keyId !== null) await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${keyId} FOR SHARE`;
  else if (sessionId) await tx.$queryRaw`SELECT id FROM session WHERE id = ${sessionId} FOR SHARE`;
  return keyId;
}

/**
 * The in-transaction credential gate for a write that holds its owner's
 * authority change across its transaction (pool graph writes). Order: the
 * shared policy lock ({@link lockServiceWritePolicy}) → owner admission →
 * here → owner placement (owner → key → placement(31), the
 * `ownerKeyTransaction` order). The key row is locked `FOR SHARE`, so a
 * revocation or grant change (both write it) either committed before and is
 * seen here, or waits for this transaction. The credential must still be
 * active, hold the action's scopes and carry exactly the grant it entered
 * with: the body then checks its targets under its own locks with that grant.
 *
 * `ownHolds` are the holds this same request took for its own change: only
 * their marks are discounted from the authority ticket sampled here. Every
 * other change (global policy, another request on the same owner, the
 * credential) still fences. The returned check repeats that ticket; call it
 * after the body's last lock wait and before it writes. Sessions pass; builds
 * never write here.
 */
export async function lockServiceCredential(
  principal: Principal,
  action: ServiceAction,
  tx: Prisma.TransactionClient,
  ownHolds: readonly AuthorityChangeHold[],
): Promise<() => void> {
  switch (principal.kind) {
    case "session":
      return () => {};
    case "build":
      throw forbidden();
    case "sdkKey":
      break;
    default:
      return assertNever(principal, forbidden());
  }
  // Sampled before any database IO, like every ticket.
  const current = authorityTicket(
    { ownerId: principal.ownerId, credentialId: principal.keyId },
    { exempt: ownHolds },
  );
  await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${principal.keyId} FOR SHARE`;
  let validAt: (now: Date) => boolean = () => false;
  const outcome = await revalidateSdkKeyOutcome(
    principal.keyId,
    principal.ownerId,
    tx,
    current,
    (check) => {
      validAt = check;
    },
  );
  if (!outcome || outcome === POLICY_BLOCKED) throw forbidden("Credential is inactive.");
  const fresh = isMovedOutcome(outcome) ? outcome.moved : outcome;
  if (isExpired(fresh.expiresAt, new Date())) throw forbidden("Credential is inactive.");
  await requireMcpGrantGeneration(principal, tx);
  // An OAuth access token keeps its own (narrower) scope ceiling.
  const scopes =
    principal.credentialKind === "OAUTH_GRANT"
      ? new Set([...fresh.scopes].filter((scope) => principal.scopes.has(scope)))
      : fresh.scopes;
  if (grantSignature({ ...fresh, scopes }) !== grantSignature(principal))
    throw forbidden("Authority changed during request.");
  requireScopes(principal, SERVICE_ACTION_REQUIREMENTS[action].scopes);
  if (isMovedOutcome(outcome)) {
    refuseExpired(fresh.expiresAt);
    throw authorityMoved();
  }
  return () => {
    // Expiry and a 2FA grace deadline move no authority revision: re-check
    // them on the clock after the last lock wait, before a moved ticket.
    if (!validAt(new Date())) throw forbidden("Credential is inactive.");
    if (!current()) throw authorityMoved();
  };
}

/**
 * An OAuth principal is bound to the grant generation (grant row id) its token
 * was issued for; a consent rotates the generation on the same backing key.
 * Callers inside a transaction hold the key `FOR SHARE` first, so a
 * concurrent rotation (which holds it for update) committed before or waits.
 */
async function requireMcpGrantGeneration(
  principal: ServicePrincipal,
  client: Prisma.TransactionClient,
): Promise<void> {
  if (
    principal.mcpGrantId !== undefined &&
    !(await mcpGrantGenerationActive(
      client,
      principal.mcpGrantId,
      principal.ownerId,
      principal.keyId,
    ))
  )
    throw forbidden("Credential is inactive.");
}

async function mcpGrantGenerationActive(
  client: Prisma.TransactionClient,
  grantId: string,
  ownerId: string,
  keyId: string,
): Promise<boolean> {
  const grant = await client.mcpGrant.findFirst({
    where: { id: grantId, userId: ownerId, sdkKeyId: keyId, revokedAt: null },
    select: { id: true },
  });
  return grant !== null;
}

/**
 * The last check before a credential's write that already re-authorized
 * inside its transaction (`authorizeServiceAction(…, tx)`) but may wait on
 * further locks: the credential's expiry and its owner's policy are evaluated
 * again on the clock, from rows read under this transaction's locks.
 * Sessions pass; builds never write here.
 */
export async function credentialValidityCheck(
  principal: Principal,
  tx: Prisma.TransactionClient,
): Promise<() => void> {
  switch (principal.kind) {
    case "session":
      return () => {};
    case "build":
      throw forbidden();
    case "sdkKey":
      break;
    default:
      return assertNever(principal, forbidden());
  }
  // Sampled before any database IO, like every ticket.
  const current = authorityTicket({ ownerId: principal.ownerId, credentialId: principal.keyId });
  let validAt: (now: Date) => boolean = () => false;
  const fresh = await revalidateSdkKeyOutcome(
    principal.keyId,
    principal.ownerId,
    tx,
    current,
    (check) => {
      validAt = check;
    },
  );
  if (!fresh || fresh === POLICY_BLOCKED) throw forbidden("Credential is inactive.");
  await requireMcpGrantGeneration(principal, tx);
  if (isMovedOutcome(fresh)) {
    refuseExpired(fresh.moved.expiresAt);
    throw authorityMoved();
  }
  return () => {
    if (!validAt(new Date())) throw forbidden("Credential is inactive.");
    if (!current()) throw authorityMoved();
  };
}

function checkServiceAction(
  principal: ServicePrincipal,
  action: ServiceAction,
  context: ServiceActionContext = {},
): void {
  const requirement = SERVICE_ACTION_REQUIREMENTS[action];
  requireScopes(principal, requirement.scopes);

  const retained = storedContexts.has(context) && storedGrantsAllowed(principal, context, action);
  if (
    requirement.requiresHost &&
    !retained &&
    !foreignPoolContexts.has(context) &&
    !queuedEntry(action, context) &&
    !hostAllowed(principal, context.sandboxHostId)
  ) {
    // A host-addressed action answers a host outside the grant exactly like
    // another owner's host and a made-up id: no existence oracle.
    if (requirement.requiresOwnedHost) throw hostNotFound();
    throw forbidden("Host is not allowed for this key.");
  }
  if (
    !retained &&
    ((requirement.requiresTemplate && !grantedLogicalTemplateContexts.has(context)) ||
      (action === "operations.getReceipt" && context.templateRevisionId)) &&
    !templateAllowed(principal, context.templateRevisionId)
  ) {
    if (action.startsWith("templates.")) throw templateNotFound();
    throw forbidden("Template is not allowed for this key.");
  }

  if (
    (requirement.requiresSandbox || storedContexts.has(context)) &&
    !storedGrantsAllowed(principal, context, action)
  ) {
    throw forbidden("Sandbox resource grants are required.");
  }
  if (
    requirement.requiresPoolWhenPooled &&
    !retained &&
    !poolAllowed(principal, context.originPoolId)
  )
    throw forbidden("Placement context is required.");

  if (requirement.cancelMutationScope) {
    const kind = context.operationKind;
    if (!kind) {
      throw forbidden("Operation kind is required to cancel.");
    }
    const mutationScope = mutationScopeForOperationKind(kind);
    if (!mutationScope || !principal.scopes.has(mutationScope)) {
      throw forbidden("Missing mutation scope for cancellation.");
    }
  }
}

/** SDK keys can never administer enrollment or credentials, even with every scope. */
export function authorizeSessionManagement(principal: Principal): void {
  if (!isBrowserSession(principal)) throw forbidden("A browser session is required.");
}

/**
 * The shared service boundary. Scope checks precede even authorization-context
 * reads; only owner/immutable grant IDs and operation kind are loaded here.
 * Data queries, side effects and receipt lookups must follow this awaited gate.
 * Sessions already passed browser authentication and have all owner capabilities.
 */
const HOST_USABILITY_ACTIONS: ReadonlySet<ServiceAction> = new Set([
  "sandboxes.probe",
  "sandboxes.reconnect",
  "sandboxes.setTimeout",
  "commands.run",
  "commands.writeStdin",
  "files.read",
  "files.write",
  "files.listDir",
  "files.stat",
  "files.mkdir",
  "files.remove",
  "files.move",
  "processes.connect",
  "processes.list",
  "processes.signal",
  // Preview tunnels reach the guest like commands do.
  "sandboxes.tunnelExpose",
  "sandboxes.tunnelLink",
  "sandboxes.tunnelPorts",
  // CLI shells reach the guest like commands do, for the connection's life.
  "sandboxes.connect",
]);
async function requireGuestAccess(
  client: Prisma.TransactionClient,
  creatorId: string,
  action: ServiceAction,
  target: ServiceActionContext,
  transactional = false,
): Promise<() => boolean> {
  if (
    target.retainedReplay ||
    !HOST_USABILITY_ACTIONS.has(action) ||
    (!target.sandboxId && !target.operationId)
  )
    return () => true;
  const sandbox = await client.sandbox.findFirst({
    where: {
      userId: creatorId,
      ...(target.sandboxId
        ? { id: target.sandboxId }
        : { Operations: { some: { id: target.operationId, userId: creatorId } } }),
    },
    select: {
      id: true,
      sandboxHostId: true,
      hostOwnerId: true,
      usagePoolId: true,
      accessGraceUntil: true,
    },
  });
  if (
    sandbox?.sandboxHostId &&
    sandbox.hostOwnerId != null &&
    (sandbox.hostOwnerId !== creatorId || sandbox.usagePoolId || sandbox.accessGraceUntil)
  )
    return requireCurrentHostUsability(client, creatorId, sandbox.id, transactional);
  return () => true;
}

async function authorizeAction(
  principal: Principal,
  action: ServiceAction,
  target: ServiceActionContext = {},
  client: Prisma.TransactionClient = prisma,
  intentOnly = false,
): Promise<ServiceActionContext> {
  const once = () => authorizeActionOnce(principal, action, target, client, intentOnly);
  // Entry checks (no transaction) re-check a moved ticket once the change
  // settles; inside a transaction a wait would hold its locks.
  const run = () =>
    client === prisma ? settleAuthority(() => authorityScopeOf(principal), once) : once();
  switch (principal.kind) {
    case "session":
    case "sdkKey":
      return run();
    case "build":
      // Every refusal of a build step is `build.authority_lost` (r2 N12).
      return run().catch((error: unknown) => {
        if (isAuthorityMoved(error)) throw buildAuthorityLost();
        throw error;
      });
    default:
      return assertNever(principal, forbidden());
  }
}

async function authorizeActionOnce(
  principal: Principal,
  action: ServiceAction,
  target: ServiceActionContext,
  client: Prisma.TransactionClient,
  intentOnly: boolean,
  transactional = false,
): Promise<ServiceActionContext> {
  if (client !== prisma && !transactional) {
    // C21-13: every service transaction serializes with account finalization.
    await lockOwnerForAdmission(client, principal.ownerId);
  }
  // MS0: managed sandboxes admit only what their purpose policy allows, for
  // every principal, before any other target-specific work.
  if (!intentOnly) await guardManagedSandboxTarget(client, principal, action, target);
  switch (principal.kind) {
    case "session":
      return authorizeCredential(
        principal,
        principal,
        action,
        target,
        client,
        intentOnly,
        null,
        transactional,
      );
    case "sdkKey":
      // A moved answer from any step (usability and sharing paths included)
      // is decided after expiry: a key that expired meanwhile is refused.
      return authorizeCredential(
        principal,
        principal,
        action,
        target,
        client,
        intentOnly,
        null,
        transactional,
      ).catch((error: unknown) => {
        if (isAuthorityMoved(error)) refuseExpired(principal.expiresAt);
        throw error;
      });
    case "build":
      return authorizeBuildAction(principal, action, target, client, intentOnly);
    default:
      return assertNever(principal, forbidden());
  }
}

/**
 * Template-build action classes. Runs after owner admission and
 * the managed-sandbox guard. The build row is read WITHOUT a lock: a FOR SHARE
 * here would precede owner placement and invert the lock order (§3.4); the
 * create-side state check after owner placement closes the create race.
 *
 * A step re-checks, every time, the same rules a session or the accepting key
 * gets for the action: the owner's credential policy, guest access / host
 * usability, and for a keyed build the key itself (`FOR SHARE`, revalidation,
 * `templates:build`) with its host/pool/revision allowlists. The build's
 * `templates:build` grant replaces the user's write scopes (r1 B-2). Every
 * refusal of a step is `build.authority_lost` (r2 N12).
 */
async function authorizeBuildAction(
  build: BuildPrincipal,
  action: ServiceAction,
  target: ServiceActionContext,
  client: Prisma.TransactionClient,
  intentOnly: boolean,
): Promise<ServiceActionContext> {
  const actionClass = buildActionClass(action, target.retainedReplay === true);
  if (!actionClass) throw forbidden();
  const row = await client.sandboxTemplateBuild.findFirst({
    where: { id: build.buildId, userId: build.ownerId },
    select: {
      state: true,
      cancelRequestedAt: true,
      authorizingKeyId: true,
      verifyRequired: true,
      captureAttempt: true,
    },
  });
  if (!row || (row.authorizingKeyId || null) !== build.keyId) throw buildAuthorityLost();
  // Community verify (I4b): the role is derived from durable facts, never
  // from the caller. (a) a sandbox/operation target names the VM, and the
  // column that matched (`buildId` or `verifyBuildId`) is the role; (b) an
  // untargeted create or create intent is a verify create iff the build is
  // CAPTURING (the two step-state sets are disjoint); (c) an intent-only
  // check admits when either role's table does, and the in-transaction
  // targeted check stays authoritative.
  let role: BuildRole | null = null;
  if (!intentOnly) {
    if (target.sandboxId || target.operationId) {
      // Only the build's own VMs (the immutable `Sandbox.buildId` or
      // `verifyBuildId`), never another sandbox of the owner.
      const vm = await client.sandbox.findFirst({
        where: {
          userId: build.ownerId,
          OR: [{ buildId: build.buildId }, { verifyBuildId: build.buildId }],
          ...(target.sandboxId
            ? { id: target.sandboxId }
            : { Operations: { some: { id: target.operationId, userId: build.ownerId } } }),
        },
        select: { id: true, verifyBuildId: true },
      });
      if (!vm) throw forbidden();
      role = vm.verifyBuildId === build.buildId ? "verify" : "build";
    } else if (action === "sandboxes.create" || action === "sandboxes.createIntent")
      role = untargetedCreateRole(row.state);
    else throw forbidden();
  }
  const captureFinalized =
    row.verifyRequired &&
    row.state === "CAPTURING" &&
    (await client.sandboxTemplateCapture.findFirst({
      where: {
        buildId: build.buildId,
        userId: build.ownerId,
        buildAttempt: row.captureAttempt,
        state: "FINALIZED",
      },
      select: { operationId: true },
    })) !== null;
  const facts = { ...row, captureFinalized };
  const remember = (context: ServiceActionContext) => {
    if (role !== null) buildRoles.set(context, role);
    return context;
  };
  if (actionClass !== "step") return intentOnly ? {} : remember(target);
  const allowed =
    role === null
      ? buildStepAllowed(action, facts, "build") || buildStepAllowed(action, facts, "verify")
      : buildStepAllowed(action, facts, role);
  if (!allowed) throw buildAuthorityLost();
  const owner = await client.user.findUnique({
    where: { id: build.ownerId },
    select: ownerCredentialPolicyUserSelect,
  });
  const settings = client === prisma ? undefined : await getForcedTwoFactorSettingsRecord(client);
  if (!owner || !(await isOwnerCredentialPolicySatisfied(owner, new Date(), settings)))
    throw buildAuthorityLost();
  try {
    if (build.keyId === null)
      return remember(
        await authorizeCredential(
          sessionPrincipal(build.ownerId),
          build,
          action,
          target,
          client,
          intentOnly,
          null,
        ),
      );
    if (client !== prisma)
      await client.$queryRaw`SELECT id FROM sdk_key WHERE id = ${build.keyId} FOR SHARE`;
    const fresh = await revalidateSdkKey(build.keyId, build.ownerId, client);
    build.key = fresh;
    const held: ReadonlySet<string> | undefined = fresh?.scopes;
    if (!fresh || !held?.has(TEMPLATE_BUILD_SCOPE)) throw buildAuthorityLost();
    const grant: ReadonlySet<ServiceScope> = new Set(SERVICE_ACTION_REQUIREMENTS[action].scopes);
    return remember(
      await authorizeCredential(
        { ...fresh, scopes: grant },
        build,
        action,
        target,
        client,
        intentOnly,
        grant,
      ),
    );
  } catch (error) {
    if (error instanceof ORPCError && error.code === "FORBIDDEN") throw buildAuthorityLost();
    // A moved ticket is re-checked (and else mapped) by `authorizeAction`.
    throw error;
  }
}

/**
 * The session / SDK-key rules for one credential. `bindAs` is the principal
 * whose result guard re-authorizes later (the build itself when a build step
 * borrows these rules); `buildGrant` replaces a key's scopes with the build
 * grant after every revalidation, so the build never needs user write scopes.
 */
async function authorizeCredential(
  principal: SessionPrincipal | ServicePrincipal,
  bindAs: Principal,
  action: ServiceAction,
  target: ServiceActionContext,
  client: Prisma.TransactionClient,
  intentOnly: boolean,
  buildGrant: ReadonlySet<ServiceScope> | null,
  transactional = false,
): Promise<ServiceActionContext> {
  switch (principal.kind) {
    case "session": {
      if (!intentOnly) {
        const pathCurrent = await requireGuestAccess(
          client,
          principal.ownerId,
          action,
          target,
          transactional,
        );
        if (HOST_USABILITY_ACTIONS.has(action) && (target.sandboxId || target.operationId))
          bindResolvedResultGuard(bindAs, action, target, pathCurrent);
      }
      return target;
    }
    case "sdkKey":
      break;
    default:
      return assertNever(principal, forbidden());
  }
  const current = transactional
    ? () => true
    : authorityTicket({ ownerId: principal.ownerId, credentialId: principal.keyId });
  if (client !== prisma && !transactional) {
    await client.$queryRaw`SELECT id FROM sdk_key WHERE id = ${principal.keyId} FOR SHARE`;
  }
  let validAt: (now: Date) => boolean = () => false;
  const outcome = await revalidateSdkKeyOutcome(
    principal.keyId,
    principal.ownerId,
    client,
    current,
    transactional
      ? (check) => {
          validAt = check;
        }
      : undefined,
    transactional,
  );
  if (!outcome || outcome === POLICY_BLOCKED) throw forbidden("Credential is inactive.");
  // A moved ticket is decided last: every durable refusal below still wins,
  // and only an otherwise passing authorization answers `authorityMoved`.
  let moved = isMovedOutcome(outcome);
  const fresh = isMovedOutcome(outcome) ? outcome.moved : outcome;
  await requireMcpGrantGeneration(principal, client);
  // OAuth access tokens can carry fewer scopes than their backing grant.
  // Revalidation may narrow that request ceiling, but must never widen it.
  const oauthScopes = principal.credentialKind === "OAUTH_GRANT" ? principal.scopes : null;
  Object.assign(principal, fresh);
  if (oauthScopes)
    principal.scopes = new Set([...fresh.scopes].filter((scope) => oauthScopes.has(scope)));
  if (buildGrant) principal.scopes = buildGrant;
  requireScopes(principal, SERVICE_ACTION_REQUIREMENTS[action].scopes);
  if (intentOnly) {
    if (isExpired(fresh.expiresAt, new Date())) throw forbidden("Credential is inactive.");
    // An intent answer must not outlive a revocation committed after the
    // read: a moved ticket re-reads (settleAuthority) or answers 503.
    if (moved || !current()) throw authorityMoved();
    return {};
  }
  if (SERVICE_ACTION_REQUIREMENTS[action].requiresPool) {
    const poolId = target.poolId;
    if (!poolId || !poolAllowed(principal, poolId)) throw poolNotFound();
    const pool = await client.sandboxPool.findFirst({
      where: {
        id: poolId,
        deletedAt: null,
        OR: [
          { userId: principal.ownerId },
          { Shares: { some: { granteeUserId: principal.ownerId, canUse: true } } },
        ],
      },
      select: { id: true },
    });
    if (!pool) throw poolNotFound();
  }
  let context = target;
  let custody: SandboxCustody | null = null;
  if (target.operationId) {
    const operation = await client.sandboxOperation.findFirst({
      where: {
        id: target.operationId,
        userId: principal.ownerId,
        Sandbox: { userId: principal.ownerId },
      },
      select: {
        kind: true,
        Sandbox: {
          select: { id: true, templateRevisionId: true, ...custodySelect },
        },
      },
    });
    if (!operation) throw new ORPCError("NOT_FOUND", { message: "Operation not found." });
    custody = await custodyOf(client, principal.ownerId, operation.Sandbox.id, operation.Sandbox);
    context = {
      operationId: target.operationId,
      originPoolId: operation.Sandbox.originPoolId,
      sandboxId: operation.Sandbox.id,
      // §5a: host-allowlist checks use the CURRENT host (the last placement's
      // while offloaded).
      sandboxHostId: custody.hostId,
      templateRevisionId: operation.Sandbox.templateRevisionId,
      operationKind: operation.kind,
    };
  } else if (target.sandboxId) {
    const sandbox = await client.sandbox.findFirst({
      where: { id: target.sandboxId, userId: principal.ownerId },
      select: { templateRevisionId: true, ...custodySelect },
    });
    if (!sandbox) throw new ORPCError("NOT_FOUND", { message: "Sandbox not found." });
    custody = await custodyOf(client, principal.ownerId, target.sandboxId, sandbox);
    context = {
      originPoolId: sandbox.originPoolId,
      sandboxId: target.sandboxId,
      sandboxHostId: custody.hostId,
      templateRevisionId: sandbox.templateRevisionId,
    };
  }
  foreignPoolContexts.delete(context);
  if (!target.sandboxId && !target.operationId && context.originPoolId && context.sandboxHostId) {
    await requirePoolUse(client, principal, context.originPoolId);
    const member = await client.sandboxPoolMember.findFirst({
      where: {
        poolId: context.originPoolId,
        sandboxHostId: context.sandboxHostId,
        enabled: true,
        removedAt: null,
        Host: { userId: { not: principal.ownerId }, deletionRequestedAt: null },
      },
      select: { id: true },
    });
    if (member) foreignPoolContexts.add(context);
  }
  const hostFence =
    context.sandboxHostId && !transactional
      ? authorityTicket({ ownerId: principal.ownerId, hostId: context.sandboxHostId })
      : null;
  grantedLogicalTemplateContexts.delete(context);
  if (context.logicalTemplateId) {
    // A whole-template action (no revision named, e.g. retire) is held to the
    // revision allowlist itself: every live revision of the template must be
    // granted. A template the key only sees through its own build, or that
    // holds a revision outside the grant, is indistinguishable from none.
    const wholeTemplate =
      SERVICE_ACTION_REQUIREMENTS[action].requiresTemplate === true && !context.templateRevisionId;
    const logical = await client.sandboxTemplate.findFirst({
      where: {
        AND: [
          wholeTemplate
            ? grantedLogicalTemplateFilter(principal, action)
            : serviceResourceFilter(principal, "template"),
          { id: context.logicalTemplateId, deletedAt: null },
        ],
      },
      select: { id: true },
    });
    if (!logical) throw templateNotFound();
    if (wholeTemplate) grantedLogicalTemplateContexts.add(context);
  }
  if (target.operationId || target.sandboxId) {
    const creation = await client.sandboxOperation.findFirst({
      where: {
        sandboxId: context.sandboxId ?? "",
        userId: principal.ownerId,
        kind: "CREATE_SANDBOX",
      },
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
      select: { authorizingKeyId: true },
    });
    context.authorizingKeyId = creation?.authorizingKeyId ?? null;
    if (custody) custodies.set(context, custody);
    storedContexts.add(context);
  }
  if (target.retainedReplay) context.retainedReplay = true;
  const retained = storedContexts.has(context) && storedGrantsAllowed(principal, context, action);
  checkServiceAction(principal, action, context);
  if (SERVICE_ACTION_REQUIREMENTS[action].requiresOwnedHost) {
    const host =
      context.sandboxHostId &&
      (await client.sandboxHost.findFirst({
        where: { id: context.sandboxHostId, userId: principal.ownerId },
        select: { id: true },
      }));
    if (!host || !hostAllowed(principal, context.sandboxHostId)) throw hostNotFound();
  }
  // Host authority is owner/credential-scoped above, which a host revision
  // bump does not move; fence the host scope itself from before the existence
  // check to the end of authorization. Otherwise a request resuming after a
  // committed host deletion (whose allowlist cascade raced this lookup) would
  // pass the final ticket check and read with the revoked grant (C23).
  if (context.sandboxHostId && !retained) {
    const host = await client.sandboxHost.findFirst({
      where: {
        id: context.sandboxHostId,
        ...(foreignPoolContexts.has(context) ? {} : { userId: principal.ownerId }),
      },
      select: { id: true },
    });
    if (!host) {
      const retainedRead =
        !createdOnly(principal) &&
        (action === "sandboxes.replayCreate" ||
          action === "operations.getReceipt" ||
          (context.sandboxId &&
            [
              "sandboxes.get",
              "sandboxes.capabilities",
              "processes.connect",
              "operations.get",
              "operations.getCommandOutput",
              "operations.listCommands",
              "operations.downloadFile",
              "operations.getFileResult",
              "operations.getFileMutationResult",
              "operations.getRenameResult",
              "operations.getCommandResult",
              "operations.getSignalResult",
            ].includes(action)));
      if (action === "sandboxes.create" && principal.resourceMode === "ALL_OWNED")
        throw hostNotFound();
      if (!retainedRead) throw forbidden("Host is no longer owned or active.");
    }
  }
  if (
    !retained &&
    context.templateRevisionId &&
    !(await client.sandboxTemplateRevision.findFirst({
      where: { id: context.templateRevisionId, userId: principal.ownerId },
      select: { id: true },
    }))
  ) {
    if (action.startsWith("templates.")) throw templateNotFound();
    throw forbidden("Template is no longer owned.");
  }
  if (!retained && context.originPoolId)
    await requirePoolUse(client, principal, context.originPoolId);
  if (!transactional && isExpired(fresh.expiresAt, new Date()))
    throw forbidden("Credential is inactive.");
  if (!current() || (hostFence !== null && !hostFence())) moved = true;
  if (
    context.sandboxId &&
    !context.retainedReplay &&
    action === "sandboxes.reconnect" &&
    (await isOffloadedRestoreTarget(client, principal.ownerId, context.sandboxId))
  ) {
    // §8.3b (V2): a restore of a hostless OFFLOADED sandbox is authorized as
    // a restore intent, never by the guest-access usability check (which
    // refuses a sandbox without a host). Every other action, and reconnect
    // of a hosted sandbox, keeps the usability check below.
    await requireRestoreIntentGrants(client, principal, context);
    if (!current() || (hostFence !== null && !hostFence())) moved = true;
  } else if (context.sandboxId && !context.retainedReplay && needsCurrentUsability(action)) {
    await requireCurrentSandboxUsability(client, principal, context.sandboxId);
    if (!current() || (hostFence !== null && !hostFence())) moved = true;
  }
  const pathCurrent = await requireGuestAccess(
    client,
    principal.ownerId,
    action,
    context,
    transactional,
  );
  if (transactional) {
    if (!validAt(await hostDatabaseNow(client))) throw forbidden("Credential is inactive.");
  } else if (moved || !current() || !pathCurrent() || (hostFence !== null && !hostFence())) {
    throw authorityMoved();
  }
  bindResolvedResultGuard(bindAs, action, context, pathCurrent);
  return context;
}

export function authorizeServiceAction(
  principal: Principal,
  action: ServiceAction,
  target: ServiceActionContext = {},
  client: Prisma.TransactionClient = prisma,
): Promise<ServiceActionContext> {
  const decided = authorizeAction(principal, action, target, client);
  const guard = resultGuards.getStore();
  const refused = guard?.checking ? undefined : guard?.refused;
  if (!refused) return decided;
  const again = { ...target };
  return decided.catch((error: unknown) => {
    if (isDurableRefusal(error))
      refused.push(() => authorizeAction(principal, action, { ...again }));
    throw error;
  });
}

/**
 * The effect decision uses durable rows under the caller's locks. Scoped order:
 * shared governance → sorted User → idempotency → K or session → placement
 * advisory → sorted G → H → S → O → outbox/receipt. Request and result tickets
 * still fence disclosure independently of the transaction winner.
 */
export async function requireTransactionalAuthority(
  tx: Prisma.TransactionClient,
  principal: Principal,
  request: {
    action: ServiceAction;
    target: ServiceActionContext;
    session: "protected" | "liveOwner";
  },
): Promise<ServiceActionContext>;
export async function requireTransactionalAuthority(
  tx: Prisma.TransactionClient,
  principal: Principal,
  request: { mintCredential: true },
): Promise<undefined>;
export async function requireTransactionalAuthority(
  tx: Prisma.TransactionClient,
  principal: Principal,
  request:
    | { action: ServiceAction; target: ServiceActionContext; session: "protected" | "liveOwner" }
    | { mintCredential: true },
): Promise<ServiceActionContext | undefined> {
  const mint = "mintCredential" in request;
  const context = mint
    ? undefined
    : await authorizeActionOnce(principal, request.action, request.target, tx, false, true).catch(
        (error: unknown) => {
          if (isDurableRefusal(error))
            resultGuards
              .getStore()
              ?.refused?.push(() =>
                authorizeAction(principal, request.action, { ...request.target }),
              );
          throw error;
        },
      );
  if (mint || (isBrowserSession(principal) && !managedFlowOf(principal))) {
    const sessionId = sessionIdOf(principal);
    if (!sessionId) throw new ORPCError("UNAUTHORIZED");
    const now = await hostDatabaseNow(tx);
    const refusal = await sensitiveSessionRefusal(principal.ownerId, now, tx);
    if (
      !(await isSessionRowLive(
        { user: { id: principal.ownerId }, session: { id: sessionId } },
        tx,
        now,
        mint || request.session === "liveOwner",
      ))
    )
      throw new ORPCError("UNAUTHORIZED");
    if (refusal === "password_change_required")
      throw new ORPCError("FORBIDDEN", {
        message: "Choose a new password first.",
        data: { code: PASSWORD_CHANGE_REQUIRED_ERROR_CODE },
      });
    if (refusal)
      throw new ORPCError("FORBIDDEN", {
        message: "Two-factor authentication setup is required.",
        data: { code: TWO_FACTOR_REQUIRED_ERROR_CODE },
      });
  }
  return context;
}

/** A credential past its expiry is refused (403), never answered as moved. */
function refuseExpired(expiresAt: Date | null): void {
  if (isExpired(expiresAt, new Date())) throw forbidden("Credential is inactive.");
}

/** A 403/404 authorization answer (never the retryable moved one). */
function isDurableRefusal(error: unknown): boolean {
  return error instanceof ORPCError && (error.code === "FORBIDDEN" || error.code === "NOT_FOUND");
}

/**
 * An authorization kept for the life of a connection (CLI shells,
 * `sandboxes.connect`). `current()` is synchronous and does no IO: the
 * credential, owner and host authority tickets sampled at authorization,
 * every bound host- and pool-owner usability path, the key's scope/grant
 * signature and its expiry. It gates every delivery in both directions; a
 * false answer means "re-check before delivering", never "allowed".
 * `recheck()` re-runs the complete authorization (key revalidation, scopes,
 * custody, `ownSandboxesOnly`, usability) and resolves a fresh retained
 * result, or rejects exactly as `authorizeServiceAction` does.
 */
export type RetainedServiceAuthorization = {
  readonly context: ServiceActionContext;
  current(): boolean;
  recheck(): Promise<RetainedServiceAuthorization>;
};

/**
 * `authorizeServiceAction` inside a private result guard whose freshness is
 * returned instead of staying request-local. Kind `API` keys only: agent
 * tokens and OAuth grants never hold a retained (connection) authorization.
 */
export async function authorizeRetainedServiceAction(
  principal: ServicePrincipal,
  action: ServiceAction,
  target: ServiceActionContext,
): Promise<RetainedServiceAuthorization> {
  if (principal.credentialKind !== "API") throw forbidden("A kind API key is required.");
  return settleAuthority(
    () => authorityScopeOf(principal),
    () => authorizeRetainedServiceActionOnce(principal, action, target),
  );
}

async function authorizeRetainedServiceActionOnce(
  principal: ServicePrincipal,
  action: ServiceAction,
  target: ServiceActionContext,
): Promise<RetainedServiceAuthorization> {
  const guard: ResultGuard = {
    checks: new Map(),
    checking: false,
    retainedWork: false,
    currents: [],
  };
  return resultGuards.run(guard, async () => {
    const context = await authorizeServiceAction(principal, action, target);
    const entry = serviceReadTicket(principal, { hostId: context.sandboxHostId ?? undefined });
    const bound = [...(guard.currents ?? [])];
    // A retained authorization without a bound guard would have nothing to
    // stay current against: fail closed.
    if (bound.length === 0) throw forbidden("Authority changed during authorization.");
    const current = () => {
      try {
        entry();
      } catch {
        return false;
      }
      // Expiry fires no authority event: a key past it is never current.
      return bound.every((check) => check()) && !isExpired(principal.expiresAt, new Date());
    };
    if (!current()) {
      refuseExpired(principal.expiresAt);
      throw authorityMoved();
    }
    return {
      context,
      current,
      recheck: () => authorizeRetainedServiceAction(principal, action, target),
    };
  });
}

/** Replay entry checks current credentials and scopes before looking up identity. */
export function authorizeServiceIntent(
  principal: Principal,
  action: ServiceAction,
  client: Prisma.TransactionClient = prisma,
): Promise<ServiceActionContext> {
  return authorizeAction(principal, action, {}, client, true);
}

/**
 * Acknowledge a committed target deletion (e.g. `deleteTemplate`): clears
 * target-existence guards for the now-deleted resource, revalidates the
 * credential and scopes via `authorizeServiceIntent`, and renews the read
 * ticket so allowlist rows removed by this deletion never cause a false 404 or
 * `key.authority_changed`.
 */
export async function acknowledgeTargetDeletion(
  principal: Principal,
  action: "templates.delete" | "templates.deleteFromAgent",
): Promise<void> {
  const guard = resultGuards.getStore();
  if (!guard || guard.checking) return;
  guard.checks.clear();
  await authorizeServiceIntent(principal, action);
  await guard.renewTicket?.();
}

function bindResolvedResultGuard(
  principal: Principal,
  action: ServiceAction,
  context: ServiceActionContext,
  pathCurrent: () => boolean = () => true,
) {
  const guard = resultGuards.getStore();
  if (!guard || guard.checking) return;
  // Receipt recovery supersedes tentative admission checks from the rolled-back attempt.
  if (context.retainedReplay) guard.checks.clear();
  if (retainedKeyWork(principal, context, action)) guard.retainedWork = true;
  const ticket = serviceReadTicket(principal, { hostId: context.sandboxHostId ?? undefined });
  const key = JSON.stringify([action, context]);
  if (guard.checks.has(key)) return;
  guard.currents?.push(() => {
    if (!pathCurrent()) return false;
    try {
      ticket();
      return true;
    } catch {
      return false;
    }
  });
  guard.checks.set(key, async () => {
    // Re-authorize before classifying a stale path or ticket: a durable
    // withdrawal (share, membership, scope) refuses; only access that still
    // passes answers the retryable `movedResult`.
    let stale = !pathCurrent();
    try {
      ticket();
    } catch (error) {
      if (!isAuthorityMoved(error)) throw error;
      stale = true;
    }
    await authorizeServiceAction(principal, action, context);
    if (stale || !pathCurrent()) throw movedResult(principal);
    ticket();
  });
}

/** A bound result check whose path moved: withheld as retryable for sessions
 * and keys; a build step keeps its own refusal (its worker never retries on
 * `key.authority_changed`). */
function movedResult(principal: Principal): ORPCError<string, unknown> {
  switch (principal.kind) {
    case "build":
      return forbidden("Authority changed during request.");
    case "session":
    case "sdkKey":
      return authorityMoved();
    default:
      return assertNever(principal, forbidden());
  }
}

/** Work an SDK key retains through its stored (creation-time) grants. A
 * build re-authorizes its own steps in its result guard instead. */
function retainedKeyWork(
  principal: Principal,
  context: ServiceActionContext,
  action: ServiceAction,
): boolean {
  switch (principal.kind) {
    case "session":
    case "build":
      return false;
    case "sdkKey":
      return storedContexts.has(context) && storedGrantsAllowed(principal, context, action);
    default:
      return assertNever(principal);
  }
}

/** A result must not disclose data fetched using grants that changed while it awaited IO. */
/** What an SDK principal may do: a change of any part mid-request refuses it. */
function grantSignature(principal: ServicePrincipal, deletedPoolId?: string): string {
  return JSON.stringify([
    principal.ownSandboxesOnly,
    principal.credentialKind,
    principal.credentialMode ?? (principal.resourceMode === "ALL_OWNED" ? "ALL_OWNED" : "SELECTED"),
    [...principal.scopes].sort(),
    principal.allowedPoolIds === "allUsable"
      ? "allUsable"
      : [...(principal.allowedPoolIds ?? [])].filter((id) => id !== deletedPoolId).sort(),
    principal.allowedHostIds === "allOwned" ? "allOwned" : [...principal.allowedHostIds].sort(),
    principal.allowedRevisionIds === "allOwned"
      ? "allOwned"
      : [...principal.allowedRevisionIds].sort(),
  ]);
}

/** {@link renewServiceTicketAfterOwnChange}: re-authorize, then a fresh ticket. */
async function renewServiceReadTicket(
  principal: Principal,
  action: ServiceAction,
  scope: { hostId?: string },
  deletedPoolId?: string,
): Promise<() => void> {
  switch (principal.kind) {
    case "session":
    case "build":
      return () => undefined;
    case "sdkKey":
      break;
    default:
      return assertNever(principal);
  }
  const before = grantSignature(principal, deletedPoolId);
  await authorizeServiceIntent(principal, action);
  if (grantSignature(principal) !== before) throw forbidden("Authority changed during request.");
  return serviceReadTicket(principal, scope);
}

function serviceReadTicket(principal: Principal, scope: { hostId?: string }): () => void {
  switch (principal.kind) {
    // A build step's bound result guard re-runs the whole step authorization
    // (key, state, policy); cleanup and reads hold no key authority to fence.
    case "session":
    case "build":
      return () => undefined;
    case "sdkKey":
      break;
    default:
      return assertNever(principal);
  }
  const current = authorityTicket({
    ownerId: principal.ownerId,
    credentialId: principal.keyId,
    ...(scope.hostId ? { hostId: scope.hostId } : {}),
  });
  const signature = () => grantSignature(principal);
  const before = signature();
  const identity = () =>
    JSON.stringify([
      principal.keyId,
      principal.resourceMode,
      principal.credentialMode ??
        (principal.resourceMode === "ALL_OWNED" ? "ALL_OWNED" : "SELECTED"),
      principal.ownSandboxesOnly,
      principal.credentialKind,
      [...principal.scopes].sort(),
    ]);
  const identityBefore = identity();
  return () => {
    const changed = resultGuards.getStore()?.retainedWork
      ? identity() !== identityBefore
      : signature() !== before;
    if (isExpired(principal.expiresAt, new Date())) throw forbidden("Credential is inactive.");
    // A grant that changed (narrowed or widened) is decided by a re-read at
    // the boundary (`refuseOrMoved`, bound guards): refused when it no longer
    // holds the action, else retryable.
    if (changed || !current()) throw authorityMoved();
  };
}

/** Admission races surface as domain conflicts, never raw database errors (C21-13). */
export function serviceAdmissionError(error: unknown): unknown {
  if (error instanceof AccountDeletionConflictError)
    return new ORPCError("CONFLICT", { message: "Account deletion is in progress." });
  if (error instanceof RelayFenceRejected) return sandboxStateConflict();
  if (isPrismaForeignKeyViolation(error))
    return new ORPCError("CONFLICT", {
      message: "A referenced resource was removed concurrently.",
    });
  if (error instanceof ORPCError) return error;
  rethrowSensitiveSandboxError(error);
}

/** How a service procedure authorizes at entry: an SDK-scoped action, or browser-only. */
export type ServiceEntry<I> =
  | {
      action: ServiceAction;
      target?: (input: I, principal: Principal) => ServiceActionContext;
      intentOnly?: true;
    }
  | { sessionOnly: true };

const serviceProcedures = new WeakSet<object>();

/** True only for functions built by `serviceProcedure` (inventory test hook). */
export function isServiceProcedure(fn: unknown): boolean {
  return typeof fn === "function" && serviceProcedures.has(fn);
}

/**
 * THE service boundary (C21-15). Every exported service function is built here:
 * entry authorization, then the scoped read ticket is sampled, then the body runs,
 * and the ticket is checked on BOTH its resolve and reject paths. A stale ticket
 * replaces the result or error with 503 `key.authority_changed`,
 * so replays, owned-row NOT_FOUNDs and kind conflicts disclose nothing post-revoke.
 */
export function serviceProcedure<
  TargetInput,
  I extends TargetInput,
  R,
  Rest extends unknown[] = [],
>(
  // The target may need only a subset of the body's input. Infer these
  // separately so a narrow target never drops required body fields; bodies
  // without an annotation still inherit the target's input constraint.
  entry: ServiceEntry<TargetInput>,
  body: (principal: Principal, input: I, ...rest: Rest) => Promise<R>,
): (principal: Principal, input: I, ...rest: Rest) => Promise<R> {
  const procedure = async (principal: Principal, input: I, ...rest: Rest): Promise<R> => {
    const guard: ResultGuard = {
      checks: new Map(),
      checking: false,
      retainedWork: false,
      refused: [],
    };
    return resultGuards.run(guard, async () => {
      let context: ServiceActionContext = {};
      if ("sessionOnly" in entry) authorizeSessionManagement(principal);
      else {
        const target = entry.target?.(input, principal);
        context = entry.intentOnly
          ? await authorizeServiceIntent(principal, entry.action)
          : await authorizeServiceAction(principal, entry.action, target);
      }
      const ticketScope = { hostId: context.sandboxHostId ?? undefined };
      let ticket = serviceReadTicket(principal, ticketScope);
      // The entry authorization's own result checks (sampled before the body).
      const entryChecks = [...guard.checks.keys()];
      // A browser-only entry holds a session, whose ticket is a no-op.
      guard.renewTicket = async (deletedPoolId) => {
        if ("sessionOnly" in entry) return;
        ticket = await renewServiceReadTicket(principal, entry.action, ticketScope, deletedPoolId);
        // The body re-verified its target under its own locks (a deleted pool
        // could never re-authorize); the credential was re-authorized above.
        for (const key of entryChecks) guard.checks.delete(key);
      };
      // A moved ticket withholds the result as retryable; a durable refusal
      // (expiry, a changed grant, a revoked credential) is answered as such.
      let stale = false;
      const checkTicket = () => {
        try {
          ticket();
        } catch (error) {
          if (!isAuthorityMoved(error)) throw error;
          stale = true;
        }
      };
      const check = async (bodyFailed: boolean) => {
        checkTicket();
        guard.checking = true;
        try {
          // Every bound authorization is evaluated: one that only moved must
          // not hide a later one's durable refusal.
          for (const verify of guard.checks.values()) {
            try {
              await verify();
            } catch (error) {
              if (!isAuthorityMoved(error)) throw error;
              stale = true;
            }
          }
        } finally {
          guard.checking = false;
        }
        checkTicket();
        if (!stale) return;
        // A failed body's own refusals, re-read now: one that still holds is
        // the answer; one that no longer does (a widened grant) is retryable.
        if (bodyFailed)
          for (const again of guard.refused ?? []) {
            try {
              await again();
            } catch (error) {
              if (!isAuthorityMoved(error)) throw error;
            }
          }
        await refuseOrMoved(principal, entry);
      };
      let value: R;
      try {
        value = await body(principal, input, ...rest);
      } catch (error) {
        await check(true);
        throw serviceAdmissionError(error);
      }
      await check(false);
      return value;
    });
  };
  serviceProcedures.add(procedure);
  return procedure;
}

/**
 * A result boundary whose ticket moved or whose grant changed: re-authorize
 * the entry intent from the committed rows before the retryable answer, so a
 * credential revoked, expired, policy-blocked or narrowed past the action
 * while the body ran is refused (403), never answered 503. Resource grants of
 * the target are re-checked by the bound result guards.
 */
async function refuseOrMoved<I>(principal: Principal, entry: ServiceEntry<I>): Promise<never> {
  switch (principal.kind) {
    case "sdkKey":
      if (!("sessionOnly" in entry)) await authorizeServiceIntent(principal, entry.action);
      break;
    case "session":
    case "build":
      break;
    default:
      assertNever(principal);
  }
  throw authorityMoved();
}

/** Mandatory collection restriction, composed into WHERE before cursor/take. */
export function serviceResourceFilter(
  principal: Principal,
  resource: "host",
): Prisma.SandboxHostWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "template",
): Prisma.SandboxTemplateWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "revision",
): Prisma.SandboxTemplateRevisionWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "sandbox",
): Prisma.SandboxWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "pool",
): Prisma.SandboxPoolWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "member",
): Prisma.SandboxPoolMemberWhereInput;
export function serviceResourceFilter(
  principal: Principal,
  resource: "host" | "template" | "revision" | "sandbox" | "pool" | "member",
):
  | Prisma.SandboxHostWhereInput
  | Prisma.SandboxTemplateWhereInput
  | Prisma.SandboxTemplateRevisionWhereInput
  | Prisma.SandboxWhereInput
  | Prisma.SandboxPoolWhereInput
  | Prisma.SandboxPoolMemberWhereInput {
  const owner = { userId: principal.ownerId };
  let key: ServicePrincipal;
  switch (principal.kind) {
    case "session":
      return owner;
    case "sdkKey":
      key = principal;
      break;
    // A build sees what its accepting key sees (its owner's session view when
    // keyless); a keyed build whose key no longer revalidates sees nothing.
    case "build":
      if (principal.keyId === null) return owner;
      if (!principal.key) return { ...owner, id: { in: [] } };
      key = principal.key;
      break;
    default:
      return assertNever(principal);
  }
  // Omit unrestricted predicates: an empty scalar filter inside OR is not
  // an identity in Prisma, particularly for nullable originPoolId.
  const hosts = key.allowedHostIds === "allOwned" ? undefined : { in: [...key.allowedHostIds] };
  const templates =
    key.allowedRevisionIds === "allOwned" ? undefined : { in: [...key.allowedRevisionIds] };
  const pools =
    key.allowedPoolIds === "allUsable" ? undefined : { in: [...(key.allowedPoolIds ?? [])] };
  if (resource === "pool") return { ...owner, ...(pools ? { id: pools } : {}) };
  if (resource === "member")
    return {
      ...owner,
      ...(hosts ? { sandboxHostId: hosts } : {}),
      ...(pools ? { poolId: pools } : {}),
      Host: owner,
      Pool: owner,
    };
  if (resource === "host") return { ...owner, ...(hosts ? { id: hosts } : {}) };
  if (resource === "revision") return { ...owner, ...(templates ? { id: templates } : {}) };
  // A template is visible to a key that may see all owned revisions, or that
  // holds a granted revision of it, or that accepted a build into it. The
  // last arm keeps a template whose first build failed (no revision yet)
  // reachable by the key that created it, without granting any revision.
  if (resource === "template") {
    if (!templates) return owner;
    return {
      ...owner,
      OR: [
        { Revisions: { some: { ...owner, id: templates } } },
        { Builds: { some: { ...owner, authorizingKeyId: key.keyId } } },
      ],
    };
  }
  const created = {
    Operations: {
      some: { kind: "CREATE_SANDBOX" as const, authorizingKeyId: key.keyId, userId: key.ownerId },
    },
  };
  if (createdOnly(key)) return { ...owner, ...created };
  if (!pools) return owner;
  // A selected-pool ALL_OWNED key lists what `storedGrantsAllowed` admits: its
  // own creations, or a current custody pool (`custodyOf`) that is selected or
  // direct (null). Hostless with placements but no current one needs every
  // placement's pool: a fail-closed stand-in for "the latest placement's".
  const allowed = { OR: [{ originPoolId: null }, { originPoolId: pools }] };
  return {
    ...owner,
    OR: [
      created,
      { sandboxHostId: { not: null }, OR: [{ usagePoolId: null }, { usagePoolId: pools }] },
      { sandboxHostId: null, CurrentPlacement: { is: allowed } },
      { sandboxHostId: null, currentPlacementId: null, Placements: { none: {} }, ...allowed },
      {
        sandboxHostId: null,
        currentPlacementId: null,
        Placements: { some: {}, every: allowed },
      },
    ],
  };
}

/** Call before the final durable read: the write may wait on a row lock. */
async function stampLastUsed(
  keyId: string,
  now: Date,
  client: Prisma.TransactionClient = prisma,
): Promise<void> {
  await client.sdkKey.updateMany({
    where: {
      id: keyId,
      OR: [
        { lastUsedAt: null },
        { lastUsedAt: { lt: new Date(now.getTime() - SDK_KEY_LAST_USED_PRECISION_MS) } },
      ],
    },
    data: { lastUsedAt: now },
  });
}

/** Stamps an OAuth grant's backing key, which outlives the grant generation:
 * only under the key lock and while the credential and this generation are
 * active, so a refused token never counts as use. Never waits: a busy key is
 * stamped by a later request. */
async function stampMcpGrantUsed(
  grantId: string,
  keyId: string,
  ownerId: string,
  now: Date,
): Promise<void> {
  await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<
      { id: string }[]
    >`SELECT id FROM sdk_key WHERE id = ${keyId} AND "revokedAt" IS NULL FOR NO KEY UPDATE SKIP LOCKED`;
    if (locked.length === 0) return;
    const outcome = await revalidateSdkKeyOutcome(keyId, ownerId, tx);
    if (!outcome || outcome === POLICY_BLOCKED || isMovedOutcome(outcome)) return;
    const active = await tx.mcpGrant.findFirst({
      where: { id: grantId, sdkKeyId: keyId, revokedAt: null },
      select: { id: true },
    });
    if (active) await stampLastUsed(keyId, now, tx);
  });
}

/** Throws {@link authorityMoved} (503) when an authority change kept moving
 * under a valid credential through every bounded re-check; null refuses. */
async function authenticateCredentialSecret(
  rawSecret: string,
  kind: "API" | "AGENT_TOKEN",
  now = new Date(),
): Promise<ServicePrincipal | null> {
  let seen: { ownerId: string; credentialId: string } | null = null;
  return settleAuthority(
    () => seen,
    () =>
      authenticateCredentialSecretOnce(rawSecret, kind, now, (scope) => {
        seen = scope;
      }),
  );
}

async function authenticateCredentialSecretOnce(
  rawSecret: string,
  kind: "API" | "AGENT_TOKEN",
  now: Date,
  onScope: (scope: { ownerId: string; credentialId: string }) => void,
): Promise<ServicePrincipal | null> {
  const startedAt = Date.now();
  const credential =
    kind === "API"
      ? parseSdkKeyCredentialSecret(rawSecret)
      : parseAgentTokenCredentialSecret(rawSecret);
  if (!credential) {
    return null;
  }

  const lookupPrefix = credentialLookupPrefix(credential);
  const row = await prisma.sdkKey.findUnique({
    where: { lookupPrefix },
    select: sdkKeyLookupSelect,
  });
  if (
    !row ||
    row.kind !== kind ||
    !row.secretDigest ||
    row.revokedAt ||
    isExpired(row.expiresAt, now)
  )
    return null;
  onScope({ ownerId: row.userId, credentialId: row.id });
  const current = authorityTicket({ ownerId: row.userId, credentialId: row.id });
  if (!(await isOwnerCredentialPolicySatisfied(row.User, now))) return null;
  // The lookup projection carries no modes: the fence-vs-mode match is checked
  // by revalidateSdkKey, which every authentication below goes through.
  try {
    parseStoredSdkKeyScopeSet(row.scopes);
  } catch {
    return null;
  }
  if (
    !verifyProductCredentialDigest({
      purpose: kind === "API" ? "sdkKey" : "agentToken",
      value: credential.raw,
      digest: row.secretDigest,
    })
  ) {
    return null;
  }

  // Throttled and tolerant of a concurrently deleted key: a missing row matches
  // nothing here and revalidateSdkKey below refuses it. A token the no-expiry policy
  // blocks is not stamped as used (the refusal itself is still decided below).
  if (!agentTokenBlockedByPolicy(row, env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY))
    await stampLastUsed(row.id, now);

  // Durable read AFTER the scoped ticket: a revoke/ban committed between the lookup
  // and the ticket sample is observed here; one racing this read fails the ticket.
  // It is also the only no-expiry policy decision on this path (no earlier read is reused).
  const outcome = await revalidateSdkKeyOutcome(row.id, row.userId, prisma, current);
  if (outcome === POLICY_BLOCKED) {
    if (row.kind === "AGENT_TOKEN") throw new AgentTokenPolicyBlockedError();
    return null;
  }
  if (!outcome) return null;
  const fresh = isMovedOutcome(outcome) ? outcome.moved : outcome;
  const effectiveNow = new Date(now.getTime() + Date.now() - startedAt);
  if (
    fresh.credentialKind !== kind ||
    isExpired(fresh.expiresAt, effectiveNow) ||
    isExpired(fresh.twoFactorGraceEndsAt, effectiveNow)
  )
    return null;
  // Only an otherwise valid credential is answered as moved.
  if (isMovedOutcome(outcome) || !current()) throw authorityMoved();
  return fresh;
}

/** An existing no-expiry agent token presented while the deployment disallows
 * no-expiry tokens. Thrown only after the secret verified and every other gate
 * passed, so it never reveals a token the caller does not hold. */
export class AgentTokenPolicyBlockedError extends Error {
  readonly code = AGENT_TOKEN_NO_EXPIRY_BLOCKED_CODE;
  constructor() {
    super("No-expiry agent tokens are disabled on this deployment.");
    this.name = "AgentTokenPolicyBlockedError";
  }
}

const POLICY_BLOCKED = Symbol("credential-policy-blocked");
/** The row is active but the caller's ticket moved. The principal read from
 * the row still goes through every durable check: a refusal wins, and only an
 * otherwise passing check answers {@link authorityMoved}. */
type MovedOutcome = { readonly moved: ServicePrincipal };
function isMovedOutcome(outcome: unknown): outcome is MovedOutcome {
  return typeof outcome === "object" && outcome !== null && "moved" in outcome;
}

/** Every credential (re)validation runs through here, so the no-expiry policy
 * is applied on first authentication, in-flight dispatch checks, stored
 * principals and build principals alike. The policy is read once, beside the
 * row, and the result is returned without any later re-read. */
async function revalidateSdkKeyOutcome(
  keyId: string,
  ownerId: string,
  client: Prisma.TransactionClient = prisma,
  /** Only `lockServiceCredential` passes its own (hold-exempt) ticket. */
  current: () => boolean = authorityTicket({ ownerId, credentialId: keyId }),
  /** Receives the clock-only validity of the returned principal (expiry and
   * the owner policy at a later instant, from the rows read here). */
  onValidity?: (validAt: (now: Date) => boolean) => void,
  transactional = false,
): Promise<ServicePrincipal | typeof POLICY_BLOCKED | MovedOutcome | null> {
  const row = await client.sdkKey.findUnique({
    where: { id: keyId },
    select: sdkKeyCredentialSelect,
  });
  const now = transactional ? await hostDatabaseNow(client) : new Date();
  const settings = client === prisma ? undefined : await getForcedTwoFactorSettingsRecord(client);
  if (
    !row ||
    row.userId !== ownerId ||
    row.revokedAt ||
    isExpired(row.expiresAt, now) ||
    !(await isOwnerCredentialPolicySatisfied(row.User, now, settings))
  )
    return null;
  if (agentTokenBlockedByPolicy(row, env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY))
    // A ticket that moved meanwhile refuses plainly (the policy verdict is
    // only reported for a read no change overlapped).
    return current() ? POLICY_BLOCKED : null;
  try {
    const twoFactorGraceEndsAt = await ownerTwoFactorGraceDeadline(row.User, settings);
    const principal = principalFromRow(
      row,
      new Set(parseStoredSdkKeyScopeSet(row.scopes, row)),
      twoFactorGraceEndsAt,
    );
    onValidity?.(
      (at) =>
        !isExpired(row.expiresAt, at) &&
        !isExpired(twoFactorGraceEndsAt, at) &&
        (!settings || isOwnerCredentialPolicySatisfiedWith(row.User, at, settings)),
    );
    const finalNow = transactional ? now : new Date();
    if (isExpired(row.expiresAt, finalNow) || isExpired(twoFactorGraceEndsAt, finalNow))
      return null;
    return current() ? principal : { moved: principal };
  } catch {
    return null;
  }
}

export async function revalidateSdkKey(
  keyId: string,
  ownerId: string,
  client: Prisma.TransactionClient = prisma,
): Promise<ServicePrincipal | null> {
  const outcome = await revalidateSdkKeyOutcome(keyId, ownerId, client);
  return outcome === POLICY_BLOCKED || isMovedOutcome(outcome) ? null : outcome;
}

/** Caller locks SDK K before H/S. OAuth cleanup uses its recorded generation
 * and action scopes. Ticket movement/read failures never prove revocation. */
export async function checkAcceptedDispatchAuthority(
  input: {
    ownerId: string;
    principal: AuthorizingPrincipal;
    context: ServiceActionContext;
    onActive?: (expiresAt: Date | null) => void;
    onActiveAuthority?: (current: () => boolean) => void;
    cleanup?: boolean;
    /** The dispatched operation (row kind or dispatch kind), when known: a
     * CREATE's own launch is not use of an existing sandbox (§5a). */
    operationKind?: string;
  },
  client: Prisma.TransactionClient = prisma,
): Promise<"active" | "inactive" | "indeterminate"> {
  const { ownerId, principal, context } = input;
  const cleanupAction = !input.cleanup
    ? undefined
    : input.operationKind === "operation.cancel"
      ? "operations.cancel"
      : input.operationKind === "STOP_SANDBOX" || input.operationKind === "sandbox.stop"
        ? "sandboxes.stop"
        : "sandboxes.kill";
  const credentialId = recordedKeyIdOf(principal);
  const principalCurrent = authorityTicket({
    ownerId,
    ...(context.sandboxHostId ? { hostId: context.sandboxHostId } : {}),
    ...(credentialId !== null ? { credentialId } : {}),
  });
  let pathCurrent = () => true;
  const current = () => principalCurrent() && pathCurrent();
  try {
    switch (principal.kind) {
      case "system":
        return current() ? "active" : "indeterminate";
      case "build": {
        // Plan §3.1 "Dispatch": the build row exists and the target is the
        // build's own VM. Cleanup (stop, kill) needs nothing more, so it
        // dispatches after revocation, ban or deletion blocking; any other
        // kind is a step and also needs an active build plus the session /
        // accepting-key rules below.
        const build = await client.sandboxTemplateBuild.findFirst({
          where: { id: principal.buildId, userId: ownerId },
          select: {
            state: true,
            cancelRequestedAt: true,
            authorizingKeyId: true,
            captureAttempt: true,
            verifyRequired: true,
          },
        });
        // The build's own VMs: its build VM or its community verify VM
        // (community-base I4c). Dispatch re-checks liveness and the key, not
        // the action table: the action was authorized at enqueue.
        const vm = context.sandboxId
          ? await client.sandbox.findFirst({
              where: {
                id: context.sandboxId,
                userId: ownerId,
                OR: [{ buildId: principal.buildId }, { verifyBuildId: principal.buildId }],
              },
              select: { id: true },
            })
          : null;
        if (!build || !vm || (build.authorizingKeyId || null) !== principal.keyId)
          return current() ? "inactive" : "indeterminate";
        if (input.cleanup) return current() ? "active" : "indeterminate";
        if (build.cancelRequestedAt !== null || !BUILD_ACTIVE_STATES.has(build.state)) {
          // A user build's capture recorded before the cancel wins over it
          // (§3.3; a community build's never does, S9): only that capture's
          // own operation (its image upload) keeps authority
          // until the capture is stored; every other dispatch is refused.
          const capture =
            input.operationKind === "CAPTURE_TEMPLATE" && context.operationId && context.sandboxId
              ? await client.sandboxTemplateCapture.findFirst({
                  where: {
                    operationId: context.operationId,
                    buildId: principal.buildId,
                    userId: ownerId,
                    sandboxId: context.sandboxId,
                  },
                  select: { state: true, buildAttempt: true, buildCancelledAt: true },
                })
              : null;
          if (!captureOutlivesCancel({ operationKind: input.operationKind, build, capture }))
            return current() ? "inactive" : "indeterminate";
        }
        break;
      }
      case "session":
      case "sdkKey":
        break;
      default:
        return assertNever(principal);
    }
    if (!input.cleanup) {
      const creator = await client.user.findUnique({
        where: { id: ownerId },
        select: ownerCredentialPolicyUserSelect,
      });
      if (
        !creator ||
        !(await isOwnerCredentialPolicySatisfied(
          creator,
          new Date(),
          await getForcedTwoFactorSettingsRecord(client),
        ))
      )
        return "inactive";
      if (context.sandboxId) {
        // Attribution is stable under the caller's H/S fence. Sample its pool
        // owner before the policy reads, and retain that proof through socket
        // IO: a pool can belong to neither the creator nor the host owner.
        const path = await client.sandbox.findFirst({
          where: { id: context.sandboxId, userId: ownerId },
          select: { hostOwnerId: true, usagePoolId: true },
        });
        if (path?.hostOwnerId && path.hostOwnerId !== ownerId && path.usagePoolId) {
          const pool = await client.sandboxPool.findUnique({
            where: { id: path.usagePoolId },
            select: { userId: true },
          });
          if (!pool) return "inactive";
          pathCurrent = authorityTicket({ ownerId: pool.userId });
        }
        try {
          await requireCurrentSandboxUsability(client, { ownerId }, context.sandboxId);
        } catch {
          return "inactive";
        }
      }
    }
    let keyId: string;
    let mcpGrantId: string | undefined;
    let buildScope = false;
    switch (principal.kind) {
      case "session":
        if (!current()) return "indeterminate";
        input.onActiveAuthority?.(current);
        return "active";
      case "sdkKey":
        keyId = principal.keyId;
        mcpGrantId = principal.mcpGrantId;
        break;
      // A keyless build step has its owner's session rules (checked above); a
      // keyed one needs the accepting key, its grants and `templates:build`.
      case "build":
        if (principal.keyId === null) {
          if (!current()) return "indeterminate";
          input.onActiveAuthority?.(current);
          return "active";
        }
        keyId = principal.keyId;
        buildScope = true;
        break;
      default:
        return assertNever(principal);
    }
    // §5a (V1): non-cleanup dispatch revalidation checks the sandbox's
    // CURRENT custody before the retained-creator shortcut.
    const custody = context.sandboxId
      ? await readSandboxCustody(client, ownerId, context.sandboxId)
      : null;
    const hostIds = [
      ...new Set([context.sandboxHostId ?? "", ...(custody?.hostId ? [custody.hostId] : [])]),
    ];
    const poolIds = [
      ...new Set([context.originPoolId ?? "", ...(custody?.poolId ? [custody.poolId] : [])]),
    ];
    const row = await client.sdkKey.findUnique({
      where: { id: keyId, userId: ownerId },
      select: {
        id: true,
        scopes: true,
        userId: true,
        expiresAt: true,
        revokedAt: true,
        resourceMode: true,
        kind: true,
        ownSandboxesOnly: true,
        poolMode: true,
        credentialMode: true,
        HostAllowlist: {
          where: { sandboxHostId: { in: hostIds }, SandboxHost: { userId: ownerId } },
          take: 2,
          select: { sandboxHostId: true, SandboxHost: { select: { userId: true } } },
        },
        RevisionAllowlist: {
          where: {
            templateRevisionId: context.templateRevisionId ?? "",
            Revision: { userId: ownerId },
          },
          take: 1,
          select: { templateRevisionId: true },
        },
        // No pool-owner filter (as `principalFromRow` at request time): a
        // SELECTED key may name a pool shared with its owner, which current
        // custody checks; an unowned origin pool is still refused below.
        PoolAllowlist: {
          where: { poolId: { in: poolIds } },
          take: 2,
          select: { poolId: true },
        },
        User: { select: ownerCredentialPolicyUserSelect },
      },
    });
    const settings = await getForcedTwoFactorSettingsRecord(client);
    let active = Boolean(
      row &&
        (!buildScope || row.scopes.includes(TEMPLATE_BUILD_SCOPE)) &&
        !row.revokedAt &&
        !isExpired(row.expiresAt, new Date()) &&
        // Accepted work authorized by a no-expiry agent token stops while the
        // deployment disallows those tokens, like any other lost authority.
        !agentTokenBlockedByPolicy(row, env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY) &&
        (await isOwnerCredentialPolicySatisfied(row.User, new Date(), settings)),
    );
    if (row && active) {
      const oauthCleanup = cleanupAction !== undefined && row.kind === "OAUTH_GRANT";
      if (oauthCleanup && !mcpGrantId) return current() ? "inactive" : "indeterminate";
      const credential = principalFromRow(
        row,
        oauthCleanup ? new Set(parseStoredSdkKeyScopeSet(row.scopes, row)) : new Set(),
      );
      if (oauthCleanup && mcpGrantId) {
        const mutationScope =
          cleanupAction === "operations.cancel" && context.operationKind
            ? mutationScopeForOperationKind(context.operationKind)
            : null;
        if (
          !hasScopes(credential, SERVICE_ACTION_REQUIREMENTS[cleanupAction].scopes) ||
          (cleanupAction === "operations.cancel" &&
            (!mutationScope || !credential.scopes.has(mutationScope))) ||
          !(await mcpGrantGenerationActive(client, mcpGrantId, ownerId, keyId))
        )
          return current() ? "inactive" : "indeterminate";
      }
      const creation = context.sandboxId
        ? await client.sandboxOperation.findFirst({
            where: { sandboxId: context.sandboxId, userId: ownerId, kind: "CREATE_SANDBOX" },
            orderBy: [{ createdAt: "asc" }, { id: "asc" }],
            select: { authorizingKeyId: true },
          })
        : null;
      const retainedContext = { ...context, authorizingKeyId: creation?.authorizingKeyId ?? null };
      if (custody) custodies.set(retainedContext, custody);
      storedContexts.add(retainedContext);
      active = storedGrantsAllowed(
        credential,
        retainedContext,
        cleanupAction ??
          (input.operationKind === "CREATE_SANDBOX" || input.operationKind === "sandbox.create"
            ? "createDispatch"
            : "dispatch"),
      );
      if (active) {
        // `storedGrantsAllowed` above admitted this work (the creating key's
        // retained work, or current custody), including a foreign transport.
        // The durable CREATE row proves owner creation; host/pool ownership
        // is not an extra grant. Current usability was checked above.
        const retained =
          creation != null &&
          (!createdOnly({
            resourceMode: row.resourceMode,
            ownSandboxesOnly: row.ownSandboxesOnly,
          }) ||
            retainedContext.authorizingKeyId === row.id);
        const host =
          retained ||
          (await client.sandboxHost.findFirst({
            where: { id: context.sandboxHostId ?? "", userId: ownerId },
            select: { id: true },
          }));
        const revision =
          retained ||
          (await client.sandboxTemplateRevision.findFirst({
            where: { id: context.templateRevisionId ?? "", userId: ownerId },
            select: { id: true },
          }));
        const pool =
          !retained && context.originPoolId
            ? await client.sandboxPool.findFirst({
                where: { id: context.originPoolId, userId: ownerId },
                select: { id: true },
              })
            : true;
        active = Boolean(host && revision && pool);
      }
    }
    // Final verdict after every read: expiry and the no-expiry policy are judged here, so a
    // policy read never precedes an await that the verdict then trusts.
    const policyBlocked = () =>
      row !== null &&
      (agentTokenBlockedByPolicy(row, env.WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY) ||
        (!!input.cleanup && !isOwnerCredentialPolicySatisfiedWith(row.User, new Date(), settings)));
    if (active && row && (isExpired(row.expiresAt, new Date()) || policyBlocked())) active = false;
    if (!current()) return "indeterminate";
    if (active) {
      input.onActive?.(row?.expiresAt ?? null);
      // The synchronous gate a relay send consults also re-judges the policy.
      input.onActiveAuthority?.(() => current() && !policyBlocked());
    }
    return active ? "active" : "inactive";
  } catch {
    return "indeterminate";
  }
}

/**
 * How each action treats the retained-creator
 * shortcut. `retained`: history reads and cleanup, which the creating key
 * keeps after the sandbox moves off its allowlists. `custody`:
 * everything else, which needs `currentCustodyAllowed` first on a stored
 * sandbox context. A new action does not compile until it is classified.
 */
export const SERVICE_ACTION_CUSTODY: Readonly<Record<ServiceAction, "retained" | "custody">> = {
  "capabilities.get": "custody",
  "key.get": "custody",
  "key.revokeSelf": "custody",
  "sandboxes.tunnelGet": "custody",
  "sandboxes.tunnelExpose": "custody",
  "sandboxes.tunnelClose": "custody",
  "sandboxes.tunnelLink": "custody",
  "sandboxes.tunnelLinkRevoke": "custody",
  "sandboxes.tunnelPorts": "custody",
  "sandboxes.connect": "custody",
  "hosts.list": "custody",
  "hosts.get": "custody",
  "hostCommands.run": "custody",
  "hostCommands.get": "custody",
  "hostCommands.writeStdin": "custody",
  "hostCommands.cancel": "custody",
  "hostCommands.queue": "custody",
  "hostFiles.read": "custody",
  "hostFiles.list": "custody",
  "hostFiles.write": "custody",
  "hostFiles.edit": "custody",

  "hosts.storagePools": "custody",
  "pools.list": "custody",
  "pools.create": "custody",
  "pools.update": "custody",
  "pools.delete": "custody",
  "pools.createFromApi": "custody",
  "pools.updateFromApi": "custody",
  "pools.deleteFromApi": "custody",
  "pools.addMember": "custody",
  "pools.updateMember": "custody",
  "pools.removeMember": "custody",
  "pools.get": "custody",
  "pools.members": "custody",
  "pools.capacity": "custody",
  "templates.list": "custody",
  "templates.create": "custody",
  "templates.registerFromAgent": "custody",
  "templates.retire": "custody",
  "templates.delete": "custody",
  "templates.deleteFromAgent": "custody",
  "templates.retireFromApi": "custody",
  "templates.retireRevision": "custody",
  "templates.revisions": "custody",
  "templates.availability": "custody",
  "templates.append": "custody",
  "templates.associate": "custody",
  "templates.setTag": "custody",
  "templates.build": "custody",
  "templates.buildsRead": "custody",
  "sandboxes.list": "retained",
  "sandboxes.get": "retained",
  "sandboxes.probe": "custody",
  "sandboxes.createIntent": "custody",
  "sandboxes.replayCreate": "retained",
  "sandboxes.create": "custody",
  "sandboxes.kill": "retained",
  "sandboxes.stop": "retained",
  "sandboxes.reconnect": "custody",
  "sandboxes.setTimeout": "custody",
  "sandboxes.update": "custody",
  "sandboxes.capture": "custody",
  "operations.get": "retained",
  "operations.getFileResult": "retained",
  "operations.getFileMutationResult": "retained",
  "operations.getRenameResult": "retained",
  "operations.getCommandResult": "retained",
  "operations.getSignalResult": "retained",
  "operations.getReceipt": "retained",
  "operations.getCommandOutput": "retained",
  "operations.listCommands": "retained",
  "operations.downloadFile": "retained",
  "operations.cancel": "retained",
  "commands.run": "custody",
  "commands.writeStdin": "custody",
  "files.read": "custody",
  "files.write": "custody",
  "files.listDir": "custody",
  "files.stat": "custody",
  "files.mkdir": "custody",
  "files.remove": "custody",
  "files.move": "custody",
  "processes.connect": "custody",
  "sandboxes.capabilities": "retained",
  "processes.list": "custody",
  "processes.signal": "custody",
  "webhooks.list": "custody",
  "webhooks.get": "custody",
  "webhooks.create": "custody",
  "webhooks.update": "custody",
  "webhooks.delete": "custody",
  "webhooks.rotateSecret": "custody",
  "webhooks.test": "custody",
  "webhooks.listDeliveries": "custody",
  "webhooks.getDelivery": "custody",
  "webhooks.redeliver": "custody",
  "credentialDefinitions.list": "custody",
  "credentialDefinitions.get": "custody",
  "credentialDefinitions.create": "custody",
  "credentialDefinitions.archive": "custody",
  "credentials.list": "custody",
  "credentials.get": "custody",
  "credentials.create": "custody",
  "credentials.update": "custody",
  "credentials.delete": "custody",
  "credentials.events": "custody",
  "credentialAccounts.list": "custody",
  "credentialAccounts.create": "custody",
  "credentialAccounts.update": "custody",
  "credentialAccounts.delete": "custody",
  "credentialInstances.list": "custody",
  "credentialInstances.create": "custody",
  "credentialInstances.update": "custody",
  "credentialInstances.delete": "custody",
  "credentialInstances.writeValue": "custody",
  "sandboxCredentials.attach": "custody",
  "sandboxCredentials.free": "custody",
  "credentialInstances.listLeases": "custody",
  "credentialInstances.forceRelease": "custody",
};

/** History reads and cleanup (stop, kill, cancel): the retained-creator
 * shortcut applies to these only (§5a). */
export const RETAINED_CREATOR_ACTIONS: ReadonlySet<ServiceAction> = new Set(
  (Object.keys(SERVICE_ACTION_CUSTODY) as ServiceAction[]).filter(
    (action) => SERVICE_ACTION_CUSTODY[action] === "retained",
  ),
);

/** A reconnect target that resumes only through restore admission (§8.3b). */
async function isOffloadedRestoreTarget(
  client: Prisma.TransactionClient,
  ownerId: string,
  sandboxId: string,
): Promise<boolean> {
  const row = await client.sandbox.findFirst({
    where: { id: sandboxId, userId: ownerId, state: "OFFLOADED", diskOffloadId: { not: null } },
    select: { id: true },
  });
  return row !== null;
}

/**
 * §8.3b (V2): the grants a restore intent of an OFFLOADED sandbox needs from
 * an SDK key, in place of the guest-access usability check: the revision
 * grant, the origin-pool grant and the last host (current custody, §5a),
 * plus the owner's credential policy. The scope (`sandboxes:manage`) and the
 * owner-scoped lookup were checked by the caller; the creating-key
 * placement rule and the destination are checked at placement.
 */
async function requireRestoreIntentGrants(
  client: Prisma.TransactionClient,
  principal: ServicePrincipal,
  context: ServiceActionContext,
): Promise<void> {
  if (!templateAllowed(principal, context.templateRevisionId))
    throw forbidden("Template is not allowed for this key.");
  if (!poolAllowed(principal, context.originPoolId))
    throw forbidden("Placement context is required.");
  const custody = custodies.get(context);
  if (!custody || !currentCustodyAllowed(principal, custody))
    throw forbidden("Host is not allowed for this key.");
  const owner = await client.user.findUnique({
    where: { id: principal.ownerId },
    select: ownerCredentialPolicyUserSelect,
  });
  const settings = client === prisma ? undefined : await getForcedTwoFactorSettingsRecord(client);
  if (!owner || !(await isOwnerCredentialPolicySatisfied(owner, new Date(), settings)))
    throw forbidden("Sandbox access is unavailable.");
}

/** The normalized restore intent (§8.3a/§8.3b) the restore admission checks. */
export type RestoreIntentShape = {
  target: { hostId: string } | { poolId: string } | null;
  overrideCreatorAllowlist: boolean;
};

/**
 * §8.3b: the intent half of restore authorization. The override of the
 * creating key's allowlists is the owner's dashboard choice only: any SDK
 * principal sending it (an unrestricted key included) and any build is
 * refused `forbidden`. A target hint names at most one host or pool.
 */
export function authorizeRestoreIntent(
  principal: Principal,
  intent: RestoreIntentShape,
  inputSource: "request" | "stored" = "request",
): void {
  if (intent.overrideCreatorAllowlist && !isBrowserSession(principal))
    throw forbidden("Only the owner can restore outside the creating key's allowlists.");
  if (intent.target && "hostId" in intent.target && "poolId" in intent.target)
    throw requestInputRefusal(
      [],
      "Choose exactly one placement target.",
      {
        message: "Choose exactly one placement target.",
      },
      inputSource,
    );
}

function needsCurrentUsability(action: ServiceAction) {
  return (
    action.startsWith("files.") ||
    action.startsWith("commands.") ||
    [
      "processes.list",
      "processes.signal",
      "sandboxes.reconnect",
      "sandboxes.setTimeout",
      "sandboxes.connect",
    ].includes(action)
  );
}

/** Request/final-read fence. The shared guest-access check also samples the
 * pinned transport and pool owner's authority; attribution writers hold G/H/S. */
async function requireCurrentSandboxUsability(
  client: Prisma.TransactionClient,
  principal: { ownerId: string },
  sandboxId: string,
) {
  const policy = {
    deletionRequestedAt: null,
    OR: [{ banned: { not: true } }, { banned: null }, { banExpires: { lte: new Date() } }],
  };
  const owned = await client.sandbox.findFirst({
    where: {
      id: sandboxId,
      userId: principal.ownerId,
      accessGraceUntil: null,
      SandboxHost: { userId: principal.ownerId, deletionRequestedAt: null, User: policy },
    },
    select: { id: true },
  });
  if (owned) return;
  const sandbox = await client.sandbox.findFirst({
    where: { id: sandboxId, userId: principal.ownerId },
    select: {
      sandboxHostId: true,
      hostOwnerId: true,
      usagePoolId: true,
      usageMemberId: true,
      accessGraceUntil: true,
      SandboxHost: {
        select: {
          userId: true,
          deletionRequestedAt: true,
          User: { select: ownerCredentialPolicyUserSelect },
        },
      },
    },
  });
  if (
    !sandbox?.SandboxHost ||
    sandbox.accessGraceUntil ||
    sandbox.SandboxHost.deletionRequestedAt ||
    sandbox.hostOwnerId !== sandbox.SandboxHost.userId ||
    !(await isOwnerCredentialPolicySatisfied(
      sandbox.SandboxHost.User,
      new Date(),
      await getForcedTwoFactorSettingsRecord(client),
    ))
  )
    throw forbidden("Sandbox access is unavailable.");
  if (sandbox.hostOwnerId === principal.ownerId) return;
  if (!sandbox.usagePoolId || !sandbox.usageMemberId)
    throw forbidden("Sandbox access is unavailable.");
  const member = await client.sandboxPoolMember.findFirst({
    where: {
      id: sandbox.usageMemberId,
      poolId: sandbox.usagePoolId,
      sandboxHostId: sandbox.sandboxHostId ?? "",
      hostOwnerId: sandbox.hostOwnerId,
      removedAt: null,
      Pool: {
        deletedAt: null,
        OR: [
          { userId: principal.ownerId },
          { Shares: { some: { granteeUserId: principal.ownerId, canUse: true } } },
        ],
      },
    },
    select: { Pool: { select: { User: { select: ownerCredentialPolicyUserSelect } } } },
  });
  if (
    !member ||
    !(await isOwnerCredentialPolicySatisfied(
      member.Pool.User,
      new Date(),
      await getForcedTwoFactorSettingsRecord(client),
    ))
  )
    throw forbidden("Sandbox access is unavailable.");
  // The active member's RI witness proves current contribution. enabled gates new placement only.
}

/** Creator restriction applies even to an all-owned resource grant. */
export function createdOnly(key: {
  resourceMode: SdkKeyResourceMode;
  ownSandboxesOnly: boolean;
}): boolean {
  return key.resourceMode === "ALLOWLIST" || key.ownSandboxesOnly;
}

export function authenticateSdkKeySecret(raw: string, now = new Date()) {
  return authenticateCredentialSecret(raw, "API", now);
}
export function authenticateAgentTokenSecret(raw: string, now = new Date()) {
  return authenticateCredentialSecret(raw, "AGENT_TOKEN", now);
}
/** Null refuses; throws {@link authorityMoved} (503) when an authority change
 * kept moving under an active grant through every bounded re-check. */
export function principalForMcpGrant(
  grantId: string,
  userId: string,
  clientId: string,
): Promise<ServicePrincipal | null> {
  let scope: AuthorityScope = { ownerId: userId };
  return settleAuthority(
    () => scope,
    async () => {
      const current = authorityTicket({ ownerId: userId });
      const grant = await prisma.mcpGrant.findFirst({
        where: { id: grantId, userId, clientId, revokedAt: null },
        select: { sdkKeyId: true, SdkKey: { select: { lastUsedAt: true } } },
      });
      if (!grant) return null;
      scope = { ownerId: userId, credentialId: grant.sdkKeyId };
      const outcome = await revalidateSdkKeyOutcome(grant.sdkKeyId, userId);
      if (!outcome || outcome === POLICY_BLOCKED) return null;
      const principal = isMovedOutcome(outcome) ? outcome.moved : outcome;
      if (principal.credentialKind !== "OAUTH_GRANT") return null;
      const now = new Date();
      const used = grant.SdkKey.lastUsedAt;
      if (
        !isMovedOutcome(outcome) &&
        (!used || now.getTime() - used.getTime() > SDK_KEY_LAST_USED_PRECISION_MS)
      )
        await stampMcpGrantUsed(grantId, grant.sdkKeyId, userId, now);
      // Re-read the grant after credential validation; a racing revoke must not authenticate.
      const active = await prisma.mcpGrant.findFirst({
        where: { id: grantId, userId, clientId, sdkKeyId: grant.sdkKeyId, revokedAt: null },
        select: { id: true },
      });
      if (!active) return null;
      // Expired (or 2FA grace ended) during the grant re-read: refused, never answered as moved.
      const finalNow = new Date();
      if (
        isExpired(principal.expiresAt, finalNow) ||
        isExpired(principal.twoFactorGraceEndsAt, finalNow)
      )
        return null;
      if (isMovedOutcome(outcome) || !current()) throw authorityMoved();
      return { ...principal, mcpGrantId: grantId };
    },
  );
}

/**
 * Re-reads an authenticated principal from the committed rows after an
 * authority change settled while its request runs (the MCP plane's in-flight
 * listener): `inactive` when the credential (or its OAuth grant generation)
 * no longer authenticates, `changed` with the principal it holds now when its
 * grant differs (scopes, allowlists, resource mode), `same` otherwise. No
 * ticket: a change still in flight has committed nothing. The caller pairs
 * the read with an `authoritySettleMark` sampled before it.
 */
/** The credential as committed, ignoring tickets: null when it is revoked,
 * expired, policy-blocked or its owner no longer qualifies. */
async function committedCredential(
  keyId: string,
  ownerId: string,
): Promise<ServicePrincipal | null> {
  const outcome = await revalidateSdkKeyOutcome(keyId, ownerId, prisma, () => true);
  if (!outcome || outcome === POLICY_BLOCKED) return null;
  return isMovedOutcome(outcome) ? outcome.moved : outcome;
}

export type PrincipalRecheck =
  | { verdict: "same" | "changed"; principal: ServicePrincipal }
  | { verdict: "inactive" };

export async function recheckServicePrincipal(
  principal: ServicePrincipal,
): Promise<PrincipalRecheck> {
  const outcome = await committedCredential(principal.keyId, principal.ownerId);
  if (!outcome) return { verdict: "inactive" };
  if (outcome.credentialKind !== principal.credentialKind) return { verdict: "inactive" };
  if (principal.mcpGrantId !== undefined) {
    const grant = await prisma.mcpGrant.findFirst({
      where: {
        id: principal.mcpGrantId,
        userId: principal.ownerId,
        sdkKeyId: principal.keyId,
        revokedAt: null,
      },
      select: { id: true },
    });
    if (!grant) return { verdict: "inactive" };
  }
  const refreshed: ServicePrincipal =
    principal.mcpGrantId === undefined ? outcome : { ...outcome, mcpGrantId: principal.mcpGrantId };
  // Selected logins count here, not in `grantSignature`: service tickets read
  // logins live, and a selected key deleting its own login is not a move.
  const logins = (p: ServicePrincipal) => [...(p.allowedCredentialIds ?? [])].sort().join(",");
  const same =
    grantSignature(outcome) === grantSignature(principal) && logins(outcome) === logins(principal);
  return { verdict: same ? "same" : "changed", principal: refreshed };
}
