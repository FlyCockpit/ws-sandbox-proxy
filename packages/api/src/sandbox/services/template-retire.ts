import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { lockOwnerForAdmission } from "@wssp/db/account-deletion";
import { isPrismaUniqueViolation } from "../../lib/prisma-errors";
import {
  authorizeServiceAction,
  authorizeServiceIntent,
  credentialValidityCheck,
  lockServiceWritePolicy,
  serviceAdmissionError,
  serviceProcedure,
  serviceResourceFilter,
} from "../../lib/sdk-key-access";
import { consumeSandboxWriteBudget } from "../budgets";
import type { Principal } from "../contracts";
import {
  ACTION_DIGEST_DOMAIN,
  type DigestTransport,
  digestContextSnapshot,
  parseDigestContext,
} from "../digest-context";
import { lockOwnerPlacement } from "../direct-placement";
import { idempotencyConflict, templateNotFound } from "../errors";
import { hashRequestBody, reconcileIdempotency, requestDigestMetadata } from "../idempotency";
import { wakeImageScheduler } from "../image-store/config";
import { requireReplayPrincipal } from "../operation-transaction";
import { isApiRetireActor, recordedKeyIdOf } from "../principal-kinds";
import { assertBeforeResultQuota } from "../result-locks";
import { revisionPublicSelect, visibleLogicalTemplate } from "../template-resolution";
import { settleTagsForRetireLocked, type TemplateTagMove } from "./template-tags";

export const templateSelect = {
  id: true,
  slug: true,
  label: true,
  archivedAt: true,
  createdAt: true,
  updatedAt: true,
  imagePlacement: true,
  captureKeep: true,
  pruneAfterDays: true,
  communitySource: true,
  communityRefresh: true,
} satisfies Prisma.SandboxTemplateSelect;

const RETIRE_TRANSPORT: DigestTransport = {
  domain: ACTION_DIGEST_DOMAIN,
  hostId: "",
  hostOwnerId: "",
};

/** Caller holds owner admission → owner placement; both manual entry points
 * (session and `/v1`) retire here and settle every tag on the revision in the
 * same transaction, under template → revision → tags (tagretire I1/I2).
 */
export async function retireRevisionLocked(
  tx: Prisma.TransactionClient,
  owner: Principal,
  revisionId: string,
  reason: "manual",
  options: {
    templateId?: string;
    tagMoves?: readonly TemplateTagMove[];
    beforeWrite?: () => Promise<void>;
    authorizeTagMove?: (destination: string) => Promise<void>;
    visibleRevisions?: Prisma.SandboxTemplateRevisionWhereInput;
  } = {},
) {
  const revision = await tx.sandboxTemplateRevision.findFirst({
    where: {
      id: revisionId,
      userId: owner.ownerId,
      ...(options.templateId ? { templateId: options.templateId } : {}),
      Template: { deletedAt: null },
    },
    select: { templateId: true },
  });
  if (!revision) throw templateNotFound();
  await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${revision.templateId} AND "userId" = ${owner.ownerId} FOR UPDATE`;
  await tx.$queryRaw`SELECT id FROM sandbox_template_revision WHERE id = ${revisionId} AND "userId" = ${owner.ownerId} FOR UPDATE`;
  const existing = await tx.sandboxTemplateRevision.findFirst({
    where: {
      id: revisionId,
      templateId: revision.templateId,
      userId: owner.ownerId,
      Template: { deletedAt: null },
    },
    select: { retiredAt: true, retiredReason: true },
  });
  if (!existing) throw templateNotFound();
  await options.beforeWrite?.();
  await settleTagsForRetireLocked(tx, {
    ownerId: owner.ownerId,
    templateId: revision.templateId,
    revisionId,
    moves: options.tagMoves ?? [],
    ...(options.authorizeTagMove ? { authorizeMove: options.authorizeTagMove } : {}),
    ...(options.visibleRevisions ? { visibleRevisions: options.visibleRevisions } : {}),
  });
  const updated = await tx.sandboxTemplateRevision.update({
    where: { id: revisionId, userId: owner.ownerId },
    data: {
      retiredAt: existing.retiredAt ?? new Date(),
      retiredReason: existing.retiredReason ?? reason,
    },
    select: revisionPublicSelect,
  });
  return updated;
}

type RetireTemplateApiInput = {
  id: string;
  idempotencyKey: string;
};

type RetireRevisionApiInput = {
  templateId: string;
  revisionId: string;
  idempotencyKey: string;
  tagMoves?: TemplateTagMove[];
};

function retireBodyHash(
  owner: Principal,
  action: "templates.retireFromApi" | "templates.retireRevision",
  input: RetireTemplateApiInput | RetireRevisionApiInput,
  transport: DigestTransport = RETIRE_TRANSPORT,
) {
  // An empty or absent tagMoves hashes like a request from before tagMoves
  // existed, so a pre-upgrade receipt still replays.
  // Moves are a set keyed by tag: their order never changes the hash.
  let hashed: object = input;
  if ("tagMoves" in input) {
    const { tagMoves, ...rest } = input;
    hashed = tagMoves?.length
      ? { ...rest, tagMoves: [...tagMoves].sort((a, b) => (a.tag < b.tag ? -1 : 1)) }
      : rest;
  }
  return hashRequestBody(
    { action, input: hashed },
    {
      domain: transport.domain,
      ownerId: owner.ownerId,
      hostId: transport.hostId,
      hostOwnerId: transport.hostOwnerId,
      authorizingKeyId: recordedKeyIdOf(owner),
    },
  );
}

/**
 * Shared atomic idempotency boundary for synchronous `/v1` template retirement
 * (archive template or retire revision).
 *
 * Lock order: policy(shared) → owner → idempotency key advisory lock (0) →
 * credential key (FOR SHARE, revalidated) → placement(31) → logical template
 * (FOR UPDATE) → revision (FOR UPDATE, when retiring one revision) → tag rows
 * (ORDER BY id FOR UPDATE, to settle the revision's tags).
 * The action receipt commits in the exact same transaction as the state change.
 */
async function withRetireReceipt<T>(
  owner: Principal,
  action: "templates.retireFromApi" | "templates.retireRevision",
  idempotencyKey: string,
  requestBodyHash: (transport: DigestTransport) => string,
  replay: (
    tx: Prisma.TransactionClient,
    prior: { logicalTemplateId: string | null; templateRevisionId: string | null },
  ) => Promise<T>,
  fresh: (tx: Prisma.TransactionClient) => Promise<{
    result: T;
    logicalTemplateId: string;
    templateRevisionId?: string;
    resourceId: string;
  }>,
): Promise<T> {
  if (!isApiRetireActor(owner)) {
    throw new ORPCError("FORBIDDEN", {
      message: "A browser session or an API key with templates:retire is required.",
    });
  }
  const existing = await prisma.sandboxActionReceipt.findUnique({
    where: { userId_idempotencyKey: { userId: owner.ownerId, idempotencyKey } },
    select: { id: true },
  });
  const budgetCharged = existing === null;
  if (budgetCharged) await consumeSandboxWriteBudget(owner.ownerId, "tag");

  const runLookup = async (tx: Prisma.TransactionClient): Promise<{ value: T } | null> => {
    await authorizeServiceIntent(owner, action, tx);
    const prior = await tx.sandboxActionReceipt.findUnique({
      where: { userId_idempotencyKey: { userId: owner.ownerId, idempotencyKey } },
    });
    if (prior) {
      requireReplayPrincipal(prior.authorizingKeyId, owner);
      const target =
        action === "templates.retireFromApi"
          ? { logicalTemplateId: prior.logicalTemplateId ?? "missing" }
          : {
              logicalTemplateId: prior.logicalTemplateId ?? "missing",
              templateRevisionId: prior.templateRevisionId ?? "missing",
            };
      await authorizeServiceAction(owner, action, target, tx);
      const transport = parseDigestContext(prior.digestContext);
      if (transport.domain !== ACTION_DIGEST_DOMAIN) throw idempotencyConflict();
      reconcileIdempotency(prior, () => requestBodyHash(transport));
      if (prior.action !== action) throw idempotencyConflict();
      return { value: await replay(tx, prior) };
    }
    if (
      (await tx.sandboxOperation.findFirst({
        where: { userId: owner.ownerId, idempotencyKey },
        select: { id: true },
      })) ||
      (await tx.sandboxTransfer.findUnique({
        where: { userId_idempotencyKey: { userId: owner.ownerId, idempotencyKey } },
        select: { id: true },
      }))
    ) {
      throw idempotencyConflict();
    }
    return null;
  };

  try {
    return await prisma.$transaction(async (tx) => {
      assertBeforeResultQuota(tx);
      await lockServiceWritePolicy(owner, tx);
      await lockOwnerForAdmission(tx, owner.ownerId);
      await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${JSON.stringify([owner.ownerId, idempotencyKey])}, 0))`;
      const prior = await runLookup(tx);
      if (prior) return prior.value;
      if (!budgetCharged) throw idempotencyConflict();
      const committed = await fresh(tx);
      await tx.sandboxActionReceipt.create({
        data: {
          userId: owner.ownerId,
          idempotencyKey,
          authorizingKeyId: recordedKeyIdOf(owner),
          requestBodyHash: requestBodyHash(RETIRE_TRANSPORT),
          digestContext: digestContextSnapshot(RETIRE_TRANSPORT, { generation: null }),
          ...requestDigestMetadata(),
          action,
          sandboxId: null,
          hostId: "",
          logicalTemplateId: committed.logicalTemplateId,
          templateRevisionId: committed.templateRevisionId ?? null,
          originPoolId: null,
          state: "SUCCEEDED",
          resourceId: committed.resourceId,
        },
        select: { id: true },
      });
      return committed.result;
    });
  } catch (error) {
    if (!isPrismaUniqueViolation(error)) throw serviceAdmissionError(error);
    try {
      return await prisma.$transaction(async (tx) => {
        assertBeforeResultQuota(tx);
        await lockServiceWritePolicy(owner, tx);
        await lockOwnerForAdmission(tx, owner.ownerId);
        await tx.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtextextended(${JSON.stringify([owner.ownerId, idempotencyKey])}, 0))`;
        const prior = await runLookup(tx);
        if (!prior) throw idempotencyConflict();
        return prior.value;
      });
    } catch (replayError) {
      throw serviceAdmissionError(replayError);
    }
  }
}

/**
 * Native `/v1` template archiving (`POST /v1/templates/{id}/retire`).
 * Requires `templates:retire` on a kind `API` key (or a browser session).
 * Restricted keys must hold at least one revision and cover every live revision.
 */
export const retireTemplateFromApi = serviceProcedure(
  {
    action: "templates.retireFromApi",
    intentOnly: true,
    target: (input: RetireTemplateApiInput) => ({ logicalTemplateId: input.id }),
  },
  async (owner: Principal, input: RetireTemplateApiInput) => {
    const result = await withRetireReceipt(
      owner,
      "templates.retireFromApi",
      input.idempotencyKey,
      (transport) => retireBodyHash(owner, "templates.retireFromApi", input, transport),
      async (tx, prior) => {
        const templateId = prior.logicalTemplateId ?? input.id;
        const row = await tx.sandboxTemplate.findFirst({
          where: { id: templateId, userId: owner.ownerId },
          select: templateSelect,
        });
        if (!row) throw templateNotFound();
        return row;
      },
      async (tx) => {
        await authorizeServiceAction(
          owner,
          "templates.retireFromApi",
          { logicalTemplateId: input.id },
          tx,
        );
        await lockOwnerPlacement(tx, owner.ownerId);
        await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.id} AND "userId" = ${owner.ownerId} FOR UPDATE`;
        // Re-check whole-template revision coverage under the placement and
        // template locks: a revision appended meanwhile is visible now.
        await authorizeServiceAction(
          owner,
          "templates.retireFromApi",
          { logicalTemplateId: input.id },
          tx,
        );
        const visible = await visibleLogicalTemplate(tx, owner, input.id);
        const stillValid = await credentialValidityCheck(owner, tx);
        stillValid();
        const updated = await tx.sandboxTemplate.update({
          where: { id: input.id, userId: owner.ownerId },
          data: { archivedAt: visible.archivedAt ?? new Date() },
          select: templateSelect,
        });
        return {
          result: updated,
          logicalTemplateId: updated.id,
          resourceId: updated.id,
        };
      },
    );
    // Release every unreferenced host copy of the archived template promptly
    // (a replay wakes it too; the scheduler is idempotent).
    wakeImageScheduler();
    return result;
  },
);

/**
 * Native `/v1` revision retirement (`POST /v1/templates/{id}/revisions/{revisionId}/retire`).
 * Requires `templates:retire` on a kind `API` key (or a browser session).
 * Restricted keys must hold the exact revision being retired.
 */
export const retireTemplateRevisionFromApi = serviceProcedure(
  {
    action: "templates.retireRevision",
    intentOnly: true,
    target: (input: RetireRevisionApiInput) => ({
      logicalTemplateId: input.templateId,
      templateRevisionId: input.revisionId,
    }),
  },
  async (owner: Principal, input: RetireRevisionApiInput) => {
    const result = await withRetireReceipt(
      owner,
      "templates.retireRevision",
      input.idempotencyKey,
      (transport) => retireBodyHash(owner, "templates.retireRevision", input, transport),
      async (tx, prior) => {
        const templateId = prior.logicalTemplateId ?? input.templateId;
        const revisionId = prior.templateRevisionId ?? input.revisionId;
        const row = await tx.sandboxTemplateRevision.findFirst({
          where: { id: revisionId, templateId, userId: owner.ownerId },
          select: revisionPublicSelect,
        });
        if (!row) throw templateNotFound();
        return row;
      },
      async (tx) => {
        const target = {
          logicalTemplateId: input.templateId,
          templateRevisionId: input.revisionId,
        };
        await authorizeServiceAction(owner, "templates.retireRevision", target, tx);
        await lockOwnerPlacement(tx, owner.ownerId);
        const updated = await retireRevisionLocked(tx, owner, input.revisionId, "manual", {
          templateId: input.templateId,
          tagMoves: input.tagMoves ?? [],
          beforeWrite: async () => {
            await authorizeServiceAction(owner, "templates.retireRevision", target, tx);
            const stillValid = await credentialValidityCheck(owner, tx);
            stillValid();
          },
          // Moving a tag is tag-write authority (templates:write), never
          // implied by templates:retire; a restricted key must hold both the
          // revision the tag leaves and its destination (tagretire I6).
          // Removing a tag needs only the retire authority checked above. A
          // tag on a revision the key cannot see reads as absent.
          visibleRevisions: serviceResourceFilter(owner, "revision"),
          authorizeTagMove: async (destination) => {
            for (const templateRevisionId of [input.revisionId, destination])
              await authorizeServiceAction(
                owner,
                "templates.setTag",
                { logicalTemplateId: input.templateId, templateRevisionId },
                tx,
              );
          },
        });
        return {
          result: updated,
          logicalTemplateId: input.templateId,
          templateRevisionId: updated.id,
          resourceId: updated.id,
        };
      },
    );
    // Release every unreferenced host copy of the retired revision promptly.
    wakeImageScheduler();
    return result;
  },
);
