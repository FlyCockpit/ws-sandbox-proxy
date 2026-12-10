import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { lockOwnerForAdmission } from "@wssp/db/account-deletion";
import {
  TEMPLATE_REVISION_TAGS_MAX,
  TEMPLATE_TAG_MOVES_MAX,
  type TemplateTagDto,
} from "@wssp/sandbox-contracts";
import { requestInputRefusal } from "../../lib/request-input";
import {
  authorizeServiceAction,
  credentialValidityCheck,
  lockServiceWritePolicy,
  serviceAdmissionError,
  serviceProcedure,
  serviceResourceFilter,
} from "../../lib/sdk-key-access";
import { findCommunityLatestEligibleRevision } from "../../template-builds/community/latest";
import { refuseCommunityWrite } from "../../template-builds/community/managed";
import { consumeSandboxWriteBudget } from "../budgets";
import type { Principal } from "../contracts";
import { lockOwnerPlacement } from "../direct-placement";
import { templateNotFound, templateRevisionTagged } from "../errors";
import { launchableRevisionWhere, visibleLogicalTemplate } from "../template-resolution";

/** Where a tag goes when its revision retires: another revision, or `null` (removed). */
export type TemplateTagMove = { tag: string; revisionId: string | null };

/**
 * Tag invariant (tagretire I1): every tag of a live template points at a live,
 * launchable revision. Writers that name an existing revision check it here
 * (I3); bulk retire paths skip tagged revisions; manual retire settles every
 * tag on the revision first (`settleTagsForRetireLocked`). Authority (I6): a
 * credential names a destination only after it is authorized for it, and a
 * tag on a revision it cannot see reads to it exactly like an absent tag.
 */

/** Lock every tag row of the template. Caller holds the template FOR UPDATE. */
async function lockTemplateTagsLocked(
  tx: Prisma.TransactionClient,
  ownerId: string,
  templateId: string,
): Promise<void> {
  await tx.$queryRaw`SELECT id FROM sandbox_template_tag WHERE "templateId" = ${templateId} AND "userId" = ${ownerId} ORDER BY id FOR UPDATE`;
}

/**
 * I3: a caller-named tag destination is a live, launchable revision of the same
 * owner's live template; on a community template it must also be a prepared
 * revision `latest` may publish (the same boundary community publication uses).
 * A revision takes at most TEMPLATE_REVISION_TAGS_MAX tags this way, so every
 * listing shows all of them and one retire can name them all.
 * Caller holds the template FOR UPDATE and its tag rows.
 */
async function requireTagTargetLocked(
  tx: Prisma.TransactionClient,
  input: {
    ownerId: string;
    templateId: string;
    revisionId: string;
    tag: string;
    community: boolean;
  },
): Promise<void> {
  const revision = await tx.sandboxTemplateRevision.findFirst({
    where: {
      id: input.revisionId,
      templateId: input.templateId,
      userId: input.ownerId,
      retiredAt: null,
      Template: { archivedAt: null, deletedAt: null },
      // No tag ever points at an UPSTREAM pin or a pending revision (I1t).
      ...launchableRevisionWhere(),
    },
    select: { id: true },
  });
  if (!revision) throw templateNotFound();
  if (
    input.community &&
    !(await findCommunityLatestEligibleRevision(tx, {
      ownerId: input.ownerId,
      templateId: input.templateId,
      revisionId: input.revisionId,
    }))
  )
    throw templateNotFound();
  const others = await tx.sandboxTemplateTag.count({
    where: {
      templateId: input.templateId,
      userId: input.ownerId,
      revisionId: input.revisionId,
      tag: { not: input.tag },
    },
  });
  if (others >= TEMPLATE_REVISION_TAGS_MAX)
    throw new ORPCError("CONFLICT", {
      message: `A revision holds at most ${TEMPLATE_REVISION_TAGS_MAX} tags.`,
    });
}

/** The request's tag moves no longer match the template: nothing changed; the
 * caller re-reads the tags and asks again. */
function tagMoveRefused(message: string) {
  return new ORPCError("CONFLICT", { message });
}

/**
 * The one chokepoint of manual revision retirement (tagretire I1/I2): before
 * `revisionId` retires, every tag pointing at it moves to the revision the
 * caller named or is removed (`revisionId: null`). A tag the caller did not
 * name refuses the retire with `sandbox.template_revision_tagged`; nothing
 * moves silently, on community and private templates alike.
 *
 * Every named destination is authorized first (`authorizeMove`), whatever
 * the tag's state, so no answer depends on a destination the credential may
 * not name. Then each entry must match: a tag on the revision settles; a tag
 * already where the entry asks (a retry after it moved or was removed) is a
 * no-op; anything else is refused. `visibleRevisions` (a restricted key's
 * allowlist) makes a tag on a hidden revision read as absent.
 *
 * Caller holds owner admission → placement → template FOR UPDATE → revision
 * FOR UPDATE; this takes the template's tag rows (ORDER BY id) next.
 */
export async function settleTagsForRetireLocked(
  tx: Prisma.TransactionClient,
  input: {
    ownerId: string;
    templateId: string;
    revisionId: string;
    moves: readonly TemplateTagMove[];
    visibleRevisions?: Prisma.SandboxTemplateRevisionWhereInput;
    authorizeMove?: (destination: string) => Promise<void>;
  },
): Promise<void> {
  const { ownerId, templateId, revisionId, moves } = input;
  if (moves.length > TEMPLATE_TAG_MOVES_MAX)
    throw requestInputRefusal(["tagMoves"], "Too many tag moves.", {
      message: "Too many tag moves.",
    });
  const template = await tx.sandboxTemplate.findFirst({
    where: { id: templateId, userId: ownerId },
    select: { communitySource: true },
  });
  if (!template) throw templateNotFound();
  await lockTemplateTagsLocked(tx, ownerId, templateId);
  for (const destination of new Set(moves.map((move) => move.revisionId)))
    if (destination !== null) await input.authorizeMove?.(destination);
  // Every tag on the revision is read (never a truncated page): one request
  // settles at most TEMPLATE_TAG_MOVES_MAX of them; more (only rows older
  // writers left) are refused as tagged.
  const heldRows = await tx.sandboxTemplateTag.findMany({
    where: { templateId, userId: ownerId, revisionId },
    select: { tag: true },
    orderBy: { tag: "asc" },
    take: TEMPLATE_TAG_MOVES_MAX + 1,
  });
  const held = heldRows.map((row) => row.tag);
  const named = new Map(moves.map((move) => [move.tag, move.revisionId]));
  if (held.some((tag) => !named.has(tag)) || held.length > TEMPLATE_TAG_MOVES_MAX)
    throw templateRevisionTagged();
  const tags = await tx.sandboxTemplateTag.findMany({
    where: {
      templateId,
      userId: ownerId,
      tag: { in: [...named.keys()] },
      ...(input.visibleRevisions ? { Revision: input.visibleRevisions } : {}),
    },
    select: { tag: true, revisionId: true },
    take: TEMPLATE_TAG_MOVES_MAX,
  });
  for (const move of moves) {
    if (held.includes(move.tag)) continue;
    const current = tags.find((row) => row.tag === move.tag);
    // Already settled (a retry after the tag moved or was removed).
    if ((current?.revisionId ?? null) === move.revisionId) continue;
    throw tagMoveRefused(`Tag "${move.tag}" does not point at this revision.`);
  }
  for (const tag of held) {
    const target = named.get(tag) ?? null;
    if (target === null) {
      await tx.sandboxTemplateTag.delete({
        where: { templateId_tag: { templateId, tag }, userId: ownerId },
      });
      continue;
    }
    if (target === revisionId)
      throw tagMoveRefused(`Tag "${tag}" cannot move to the revision being retired.`);
    await requireTagTargetLocked(tx, {
      ownerId,
      templateId,
      revisionId: target,
      tag,
      community: template.communitySource !== null,
    });
    await tx.sandboxTemplateTag.update({
      where: { templateId_tag: { templateId, tag }, userId: ownerId },
      data: { revisionId: target },
    });
  }
}

/**
 * Point `tag` at an existing revision (I3: a live, launchable revision of this
 * live template). Community templates keep their tags managed by publication
 * and by an explicit retire move. Lock order: owner admission → placement →
 * template FOR UPDATE → tag rows. `authorizeRevision` lets a restricted key
 * move a tag only between revisions it holds (the destination and the
 * current holder); a tag on a revision it cannot see answers not-found.
 */
export async function setTagLocked(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: { templateId: string; tag: string; revisionId: string },
  authorizeRevision: (revisionId: string) => Promise<void>,
): Promise<TemplateTagDto> {
  await lockOwnerPlacement(tx, owner.ownerId);
  await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.templateId} AND "userId" = ${owner.ownerId} FOR UPDATE`;
  await visibleLogicalTemplate(tx, owner, input.templateId);
  await refuseCommunityWrite(tx, owner.ownerId, input.templateId);
  await lockTemplateTagsLocked(tx, owner.ownerId, input.templateId);
  await authorizeRevision(input.revisionId);
  const current = await tx.sandboxTemplateTag.findFirst({
    where: { templateId: input.templateId, userId: owner.ownerId, tag: input.tag },
    select: { revisionId: true },
  });
  if (current && current.revisionId !== input.revisionId)
    await authorizeRevision(current.revisionId);
  await requireTagTargetLocked(tx, {
    ownerId: owner.ownerId,
    templateId: input.templateId,
    revisionId: input.revisionId,
    tag: input.tag,
    community: false,
  });
  await tx.sandboxTemplateTag.upsert({
    where: { templateId_tag: { templateId: input.templateId, tag: input.tag } },
    create: {
      userId: owner.ownerId,
      templateId: input.templateId,
      revisionId: input.revisionId,
      tag: input.tag,
    },
    update: { revisionId: input.revisionId },
  });
  return { templateId: input.templateId, tag: input.tag, revisionId: input.revisionId };
}

type TagInput = { templateId: string; tag: string };

/**
 * `/v1` tag move (`PUT /v1/templates/{id}/tags/{tag}`): `templates:write`,
 * the same authority that already moves `latest` when it appends a revision.
 * A restricted key must hold the destination and the revision the tag leaves.
 */
export const setTemplateTagFromApi = serviceProcedure(
  {
    action: "templates.setTag",
    target: (input: TagInput & { revisionId: string }) => ({
      logicalTemplateId: input.templateId,
      templateRevisionId: input.revisionId,
    }),
  },
  async (owner: Principal, input: TagInput & { revisionId: string }) => {
    await consumeSandboxWriteBudget(owner.ownerId, "tag");
    try {
      return await prisma.$transaction(async (tx) => {
        // Lock order: policy(shared) → owner → credential key (FOR SHARE) →
        // placement(31) → template → tags.
        await lockServiceWritePolicy(owner, tx);
        await lockOwnerForAdmission(tx, owner.ownerId);
        const stillValid = await credentialValidityCheck(owner, tx);
        const result = await setTagLocked(tx, owner, input, async (templateRevisionId) => {
          await authorizeServiceAction(
            owner,
            "templates.setTag",
            { logicalTemplateId: input.templateId, templateRevisionId },
            tx,
          );
        });
        stillValid();
        return result;
      });
    } catch (error) {
      throw serviceAdmissionError(error);
    }
  },
);

/**
 * `/v1` tag removal (`DELETE /v1/templates/{id}/tags/{tag}`): `templates:write`;
 * a restricted key must hold the revision the tag points at. A tag that is
 * absent, or on a revision the key cannot see, answers not-found alike (I6).
 * Also the repair for a tag an older server left on a retired revision.
 */
export const deleteTemplateTagFromApi = serviceProcedure(
  {
    action: "templates.setTag",
    intentOnly: true,
    target: (input: TagInput) => ({ logicalTemplateId: input.templateId }),
  },
  async (owner: Principal, input: TagInput) => {
    await consumeSandboxWriteBudget(owner.ownerId, "tag");
    try {
      return await prisma.$transaction(async (tx) => {
        await lockServiceWritePolicy(owner, tx);
        await lockOwnerForAdmission(tx, owner.ownerId);
        const stillValid = await credentialValidityCheck(owner, tx);
        await lockOwnerPlacement(tx, owner.ownerId);
        await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.templateId} AND "userId" = ${owner.ownerId} FOR UPDATE`;
        await visibleLogicalTemplate(tx, owner, input.templateId);
        await refuseCommunityWrite(tx, owner.ownerId, input.templateId);
        await lockTemplateTagsLocked(tx, owner.ownerId, input.templateId);
        const current = await tx.sandboxTemplateTag.findFirst({
          where: {
            templateId: input.templateId,
            userId: owner.ownerId,
            tag: input.tag,
            Revision: serviceResourceFilter(owner, "revision"),
          },
          select: { revisionId: true },
        });
        if (!current) throw templateNotFound();
        await authorizeServiceAction(
          owner,
          "templates.setTag",
          { logicalTemplateId: input.templateId, templateRevisionId: current.revisionId },
          tx,
        );
        await tx.sandboxTemplateTag.delete({
          where: {
            templateId_tag: { templateId: input.templateId, tag: input.tag },
            userId: owner.ownerId,
          },
        });
        stillValid();
        return { templateId: input.templateId, tag: input.tag, deleted: true as const };
      });
    } catch (error) {
      throw serviceAdmissionError(error);
    }
  },
);
