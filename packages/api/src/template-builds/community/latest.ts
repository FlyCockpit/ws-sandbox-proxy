import type { Prisma } from "@wssp/db";
import { launchableRevisionWhere } from "../../sandbox/template-resolution";

/**
 * Publication and repair share eligibility: live, launchable COMMUNITY_PREP
 * output. Recipe provenance is a root-taint fact, not latest eligibility.
 * buildId is history (no Prisma relation), so validate its owner/template here.
 */
export async function findCommunityLatestEligibleRevision(
  tx: Prisma.TransactionClient,
  input: { ownerId: string; templateId: string; revisionId?: string },
): Promise<{ id: string } | null> {
  let beforeRevision: number | undefined;
  for (;;) {
    const candidate = await tx.sandboxTemplateRevision.findFirst({
      where: {
        templateId: input.templateId,
        userId: input.ownerId,
        retiredAt: null,
        AND: [launchableRevisionWhere()],
        sourceKind: "BUILD",
        buildId: { not: null },
        ...(input.revisionId === undefined ? {} : { id: input.revisionId }),
        ...(beforeRevision === undefined ? {} : { revision: { lt: beforeRevision } }),
      },
      orderBy: { revision: "desc" },
      select: { id: true, revision: true, buildId: true },
    });
    if (!candidate || candidate.buildId === null) return null;
    const build = await tx.sandboxTemplateBuild.findFirst({
      where: {
        id: candidate.buildId,
        userId: input.ownerId,
        templateId: input.templateId,
        origin: "COMMUNITY_PREP",
      },
      select: { id: true },
    });
    if (build) return { id: candidate.id };
    if (input.revisionId !== undefined) return null;
    // Bounded single-row reads, strictly descending on the template's unique
    // revision number; legacy/user build history cannot mask an older output.
    beforeRevision = candidate.revision;
  }
}

/** Refresh-time repair of a community latest an older server left invalid: to
 * a live prepared revision, or remove it.
 * Caller holds owner admission → owner placement → template FOR UPDATE.
 */
export async function reconcileCommunityLatestLocked(
  tx: Prisma.TransactionClient,
  input: { ownerId: string; templateId: string },
): Promise<void> {
  const { ownerId, templateId } = input;
  const template = await tx.sandboxTemplate.findFirst({
    where: { id: templateId, userId: ownerId },
    select: { communitySource: true },
  });
  // Private tags are owner-managed; retire never leaves one on a retired
  // revision (tagretire). This repairs only community rows older servers left.
  if (!template?.communitySource) return;
  await tx.$queryRaw`SELECT id FROM sandbox_template_tag WHERE "templateId" = ${templateId} AND "userId" = ${ownerId} ORDER BY id FOR UPDATE`;
  const latest = await tx.sandboxTemplateTag.findFirst({
    where: { templateId, userId: ownerId, tag: "latest" },
    select: { revisionId: true },
  });
  if (!latest) return;
  const live = await findCommunityLatestEligibleRevision(tx, {
    ownerId,
    templateId,
    revisionId: latest.revisionId,
  });
  // Repair only an invalid holder: never displace a healthy latest or
  // publish pending/UPSTREAM outputs. Revision numbers define newest.
  if (live) return;
  const replacement = await findCommunityLatestEligibleRevision(tx, input);
  if (replacement) {
    await tx.sandboxTemplateTag.update({
      where: { templateId_tag: { templateId, tag: "latest" }, userId: ownerId },
      data: { revisionId: replacement.id },
    });
  } else {
    await tx.sandboxTemplateTag.deleteMany({
      where: { templateId, userId: ownerId, tag: "latest" },
    });
  }
}
