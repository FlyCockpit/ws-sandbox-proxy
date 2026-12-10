import { ORPCError } from "@orpc/server";
import type { Prisma } from "@wssp/db";

/**
 * Community templates are wssp-managed (community-base D-G): preparation and
 * retirement reconciliation own their revisions and tags. User builds,
 * captures, registrations and tag moves are refused with
 * `template.community_managed`. Retire and archive stay available to the
 * owner (D-L).
 */
export function communityManaged(): ORPCError<"CONFLICT", { code: "template.community_managed" }> {
  return new ORPCError("CONFLICT", {
    message:
      "This community template is managed by wssp: only Refresh now and Try again change its revisions and tags. Use a private template to capture, build or tag (for a capture, pass newTemplate or an owned private templateId).",
    data: { code: "template.community_managed" },
  });
}

/** Refuse a user write into `templateId` when it is a community template. */
export async function refuseCommunityWrite(
  tx: Pick<Prisma.TransactionClient, "sandboxTemplate">,
  ownerId: string,
  templateId: string,
): Promise<void> {
  const row = await tx.sandboxTemplate.findFirst({
    where: { id: templateId, userId: ownerId },
    select: { communitySource: true },
  });
  if (row?.communitySource) throw communityManaged();
}
