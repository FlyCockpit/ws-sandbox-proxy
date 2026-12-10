import { ORPCError } from "@orpc/server";
import type { Prisma } from "@wssp/db";
import { SDK_ERRORS } from "@wssp/sandbox-contracts";

/**
 * Community templates are wssp-managed (community-base D-G): preparation owns
 * their revisions and tags. User builds, captures, registrations and tag
 * moves are refused with `template.community_managed`. Retire and archive
 * stay available to the owner (D-L); a retire names where `latest` goes, to
 * a prepared revision only (tagretire I2/I3).
 */
export function communityManaged(): ORPCError<"CONFLICT", { code: "template.community_managed" }> {
  return new ORPCError("CONFLICT", {
    message: SDK_ERRORS["template.community_managed"][1],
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
