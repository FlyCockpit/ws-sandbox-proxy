import prisma, { type Prisma } from "@wssp/db";
import { isUniqueConstraintViolation } from "../../lib/prisma-errors";
import type { Principal } from "../contracts";
import { templateNotFound, templateSlugExists } from "../errors";
import { visibleLogicalTemplate } from "../template-resolution";

export async function throwIfSlugCollision(
  tx: Prisma.TransactionClient,
  owner: Principal,
  slug: string,
): Promise<void> {
  const existing = await tx.sandboxTemplate.findFirst({
    where: { userId: owner.ownerId, slug, archivedAt: null },
    select: { id: true },
  });
  if (!existing) return;
  // Slug conflicts have the same disclosure boundary as reading the template.
  await visibleLogicalTemplate(tx, owner, existing.id);
  throw templateSlugExists();
}

/** Called only AFTER rollback: PostgreSQL cannot query an aborted insert. */
export async function rethrowSlugCollision(error: unknown, owner: Principal, slug: string) {
  if (!isUniqueConstraintViolation(error, "sandbox_logical_template_active_slug")) return;
  await throwIfSlugCollision(prisma, owner, slug);
  // The competing template may already have been archived/deleted.
  throw templateNotFound();
}
