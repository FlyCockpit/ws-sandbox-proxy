import { ORPCError, os } from "@orpc/server";
import {
  ADMIN_INVITE_EXPIRY_DAYS,
  adminInviteDetails,
  issueAdminInvite,
} from "@wssp/auth/admin-invite-verification";
import { DISPLAY_NAME_MAX, displayText } from "@wssp/config/display-text";
import { SUPPORTED_LOCALES } from "@wssp/config/locales";
import prisma, { type Prisma } from "@wssp/db";
import {
  AccountDeletionConflictError,
  ADMIN_INVITE_PREFIX,
  deleteAccountInTransaction,
  revokeAdminInviteForEmail,
} from "@wssp/db/account-deletion";
import { assertAdminRemains } from "@wssp/db/admin-governance";
import { env } from "@wssp/env/server";
import { renderInviteUser, sendEmail } from "@wssp/mailer";
import { z } from "zod";

import type { Context } from "../context";
import { adminOr404Procedure, adminUserWriteProcedure, requireAdminAccountCreate } from "../index";
import { ADMIN_ERROR_CODES } from "../lib/admin-error-codes";
import { cursorPage, cursorPageInput, pageTake, withCursor } from "../lib/pagination";
import { createProcedureBudget } from "../lib/procedure-budget";

// Roles surfaced in the admin UI. Better-auth itself stores `role` as a free-
// form string (and supports comma-separated lists), but the admin dashboard
// only ever assigns one of these two — anything else came from custom code or
// a database edit and we leave it untouched.
const ASSIGNABLE_ROLES = ["user", "admin"] as const;
const assignableRoleSchema = z.enum(ASSIGNABLE_ROLES);

const adminString = z.string().refine((value) => !value.includes("\0"), "NUL is not allowed");
const adminUserId = adminString.min(1).max(64);
const userIdInput = z.object({ userId: adminUserId });

const userNotFound = () =>
  new ORPCError("NOT_FOUND", {
    message: "User not found",
    data: { code: ADMIN_ERROR_CODES.userNotFound },
  });

const userStatusFilter = z.enum(["all", "active", "archived"]);

// One point per invitation or resend. Charge before the governance transaction.
const consumeInviteBudget = createProcedureBudget({
  keyPrefix: "rl:users-invite-mail",
  points: 30,
  durationSeconds: 3600,
  failClosed: true,
  overBudgetMessage: (retryAfterSeconds) =>
    `Too many invitations. Try again in ${retryAfterSeconds}s.`,
  unavailableMessage: "Invitations are temporarily unavailable. Please try again in a moment.",
  unavailableLog: "[users.invite] invitation budget unavailable, failing closed:",
});

const inviteInput = z.object({
  email: adminString.max(254).email().toLowerCase(),
  name: displayText(DISPLAY_NAME_MAX.userName),
  role: assignableRoleSchema.default("user"),
  // The invitee's language, picked by the admin (the form defaults it to the
  // admin's own). Saved as `User.locale` in the same insert, so the invite
  // mail, the accept landing page and every later mail use it.
  locale: z.enum(SUPPORTED_LOCALES),
});

const meterInvite = os
  .$context<Context & { session: NonNullable<Context["session"]> }>()
  .middleware(async ({ context, next }) => {
    await consumeInviteBudget(`user:${context.session.user.id}`);
    return next();
  });

const inviteIdInput = z.object({ inviteId: adminUserId });
const inviteUnavailable = () =>
  new ORPCError("NOT_FOUND", {
    message: "The invitation is no longer pending.",
    data: { code: ADMIN_ERROR_CODES.inviteRefused },
  });

const INVITE_SELECT = {
  id: true,
  identifier: true,
  value: true,
  createdAt: true,
  expiresAt: true,
} satisfies Prisma.VerificationSelect;

async function issueAndDeliver(
  context: {
    adminTx: Prisma.TransactionClient;
    afterCommit: (effect: () => Promise<void>) => void;
    beforeAdminReturn: (check: (tx: Prisma.TransactionClient) => Promise<void>) => void;
  },
  invite: z.output<typeof inviteInput>,
) {
  const { email, name, locale } = invite;
  if (await context.adminTx.user.findUnique({ where: { email }, select: { id: true } })) {
    throw new ORPCError("CONFLICT", {
      message: "A user with that email already exists.",
      data: { code: ADMIN_ERROR_CODES.emailTaken },
    });
  }
  const { inviteId, acceptUrl } = await issueAdminInvite(
    context.adminTx,
    invite,
    env.CORS_ORIGIN ?? env.BETTER_AUTH_URL,
  );
  const result: { inviteId: string; inviteUrl: string | null } = { inviteId, inviteUrl: null };
  let generationCheckFailed = false;
  context.beforeAdminReturn(async (tx) => {
    // Hold the current generation through the same transaction that rechecks
    // the acting administrator. SMTP I/O takes place after the issuing commit.
    const rows = await tx.$queryRaw<{ id: string }[]>`
      SELECT id FROM verification WHERE id = ${inviteId}
        AND "expiresAt" > (clock_timestamp() AT TIME ZONE 'UTC') FOR SHARE`;
    if (!rows.length) throw inviteUnavailable();
    if (generationCheckFailed) {
      throw new ORPCError("SERVICE_UNAVAILABLE", {
        message: "Invitation delivery is temporarily unavailable. Please try again.",
      });
    }
  });
  context.afterCommit(async () => {
    try {
      const { subject, html } = renderInviteUser({
        name,
        email,
        acceptUrl,
        expiresInDays: ADMIN_INVITE_EXPIRY_DAYS,
        locale,
      });
      await sendEmail({
        to: email,
        subject,
        html,
        beforeAttempt: async () => {
          try {
            const row = await prisma.verification.findUnique({
              where: { id: inviteId, expiresAt: { gt: new Date() } },
              select: { id: true },
            });
            if (!row) throw inviteUnavailable();
          } catch (error) {
            generationCheckFailed = true;
            throw error;
          }
        },
      });
    } catch {
      // An inconclusive generation check neither authorizes SMTP nor falls
      // back to manual delivery. Report it only after admin reauthorization.
      if (!generationCheckFailed) {
        console.warn("[users.invite] failed to send invite email");
        result.inviteUrl = acceptUrl;
      }
    }
  });
  return result;
}

const USER_SELECT = {
  id: true,
  email: true,
  name: true,
  role: true,
  emailVerified: true,
  createdViaPoolInviteBy: true,
  createdViaPoolInviteId: true,
  banned: true,
  banReason: true,
  banExpires: true,
  twoFactorEnabled: true,
  image: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.UserSelect;

/** Live CLI logins and their instances per user, for one bounded page of users. */
async function cliLoginCounts(
  userIds: readonly string[],
): Promise<Map<string, { logins: number; instances: number }>> {
  const counts = new Map<string, { logins: number; instances: number }>();
  if (userIds.length === 0) return counts;
  const [logins, instances] = await Promise.all([
    prisma.credential.groupBy({
      by: ["userId"],
      where: { userId: { in: [...userIds] }, deletedAt: null },
      _count: { _all: true },
    }),
    prisma.credentialInstance.groupBy({
      by: ["userId"],
      where: { userId: { in: [...userIds] } },
      _count: { _all: true },
    }),
  ]);
  for (const row of logins) counts.set(row.userId, { logins: row._count._all, instances: 0 });
  for (const row of instances) {
    const entry = counts.get(row.userId) ?? { logins: 0, instances: 0 };
    counts.set(row.userId, { ...entry, instances: row._count._all });
  }
  return counts;
}

export const usersRouter = {
  list: adminOr404Procedure
    .input(
      cursorPageInput
        .extend({
          limit: z.number().int().min(1).max(100).default(50),
          search: adminString.trim().max(200).optional(),
          status: userStatusFilter.default("all"),
        })
        .optional(),
    )
    .handler(async ({ input }) => {
      const limit = input?.limit ?? 50;
      const cursor = input?.cursor;
      const search = input?.search;
      const status = input?.status ?? "all";
      // Status is filtered in the database, not on the client: filtering
      // already-paginated pages makes both the empty state and the "load more"
      // affordance lie (an all-archived first page under the "active" tab would
      // look empty even though later pages hold active users). `banned` is a
      // nullable Boolean, so "active" must match both `false` and NULL.
      const searchWhere: Prisma.UserWhereInput | undefined = search
        ? {
            OR: [
              { email: { contains: search, mode: "insensitive" as const } },
              { name: { contains: search, mode: "insensitive" as const } },
            ],
          }
        : undefined;
      const statusWhere: Prisma.UserWhereInput | undefined =
        status === "active"
          ? { OR: [{ banned: false }, { banned: null }] }
          : status === "archived"
            ? { banned: true }
            : undefined;
      // Narrowed (not just filtered): `withCursor` ANDs this into an array,
      // where an `undefined` union member would fail typecheck.
      const conditions = [statusWhere, searchWhere].filter(
        (c): c is Prisma.UserWhereInput => c !== undefined,
      );
      const where: Prisma.UserWhereInput =
        conditions.length > 1 ? { AND: conditions } : (conditions[0] ?? {});
      // Cursor (keyset) pagination: no `skip` scan, no per-page `count()`.
      // The admin UI consumes this as an infinite list (LoadMore), so the
      // header total is dropped — it cost a full filtered count per page for
      // a "showing N" nicety. Tie-break on the unique id: `createdAt` alone
      // is not a stable sort key, so two users created in the same
      // millisecond could repeat or vanish across pages.
      const rows = await prisma.user.findMany({
        // The status/search `where` stays the first `AND` member; the keyset
        // narrows it, it never replaces it.
        where: withCursor(where, "createdAt", cursor, "desc"),
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: pageTake(limit),
        select: USER_SELECT,
      });
      const page = cursorPage(rows, limit, "createdAt");
      // Per-user CLI-login counts (metadata only: never a name or value).
      const cliLogins = await cliLoginCounts(page.items.map((user) => user.id));
      return {
        users: page.items.map((user) => ({
          ...user,
          cliLogins: cliLogins.get(user.id) ?? { logins: 0, instances: 0 },
        })),
        nextCursor: page.nextCursor,
      };
    }),

  pendingInvites: adminOr404Procedure.input(cursorPageInput).handler(async ({ input }) => {
    const { limit, cursor } = input;
    const rows = await prisma.verification.findMany({
      where: withCursor(
        { identifier: { startsWith: ADMIN_INVITE_PREFIX }, expiresAt: { gt: new Date() } },
        "createdAt",
        cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(limit),
      select: INVITE_SELECT,
    });
    const page = cursorPage(rows, limit, "createdAt");
    return { invites: page.items.map(adminInviteDetails), nextCursor: page.nextCursor };
  }),

  // access:audited meterInvite — per-actor spend budget before the registered write gate
  invite: adminOr404Procedure
    .input(inviteInput)
    .use(meterInvite)
    .use(requireAdminAccountCreate)
    .handler(({ input, context }) => issueAndDeliver(context, input)),

  // access:audited meterInvite — resends use the same budget as initial delivery
  resendInvite: adminOr404Procedure
    .input(inviteIdInput)
    .use(meterInvite)
    .use(requireAdminAccountCreate)
    .handler(async ({ input, context }) => {
      const row = await context.adminTx.verification.findFirst({
        where: { id: input.inviteId, identifier: { startsWith: ADMIN_INVITE_PREFIX } },
        select: INVITE_SELECT,
      });
      if (!row) throw inviteUnavailable();
      return issueAndDeliver(context, adminInviteDetails(row));
    }),

  revokeInvite: adminOr404Procedure
    .input(inviteIdInput)
    .use(requireAdminAccountCreate)
    .handler(async ({ input, context }) => {
      const revoked = await context.adminTx.verification.deleteMany({
        where: { id: input.inviteId, identifier: { startsWith: ADMIN_INVITE_PREFIX } },
      });
      if (revoked.count !== 1) throw inviteUnavailable();
      return { success: true };
    }),

  setRole: adminUserWriteProcedure
    .input(
      z.object({
        userId: adminUserId,
        role: assignableRoleSchema,
      }),
    )
    .handler(async ({ input, context }) => {
      // Don't let an admin demote themselves — if they're the only admin
      // they'd lock themselves (and everyone) out of /admin.
      if (input.userId === context.session.user.id && input.role !== "admin") {
        throw new ORPCError("FORBIDDEN", {
          message: "You cannot remove your own admin role.",
          data: { code: ADMIN_ERROR_CODES.selfDemotion },
        });
      }
      const target = await context.adminTx.user.findUnique({
        where: { id: input.userId },
        select: { id: true, role: true },
      });
      if (!target) throw userNotFound();

      if (input.role !== "admin") await assertAdminRemains(context.adminTx, input.userId);
      await context.adminTx.user.update({
        where: { id: input.userId },
        data: { role: input.role },
        select: { id: true },
      });
      if (target.role !== input.role) {
        context.afterCommit(async () => {
          console.info({
            event: "users.role_changed",
            actorId: context.session.user.id,
            userId: input.userId,
            previousRole: target.role,
            role: input.role,
          });
        });
      }
      return { success: true };
    }),

  /** Image store quota overrides for one account (null: deployment ceiling). */
  imageQuota: adminOr404Procedure.input(userIdInput).handler(async ({ input }) => {
    const row = await prisma.accountImagePolicy.findUnique({
      where: { userId: input.userId },
      select: {
        adminStoredGiBMax: true,
        adminDownloadsPerHourMax: true,
        adminConcurrentBuildsMax: true,
        adminBuildMinutesPerMonthMax: true,
        adminOffloadGiBMax: true,
        adminUpdatedAt: true,
      },
    });
    return {
      storedGiBMax: row?.adminStoredGiBMax ?? null,
      downloadsPerHourMax: row?.adminDownloadsPerHourMax ?? null,
      concurrentBuildsMax: row?.adminConcurrentBuildsMax ?? null,
      buildMinutesPerMonthMax: row?.adminBuildMinutesPerMonthMax ?? null,
      offloadGiBMax: row?.adminOffloadGiBMax ?? null,
      updatedAt: row?.adminUpdatedAt ?? null,
    };
  }),

  /** Overrides only lower the deployment ceiling; enforcement takes the minimum. */
  setImageQuota: adminUserWriteProcedure
    .input(
      z.object({
        userId: adminUserId,
        storedGiBMax: z.number().int().min(0).max(1_048_576).nullable(),
        downloadsPerHourMax: z.number().int().min(0).max(100_000).nullable(),
        /** Template builds (§7); omitted keeps the current override. */
        concurrentBuildsMax: z.number().int().min(0).max(1_000).nullable().optional(),
        buildMinutesPerMonthMax: z.number().int().min(0).max(1_000_000).nullable().optional(),
        /** Stored offloaded disks; omitted keeps the current override. */
        offloadGiBMax: z.number().int().min(0).max(1_048_576).nullable().optional(),
      }),
    )
    .handler(async ({ input, context }) => {
      const target = await context.adminTx.user.findUnique({
        where: { id: input.userId },
        select: { id: true },
      });
      if (!target) throw userNotFound();
      const admin = {
        adminStoredGiBMax: input.storedGiBMax,
        adminDownloadsPerHourMax: input.downloadsPerHourMax,
        ...(input.concurrentBuildsMax !== undefined
          ? { adminConcurrentBuildsMax: input.concurrentBuildsMax }
          : {}),
        ...(input.buildMinutesPerMonthMax !== undefined
          ? { adminBuildMinutesPerMonthMax: input.buildMinutesPerMonthMax }
          : {}),
        ...(input.offloadGiBMax !== undefined ? { adminOffloadGiBMax: input.offloadGiBMax } : {}),
        adminUpdatedAt: new Date(),
        adminUpdatedBy: context.session.user.id,
      };
      await context.adminTx.accountImagePolicy.upsert({
        where: { userId: input.userId },
        create: { userId: input.userId, ...admin },
        update: admin,
        select: { userId: true },
      });
      return { success: true };
    }),

  archive: adminUserWriteProcedure
    .input(
      z.object({
        userId: adminUserId,
        reason: adminString.trim().max(500).optional(),
      }),
    )
    .handler(async ({ input, context }) => {
      if (input.userId === context.session.user.id) {
        throw new ORPCError("FORBIDDEN", {
          message: "You cannot archive your own account.",
          data: { code: ADMIN_ERROR_CODES.selfArchive },
        });
      }
      const target = await context.adminTx.user.findUnique({
        where: { id: input.userId },
        select: { id: true, email: true },
      });
      if (!target) throw userNotFound();

      // C21 cleanup: the builder fences all authority before IO and notifies
      // the relay after commit. Durable ban + session deletion reject offline
      // reconnection as well. No VM commands or credential resurrection.
      await assertAdminRemains(context.adminTx, input.userId);
      await context.adminTx.user.update({
        where: { id: input.userId },
        data: { banned: true, banReason: input.reason ?? null, banExpires: null },
        select: { id: true },
      });
      await revokeAdminInviteForEmail(context.adminTx, target.email);
      await context.adminTx.session.deleteMany({ where: { userId: input.userId } });
      return { success: true };
    }),

  unarchive: adminUserWriteProcedure.input(userIdInput).handler(async ({ input, context }) => {
    const target = await context.adminTx.user.findUnique({
      where: { id: input.userId, deletionRequestedAt: null },
      select: { id: true },
    });
    if (!target) throw userNotFound();

    // Lifts the ban only. If you add a standing credential that `archive`
    // revokes, do NOT flip it back on from here: the row records that a
    // credential IS revoked, not who revoked it, so a blanket re-enable would
    // also resurrect one an admin had deliberately killed earlier (a leaked
    // key, a decommissioned integration). Restoring precisely needs a column
    // recording that archive was the revoker.
    await context.adminTx.user.update({
      where: { id: input.userId, deletionRequestedAt: null },
      data: { banned: false, banReason: null, banExpires: null },
      select: { id: true },
    });
    return { success: true };
  }),

  remove: adminUserWriteProcedure.input(userIdInput).handler(async ({ input, context }) => {
    if (input.userId === context.session.user.id) {
      throw new ORPCError("FORBIDDEN", {
        message: "You cannot delete your own account.",
        data: { code: ADMIN_ERROR_CODES.selfDelete },
      });
    }
    const target = await context.adminTx.user.findUnique({
      where: { id: input.userId },
      select: { id: true },
    });
    if (!target) throw userNotFound();

    try {
      const deleted = await deleteAccountInTransaction(
        context.adminTx,
        input.userId,
        context.authorityHolds,
      );
      return { success: deleted };
    } catch (error) {
      if (error instanceof AccountDeletionConflictError) {
        throw new ORPCError("CONFLICT", {
          message: error.message,
          data: { code: ADMIN_ERROR_CODES.accountDeletionBlocked, blockers: error.kinds },
        });
      }
      throw error;
    }
  }),
};
