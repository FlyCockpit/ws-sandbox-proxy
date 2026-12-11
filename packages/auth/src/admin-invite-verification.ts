import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { SUPPORTED_LOCALES } from "@wssp/config/locales";
import prisma, { type Prisma } from "@wssp/db";
import { ADMIN_INVITE_PREFIX, revokeAdminInviteForEmail } from "@wssp/db/account-deletion";
import { lockAdminGovernance } from "@wssp/db/admin-governance";
import { BASE_ERROR_CODES } from "better-auth";
import { prismaAdapter } from "better-auth/adapters/prisma";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { z } from "zod";
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH } from "./password-policy";
import {
  deleteBootstrapSetupTokens,
  notifyBootstrapTokensInvalidated,
} from "./user-creation-policy";

export const ADMIN_INVITE_EXPIRY_DAYS = 7;

const inviteData = z.object({
  name: z.string(),
  role: z.enum(["user", "admin"]),
  locale: z.enum(SUPPORTED_LOCALES),
  digest: z.string().regex(/^[a-f0-9]{64}$/),
});

type InviteRow = {
  id: string;
  identifier: string;
  value: string;
  expiresAt: Date;
};

export function adminInviteDetails(row: InviteRow) {
  const { name, role, locale } = inviteData.parse(JSON.parse(row.value));
  return {
    id: row.id,
    email: row.identifier.slice(ADMIN_INVITE_PREFIX.length),
    name,
    role,
    locale,
    expiresAt: row.expiresAt,
  };
}

const digest = (secret: string) => createHash("sha256").update(secret).digest();

/** Call inside the admin governance transaction. Replacing a row invalidates its old bearer. */
export async function issueAdminInvite(
  tx: Prisma.TransactionClient,
  invite: Omit<ReturnType<typeof adminInviteDetails>, "id" | "expiresAt">,
  origin: string,
) {
  const identifier = ADMIN_INVITE_PREFIX + invite.email;
  const secret = randomBytes(32).toString("base64url");
  const { name, role, locale } = invite;
  const url = new URL(`/${locale}/reset-password`, origin);
  await revokeAdminInviteForEmail(tx, invite.email);
  const row = await tx.verification.create({
    data: {
      identifier,
      value: JSON.stringify({ name, role, locale, digest: digest(secret).toString("hex") }),
      expiresAt: new Date(Date.now() + ADMIN_INVITE_EXPIRY_DAYS * 86_400_000),
    },
    select: { id: true },
  });
  url.searchParams.set("invite", "1");
  url.searchParams.set("token", `${row.id}.${secret}`);
  return { inviteId: row.id, acceptUrl: url.toString() };
}

const invalid = () => APIError.from("BAD_REQUEST", BASE_ERROR_CODES.INVALID_TOKEN);

export const adminInvitePlugin = {
  id: "admin-invite",
  endpoints: {
    acceptAdminInvite: createAuthEndpoint(
      "/accept-admin-invite",
      {
        method: "POST",
        body: z.object({
          token: z.string(),
          newPassword: z.string().min(PASSWORD_MIN_LENGTH).max(PASSWORD_MAX_LENGTH),
        }),
      },
      async (ctx) => {
        const [, id, secret] =
          /^([A-Za-z0-9_-]{1,64})\.([A-Za-z0-9_-]{43})$/.exec(ctx.body.token) ?? [];
        if (!id || !secret) throw invalid();
        const row = await prisma.verification.findUnique({ where: { id } });
        if (!row?.identifier.startsWith(ADMIN_INVITE_PREFIX) || row.expiresAt <= new Date())
          throw invalid();
        const proof = inviteData.parse(JSON.parse(row.value));
        if (!timingSafeEqual(Buffer.from(proof.digest, "hex"), digest(secret))) throw invalid();

        const email = row.identifier.slice(ADMIN_INVITE_PREFIX.length);
        const { name, locale, role } = proof;
        const password = await ctx.context.password.hash(ctx.body.newPassword);
        await prisma.$transaction(async (tx) => {
          await lockAdminGovernance(tx);
          // The exact row and its current expiry must still match after hashing
          // and acquiring governance. Consumption rolls back with account creation.
          const adapter = prismaAdapter(tx, { provider: "postgresql" })(ctx.context.options);
          const claimed = await adapter.consumeOne({
            model: "verification",
            where: [
              { field: "id", value: id },
              { field: "identifier", value: row.identifier },
              { field: "value", value: row.value },
              { field: "expiresAt", operator: "gt", value: new Date() },
            ],
          });
          if (!claimed) throw invalid();
          try {
            const user = await tx.user.create({
              data: { email, name, locale, role, emailVerified: true },
              select: { id: true },
            });
            await tx.account.create({
              data: { userId: user.id, accountId: user.id, providerId: "credential", password },
              select: { id: true },
            });
          } catch (error) {
            // Signup may have claimed the address. An invite never modifies an existing user.
            if (typeof error === "object" && error && "code" in error && error.code === "P2002")
              throw invalid();
            throw error;
          }
          if (role === "admin") await deleteBootstrapSetupTokens(tx);
        });
        if (role === "admin") notifyBootstrapTokensInvalidated();
        return ctx.json({ status: true });
      },
    ),
  },
};
