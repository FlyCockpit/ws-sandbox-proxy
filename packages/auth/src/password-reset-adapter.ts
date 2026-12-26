import prisma from "@wssp/db";
import { lockAdminGovernance } from "@wssp/db/admin-governance";
import { BASE_ERROR_CODES, type BetterAuthOptions } from "better-auth";
import { prismaAdapter } from "better-auth/adapters/prisma";
import { APIError } from "better-auth/api";
import {
  type CredentialTransactionClient,
  type CredentialTransactionDatabase,
  withCredentialTransaction,
} from "./credential-revocation.js";
import { withLockSlot, withTransactionSlot } from "./lock-slots.js";
import {
  assertPasswordWriteLocked,
  isResetPasswordWrite,
  passwordWriteLockKey,
} from "./password-write-lock.js";
import { isAdminRole } from "./roles.js";
import {
  deleteBootstrapSetupTokens,
  notifyBootstrapTokensInvalidated,
} from "./user-creation-policy.js";

type Adapter = ReturnType<ReturnType<typeof prismaAdapter>>;
const RESET_PREFIX = "reset-password:";

async function lockOwner(
  tx: CredentialTransactionClient,
  userId: string,
): Promise<{ id: string; role?: string | null; emailVerified?: boolean }> {
  const owners = await tx.$queryRaw<
    {
      id: string;
      role?: string | null;
      emailVerified?: boolean;
    }[]
  >`
    SELECT id, role, "emailVerified" FROM "user" WHERE id = ${userId} FOR NO KEY UPDATE`;
  if (owners.length !== 1 || owners[0]?.id !== userId)
    throw APIError.from("BAD_REQUEST", BASE_ERROR_CODES.INVALID_TOKEN);
  return owners[0];
}

function deleteResetTokens(tx: CredentialTransactionClient, userId: string) {
  return tx.verification.deleteMany({
    where: { value: userId, identifier: { startsWith: RESET_PREFIX } },
  });
}

/**
 * Only BA's reset transaction is real. Signup's locale/SMTP callbacks remain
 * outside transactions. Verification runs in one short transaction following
 * global lock order: admin governance (`490049`, only when activating an
 * unverified admin) -> password-write -> owner row lock; WSSP has no
 * shown-link metadata or IdP activation path. Password-reset link inserts
 * (`reset-password:*`) serialize under the owner row lock (never acquiring
 * password-write) so password changes can snapshot pre-existing link IDs with
 * an exact linearization cutoff.
 */
export function createPasswordResetAdapter(database: CredentialTransactionDatabase = prisma) {
  return (options: BetterAuthOptions): Adapter => {
    // Keep the caller's extended Prisma client, including session notifications.
    const make = (client: object) =>
      prismaAdapter(client, { provider: "postgresql", transaction: false })(options);
    const transact = <T>(work: (tx: CredentialTransactionClient) => Promise<T>) =>
      withLockSlot(() => withTransactionSlot(() => withCredentialTransaction(database, work)));
    const bind = (
      inner: Adapter,
      tx?: CredentialTransactionClient,
      spent?: { userId?: string },
    ): Adapter => {
      const verificationWrite = async <T>(
        args: Parameters<Adapter["update"]>[0],
        write: (adapter: Adapter) => Promise<T>,
      ): Promise<T> => {
        const selector = args.where[0];
        if (
          args.where.length !== 1 ||
          !selector ||
          !["id", "email"].includes(selector.field) ||
          (selector.operator && selector.operator !== "eq") ||
          selector.mode === "insensitive" ||
          typeof selector.value !== "string"
        )
          throw new Error("Activation requires an exact user selector");
        const target = await inner.findOne<{
          id: string;
          role?: string | null;
          emailVerified?: boolean;
        }>({
          model: "user",
          where: args.where,
        });
        if (!target) return write(inner);
        const activatesAdmin = isAdminRole(target.role) && target.emailVerified !== true;
        let purgedBootstrap = false;
        const activate = async (client: CredentialTransactionClient, writer: Adapter) => {
          if (tx) {
            assertPasswordWriteLocked(target.id);
          } else {
            // Admin verification activates an administrator: acquire the admin
            // governance lock FIRST (before any per-user lock, preserving global
            // lock order) and purge all first-admin bootstrap tokens atomically.
            // Replaying a link for an already-verified admin skips 490049.
            if (activatesAdmin) await lockAdminGovernance(client);
            await client.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${passwordWriteLockKey(target.id)}))`;
          }
          const owner = await lockOwner(client, target.id);
          const result = await write(writer);
          await deleteResetTokens(client, target.id);
          if (activatesAdmin || (isAdminRole(owner.role) && owner.emailVerified !== true)) {
            await deleteBootstrapSetupTokens(client);
            purgedBootstrap = true;
          }
          return result;
        };
        if (tx) {
          const result = await activate(tx, inner);
          if (purgedBootstrap) notifyBootstrapTokensInvalidated();
          return result;
        }
        const result = await transact((client) => activate(client, make(client)));
        if (purgedBootstrap) notifyBootstrapTokensInvalidated();
        return result;
      };
      return {
        ...inner,
        options: inner.options && {
          ...inner.options,
          adapterConfig: {
            ...inner.options.adapterConfig,
            // BA checks this after failure; the path marker must survive lapse.
            get transaction() {
              return isResetPasswordWrite() ? inner.transaction : false;
            },
          },
        },
        transaction: async (callback) => {
          if (tx || !isResetPasswordWrite()) return callback(bind(inner, tx, spent));
          return transact(async (client) => {
            const reset: { userId?: string } = {};
            const result = await callback(bind(make(client), client, reset));
            if (reset.userId) {
              // These writes belong to the chosen password, never mailbox proof.
              await deleteResetTokens(client, reset.userId);
              await client.user.updateMany({
                where: { id: reset.userId, mustChangePassword: true },
                data: { mustChangePassword: false },
              });
            }
            return result;
          });
        },
        create: async <T extends Record<string, unknown>, R = T>(args: {
          model: string;
          data: T;
          select?: string[];
          forceAllowId?: boolean;
        }): Promise<R> => {
          if (
            args.model.toLowerCase() === "user" &&
            isAdminRole(typeof args.data.role === "string" ? args.data.role : null) &&
            args.data.emailVerified === true
          ) {
            if (tx) throw new Error("Admin user creation cannot nest inside a reset transaction");
            // Serialize verified Better-Auth admin creation with first-admin
            // bootstrap issuance/claims under lockAdminGovernance so a racing
            // `[bootstrap]` or `SETUP_KEY` claim sees either the purged tokens
            // or finishes first. Unverified sign-up (`emailVerified: false`)
            // does NOT activate an admin and must leave setup tokens intact;
            // its later `/verify-email` transition locks 490049 and purges them.
            const created = await transact(async (client) => {
              await lockAdminGovernance(client);
              const result = await make(client).create<T, R>(args);
              await deleteBootstrapSetupTokens(client);
              return result;
            });
            notifyBootstrapTokensInvalidated();
            return created;
          }
          if (
            args.model.toLowerCase() === "verification" &&
            typeof args.data.identifier === "string" &&
            args.data.identifier.startsWith(RESET_PREFIX)
          ) {
            if (typeof args.data.value !== "string" || args.data.value.length === 0) {
              throw new Error("Reset password verification requires a non-empty user id");
            }
            const userId = args.data.value;
            // Serialize password-reset link inserts under the owner row lock
            // (never taking password-write). Password changes snapshot
            // pre-existing reset-link IDs under this same owner row lock, so
            // every insert linearizes strictly before or after the snapshot
            // regardless of clock skew or same-millisecond timestamps.
            if (tx) {
              await tx.$queryRaw`SELECT id FROM "user" WHERE id = ${userId} FOR NO KEY UPDATE`;
              return inner.create<T, R>(args);
            }
            return transact(async (client) => {
              await client.$queryRaw`SELECT id FROM "user" WHERE id = ${userId} FOR NO KEY UPDATE`;
              return make(client).create<T, R>(args);
            });
          }
          return inner.create<T, R>(args);
        },
        deleteMany: async (args) => {
          if (
            args.model.toLowerCase() === "verification" &&
            tx &&
            spent &&
            isResetPasswordWrite()
          ) {
            const hasOr = args.where.some((clause) => clause.connector === "OR");
            const idClause = hasOr
              ? undefined
              : args.where.find(
                  (clause) =>
                    clause.field === "identifier" &&
                    (!clause.operator || clause.operator === "eq") &&
                    clause.mode !== "insensitive" &&
                    typeof clause.value === "string" &&
                    clause.value.startsWith(RESET_PREFIX),
                );
            if (idClause && typeof idClause.value === "string") {
              // Better Auth 1.7.29's consumeVerificationValue runs deleteMany to
              // clear older duplicate rows before consumeOne. Acquire the owner
              // fence and verify the password-write lock before any write in tx.
              const [row] = await inner.findMany<{
                identifier: string;
                value: string;
                expiresAt: Date;
              }>({
                model: "verification",
                where: [{ field: "identifier", value: idClause.value }],
                sortBy: { field: "createdAt", direction: "desc" },
                limit: 1,
              });
              if (row) {
                assertPasswordWriteLocked(row.value);
                await lockOwner(tx, row.value);
                const [live] = await inner.findMany<typeof row>({
                  model: "verification",
                  where: [{ field: "identifier", value: idClause.value }],
                  sortBy: { field: "createdAt", direction: "desc" },
                  limit: 1,
                });
                if (
                  !live ||
                  live.identifier !== row.identifier ||
                  live.value !== row.value ||
                  live.expiresAt < new Date()
                )
                  throw APIError.from("BAD_REQUEST", BASE_ERROR_CODES.INVALID_TOKEN);
                assertPasswordWriteLocked(live.value);
              }
            }
          }
          return inner.deleteMany(args);
        },
        consumeOne: async <T>(args: Parameters<Adapter["consumeOne"]>[0]): Promise<T | null> => {
          if (args.model.toLowerCase() !== "verification") return inner.consumeOne<T>(args);
          const row = await inner.findOne<{ identifier: string; value: string; expiresAt: Date }>({
            ...args,
          });
          if (!row?.identifier.startsWith(RESET_PREFIX)) return inner.consumeOne<T>(args);
          if (!tx || !spent || !isResetPasswordWrite())
            throw new Error("Reset consumption requires its password transaction");
          assertPasswordWriteLocked(row.value);
          await lockOwner(tx, row.value);
          // A token read before verify-email/another reset is no authority to spend.
          const live = await inner.findOne<typeof row>({ ...args });
          if (
            !live ||
            live.identifier !== row.identifier ||
            live.value !== row.value ||
            live.expiresAt < new Date()
          )
            throw APIError.from("BAD_REQUEST", BASE_ERROR_CODES.INVALID_TOKEN);
          assertPasswordWriteLocked(live.value);
          const consumed = await inner.consumeOne<T>(args);
          if (consumed) spent.userId = live.value;
          return consumed;
        },
        update: async <T>(args: Parameters<Adapter["update"]>[0]): Promise<T | null> => {
          if (args.model.toLowerCase() !== "user" || args.update.emailVerified !== true)
            return inner.update<T>(args);
          return verificationWrite(args, (writer) => writer.update<T>(args));
        },
        updateMany: async (args) => {
          if (args.model.toLowerCase() !== "user" || args.update.emailVerified !== true)
            return inner.updateMany(args);
          return verificationWrite(args, (writer) => writer.updateMany(args));
        },
      };
    };
    return bind(make(database));
  };
}
