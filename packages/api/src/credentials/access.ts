import { ORPCError } from "@orpc/server";
import { USER_LOGIN_REQUEST_CREDENTIALS_MAX } from "@wssp/config/user-device-login";
import prisma, { type Prisma } from "@wssp/db";
import type { Principal } from "../sandbox/contracts";
import { credentialVisibilityOf } from "../sandbox/principal-kinds";
import { readCredentialsAvailability } from "./availability";
import { credentialError } from "./errors";

/**
 * Which logins a principal may see or act on. Sessions: every login of the
 * owner. SDK keys over all owned resources: every login. Allowlist keys: only
 * logins named in `SdkKeyCredentialAllowlist`, read live from the row on every
 * call, so a removed grant takes effect at once. Compose into every login
 * WHERE before cursor/take; a hidden login is indistinguishable from none.
 *
 * This is the only reader of a key's stored credential mode that decides
 * access, and every caller sits behind a `credentials:*` scope or a
 * session-only procedure. So a `wssp login` key minted without tool sign-ins
 * (stored ALL_OWNED, like an explicit all-logins grant) gains nothing from
 * the mode: its scopes are fixed at mint (each device exchange inserts a new
 * key; nothing rewrites a CLI-login key in place). A new caller must keep
 * that scope gate in front of this filter.
 */
export function credentialAccessFilter(principal: Principal): Prisma.CredentialWhereInput {
  const owned: Prisma.CredentialWhereInput = { userId: principal.ownerId, deletedAt: null };
  const visibility = credentialVisibilityOf(principal);
  if (visibility === "allOwned") return owned;
  if (visibility === "none") return { ...owned, id: { in: [] } };
  return { ...owned, SdkKeyAllowlist: { some: { sdkKeyId: visibility.allowlistKeyId } } };
}

/**
 * Resolves login refs (`id` or exact `name`) from `wssp login --credentials
 * use:<login>[,<login>…]` against the approver's live owned logins.
 */
export async function resolveOwnedCredentialRefs(owner: Principal, refs: readonly string[]) {
  if (refs.length > USER_LOGIN_REQUEST_CREDENTIALS_MAX)
    throw new ORPCError("BAD_REQUEST", { message: "Too many requested logins." });
  if (refs.length === 0) return [];
  const rows = await prisma.credential.findMany({
    where: {
      AND: [
        credentialAccessFilter(owner),
        { OR: [{ id: { in: [...refs] } }, { name: { in: [...refs] } }] },
      ],
    },
    take: USER_LOGIN_REQUEST_CREDENTIALS_MAX * 2 + 1,
    select: { id: true, name: true } satisfies Prisma.CredentialSelect,
  });
  const byId = new Map(rows.map((row) => [row.id, row]));
  const byName = new Map(rows.map((row) => [row.name, row]));
  return refs.map((ref) => {
    const match = byId.get(ref) ?? byName.get(ref);
    return { ref, credential: match ? { id: match.id, name: match.name } : null };
  });
}

export type CredentialsGate = "read" | "write" | "settle";

/**
 * Feature gate, per docs/design/credential-vault.md § Feature gate
 *
 * Writes need
 * the feature enabled; reads and settling actions (delete) also work in drain
 * mode (explicitly off with the key present). Otherwise `credential.unavailable`.
 */
export function requireCredentials(gate: CredentialsGate): void {
  const availability = readCredentialsAvailability();
  if (availability.enabled) return;
  if (gate !== "write" && availability.drain) return;
  throw credentialError("credential.unavailable");
}
