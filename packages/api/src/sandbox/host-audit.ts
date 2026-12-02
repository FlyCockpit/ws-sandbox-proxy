import { basename } from "node:path";
import prisma, { type Prisma } from "@wssp/db";
import { hmacDigestForProductPurpose } from "@wssp/db/credential-security";
import type { HostCommandStatus } from "@wssp/sandbox-contracts";
export function hostSubjectHmac(value: string): string {
  return `hmac-sha256:${hmacDigestForProductPurpose({ purpose: "hostCommandAudit", value })}`;
}
export function hostCommandProgram(input: { argv?: string[]; script?: string }): string {
  const words = input.script?.trim().split(/\s+/) ?? [];
  while (words[0] && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) words.shift();
  const program = basename(input.argv?.[0] ?? words[0] ?? "?");
  return /^[A-Za-z0-9._+-]{1,64}$/.test(program) ? program : "?";
}
/** End-state CAS: a late daemon result must never undo dashboard cancellation. */
export async function recordHostCommandStatus(
  hostId: string,
  ownerId: string,
  status: HostCommandStatus,
) {
  if (status.state === "running") return;
  await prisma.hostAuditEvent.updateMany({
    where: {
      sandboxHostId: hostId,
      userId: ownerId,
      kind: "COMMAND",
      commandId: status.commandId,
      state: { in: ["running", "unknown"] },
    },
    data: {
      state: status.state,
      exitCode: status.exitCode,
      ...(status.state === "interrupted" && status.reason ? { reason: status.reason } : {}),
      finishedAt: new Date(status.finishedAt ?? Date.now()),
    },
  });
}
export async function interruptHostCommands(hostId: string, ownerId: string) {
  const disconnectedAt = new Date();
  await prisma.hostAuditEvent.updateMany({
    where: {
      sandboxHostId: hostId,
      userId: ownerId,
      kind: "COMMAND",
      state: "running",
      createdAt: { lte: disconnectedAt },
    },
    data: { state: "interrupted", reason: "disconnected", finishedAt: new Date() },
  });
}

/** Longest credential name the dashboard shows, in graphemes. */
export const CREDENTIAL_NAME_MAX = 64;
const segmenter = new Intl.Segmenter("en", { granularity: "grapheme" });
/**
 * A credential name as plain display text. OAuth client names are chosen by
 * the client at registration, so they are untrusted: control, format (bidi
 * overrides, zero-width), default-ignorable and line/paragraph separator
 * characters become spaces, combining-mark stacks are cut to three, runs of
 * whitespace collapse and the result is capped. Null when nothing is left.
 */
export function credentialDisplayName(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const text = raw
    .normalize("NFC")
    .replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, " ")
    // A stack of combining marks is one grapheme of any height: keep three.
    .replace(/(\p{M}{3})\p{M}+/gu, "$1")
    .replace(/\s+/gu, " ")
    .trim();
  if (!text) return null;
  const graphemes = Array.from(segmenter.segment(text), (part) => part.segment);
  if (graphemes.length <= CREDENTIAL_NAME_MAX) return text;
  return `${graphemes
    .slice(0, CREDENTIAL_NAME_MAX - 1)
    .join("")
    .trimEnd()}…`;
}
/** Registered OAuth client names as display text; null when none is usable. */
export async function oauthClientDisplayNames(
  ids: readonly string[],
): Promise<Map<string, string | null>> {
  const unique = [...new Set(ids)];
  if (unique.length === 0) return new Map();
  const clients = await prisma.oauthClient.findMany({
    where: { clientId: { in: unique } },
    take: unique.length,
    select: { clientId: true, name: true } satisfies Prisma.OauthClientSelect,
  });
  return new Map(clients.map((client) => [client.clientId, credentialDisplayName(client.name)]));
}
/** `name` is null for an OAuth grant whose client registered no usable name. */
export type HostCredentialLabel = {
  kind: Prisma.SdkKeyGetPayload<{ select: { kind: true } }>["kind"];
  name: string | null;
};
const credentialLabelSelect = {
  id: true,
  kind: true,
  name: true,
  McpGrant: { select: { clientId: true } },
} satisfies Prisma.SdkKeySelect;
/**
 * Display labels for the credentials behind queued commands and audit rows:
 * an OAuth grant shows its client's registered name, any other credential its
 * own name. Revoked credentials keep their label; a deleted one has none.
 */
export async function hostCredentialLabels(
  ownerId: string,
  ids: readonly (string | null)[],
): Promise<Map<string, HostCredentialLabel>> {
  const unique = [...new Set(ids.filter((id): id is string => typeof id === "string"))];
  if (unique.length === 0) return new Map();
  const keys = await prisma.sdkKey.findMany({
    where: { id: { in: unique }, userId: ownerId },
    take: unique.length,
    select: credentialLabelSelect,
  });
  const clientNames = await oauthClientDisplayNames(
    keys.flatMap((key) =>
      key.kind === "OAUTH_GRANT" && key.McpGrant ? [key.McpGrant.clientId] : [],
    ),
  );
  return new Map(
    keys.map((key) => [
      key.id,
      {
        kind: key.kind,
        name:
          key.kind === "OAUTH_GRANT"
            ? ((key.McpGrant && clientNames.get(key.McpGrant.clientId)) ?? null)
            : credentialDisplayName(key.name),
      },
    ]),
  );
}
