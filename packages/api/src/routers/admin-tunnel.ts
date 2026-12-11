import { ORPCError, os } from "@orpc/server";
import prisma from "@wssp/db";
import { z } from "zod";
import { DataKeyStaleWriter, fenceWriteKey, staleWriterError } from "../crypto/data-key-epoch";
import { adminOr404Procedure, adminWriteProcedure, requireAdminWrite } from "../index";
import { ADMIN_ERROR_CODES, type TunnelConfigRefusal } from "../lib/admin-error-codes";
import { parseTunnelServerInput } from "../lib/tunnel-config-input";
import { wakeTunnelController } from "../sandbox/tunnels/bridge";
import {
  credentialSha256,
  mintServerKey,
  sealCredential,
  TUNNEL_CONFIG_ID,
  tunnelConfigPublicSelect,
  tunnelKeys,
} from "../sandbox/tunnels/config";
import { recordTunnelEvent, TUNNEL_OWED } from "../sandbox/tunnels/rows";
import { checkCredential, TunServerError } from "../sandbox/tunnels/tun-client";

/**
 * Admin preview-tunnel card (docs/guide/tunnels.md#admin-configure-the-tunnel-server):
 * the optional tunnel server this deployment uses. Hidden (404) for
 * non-admins. The service credential is write-only: reads say whether one is
 * stored, never return it.
 *
 * These procedures never call the tunnel server for cleanup (they run inside
 * the short admin write transaction). Turning off only marks the
 * configuration as turning off: the integration is off for callers at once,
 * the controller deletes every tunnel with the stored credential and then
 * removes the configuration. A configuration never changes its server or
 * credential (only its limit): another one is configured after the turn-off
 * finished, so a tunnel is never stranded on a server wssp no longer holds a
 * credential for. Every tunnel row's remote state carries the identity
 * (`serverKey`) it was made with; remove-now is the one way to forget them.
 */

function refuse(reason: TunnelConfigRefusal): never {
  throw new ORPCError("CONFLICT", {
    message: "The tunnel server setting was refused.",
    data: { code: ADMIN_ERROR_CODES.tunnelConfigRefused, reason },
  });
}

const setInput = z
  .object({
    apiUrl: z.string().max(300).optional(),
    /** Write-only; omitted keeps the stored one (same server only). */
    credential: z.string().max(400).optional(),
    maxTunnelsPerOwner: z.number().int().min(1).max(1000).nullable().optional(),
  })
  .strict();

const verifyTunnelSetup = os.middleware(async ({ next }, input: z.output<typeof setInput>) => {
  const parsed = parseTunnelServerInput(input.apiUrl, input.credential);
  if ("reason" in parsed && (parsed.reason !== "url_invalid" || input.credential?.trim()))
    refuse(parsed.reason);
  let verified = false;
  let existingServerKey: string | null = null;
  if (!("reason" in parsed) && parsed.credential !== null) {
    const existing = await prisma.tunnelServerConfig.findUnique({
      where: { id: TUNNEL_CONFIG_ID },
      select: { serverKey: true },
    });
    existingServerKey = existing?.serverKey ?? null;
    if (!existing) {
      if (!tunnelKeys()) refuse("key_missing");
      try {
        await checkCredential({ apiUrl: parsed.apiUrl, credential: parsed.credential });
        verified = true;
      } catch (error) {
        refuse(
          error instanceof TunServerError && error.unauthorized
            ? "credential_rejected"
            : "server_unreachable",
        );
      }
    }
  }
  return next({ context: { tunnelSetup: { parsed, verified, existingServerKey } } });
});

export const adminTunnelRouter = {
  get: adminOr404Procedure.handler(async () => {
    const row = await prisma.tunnelServerConfig.findUnique({
      where: { id: TUNNEL_CONFIG_ID },
      select: tunnelConfigPublicSelect,
    });
    const [total, connected] = await Promise.all([
      // Turning off: what is still to delete (rows are closed as it goes).
      prisma.sandboxTunnel.count({ where: row?.disabledAt ? TUNNEL_OWED : { closedAt: null } }),
      prisma.sandboxTunnel.count({ where: { state: "CONNECTED", closedAt: null } }),
    ]);
    return {
      configured: row !== null && row.disabledAt === null,
      /** Turning off: tunnels are being deleted; the setting disappears after. */
      turningOff: row?.disabledAt != null,
      apiUrl: row?.apiUrl ?? null,
      maxTunnelsPerOwner: row?.unlimitedPerOwner ? null : (row?.maxTunnelsPerOwner ?? 10),
      updatedAt: row?.updatedAt.toISOString() ?? null,
      /** DATA_ENCRYPTION_KEY is set: a credential can be stored. */
      keyAvailable: tunnelKeys() !== null,
      tunnels: { total, connected },
    };
  }),

  // access:audited verifyTunnelSetup — verifies the first credential outside the transaction; requireAdminWrite reauthorizes and locks the write
  set: adminOr404Procedure
    .input(setInput)
    .use(verifyTunnelSetup)
    .use(requireAdminWrite)
    .handler(async ({ input, context }) => {
      const { parsed, verified, existingServerKey } = context.tunnelSetup;
      const { maxTunnelsPerOwner } = input;
      // Serialized with the controller (FOR SHARE) and other admins.
      const [locked] = await context.adminTx.$queryRaw<
        { disabledAt: Date | null; apiUrl: string; credentialSha256: string; serverKey: string }[]
      >`SELECT "disabledAt", "apiUrl", "credentialSha256", "serverKey" FROM tunnel_server_config
        WHERE id = ${TUNNEL_CONFIG_ID} FOR UPDATE`;
      if (existingServerKey !== null && existingServerKey !== locked?.serverKey)
        refuse("configuration_changed");
      // A quota-only write can keep an exact stored origin from before the
      // stricter setup grammar. This path can never dial or create a server.
      if ("reason" in parsed && (!locked || input.apiUrl?.trim() !== locked.apiUrl))
        refuse(parsed.reason);
      const keys = tunnelKeys();
      if (!keys) refuse("key_missing");
      const actor = context.session.user.id;
      if (locked) {
        // A configuration keeps its server and credential for its whole life:
        // tunnels made with it are deleted with it. Another server or
        // credential: turn tunnels off, wait until the setting is gone, then
        // configure it.
        const apiUrl = "reason" in parsed ? input.apiUrl?.trim() : parsed.apiUrl;
        const credential = "reason" in parsed ? null : parsed.credential;
        if (locked.disabledAt) refuse("turning_off");
        if (
          locked.apiUrl !== apiUrl ||
          (credential !== null && credentialSha256(credential) !== locked.credentialSha256)
        )
          refuse("turn_off_first");
        // Verification was for creating a new configuration. A concurrent
        // create never turns that request into a quota edit.
        if (verified) refuse("configuration_changed");
        if (maxTunnelsPerOwner !== undefined)
          await context.adminTx.tunnelServerConfig.update({
            where: { id: TUNNEL_CONFIG_ID },
            data: {
              ...(maxTunnelsPerOwner === null
                ? { unlimitedPerOwner: true }
                : { maxTunnelsPerOwner, unlimitedPerOwner: null }),
              updatedById: actor,
            },
          });
        return { configured: true, apiUrl: locked.apiUrl, changed: false };
      }
      if ("reason" in parsed) refuse(parsed.reason);
      const { apiUrl, credential } = parsed;
      if (credential === null) refuse("credential_required");
      // An existing setting can disappear between the preflight read and lock.
      if (!verified) refuse("configuration_changed");
      try {
        const key = await fenceWriteKey(context.adminTx, keys.all);
        const sealed = sealCredential(credential, apiUrl, key);
        const hash = credentialSha256(credential);
        // A plain create: a concurrent first configure fails on the key
        // instead of replacing an identity rows may already carry.
        await context.adminTx.tunnelServerConfig.create({
          data: {
            id: TUNNEL_CONFIG_ID,
            apiUrl,
            credentialCiphertext: new Uint8Array(sealed.ciphertext),
            credentialNonce: new Uint8Array(sealed.nonce),
            credentialKeyId: sealed.keyId,
            credentialSha256: hash,
            serverKey: mintServerKey(apiUrl, hash),
            maxTunnelsPerOwner: maxTunnelsPerOwner ?? 10,
            unlimitedPerOwner: maxTunnelsPerOwner === null ? true : null,
            updatedById: actor,
          },
        });
        await recordTunnelEvent(context.adminTx, {
          kind: "config.set",
          actorId: actor,
          detail: apiUrl,
        });
      } catch (error) {
        if (error instanceof DataKeyStaleWriter) throw staleWriterError();
        // Another admin configured one at the same moment.
        if (
          typeof error === "object" &&
          error !== null &&
          "code" in error &&
          error.code === "P2002"
        )
          refuse("turn_off_first");
        throw error;
      }
      context.afterCommit(async () => {
        console.info(JSON.stringify({ event: "tunnel.config_set", actor, apiUrl }));
        wakeTunnelController();
      });
      return { configured: true, apiUrl, changed: true };
    }),

  /** Turn tunnels off: callers are refused at once; the controller deletes
   * every tunnel, then removes the setting. */
  clear: adminWriteProcedure
    .input(
      z
        .object({
          /** Last resort (the tunnel server is gone for good): remove the
           * setting now and close every tunnel record (forgetting what the
           * tunnel server still holds; such tunnels stop when their 7-day
           * TTL ends). Closed rows keep their generation: hosts fence on it. */
          removeNow: z.literal(true).optional(),
        })
        .strict()
        .optional(),
    )
    .handler(async ({ input, context }) => {
      const actor = context.session.user.id;
      if (input?.removeNow) {
        // Serialized with every write that gives a row this configuration's
        // key (FOR SHARE there): no row keeps a key the setting outlived.
        const [locked] = await context.adminTx.$queryRaw<{ serverKey: string }[]>`
          SELECT "serverKey" FROM tunnel_server_config WHERE id = ${TUNNEL_CONFIG_ID} FOR UPDATE`;
        // Its links may outlive it on the tunnel server: a revocation can no
        // longer confirm them gone (docs/guide/tunnels.md#revoking-one-link).
        if (locked)
          await context.adminTx.sandboxTunnelLink.updateMany({
            where: { serverKey: locked.serverKey, revokedAt: null, forgottenAt: null },
            data: { forgottenAt: new Date() },
          });
        const rows = await context.adminTx.sandboxTunnel.count({ where: TUNNEL_OWED });
        const closedAt = new Date();
        // Remote state forgotten without the tunnel server's confirmation:
        // such a row's clean-up is never reported done (until re-exposed).
        await context.adminTx.sandboxTunnel.updateMany({
          where: { serverKey: { not: null } },
          data: { cleanupForgottenAt: closedAt },
        });
        await context.adminTx.sandboxTunnel.updateMany({
          where: TUNNEL_OWED,
          data: {
            closedAt,
            state: "SUSPENDED",
            lastError: null,
            tunTunnelId: null,
            hostTemplate: null,
            hostId: null,
            sweepLabel: false,
            creatingUntil: null,
            serverKey: null,
            generation: { increment: 1 },
          },
        });
        const removed = await context.adminTx.tunnelServerConfig.deleteMany({
          where: { id: TUNNEL_CONFIG_ID },
        });
        await recordTunnelEvent(context.adminTx, {
          kind: "config.removed_now",
          actorId: actor,
          detail: String(rows),
        });
        context.afterCommit(async () =>
          console.info(JSON.stringify({ event: "tunnel.config_removed_now", actor, rows })),
        );
        return { turningOff: removed.count > 0, tunnelsLeft: 0 };
      }
      const turned = await context.adminTx.tunnelServerConfig.updateMany({
        where: { id: TUNNEL_CONFIG_ID, disabledAt: null },
        data: { disabledAt: new Date() },
      });
      if (turned.count > 0)
        await recordTunnelEvent(context.adminTx, { kind: "config.turning_off", actorId: actor });
      context.afterCommit(async () => {
        console.info(JSON.stringify({ event: "tunnel.config_turning_off", actor }));
        wakeTunnelController();
      });
      const pending = await context.adminTx.sandboxTunnel.count({ where: TUNNEL_OWED });
      return { turningOff: turned.count > 0, tunnelsLeft: pending };
    }),
};
