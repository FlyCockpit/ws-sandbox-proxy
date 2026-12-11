import prisma, { type Prisma, type SandboxState } from "@wssp/db";
import {
  TUNNEL_MAX_PORTS,
  type TunnelPortsStatusV11,
  type TunnelStatusV11,
} from "@wssp/sandbox-contracts";
import { fenceWriteKey, readDataKeyEpoch } from "../../crypto/data-key-epoch";
import { lockPoolGraphShared } from "../pool-locks";
import { currentHostUsability } from "../sharing-access";
import { type TunnelBridge, type TunnelHostLink, tunnelBridge } from "./bridge";
import {
  readTunnelServer,
  sealCredential,
  TUNNEL_CONFIG_ID,
  type TunnelServer,
  tunnelKeys,
} from "./config";
import {
  dispatchWithTunnelHold,
  owesSweep,
  readTunnelClock,
  recordTunnelEvent,
  type SandboxTunnelRow,
  sandboxTunnelSelect,
  TUNNEL_HOLD_MS,
  TUNNEL_OWED,
  type TunnelHold,
  tunnelLabel,
} from "./rows";
import * as tun from "./tun-client";

/**
 * The preview-tunnel controller (docs/guide/tunnels.md). It runs in each
 * server process that holds host sockets and converges every tunnel row:
 *
 * - open row + sandbox RUNNING + its host registered HERE with a verified
 *   client → a tunnel exists on the tunnel server and the host runs it. The
 *   per-tunnel token is created (or rotated) right before each apply, sent
 *   only to that host, and never stored. Each apply bumps `generation`
 *   (compare-and-set), and the host ignores older frames.
 * - heartbeat loss suspends forwarding by revoking the token. Keep the provider ID.
 * - anything else (closed, sandbox stopped since the apply, offloaded,
 *   destroyed, lease expired, host ineligible, integration turning off) →
 *   every tunnel labelled for the sandbox is deleted on the tunnel server
 *   (which cuts every client and link off even if the host never hears
 *   about it), then the host is told to stop the client. Rows of deleted
 *   sandboxes are removed only after the tunnel server confirmed the
 *   deletion: the row IS the cleanup obligation. Turning off closes every
 *   other row (a tombstone keeps its generation: hosts fence on it).
 * - the sandbox's guest access through its host's pool path lapsed (the
 *   gate of commands and files) → the tunnel is taken down too.
 * - A host connected to ANOTHER server process is left alone.
 *
 * Every remote state of a row (its tunnel id, an owed label sweep, a create
 * in flight) carries the identity (`serverKey`) of the configuration it was
 * made with. A key is given to a row only while that configuration is
 * current (its row locked FOR SHARE), and a configuration goes only once no
 * row references its key (or by the admin's remove-now, which forgets them
 * all): so a non-null row key is always the current configuration's, every
 * settlement compare-and-sets it, and a pass whose snapshot is older never
 * acts on a row of a newer configuration.
 */
const TICK_MS = 5_000;
/** A connected host that stops heartbeating keeps its tunnels this long. */
const HOST_AWAY_GRACE_MS = 60_000;
/** After registration the host first reports its running clients. */
const SETTLE_MS = 5_000;
const RETRY_MS = 60_000;
const REPLACED_RETRIES = 5;
/** An apply the connection could not take is retried after this. */
const UNSENT_RETRY_MS = 10_000;
const EVENT_RETENTION_MS = 90 * 24 * 3600 * 1000;
const LINK_RETENTION_MS = 24 * 3600 * 1000;
const PAGE = 500;
/** A `tunnel.ports` not acknowledged is sent again after this. */
const PORTS_RESEND_MS = 10_000;
/** ... and after this when the host had no plan for it (or failed). */
const PORTS_BACKOFF_MS = 30_000;
/** A `tunnel.clear` for a client-stop obligation not confirmed yet is sent
 * again after this (at once on a new connection). */
const STOP_RESEND_MS = 10_000;

type Tun = Pick<
  typeof tun,
  | "createTunnel"
  | "rotateTunnelToken"
  | "deleteTunnel"
  | "tunnelsByLabel"
  | "tunnelsWithLabelPrefix"
>;

type Row = SandboxTunnelRow & {
  appliedAt: Date | null;
  creatingUntil: Date | null;
};
type SandboxFacts = {
  id: string;
  userId: string;
  state: SandboxState;
  sandboxHostId: string | null;
  hostOwnerId: string | null;
  usagePoolId: string | null;
  accessGraceUntil: Date | null;
  tunnelPorts: number[];
  tunnelPortsRevision: number;
  tunnelPortsAckHostId: string | null;
  tunnelPortsAckRevision: number;
  lastStoppedAt: Date | null;
  readyAt: Date | null;
  leaseExpiresAt: Date | null;
  leaseExpiresAtEffective: Date | null;
};

type PreviewLease = Pick<
  SandboxFacts,
  "leaseExpiresAt" | "leaseExpiresAtEffective" | "accessGraceUntil"
>;

function tunnelLeaseExpired(sandbox: PreviewLease, now: Date): boolean {
  return (
    Math.min(
      sandbox.leaseExpiresAt?.getTime() ?? Infinity,
      sandbox.leaseExpiresAtEffective?.getTime() ?? Infinity,
    ) <= now.getTime()
  );
}

/** The sandbox's current host recorded its current declared ports (a
 * sandbox whose ports never changed carries them in its launch). */
function tunnelPortsAcked(
  sandbox: Pick<
    SandboxFacts,
    "tunnelPortsRevision" | "tunnelPortsAckHostId" | "tunnelPortsAckRevision"
  >,
  hostId: string,
): boolean {
  return (
    sandbox.tunnelPortsRevision === 0 ||
    (sandbox.tunnelPortsAckHostId === hostId &&
      sandbox.tunnelPortsAckRevision >= sandbox.tunnelPortsRevision)
  );
}
type Host = {
  id: string;
  userId: string;
  lastHeartbeatAt: Date | null;
  deletionRequestedAt: Date | null;
  daemonTunnel: Prisma.JsonValue | null;
  relayUpdateOnly: boolean;
};

function capabilityOf(host: Host | null): { allowForOthers: boolean } | null {
  const value = host?.daemonTunnel;
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return { allowForOthers: (value as { allowForOthers?: unknown }).allowForOthers === true };
}

function offersPreview(host: Host | null, userId: string): boolean {
  const capability = capabilityOf(host);
  return (
    !!host &&
    !!capability &&
    !host.deletionRequestedAt &&
    !host.relayUpdateOnly &&
    (host.userId === userId || capability.allowForOthers)
  );
}

export class TunnelController {
  /** What a host received (or reported) for a sandbox, per connection epoch. */
  private applied = new Map<string, { hostId: string; epoch: number; generation: number }>();
  private retryAt = new Map<string, number>();
  /** Applies that failed on the tunnel server: retried after the backoff
   * whatever the host reports meanwhile (independent of `applied`). */
  private failed = new Set<string>();
  private replaced = new Map<string, number>();
  /** Consecutive `tunnel_gone` reports per sandbox (reset when connected). */
  private gone = new Map<string, number>();
  private running: Promise<void> | null = null;
  private again = false;
  private lastPrune = 0;
  /** Keyset cursor: each pass visits the next page, wrapping around. */
  private cursor: string | null = null;
  /** `tunnel.ports` sent per sandbox: (host, epoch, revision, when, backoff). */
  private portsSent = new Map<
    string,
    { hostId: string; epoch: number; revision: number; at: number; wait: number }
  >();
  /** Keyset cursor of the port-sync scan (each pass the next page, wrapping). */
  private portsCursor = "";
  /** `tunnel.clear` sent per client-stop obligation (`sandbox\0host`). */
  private stopsSent = new Map<string, { epoch: number; generation: number; at: number }>();
  /** Keyset cursor of the client-stop scan (each pass the next page, wrapping). */
  private stopsCursor: { sandboxId: string; hostId: string } | null = null;
  /** Where the turn-off's listing of a configuration's tunnels continues. */
  private drainFrom: { serverKey: string; cursor: string } | null = null;

  constructor(
    private readonly deps: {
      now?: () => number;
      tun?: Tun;
      bridge?: () => TunnelBridge | null;
      server?: () => Promise<TunnelServer | null>;
    } = {},
  ) {}

  private now() {
    return this.deps.now?.() ?? Date.now();
  }
  private get tun(): Tun {
    return this.deps.tun ?? tun;
  }
  private bridge() {
    return (this.deps.bridge ?? tunnelBridge)();
  }

  /** One pass now (coalesced with a pass already running). */
  tick(): Promise<void> {
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = (async () => {
      try {
        do {
          this.again = false;
          await this.pass();
        } while (this.again);
      } finally {
        this.running = null;
      }
    })();
    return this.running;
  }

  start(signal: AbortSignal): () => Promise<void> {
    const timer = setInterval(() => {
      void this.tick().catch(() => console.error("[tunnels] controller pass failed"));
    }, TICK_MS);
    timer.unref?.();
    const stop = () => clearInterval(timer);
    signal.addEventListener("abort", stop, { once: true });
    return async () => {
      stop();
      await this.running?.catch(() => undefined);
    };
  }

  private async pass() {
    // Audit retention holds whether or not tunnels are configured.
    if (this.now() - this.lastPrune > 3_600_000) {
      this.lastPrune = this.now();
      await prisma.sandboxTunnelEvent
        .deleteMany({ where: { createdAt: { lt: new Date(this.now() - EVENT_RETENTION_MS) } } })
        .catch(() => undefined);
      // A link record outlives the link and every session it granted by a day.
      await prisma.sandboxTunnelLink
        .deleteMany({ where: { liveUntil: { lt: new Date(this.now() - LINK_RETENTION_MS) } } })
        .catch(() => undefined);
    }
    // Declared-port changes reach hosts whether or not a tunnel exists.
    await this.syncPorts().catch(() => console.error("[tunnels] port sync failed"));
    // Hosts confirm their clients stopped whether or not tunnels are still
    // configured (a remove-now leaves obligations behind too).
    await this.syncClientStops().catch(() => console.error("[tunnels] client-stop sync failed"));
    let server: TunnelServer | null;
    try {
      server = await (this.deps.server ?? readTunnelServer)();
    } catch {
      // A configured server whose credential no key opens: nothing can be
      // created or deleted until the admin fixes the key (or removes it now).
      return;
    }
    if (!server) return;
    await this.rewrap(server).catch(() => false);
    const start = this.cursor;
    const rows: Row[] = await prisma.sandboxTunnel.findMany({
      take: PAGE,
      ...(start ? { where: { sandboxId: { gt: start } } } : {}),
      orderBy: { sandboxId: "asc" },
      select: { ...sandboxTunnelSelect, appliedAt: true, creatingUntil: true },
    });
    this.cursor = rows.length === PAGE ? (rows[rows.length - 1]?.sandboxId ?? null) : null;
    // No relation (rows outlive their sandbox): read the facts by id.
    const sandboxes = new Map(
      // pagination:audited — bounded by the page's ≤PAGE sandbox ids
      (
        await prisma.sandbox.findMany({
          where: { id: { in: rows.map((row) => row.sandboxId) } },
          select: {
            id: true,
            userId: true,
            state: true,
            sandboxHostId: true,
            hostOwnerId: true,
            usagePoolId: true,
            accessGraceUntil: true,
            tunnelPorts: true,
            tunnelPortsRevision: true,
            tunnelPortsAckHostId: true,
            tunnelPortsAckRevision: true,
            lastStoppedAt: true,
            readyAt: true,
            leaseExpiresAt: true,
            leaseExpiresAtEffective: true,
          },
        })
      ).map((sandbox) => [`${sandbox.id}\0${sandbox.userId}`, sandbox]),
    );
    const hostIds = [
      ...new Set(
        [...sandboxes.values()].flatMap((sandbox) =>
          sandbox.sandboxHostId ? [sandbox.sandboxHostId] : [],
        ),
      ),
    ];
    const hosts = new Map(
      // pagination:audited — bounded by the hosts of the page's ≤PAGE sandboxes
      (
        await prisma.sandboxHost.findMany({
          where: { id: { in: hostIds } },
          select: {
            id: true,
            userId: true,
            lastHeartbeatAt: true,
            deletionRequestedAt: true,
            daemonTunnel: true,
            relayUpdateOnly: true,
          },
        })
      ).map((host) => [host.id, host]),
    );
    for (const row of rows) {
      if (row.serverKey !== null && row.serverKey !== server.serverKey) {
        // Another configuration's row: this pass's snapshot is older than
        // it (the configuration was replaced meanwhile). The next pass starts
        // over with the current one; a row that is foreign to the current one too is an
        // anomaly, left alone.
        const current = await prisma.tunnelServerConfig.findUnique({
          where: { id: TUNNEL_CONFIG_ID },
          select: { serverKey: true },
        });
        if (current?.serverKey !== server.serverKey) {
          this.cursor = start;
          return;
        }
        console.error(`[tunnels] sandbox ${row.sandboxId} carries an unknown server key`);
        continue;
      }
      const sandbox = sandboxes.get(`${row.sandboxId}\0${row.userId}`) ?? null;
      const hostId = sandbox?.sandboxHostId ?? null;
      try {
        await this.converge(server, row, sandbox, hostId ? (hosts.get(hostId) ?? null) : null);
      } catch {
        // Never a token or URL: ids only. Retried on a later pass.
        console.error(`[tunnels] converge failed for sandbox ${row.sandboxId}`);
      }
    }
    if (server.draining) await this.finishDraining(server);
  }

  /**
   * Send `tunnel.ports` to the host of every tunnel sandbox whose current
   * host has not acknowledged its current declared ports (bounded page,
   * throttled per sandbox, only to a host registered here whose daemon
   * records tunnel plans). The frame waits while the tunnel row is held or
   * still owes removal of a retired provider tunnel and its links.
   */
  private async syncPorts() {
    const bridge = this.bridge();
    if (!bridge) return;
    // A rotating keyset page: sandboxes that stay unacknowledged (an
    // offline host) never starve the rest.
    const from = this.portsCursor;
    const due = await prisma.$queryRaw<
      { id: string; sandboxHostId: string; tunnelPorts: number[]; tunnelPortsRevision: number }[]
    >`SELECT id, "sandboxHostId", "tunnelPorts", "tunnelPortsRevision" FROM sandbox_instance
      WHERE "tunnelEnabled" AND "sandboxHostId" IS NOT NULL AND "tunnelPortsRevision" > 0
        AND state::text NOT IN ('DELETED', 'OFFLOADED')
        AND ("tunnelPortsAckHostId" IS DISTINCT FROM "sandboxHostId"
             OR "tunnelPortsAckRevision" < "tunnelPortsRevision")
        AND id > ${from}
      ORDER BY id LIMIT ${PAGE}`;
    this.portsCursor = due.length === PAGE ? (due[due.length - 1]?.id ?? "") : "";
    // The resend memory is pruned only after a whole scan in one page.
    const whole = from === "" && due.length < PAGE;
    if (due.length === 0) {
      if (whole) this.portsSent.clear();
      return;
    }
    const held = new Set(
      (
        await prisma.sandboxTunnel.findMany({
          // pagination:audited — bounded by the ≤PAGE due sandbox ids
          where: {
            sandboxId: { in: due.map((sandbox) => sandbox.id) },
            OR: [
              { creatingUntil: { gt: await readTunnelClock(prisma) } },
              {
                serverKey: { not: null },
                OR: [{ sweepLabel: true }, { closedAt: { not: null } }],
              },
            ],
          },
          select: { sandboxId: true },
        })
      ).map((row) => row.sandboxId),
    );
    const now = this.now();
    const live = new Set<string>();
    for (const sandbox of due) {
      live.add(sandbox.id);
      if (held.has(sandbox.id)) continue;
      const link = bridge.link(sandbox.sandboxHostId);
      if (!link?.plan) continue;
      const last = this.portsSent.get(sandbox.id);
      if (
        last &&
        last.hostId === sandbox.sandboxHostId &&
        last.epoch === link.epoch &&
        last.revision === sandbox.tunnelPortsRevision &&
        now - last.at < last.wait
      )
        continue;
      const sent = link.send({
        type: "tunnel.ports",
        sandboxId: sandbox.id,
        revision: sandbox.tunnelPortsRevision,
        ports: [...sandbox.tunnelPorts].sort((a, b) => a - b),
      });
      if (sent)
        this.portsSent.set(sandbox.id, {
          hostId: sandbox.sandboxHostId,
          epoch: link.epoch,
          revision: sandbox.tunnelPortsRevision,
          at: now,
          wait: PORTS_RESEND_MS,
        });
    }
    if (whole) {
      for (const id of this.portsSent.keys()) if (!live.has(id)) this.portsSent.delete(id);
    } else if (this.portsSent.size > 8 * PAGE) this.portsSent.clear();
  }

  /**
   * Send `tunnel.clear` for every client-stop obligation
   * (`sandbox_tunnel_client_stop`, recorded by the database whenever a
   * tunnel row stops naming a host) whose host is registered here, at the
   * obligation's own generation (never the row's current one: that could
   * stop a client applied since), until the host confirms (`onStatus`).
   * Bounded page, wrapping keyset cursor, throttled per obligation and
   * connection. A session whose daemon runs no tunnel manager proves the
   * host runs no client (the daemon's start stopped every earlier one), and
   * a deleted host can never run one for wssp again nor confirm: both settle
   * the obligation. `only` targets one sandbox right after its take-down.
   */
  private async syncClientStops(only?: string) {
    const from = only ? null : this.stopsCursor;
    const due = await prisma.sandboxTunnelClientStop.findMany({
      where: only
        ? { sandboxId: only }
        : from
          ? {
              OR: [
                { sandboxId: { gt: from.sandboxId } },
                { sandboxId: from.sandboxId, hostId: { gt: from.hostId } },
              ],
            }
          : {},
      orderBy: [{ sandboxId: "asc" }, { hostId: "asc" }],
      take: PAGE,
      select: { sandboxId: true, hostId: true, generation: true },
    });
    if (!only) {
      const last = due[due.length - 1];
      this.stopsCursor =
        due.length === PAGE && last ? { sandboxId: last.sandboxId, hostId: last.hostId } : null;
    }
    const whole = !only && from === null && due.length < PAGE;
    if (due.length === 0) {
      if (whole) this.stopsSent.clear();
      return;
    }
    const hosts = new Set(
      // pagination:audited — bounded by the hosts of the page's ≤PAGE obligations
      (
        await prisma.sandboxHost.findMany({
          where: { id: { in: [...new Set(due.map((stop) => stop.hostId))] } },
          select: { id: true },
        })
      ).map((host) => host.id),
    );
    const bridge = this.bridge();
    const now = this.now();
    const live = new Set<string>();
    for (const stop of due) {
      const key = `${stop.sandboxId}\0${stop.hostId}`;
      const link = hosts.has(stop.hostId) ? (bridge?.link(stop.hostId) ?? null) : null;
      if (!hosts.has(stop.hostId) || (link && !link.capable)) {
        await this.settleClientStop(stop.sandboxId, stop.hostId, { lte: stop.generation });
        continue;
      }
      live.add(key);
      if (!link) continue;
      const last = this.stopsSent.get(key);
      if (
        last &&
        last.epoch === link.epoch &&
        last.generation === stop.generation &&
        now - last.at < STOP_RESEND_MS
      )
        continue;
      if (
        link.send({ type: "tunnel.clear", sandboxId: stop.sandboxId, generation: stop.generation })
      )
        this.stopsSent.set(key, { epoch: link.epoch, generation: stop.generation, at: now });
    }
    if (whole) {
      for (const key of this.stopsSent.keys()) if (!live.has(key)) this.stopsSent.delete(key);
    } else if (this.stopsSent.size > 8 * PAGE) this.stopsSent.clear();
  }

  /** The host confirmed (or cannot run) the client: its obligations up to
   * the generation go. */
  private async settleClientStop(
    sandboxId: string,
    hostId: string,
    generation: { lte: number } | { lt: number },
  ) {
    const settled = await prisma.sandboxTunnelClientStop.deleteMany({
      where: { sandboxId, hostId, generation },
    });
    if (settled.count > 0) this.stopsSent.delete(`${sandboxId}\0${hostId}`);
  }

  /** Accept an acknowledgment only from the current host session. The
   * committed plan and its acknowledgment both survive daemon restarts. */
  async onPortsStatus(hostId: string, epoch: number, status: TunnelPortsStatusV11) {
    if (status.outcome !== "applied") {
      const last = this.portsSent.get(status.sandboxId);
      if (last && last.hostId === hostId && last.epoch === epoch) last.wait = PORTS_BACKOFF_MS;
      return;
    }
    const acked = await prisma.$executeRaw`
      WITH current_host AS (
        SELECT id FROM sandbox_host WHERE id = ${hostId} AND "connectionEpoch" = ${epoch}
          AND status = 'CONNECTED' AND NOT "relayUpdateOnly" FOR SHARE
      )
      UPDATE sandbox_instance
      SET "tunnelPortsAckHostId" = ${hostId}, "tunnelPortsAckRevision" = ${status.revision}
      FROM current_host
      WHERE sandbox_instance.id = ${status.sandboxId} AND "sandboxHostId" = current_host.id
        AND state NOT IN ('DELETED', 'OFFLOADED') AND "tunnelEnabled"
        AND ${status.revision} <= "tunnelPortsRevision"
        AND ("tunnelPortsAckHostId" IS DISTINCT FROM ${hostId}
             OR "tunnelPortsAckRevision" < ${status.revision})`;
    if (acked > 0) {
      this.portsSent.delete(status.sandboxId);
      // A tunnel waiting for the new ports is applied now.
      this.wake();
    }
  }

  /** Turning off: once no row is left, the configuration goes too. */
  private async finishDraining(server: TunnelServer) {
    if ((await prisma.sandboxTunnel.count({ where: TUNNEL_OWED })) > 0) return;
    // Still this configuration, still turning off (a pass may be old).
    const current = await prisma.tunnelServerConfig.findUnique({
      where: { id: TUNNEL_CONFIG_ID },
      select: { serverKey: true, disabledAt: true },
    });
    if (current?.serverKey !== server.serverKey || !current.disabledAt) return;
    // The tunnel server is the durable record: delete every tunnel labelled
    // for this configuration that its credential still holds (whatever a
    // lost write left behind) before the credential is forgotten. No create
    // can start while turning off.
    // A long listing continues where the last run ended (only after its
    // deletions succeeded), so other services' tunnels never stall it.
    const from = this.drainFrom?.serverKey === server.serverKey ? this.drainFrom.cursor : null;
    const left = await this.tun.tunnelsWithLabelPrefix(
      server,
      tunnelLabel(server.serverKey, ""),
      from,
    );
    for (const id of left.ids) await this.tun.deleteTunnel(server, id);
    this.drainFrom = left.next ? { serverKey: server.serverKey, cursor: left.next } : null;
    if (left.next) return;
    await prisma.$transaction(async (tx) => {
      const [config] = await tx.$queryRaw<{ serverKey: string }[]>`
        SELECT "serverKey" FROM tunnel_server_config
        WHERE id = ${TUNNEL_CONFIG_ID} AND "disabledAt" IS NOT NULL FOR UPDATE`;
      if (config?.serverKey !== server.serverKey) return;
      if ((await tx.sandboxTunnel.count({ where: TUNNEL_OWED })) > 0) return;
      await tx.tunnelServerConfig.deleteMany({
        where: { id: TUNNEL_CONFIG_ID, serverKey: server.serverKey },
      });
      await recordTunnelEvent(tx, { kind: "config.cleared", detail: server.apiUrl });
    });
    this.reset();
  }

  /** Reseal the credential when the data-key epoch moved on; true if resealed. */
  private async rewrap(server: TunnelServer): Promise<boolean> {
    const keys = tunnelKeys();
    if (!keys) return false;
    // The database epoch picks the write key (as for every other sealed
    // column), not this process's environment order.
    const epoch = await readDataKeyEpoch();
    if ((epoch?.currentKid ?? keys.current.rootKeyId) === server.keyId) return false;
    return prisma.$transaction(async (tx) => {
      const key = await fenceWriteKey(tx, keys.all);
      if (key.rootKeyId === server.keyId) return false;
      const sealed = sealCredential(server.credential, server.apiUrl, key);
      const resealed = await tx.tunnelServerConfig.updateMany({
        // The identity too: another configuration is never overwritten.
        where: {
          id: TUNNEL_CONFIG_ID,
          serverKey: server.serverKey,
          credentialKeyId: server.keyId,
        },
        data: {
          credentialCiphertext: new Uint8Array(sealed.ciphertext),
          credentialNonce: new Uint8Array(sealed.nonce),
          credentialKeyId: sealed.keyId,
        },
      });
      return resealed.count === 1;
    });
  }

  /**
   * The turn-off's close of a row is valid only while this configuration is
   * the one turning off (a row without a key carries no identity to
   * compare-and-set): never closes a row a newer configuration serves.
   */
  private async requireDraining(tx: Prisma.TransactionClient, server: TunnelServer) {
    const [config] = await tx.$queryRaw<{ serverKey: string; disabledAt: Date | null }[]>`
      SELECT "serverKey", "disabledAt" FROM tunnel_server_config
      WHERE id = ${TUNNEL_CONFIG_ID} FOR SHARE`;
    if (config?.serverKey !== server.serverKey || !config.disabledAt)
      throw new Error("tunnel server configuration changed");
  }

  private async setRow(row: Row, data: Prisma.SandboxTunnelUpdateManyMutationInput) {
    const updated = await prisma.sandboxTunnel.updateMany({
      where: { sandboxId: row.sandboxId, userId: row.userId, generation: row.generation },
      data,
    });
    return updated.count === 1;
  }

  /** Delete every tunnel labelled for the sandbox except `keep`, each call
   * while the hold is current and has time left for it. */
  private async sweepLabel(server: TunnelServer, hold: TunnelHold, keep: string | null) {
    for (const id of await this.tun.tunnelsByLabel(
      server,
      tunnelLabel(hold.serverKey, hold.sandboxId),
      undefined,
      (request) => dispatchWithTunnelHold(hold, request),
    ))
      if (id !== keep) await dispatchWithTunnelHold(hold, () => this.tun.deleteTunnel(server, id));
  }

  /**
   * Take the row's hold for a clean-up before any remote call: a
   * compare-and-set on the generation and key this pass read. Every create
   * (its own hold), expose and settlement of remote state changes one of
   * them, so a pass whose read is stale (another process settled the
   * clean-up, and the owner may have exposed again since) misses it and makes
   * no call at all: its label sweep can never delete a newer tunnel. A create
   * waits for the hold, so none starts during the sweep. No bump: an in-sync
   * tunnel whose label is swept stays applied.
   */
  private async holdForCleanup(row: Row): Promise<TunnelHold | null> {
    if (row.serverKey === null || row.creatingUntil !== null) return null;
    const creatingUntil = new Date((await readTunnelClock(prisma)).getTime() + TUNNEL_HOLD_MS);
    const { sandboxId, userId, generation, serverKey, tunTunnelId } = row;
    const held = await prisma.sandboxTunnel.updateMany({
      where: { sandboxId, userId, generation, serverKey, tunTunnelId, creatingUntil: null },
      data: { creatingUntil },
    });
    return held.count === 1 ? { sandboxId, userId, generation, serverKey, creatingUntil } : null;
  }

  /** A clean-up that could not finish gives its hold back; the row keeps
   * every obligation it had (if this fails, the hold expires into a sweep). */
  private async releaseCleanup({ sandboxId, userId, serverKey, creatingUntil }: TunnelHold) {
    await prisma.sandboxTunnel
      .updateMany({
        where: { sandboxId, userId, serverKey, creatingUntil },
        data: { creatingUntil: null },
      })
      .catch(() => {
        console.error(`[tunnels] could not release a clean-up hold for ${sandboxId}`);
      });
  }

  /**
   * Delete the live tunnel and every other one labelled for the sandbox
   * (tunnel server first, with the row's own configuration, under the row's
   * clean-up hold), then record it: the row has no remote state left, so its
   * key goes, and nor does it name a host any more (the database records
   * that host's client-stop obligation, which `syncClientStops` delivers). The settle compare-and-sets (generation,
   * key) and, with remote state, this pass's hold: an expose, close or late
   * obligation meanwhile (each bumps the generation), an expired hold or a
   * remove-now makes it miss, and the hold is given back with every
   * obligation kept. Throws while the tunnel server cannot confirm: the row
   * keeps its obligation. A pass that cannot take the hold (its read is
   * stale) does nothing.
   */
  private async takeDown(
    server: TunnelServer,
    row: Row,
    next: Prisma.SandboxTunnelUpdateManyMutationInput | "delete",
    drain = false,
    providerId = row.tunTunnelId,
  ) {
    let hold: TunnelHold | null = null;
    if (row.serverKey !== null) {
      hold = await this.holdForCleanup(row);
      if (!hold) return;
      try {
        if (providerId)
          await dispatchWithTunnelHold(hold, () => this.tun.deleteTunnel(server, providerId));
        await this.sweepLabel(server, hold, providerId);
      } catch (error) {
        await this.releaseCleanup(hold);
        throw error;
      }
    }
    this.applied.delete(row.sandboxId);
    const settle = async (tx: Prisma.TransactionClient) => {
      if (drain) await this.requireDraining(tx, server);
      // By this pass's hold (when it has remote state) AND the generation it
      // read: an expose, close or late obligation meanwhile bumped it, and
      // then the row is left to a pass that sees it (the hold is released).
      const where = {
        sandboxId: row.sandboxId,
        userId: row.userId,
        generation: row.generation,
        serverKey: row.serverKey,
        ...(hold ? { creatingUntil: hold.creatingUntil } : {}),
      };
      const changed =
        next === "delete"
          ? await tx.sandboxTunnel.deleteMany({ where })
          : await tx.sandboxTunnel.updateMany({
              where,
              data: {
                ...next,
                tunTunnelId: null,
                hostTemplate: null,
                hostId: null,
                sweepLabel: false,
                creatingUntil: null,
                serverKey: null,
              },
            });
      if (changed.count !== 1 && hold) throw new Error("tunnel clean-up superseded");
      if (changed.count === 1 && providerId)
        await recordTunnelEvent(tx, {
          kind: "tunnel.deleted",
          userId: row.userId,
          sandboxId: row.sandboxId,
          detail: providerId,
        });
    };
    try {
      await prisma.$transaction(settle);
    } catch (error) {
      if (hold) await this.releaseCleanup(hold);
      throw error;
    }
    // The settle forgot the row's host (the trigger recorded its client-stop
    // obligation): tell it now rather than on the next pass.
    if (row.hostId) await this.syncClientStops(row.sandboxId).catch(() => undefined);
  }

  private async converge(
    server: TunnelServer,
    row: Row,
    sandbox: SandboxFacts | null,
    host: Host | null,
  ) {
    if (row.creatingUntil) {
      // A create is in flight (another pass or process): its save or
      // compensation settles the row. An expired hold is an ambiguous create:
      // its label sweep is owed, and the bump fences its late save.
      if (row.creatingUntil <= (await readTunnelClock(prisma)))
        await prisma.sandboxTunnel.updateMany({
          where: {
            sandboxId: row.sandboxId,
            userId: row.userId,
            generation: row.generation,
            creatingUntil: row.creatingUntil,
            serverKey: row.serverKey,
          },
          // credential-settlement: exempt (preview-tunnel row generation)
          data: { sweepLabel: true, creatingUntil: null, generation: { increment: 1 } },
        });
      return;
    }
    if (!sandbox || sandbox.state === "DELETED") {
      await this.takeDown(server, row, "delete");
      return;
    }
    if (server.draining) {
      // Turning off closes the row but keeps it: its generation stays the
      // floor a host fences on, so a later expose continues above it. The
      // bump fences a create hold from an older read.
      if (!row.closedAt || row.serverKey !== null)
        await this.takeDown(
          server,
          row,
          {
            closedAt: row.closedAt ?? new Date(this.now()),
            state: "SUSPENDED",
            lastError: null,
            // credential-settlement: exempt (preview-tunnel row generation)
            generation: { increment: 1 },
          },
          true,
        );
      return;
    }
    if (row.closedAt) {
      // Closed by its owner: only the cleanup is left.
      if (row.serverKey !== null) await this.takeDown(server, row, { state: "SUSPENDED" });
      return;
    }
    const now = this.now();
    const dbNow = await readTunnelClock(prisma);
    // READY is the one state whose guest runs (docs/state-machine).
    const expired = sandbox.state === "READY" && tunnelLeaseExpired(sandbox, dbNow);
    if (expired && row.tunTunnelId) {
      await this.retireRetained(server, row, sandbox);
      return;
    }
    const running = sandbox.state === "READY" && !expired;
    const updateOnly =
      host?.relayUpdateOnly === true || (!!host && this.bridge()?.updateOnly?.(host.id) === true);
    const capability = capabilityOf(host);
    const shared =
      !updateOnly &&
      offersPreview(host, row.userId) &&
      (!running || (await this.guestAuthority(sandbox))?.() === true);
    // Heartbeats only: a short relay drop (status DISCONNECTED) keeps the
    // tunnel for the grace like a silent connection.
    const stale = (beat: Date | null | undefined, clock: Date) =>
      !beat || clock.getTime() - beat.getTime() > HOST_AWAY_GRACE_MS;
    // The pass's snapshot may be old by now (slow tunnel-server calls before
    // this row): confirm absence with a fresh heartbeat before acting on it.
    const away =
      stale(host?.lastHeartbeatAt, dbNow) &&
      (!host ||
        stale(
          (
            await prisma.sandboxHost.findUnique({
              where: { id: host.id },
              select: { lastHeartbeatAt: true },
            })
          )?.lastHeartbeatAt,
          await readTunnelClock(prisma),
        ));
    const link = host ? this.bridge()?.link(host.id) : null;
    const usable = !!link && link.capable && link.ownerId === host?.userId;
    // A stop (and a start) since the apply invalidates the tunnel even if no
    // pass saw the sandbox stopped: links never survive a restart.
    const restarted =
      (row.hostId !== null && row.hostId !== sandbox.sandboxHostId) ||
      (row.appliedAt !== null &&
        ((sandbox.lastStoppedAt?.getTime() ?? -Infinity) >= row.appliedAt.getTime() ||
          (sandbox.readyAt?.getTime() ?? -Infinity) > row.appliedAt.getTime()));

    const lostCapability = (!!link && !link.capable) || (!!host && !shared);
    if (row.tunTunnelId && (!running || restarted || !host || lostCapability)) {
      const lostHost = running && !restarted;
      const next = {
        state: lostHost && host && !shared && !updateOnly ? "ERROR" : "SUSPENDED",
        lastError: updateOnly
          ? null
          : lostHost && host && capability && !shared
            ? "not_shared"
            : lostHost && host && !capability
              ? "refused"
              : null,
      } as const;
      if (lostHost) await this.retireRetained(server, row, sandbox, next);
      else await this.takeDown(server, row, next);
      return;
    }
    if (row.tunTunnelId && host && away) {
      if (row.state !== "SUSPENDED" || row.hostId !== null)
        await this.suspend(server, row, row.tunTunnelId, host.id, sandbox);
      else if (owesSweep(row)) await this.clearSweep(server, row);
      return;
    }
    const ready = running && shared && !away;
    if (
      ready &&
      usable &&
      link &&
      host &&
      now - link.reconciledAt >= SETTLE_MS &&
      (this.retryAt.get(row.sandboxId) ?? 0) <= now
    ) {
      const seen = this.applied.get(row.sandboxId);
      const current =
        !!seen &&
        seen.hostId === host.id &&
        seen.epoch === link.epoch &&
        seen.generation === row.generation &&
        row.hostId === host.id;
      // In sync, or failed on this very connection (a new connection or a
      // new expose retries).
      if (
        current &&
        !this.failed.has(row.sandboxId) &&
        (row.tunTunnelId || row.state === "ERROR")
      ) {
        if (owesSweep(row)) await this.clearSweep(server, row);
        return;
      }
      // The host must have recorded the sandbox's current declared ports
      // first (else it refuses a newly added port, or a removed one is still
      // in its plan): `tunnel.ports` is acknowledged before any apply. Only
      // creating and applying wait: a label sweep owed meanwhile (a replaced
      // tunnel whose clean-up was interrupted) never does.
      if (!tunnelPortsAcked(sandbox, host.id)) {
        if (owesSweep(row)) await this.clearSweep(server, row);
        return;
      }
      await this.apply(server, row, host, link, sandbox);
      return;
    }
    // A running sandbox on a heartbeating host this process holds no usable
    // session for is driven by the process that does (or by the next one to
    // register it). A row without a tracked provider ID can settle its label
    // debt while the host is reconnecting, settling or backing off.
    if (owesSweep(row) && (!ready || !row.tunTunnelId)) await this.clearSweep(server, row);
    if (ready) return;
    const state = !running || updateOnly ? "SUSPENDED" : host && !shared ? "ERROR" : "PENDING";
    const lastError = state !== "ERROR" ? null : capability ? "not_shared" : "refused";
    if (row.state !== state || (state === "ERROR" && row.lastError !== lastError)) {
      if (row.state === "ERROR" && state === "PENDING" && row.lastError !== null) return;
      await this.setRow(row, { state, lastError });
    }
  }

  private async lockPreviewHost(tx: Prisma.TransactionClient, sandbox: SandboxFacts) {
    if (sandbox.usagePoolId) await lockPoolGraphShared(tx, [sandbox.usagePoolId]);
    const [host] = await tx.$queryRaw<(Host & { connectionEpoch: number })[]>`
      SELECT id, "userId", "lastHeartbeatAt", "deletionRequestedAt", "daemonTunnel", "relayUpdateOnly", "connectionEpoch"
      FROM sandbox_host WHERE id = ${sandbox.sandboxHostId} FOR SHARE`;
    return host ?? null;
  }

  /** Commit retirement before provider deletion, with durable cleanup debt. */
  private async retireRetained(
    server: TunnelServer,
    row: Row,
    sandbox: SandboxFacts,
    loss?: { state: "ERROR" | "SUSPENDED"; lastError: string | null },
  ) {
    const retired = await prisma.$transaction(async (tx) => {
      const host = loss ? await this.lockPreviewHost(tx, sandbox) : null;
      const [current] = await tx.$queryRaw<PreviewLease[]>`
        SELECT "leaseExpiresAt", "leaseExpiresAtEffective", "accessGraceUntil" FROM sandbox_instance
        WHERE id = ${row.sandboxId} AND "userId" = ${row.userId} AND state = 'READY'
          AND "lastStoppedAt" IS NOT DISTINCT FROM ${sandbox.lastStoppedAt}
          AND "readyAt" IS NOT DISTINCT FROM ${sandbox.readyAt}
          AND "usagePoolId" IS NOT DISTINCT FROM ${sandbox.usagePoolId}
          AND "sandboxHostId" IS NOT DISTINCT FROM ${sandbox.sandboxHostId} FOR SHARE`;
      if (!current) return;
      if (loss) {
        if (
          offersPreview(host, row.userId) &&
          (await this.guestAuthority(
            { ...sandbox, accessGraceUntil: current.accessGraceUntil },
            tx,
          ))
        )
          return;
      } else if (!tunnelLeaseExpired(current, await readTunnelClock(tx))) return;
      return this.markRetired(tx, row, loss);
    });
    if (!retired) return;
    await this.takeDown(
      server,
      { ...row, ...retired, tunTunnelId: null },
      {},
      false,
      row.tunTunnelId,
    );
  }

  private async markRetired(
    tx: Prisma.TransactionClient,
    row: Pick<Row, "sandboxId" | "userId" | "tunTunnelId" | "serverKey">,
    next?: Pick<Row, "state" | "lastError">,
  ) {
    // Re-expose can advance the generation without changing which identity
    // needs retirement. Leave any outstanding provider hold to its owner.
    const [retired] = await tx.sandboxTunnel.updateManyAndReturn({
      where: {
        sandboxId: row.sandboxId,
        userId: row.userId,
        tunTunnelId: row.tunTunnelId,
        serverKey: row.serverKey,
        closedAt: null,
      },
      data: {
        state: "SUSPENDED",
        lastError: null,
        ...next,
        tunTunnelId: null,
        hostTemplate: null,
        hostId: null,
        connectedAt: null,
        sweepLabel: true,
        // credential-settlement: exempt (preview-tunnel row generation)
        generation: { increment: 1 },
      },
      select: { generation: true, creatingUntil: true },
    });
    return retired;
  }

  private async suspend(
    server: TunnelServer,
    row: Row,
    tunnelId: string,
    hostId: string,
    sandbox: SandboxFacts,
  ) {
    const hold = await this.holdForCleanup(row);
    if (!hold) return;
    // Discard the rotated credential to cut off the old client.
    const rotated = await this.rotate(server, tunnelId, hold, {
      id: hostId,
      graceMs: HOST_AWAY_GRACE_MS,
      sameRun: sandbox,
    });
    if ("error" in rotated) {
      if (!rotated.ambiguous) await this.releaseCleanup(hold);
      throw rotated.error;
    }
    // Preserve appliedAt for restart detection. The trigger sets the stop floor.
    const suspended = await prisma.sandboxTunnel.updateMany({
      where: hold,
      data: {
        state: "SUSPENDED",
        lastError: null,
        hostId: null,
        connectedAt: null,
        creatingUntil: null,
        // credential-settlement: exempt (preview-tunnel row generation)
        generation: { increment: 1 },
        ...(rotated.token === null ? { tunTunnelId: null, hostTemplate: null } : {}),
      },
    });
    if (suspended.count !== 1) {
      await this.releaseCleanup(hold);
      return;
    }
    this.applied.delete(row.sandboxId);
    if (row.hostId) await this.syncClientStops(row.sandboxId).catch(() => undefined);
  }

  /** Null is a durable denial. A ticket that moved blocks enqueue while
   * leaving retirement for a later, definitive check. */
  private async guestAuthority(
    sandbox: SandboxFacts,
    tx?: Prisma.TransactionClient,
  ): Promise<(() => boolean) | null> {
    if (sandbox.hostOwnerId === sandbox.userId && !sandbox.usagePoolId && !sandbox.accessGraceUntil)
      return () => true;
    let authorityIsCurrent = () => true;
    let moved = false;
    const check = (client: Prisma.TransactionClient) =>
      currentHostUsability(
        client,
        sandbox.userId,
        sandbox.id,
        (current) => {
          authorityIsCurrent = current;
        },
        () => {
          moved = true;
        },
      );
    if (await (tx ? check(tx) : prisma.$transaction(check))) return authorityIsCurrent;
    return moved ? () => false : null;
  }

  /**
   * Record a create before it starts: the row takes this configuration's key
   * (under its row FOR SHARE: the turn-off's final removal and remove-now
   * lock it FOR UPDATE), so the credential that makes a tunnel stays
   * configured until its save or compensation settled. The bump fences every
   * write from an older read of the row.
   */
  private async holdForCreate(server: TunnelServer, row: Row): Promise<TunnelHold | null> {
    return prisma
      .$transaction(async (tx) => {
        const [config] = await tx.$queryRaw<{ disabledAt: Date | null; serverKey: string }[]>`
          SELECT "disabledAt", "serverKey" FROM tunnel_server_config
          WHERE id = ${TUNNEL_CONFIG_ID} FOR SHARE`;
        if (!config || config.disabledAt || config.serverKey !== server.serverKey) return null;
        const creatingUntil = new Date((await readTunnelClock(tx)).getTime() + TUNNEL_HOLD_MS);
        const held = await tx.sandboxTunnel.updateMany({
          where: {
            sandboxId: row.sandboxId,
            userId: row.userId,
            generation: row.generation,
            serverKey: row.serverKey,
            creatingUntil: null,
            closedAt: null,
          },
          data: {
            creatingUntil,
            serverKey: server.serverKey,
            // credential-settlement: exempt (preview-tunnel row generation)
            generation: { increment: 1 },
          },
        });
        if (held.count !== 1) return null;
        return {
          sandboxId: row.sandboxId,
          userId: row.userId,
          serverKey: server.serverKey,
          creatingUntil,
          // credential-settlement: exempt (preview-tunnel row generation)
          generation: row.generation + 1,
        };
      })
      .catch(() => null);
  }

  /**
   * The create settled: its tunnel is deleted again (`owe` false), or it may
   * exist without a record (`owe`: an ambiguous create, or a compensating
   * delete that failed) and the label sweep is owed. One write moves the hold
   * into the obligation (the row keeps the key); if it fails, the hold stays
   * and expires into a sweep. If the hold is gone already (expired, or the
   * row was retired), the obligation is recorded again only while this
   * configuration is current: a closed tombstone carries it if the row is gone.
   */
  private async releaseCreate(server: TunnelServer, row: Row, hold: TunnelHold, owe: boolean) {
    const { sandboxId, userId, serverKey, creatingUntil } = hold;
    const mine = { sandboxId, userId, serverKey, creatingUntil };
    try {
      if (!owe) {
        await prisma.$transaction(async (tx) => {
          const released = await tx.sandboxTunnel.updateMany({
            where: mine,
            data: { creatingUntil: null },
          });
          if (released.count !== 1) return;
          // Nothing else remote (this hold swept the label): the key goes.
          await tx.sandboxTunnel.updateMany({
            where: {
              sandboxId: row.sandboxId,
              serverKey: server.serverKey,
              tunTunnelId: null,
              sweepLabel: false,
              creatingUntil: null,
            },
            data: { serverKey: null },
          });
        });
        return;
      }
      const moved = await prisma.sandboxTunnel.updateMany({
        where: mine,
        // The bump makes every compare-and-set from an older read (a
        // take-down or sweep that might clear the flag) miss.
        // credential-settlement: exempt (preview-tunnel row generation)
        data: { sweepLabel: true, creatingUntil: null, generation: { increment: 1 } },
      });
      if (moved.count === 1) return;
      await prisma.$transaction(async (tx) => {
        const [config] = await tx.$queryRaw<{ serverKey: string }[]>`
          SELECT "serverKey" FROM tunnel_server_config
          WHERE id = ${TUNNEL_CONFIG_ID} FOR SHARE`;
        if (config?.serverKey !== server.serverKey) {
          // Removed now by the admin (who forgot its tunnels): nothing can
          // be recorded against it any more.
          console.error(`[tunnels] a create for ${row.sandboxId} outlived its configuration`);
          return;
        }
        await tx.sandboxTunnel.upsert({
          where: { sandboxId: row.sandboxId },
          // The bump makes a clean-up holding the row meanwhile miss its
          // settle (it compares the generation too): the obligation stays.
          // credential-settlement: exempt (preview-tunnel row generation)
          update: { sweepLabel: true, serverKey: server.serverKey, generation: { increment: 1 } },
          create: {
            sandboxId: row.sandboxId,
            userId: row.userId,
            ports: [...row.ports],
            state: "SUSPENDED",
            // credential-settlement: exempt (preview-tunnel row generation)
            generation: hold.generation + 1,
            closedAt: new Date(this.now()),
            sweepLabel: true,
            serverKey: server.serverKey,
          },
        });
      });
    } catch {
      console.error(`[tunnels] could not settle a create hold for ${row.sandboxId}`);
    }
  }

  /** Delete every labelled tunnel but the live one (under the row's clean-up
   * hold, settled by it); without one, the key goes. */
  private async clearSweep(server: TunnelServer, row: Row) {
    const hold = await this.holdForCleanup(row);
    if (!hold) return;
    try {
      await this.sweepLabel(server, hold, row.tunTunnelId);
      const settled = await prisma.sandboxTunnel.updateMany({
        where: {
          sandboxId: row.sandboxId,
          userId: row.userId,
          generation: row.generation,
          creatingUntil: hold.creatingUntil,
          serverKey: row.serverKey,
          tunTunnelId: row.tunTunnelId,
        },
        data: {
          sweepLabel: false,
          creatingUntil: null,
          ...(row.tunTunnelId ? {} : { serverKey: null }),
        },
      });
      // A missed settle (a late obligation bumped the generation) keeps the
      // row's obligations and gives the hold back.
      if (settled.count !== 1) await this.releaseCleanup(hold);
    } catch (error) {
      await this.releaseCleanup(hold);
      throw error;
    }
  }

  private async rotate(
    server: TunnelServer,
    id: string,
    hold: TunnelHold,
    absentHost?: Parameters<typeof dispatchWithTunnelHold>[2],
  ) {
    let started = false;
    try {
      const token = await dispatchWithTunnelHold(
        hold,
        () => {
          started = true;
          return this.tun.rotateTunnelToken(server, id);
        },
        absentHost,
      );
      return { token } as const;
    } catch (error) {
      if (
        error instanceof tun.TunServerError &&
        (error.notFound || (error.status === 409 && error.code === "tunnel_expired"))
      )
        return { token: null } as const;
      // A request may have changed the provider's token even if its reply
      // was lost or malformed. Retain the shared hold through recovery.
      const refused =
        error instanceof tun.TunServerError &&
        error.status >= 400 &&
        error.status < 500 &&
        error.status !== 408;
      return { error, ambiguous: started && !refused } as const;
    }
  }

  private async apply(
    server: TunnelServer,
    row: Row,
    host: Host,
    link: TunnelHostLink,
    sandbox: SandboxFacts,
  ) {
    let tunnelId = row.tunTunnelId;
    let hostTemplate = row.hostTemplate;
    let token: string;
    let created = false;
    const resuming = tunnelId !== null && row.state === "SUSPENDED";
    const hold = tunnelId ? await this.holdForCleanup(row) : await this.holdForCreate(server, row);
    if (!hold) return;
    // This attempt is the retry; a failure below owes the next one.
    this.failed.delete(row.sandboxId);
    /** Only a dispatched request can leave a new tunnel behind. */
    let creating = false;
    let release = true;
    try {
      if (tunnelId) {
        const rotated = await this.rotate(server, tunnelId, hold);
        if ("error" in rotated) {
          release = !rotated.ambiguous;
          throw rotated.error;
        }
        if (rotated.token === null) {
          // The key stays so the label is swept before recreation.
          release = false;
          const forgotten = await prisma.sandboxTunnel.updateMany({
            where: hold,
            data: { tunTunnelId: null, hostTemplate: null, hostId: null, creatingUntil: null },
          });
          if (forgotten.count !== 1) await this.releaseCleanup(hold);
          return;
        }
        token = rotated.token;
      } else {
        // A create whose answer (or save) was lost left a labelled tunnel
        // nothing records: delete such leftovers first (each call only while
        // the hold has time left: a stalled sweep must never outlive it).
        await this.sweepLabel(server, hold, null);
        const fresh = await dispatchWithTunnelHold(hold, () => {
          creating = true;
          return this.tun.createTunnel(server, {
            label: tunnelLabel(server.serverKey, row.sandboxId),
            // Every port the sandbox may ever declare: ports change at runtime.
            maxPorts: TUNNEL_MAX_PORTS,
          });
        });
        tunnelId = fresh.id;
        hostTemplate = fresh.hostTemplate;
        token = fresh.token;
        created = true;
      }
    } catch (error) {
      this.retryAt.set(row.sandboxId, this.now() + RETRY_MS);
      // Retried after the backoff even if a status report for the current
      // generation lands meanwhile (that shortcut is for host failures).
      this.failed.add(row.sandboxId);
      const status = error instanceof tun.TunServerError ? error.status : 0;
      const quota = status === 429;
      // Only a definite refusal of the create proves nothing was created
      // and the label is clean; any other failure (timeout, 5xx, malformed
      // answer, or the sweep before it) owes the label sweep (and keeps the
      // configuration).
      await prisma.sandboxTunnel.updateMany({
        where: hold,
        data: {
          state: resuming ? "SUSPENDED" : "ERROR",
          lastError: quota ? "quota" : "server_unavailable",
          ...(!row.tunTunnelId && !creating ? { sweepLabel: true } : {}),
        },
      });
      if (creating) await this.releaseCreate(server, row, hold, !(status >= 400 && status < 500));
      else if (release) await this.releaseCleanup(hold);
      return;
    }
    // credential-settlement: exempt (the tunnel row's own apply generation,
    // not a sandbox generation writer).
    const generation = hold.generation + 1;
    const outcome = await prisma
      .$transaction(async (tx) => {
        // Serialized with the admin's turn-off: a tunnel made under a
        // configuration that is now turning off is recorded (so the drain
        // deletes it) but never applied.
        const [config] = await tx.$queryRaw<{ disabledAt: Date | null; serverKey: string }[]>`
          SELECT "disabledAt", "serverKey" FROM tunnel_server_config
          WHERE id = ${TUNNEL_CONFIG_ID} FOR SHARE`;
        if (config?.serverKey !== server.serverKey) return "stale" as const;
        // The sandbox must still be in the run the pass observed: a stop
        // (and start) meanwhile means links must not carry over.
        const [current] = await tx.$queryRaw<
          (Pick<
            SandboxFacts,
            | "state"
            | "lastStoppedAt"
            | "readyAt"
            | "sandboxHostId"
            | "tunnelPortsRevision"
            | "tunnelPortsAckHostId"
            | "tunnelPortsAckRevision"
          > & { now: Date })[]
        >`SELECT state::text AS state, "lastStoppedAt", "readyAt", clock_timestamp() AT TIME ZONE 'UTC' AS now,
            "sandboxHostId", "tunnelPortsRevision", "tunnelPortsAckHostId", "tunnelPortsAckRevision"
          FROM sandbox_instance WHERE id = ${row.sandboxId} AND "userId" = ${row.userId} FOR SHARE`;
        if (
          current?.state !== "READY" ||
          current.sandboxHostId !== host.id ||
          !tunnelPortsAcked(current, host.id) ||
          current.lastStoppedAt?.getTime() !== sandbox.lastStoppedAt?.getTime() ||
          current.readyAt?.getTime() !== sandbox.readyAt?.getTime()
        )
          return "stale" as const;
        const updated = await tx.sandboxTunnel.updateMany({
          where: hold,
          data: {
            tunTunnelId: tunnelId,
            hostTemplate,
            hostId: host.id,
            generation,
            creatingUntil: null,
            state: "CONNECTING",
            lastError: null,
            // The database clock, like `lastStoppedAt` it is compared with.
            appliedAt: current.now,
          },
        });
        if (updated.count !== 1) return "stale" as const;
        if (created)
          await recordTunnelEvent(tx, {
            kind: "tunnel.created",
            userId: row.userId,
            sandboxId: row.sandboxId,
            detail: tunnelId,
          });
        return config.disabledAt == null ? ("saved" as const) : ("draining" as const);
      })
      .catch(() => "failed" as const);
    // After a lost commit reply the row may already own the new tunnel.
    // Reconciliation handles either the saved row or the expiring hold.
    if (outcome === "failed") return;
    if (outcome === "stale") {
      // Closed, re-exposed or turned off meanwhile: a tunnel we just made
      // must not leak. If it cannot be deleted now, the row's label sweep is
      // owed (the tunnel server keeps the label as the durable record).
      if (created && tunnelId) {
        const gone = await this.tun.deleteTunnel(server, tunnelId).then(
          () => true,
          () => false,
        );
        await this.releaseCreate(server, row, hold, !gone);
      } else await this.releaseCleanup(hold);
      return;
    }
    if (outcome === "draining") return;
    // The provider ID is durable. Hold the current eligibility through enqueue.
    const sent = await prisma
      .$transaction(async (tx) => {
        const [configured] = await tx.$queryRaw<{ ok: number }[]>`
          SELECT 1 AS ok FROM tunnel_server_config WHERE id = ${TUNNEL_CONFIG_ID}
            AND "serverKey" = ${server.serverKey} AND "disabledAt" IS NULL FOR SHARE`;
        if (!configured) return false;
        const currentHost = await this.lockPreviewHost(tx, sandbox);
        const [ready] = await tx.$queryRaw<PreviewLease[]>`
          SELECT "leaseExpiresAt", "leaseExpiresAtEffective", "accessGraceUntil" FROM sandbox_instance
          WHERE id = ${row.sandboxId} AND "userId" = ${row.userId}
            AND state = 'READY' AND "sandboxHostId" = ${host.id}
            AND "lastStoppedAt" IS NOT DISTINCT FROM ${sandbox.lastStoppedAt}
            AND "readyAt" IS NOT DISTINCT FROM ${sandbox.readyAt}
            AND "usagePoolId" IS NOT DISTINCT FROM ${sandbox.usagePoolId}
            AND ("tunnelPortsRevision" = 0 OR ("tunnelPortsAckHostId" = ${host.id}
              AND "tunnelPortsAckRevision" >= "tunnelPortsRevision")) FOR SHARE`;
        if (!ready) return false;
        const authorityIsCurrent =
          offersPreview(currentHost, row.userId) &&
          (await this.guestAuthority({ ...sandbox, accessGraceUntil: ready.accessGraceUntil }, tx));
        if (!authorityIsCurrent) {
          await this.markRetired(tx, {
            ...row,
            serverKey: server.serverKey,
            tunTunnelId: tunnelId,
          });
          return false;
        }
        const [saved] = await tx.$queryRaw<{ ok: number }[]>`
          SELECT 1 AS ok FROM sandbox_tunnel WHERE "sandboxId" = ${row.sandboxId}
            AND "userId" = ${row.userId} AND "serverKey" = ${server.serverKey}
            AND generation = ${generation} AND "hostId" = ${host.id}
            AND "tunTunnelId" = ${tunnelId} AND "closedAt" IS NULL
            AND "creatingUntil" IS NULL FOR SHARE`;
        if (!saved) return false;
        const now = await readTunnelClock(tx);
        return (
          !tunnelLeaseExpired(ready, now) &&
          authorityIsCurrent() &&
          currentHost?.connectionEpoch === link.epoch &&
          currentHost.userId === link.ownerId &&
          !!currentHost.lastHeartbeatAt &&
          now.getTime() - currentHost.lastHeartbeatAt.getTime() <= HOST_AWAY_GRACE_MS &&
          link.send({
            type: "tunnel.apply",
            sandboxId: row.sandboxId,
            generation,
            server: server.apiUrl,
            token,
            ports: [...row.ports].sort((a, b) => a - b),
          })
        );
      })
      .catch(() => false);
    if (sent) this.applied.set(row.sandboxId, { hostId: host.id, epoch: link.epoch, generation });
    else {
      // Not delivered (the connection went away): retry later, never in a
      // rotate-per-tick loop.
      this.applied.delete(row.sandboxId);
      this.retryAt.set(row.sandboxId, this.now() + UNSENT_RETRY_MS);
    }
  }

  /** `tunnel.status` from a registered host session. */
  async onStatus(hostId: string, epoch: number, status: TunnelStatusV11): Promise<void> {
    // A host runs at most one client per sandbox and refuses an apply at or
    // below its floor: `stopped` at generation G proves no client of
    // generation ≤ G runs; any other report proves only that every client
    // below its own generation was replaced (a client still running reports
    // its own generation, so it never settles its own obligation).
    await this.settleClientStop(
      status.sandboxId,
      hostId,
      status.state === "stopped" ? { lte: status.generation } : { lt: status.generation },
    );
    const row = await prisma.sandboxTunnel.findFirst({
      where: { sandboxId: status.sandboxId, hostId, generation: status.generation },
      select: sandboxTunnelSelect,
    });
    if (!row) return;
    if (status.state === "stopped") {
      // The host stopped this generation's client (a network teardown):
      // the next pass re-applies if the sandbox still runs.
      this.applied.delete(row.sandboxId);
      return;
    }
    this.applied.set(row.sandboxId, { hostId, epoch, generation: status.generation });
    const where = {
      sandboxId: row.sandboxId,
      userId: row.userId,
      generation: status.generation,
      hostId,
    };
    if (status.state === "connecting") {
      if (row.state !== "CONNECTING")
        await prisma.sandboxTunnel.updateMany({
          where,
          data: { state: "CONNECTING", lastError: null },
        });
      return;
    }
    if (status.state === "connected") {
      this.replaced.delete(row.sandboxId);
      this.gone.delete(row.sandboxId);
      if (row.state !== "CONNECTED")
        await prisma.sandboxTunnel.updateMany({
          where,
          data: { state: "CONNECTED", lastError: null, connectedAt: new Date(this.now()) },
        });
      return;
    }
    switch (status.error) {
      case "tunnel_gone": {
        // Deleted or expired on the tunnel server, or its token refused. The
        // next pass rotates the token: a tunnel that still exists keeps its
        // hostname, one that is gone (404/410) is forgotten and recreated.
        // A host that keeps reporting it gone backs off, then stops (error)
        // until a new connection or expose.
        const tries = (this.gone.get(row.sandboxId) ?? 0) + 1;
        this.gone.set(row.sandboxId, tries);
        if (tries > REPLACED_RETRIES) {
          await prisma.sandboxTunnel.updateMany({
            where,
            data: { state: "ERROR", lastError: "tunnel_gone" },
          });
          return;
        }
        this.applied.delete(row.sandboxId);
        await prisma.sandboxTunnel.updateMany({
          where,
          data: { state: "CONNECTING", lastError: "tunnel_gone" },
        });
        if (tries > 1) this.retryAt.set(row.sandboxId, this.now() + 2_000 * 2 ** tries);
        else this.wake();
        return;
      }
      case "replaced": {
        const tries = (this.replaced.get(row.sandboxId) ?? 0) + 1;
        this.replaced.set(row.sandboxId, tries);
        if (tries <= REPLACED_RETRIES) {
          // Another client took the tunnel (a stale host): rotate again.
          this.applied.delete(row.sandboxId);
          this.retryAt.set(row.sandboxId, this.now() + 2_000 * 2 ** tries);
          return;
        }
        await prisma.sandboxTunnel.updateMany({
          where,
          data: { state: "ERROR", lastError: "replaced" },
        });
        return;
      }
      default:
        await prisma.sandboxTunnel.updateMany({
          where,
          data: { state: "ERROR", lastError: status.error ?? "client_failed" },
        });
    }
  }

  private wake() {
    void this.tick().catch(() => undefined);
  }

  /** Forget everything this process told any host (tests, config changes). */
  reset() {
    this.applied.clear();
    this.retryAt.clear();
    this.failed.clear();
    this.replaced.clear();
    this.gone.clear();
    this.portsSent.clear();
    this.stopsSent.clear();
    this.stopsCursor = null;
    this.drainFrom = null;
  }
}

let controller: TunnelController | null = null;
export function tunnelController(): TunnelController {
  controller ??= new TunnelController();
  return controller;
}
