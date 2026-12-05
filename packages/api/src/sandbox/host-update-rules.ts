import { isHostHeartbeatFresh } from "@wssp/config/host-status";
import type { Prisma } from "@wssp/db";
import {
  type HelloUpdate,
  type HostUpdateProgress,
  helloUpdateSchema,
  RELEASE_GUARD_VERSION,
  updateVersionSchema,
} from "@wssp/sandbox-contracts";
export type HostUpdatePhase = Prisma.SandboxHostUpdateGetPayload<Record<string, never>>["phase"];

export type HostUpdateRelease = {
  version: string;
  available: boolean;
  artifacts: Record<string, string>;
  digest: string | null;
};
export type HostUpdateLive = { connectionEpoch: number; update: HelloUpdate | null };
export type HostUpdateFacts = {
  userId: string;
  status: string;
  lastHeartbeatAt: Date | null;
  deletionRequestedAt: Date | null;
  connectionEpoch: number;
  daemonVersion: string | null;
  daemonUpdate: unknown;
  remoteUpdatePolicy: "ALLOWED" | "OFF";
};

/** Semver ordering, including numeric prerelease identifiers; build metadata has no precedence. */
export function compareHostVersions(a: string, b: string): number | null {
  if (!updateVersionSchema.safeParse(a).success || !updateVersionSchema.safeParse(b).success)
    return null;
  const parts = (v: string) => v.split("+")[0]!.split(/-(.*)/s);
  const [ac, ap] = parts(a);
  const [bc, bp] = parts(b);
  const aa = ac!.split(".").map(BigInt);
  const bb = bc!.split(".").map(BigInt);
  for (let i = 0; i < 3; i++) if (aa[i] !== bb[i]) return aa[i]! < bb[i]! ? -1 : 1;
  if (ap === undefined || bp === undefined) return ap === bp ? 0 : ap === undefined ? 1 : -1;
  const ai = ap.split(".");
  const bi = bp.split(".");
  for (let i = 0; i < Math.max(ai.length, bi.length); i++) {
    const x = ai[i];
    const y = bi[i];
    if (x === y) continue;
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) return BigInt(x) < BigInt(y) ? -1 : 1;
    if (xn !== yn) return xn ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/** Installation blockers require an update on the host itself. */
export function hostUpdateManualReason(update: HelloUpdate | null) {
  if (!update?.target.endsWith("-unknown-linux-musl")) return "update_only_unavailable";
  if (update.method !== "self-replace") return "unsupported_method";
  if (!update.underService) return "not_under_service";
  return null;
}

function hostUpdateAdvertisementBlocker(update: HelloUpdate | null, policy: "ALLOWED" | "OFF") {
  if (update?.disabled) return "disabled";
  const manual = hostUpdateManualReason(update);
  if (manual) return manual;
  if (update?.remote !== "allowed" || policy === "OFF") return "opted_out";
  return null;
}

export function hostUpdateBadge(
  update: HelloUpdate | null,
  policy: "ALLOWED" | "OFF",
  release?: HostUpdateRelease | null,
) {
  const blocker = hostUpdateAdvertisementBlocker(update, policy);
  if (blocker === "disabled" || blocker === "opted_out") return blocker;
  if (blocker) return "manual";
  if (
    release &&
    (!release.available ||
      !release.digest ||
      !update ||
      !Object.hasOwn(release.artifacts, update.target) ||
      !release.artifacts[update.target])
  )
    return null;
  if (
    update?.pendingAction ||
    (update?.guardVersion != null && update.guardVersion < RELEASE_GUARD_VERSION)
  )
    return "guard";
  return "available";
}

export function hostUpdateBlockedReason(
  row: HostUpdateFacts,
  live: HostUpdateLive | null,
  release: HostUpdateRelease,
  active: boolean,
  now = new Date(),
): string | null {
  const stored = helloUpdateSchema.safeParse(row.daemonUpdate);
  if (row.deletionRequestedAt) return "host_deleted";
  if (
    row.status !== "CONNECTED" ||
    !isHostHeartbeatFresh(row.lastHeartbeatAt, now) ||
    !live ||
    row.connectionEpoch !== live.connectionEpoch
  )
    return "host_offline";
  const storedBlocker = hostUpdateAdvertisementBlocker(
    stored.success ? stored.data : null,
    row.remoteUpdatePolicy,
  );
  const liveBlocker = hostUpdateAdvertisementBlocker(live.update, row.remoteUpdatePolicy);
  if (storedBlocker || liveBlocker) return storedBlocker ?? liveBlocker;
  if (!stored.success || !live.update) return "update_only_unavailable";
  if (
    !release.available ||
    !release.digest ||
    !Object.hasOwn(release.artifacts, stored.data.target) ||
    !release.artifacts[stored.data.target] ||
    stored.data.target !== live.update.target
  )
    return "release_unavailable";
  if (active) return "in_progress";
  const version = row.daemonVersion
    ? compareHostVersions(row.daemonVersion, release.version)
    : null;
  if (version === null) return "version_mismatch";
  if (version === 0) return "already_current";
  if (version > 0) return "downgrade";
  return null;
}

const ORDER: readonly HostUpdatePhase[] = [
  "REQUESTED",
  "DOWNLOADING",
  "VERIFYING",
  "QUIESCING",
  "ARMED",
  "SWAPPED",
  "RESTARTING",
];
export const HOST_UPDATE_FINAL = new Set<HostUpdatePhase>([
  "CONFIRMED",
  "ROLLED_BACK",
  "FAILED",
  "REFUSED",
]);
export function hostUpdatePhase(phase: HostUpdateProgress["phase"]): HostUpdatePhase {
  const phases: Record<HostUpdateProgress["phase"], HostUpdatePhase> = {
    downloading: "DOWNLOADING",
    verifying: "VERIFYING",
    quiescing: "QUIESCING",
    armed: "ARMED",
    swapped: "SWAPPED",
    restarting: "RESTARTING",
    confirmed: "CONFIRMED",
    rolled_back: "ROLLED_BACK",
    failed: "FAILED",
    refused: "REFUSED",
  };
  return phases[phase];
}
/** Relay frames have no sequence timestamp. A later received CONFIRMED is the
 * host's final word for this same updateId after its own REFUSED/FAILED. Once
 * confirmed/rolled back, no report can overwrite it. Server timeouts may be
 * replaced only by an actual final outcome (never another refusal). The fenced
 * relay serializes writes; commit order resolves receipt timestamps in the same
 * millisecond. A frame received before the stored final report cannot replace it.
 */
export function hostUpdateProgressAllowed(
  stored: HostUpdatePhase,
  next: HostUpdatePhase,
  endedAt?: Date | null,
  now = new Date(),
) {
  if ((stored === "REFUSED" || stored === "FAILED") && next === "CONFIRMED")
    return !!endedAt && now.getTime() >= endedAt.getTime();
  if (HOST_UPDATE_FINAL.has(stored)) return false;
  if (stored === "TIMED_OUT") return ["CONFIRMED", "ROLLED_BACK", "FAILED"].includes(next);
  return HOST_UPDATE_FINAL.has(next) || ORDER.indexOf(next) > ORDER.indexOf(stored);
}
export function cleanHostUpdateDetail(detail: string): string {
  return detail.replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, 2000);
}
/** Without a daemon-reported quiesce limit, allow the supported one-hour
 * ceiling plus two minutes. Download and verification share twenty minutes. */
export function hostUpdateDeadline(
  phase: HostUpdatePhase,
  rollbackAfterSecs: number,
  now: Date,
  quiesceMaxSecs?: number,
) {
  if (HOST_UPDATE_FINAL.has(phase) || phase === "TIMED_OUT") return null;
  const seconds =
    phase === "REQUESTED"
      ? 120
      : phase === "DOWNLOADING" || phase === "VERIFYING"
        ? 1200
        : phase === "QUIESCING"
          ? (quiesceMaxSecs === undefined ? 3600 : Math.min(3600, Math.max(0, quiesceMaxSecs))) +
            120
          : rollbackAfterSecs + 120;
  return new Date(now.getTime() + seconds * 1000);
}
export function orderHostUpdateBatch(
  hosts: readonly { id: string; liveCount: number; label: string }[],
) {
  return [...hosts]
    .sort(
      (a, b) =>
        a.liveCount - b.liveCount || a.label.localeCompare(b.label) || a.id.localeCompare(b.id),
    )
    .map((host) => host.id);
}
