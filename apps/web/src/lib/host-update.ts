import type { AppRouterClient } from "@wssp/api/routers/index";

export type HostUpdateOverview = Awaited<
  ReturnType<AppRouterClient["sandboxHosts"]["update"]["overview"]>
>;
export type HostUpdateView = HostUpdateOverview["hosts"][number];
export type HostUpdateAttempt = NonNullable<HostUpdateView["active"]>;

export const HOST_UPDATE_STEPS = [
  "DOWNLOADING",
  "VERIFYING",
  "QUIESCING",
  "ARMED",
  "SWAPPED",
  "RESTARTING",
  "CONFIRMED",
] as const;

export function hostUpdateSteps(phase: HostUpdateAttempt["phase"]) {
  const phases: readonly HostUpdateAttempt["phase"][] = HOST_UPDATE_STEPS;
  const index = phases.indexOf(phase);
  return HOST_UPDATE_STEPS.map((step, i) => ({
    step,
    current: i === index,
    complete: index >= 0 && i < index,
  }));
}

export function hostGuardUpgrade(view: HostUpdateView, _version: string) {
  if (view.active || !view.updateAvailable || view.blockedReason === "already_current")
    return false;
  return (
    !!view.pendingAction ||
    (view.guardVersion !== null && view.guardVersion < view.requiredGuardVersion)
  );
}

/** Never substitute a command left over from a different release. */
export function hostGuardCommand(view: HostUpdateView, version: string) {
  if (!hostGuardUpgrade(view, version)) return null;
  if (view.pendingAction?.version !== version) return null;
  const action = view.pendingAction;
  const quote = (value: string) =>
    /^[A-Za-z0-9_/.@+-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`;
  return `sudo ${quote(action.binary)} host guard install --daemon-user ${quote(action.daemonUser)}`;
}

export function hostUpdateMode(view: HostUpdateView, version: string) {
  if (view.active) return "running";
  if (view.blockedReason === "already_current") return "current";
  if (hostGuardUpgrade(view, version)) return "blocked";
  if (view.eligible) return "available";
  return "blocked";
}

export const HOST_UPDATE_REASONS = [
  "opted_out",
  "disabled",
  "unsupported_method",
  "not_under_service",
  "busy",
  "checksum_mismatch",
  "download_failed",
  "version_mismatch",
  "already_current",
  "downgrade",
  "in_progress",
  "guard_upgrade_required",
  "update_only_unavailable",
  "internal",
  "host_deleted",
  "host_offline",
  "release_changed",
  "release_unavailable",
  "batch_in_progress",
  "no_eligible_hosts",
] as const;

export function hostUpdateReason(reason: string | null | undefined) {
  return HOST_UPDATE_REASONS.find((known) => known === reason) ?? "other";
}

export function hostUpdateErrorReason(error: unknown) {
  if (error && typeof error === "object" && "data" in error) {
    const data = error.data;
    if (data && typeof data === "object" && "code" in data && typeof data.code === "string")
      return hostUpdateReason(data.code);
  }
  return "other";
}

export function hostUpdatePollInterval(data: HostUpdateOverview | undefined) {
  return data?.batch?.state === "RUNNING" || data?.hosts.some((host) => host.active)
    ? 3000
    : 30_000;
}

export function hostUpdateBatchReason(reason: string | null) {
  const reasons = [
    "release_changed",
    "session_ended",
    "host_offline_timeout",
    "release_unavailable_timeout",
    "stopped",
    "rolled_back",
    "refused",
    "timed_out",
    "failed",
  ] as const;
  return reasons.find((known) => known === reason) ?? "other";
}
