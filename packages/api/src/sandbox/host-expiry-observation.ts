import { STORAGE_HEALTH_STALE_MS } from "@wssp/config/host-status";

/** Live in-flight connected expiry observation state reported by a host. */
export type HostExpiryObservationState = "checking" | "unavailable";

export type LiveHostExpiryObservation = {
  state: HostExpiryObservationState;
  startedAt: number;
  sandboxIds: readonly string[];
};

export type HostExpiryObservationSummary = {
  state: HostExpiryObservationState;
  since: string;
};

type Bridge = {
  readHost(hostId: string, ownerId: string): LiveHostExpiryObservation | undefined;
  readSandbox(hostId: string, sandboxId: string): LiveHostExpiryObservation | undefined;
};

let bridge: Bridge | null = null;

export function bindHostExpiryObservation(value: Bridge | null) {
  bridge = value;
}

/**
 * Resolve an in-flight observation against the shared evidence-freshness limit
 * (`STORAGE_HEALTH_STALE_MS`): a "checking" state that has aged past the limit
 * degrades to "unavailable" instead of claiming fresh progress.
 */
export function resolveExpiryObservationState(
  observation: LiveHostExpiryObservation,
  now = Date.now(),
): HostExpiryObservationState {
  if (observation.state === "unavailable") return "unavailable";
  if (now < observation.startedAt || now - observation.startedAt >= STORAGE_HEALTH_STALE_MS) {
    return "unavailable";
  }
  return "checking";
}

export function readHostExpiryObservation(
  hostId: string,
  ownerId: string,
  now = Date.now(),
): HostExpiryObservationSummary | null {
  const observation = bridge?.readHost(hostId, ownerId);
  if (!observation) return null;
  return {
    state: resolveExpiryObservationState(observation, now),
    since: new Date(observation.startedAt).toISOString(),
  };
}

export function readSandboxExpiryObservation(
  hostId: string,
  sandboxId: string,
  now = Date.now(),
): HostExpiryObservationSummary | null {
  const observation = bridge?.readSandbox(hostId, sandboxId);
  if (!observation) return null;
  return {
    state: resolveExpiryObservationState(observation, now),
    since: new Date(observation.startedAt).toISOString(),
  };
}
