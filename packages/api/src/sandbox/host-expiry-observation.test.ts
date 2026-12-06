import { STORAGE_HEALTH_STALE_MS } from "@wssp/config/host-status";
import { afterEach, describe, expect, it } from "vitest";
import {
  bindHostExpiryObservation,
  readHostExpiryObservation,
  readSandboxExpiryObservation,
  resolveExpiryObservationState,
} from "./host-expiry-observation";

afterEach(() => {
  bindHostExpiryObservation(null);
});

describe("host expiry observation bridge", () => {
  it("reports checking inside the 15 s freshness limit and unavailable at or past it", () => {
    const startedAt = 1_700_000_000_000;
    const obs = { state: "checking" as const, startedAt, sandboxIds: ["sbx-1"] };
    expect(resolveExpiryObservationState(obs, startedAt)).toBe("checking");
    expect(resolveExpiryObservationState(obs, startedAt + 3_000)).toBe("checking");
    expect(resolveExpiryObservationState(obs, startedAt + 8_000)).toBe("checking");
    expect(resolveExpiryObservationState(obs, startedAt + STORAGE_HEALTH_STALE_MS - 1)).toBe(
      "checking",
    );
    expect(resolveExpiryObservationState(obs, startedAt + STORAGE_HEALTH_STALE_MS)).toBe(
      "unavailable",
    );
    expect(resolveExpiryObservationState(obs, startedAt - 1)).toBe("unavailable");
    expect(resolveExpiryObservationState({ ...obs, state: "unavailable" }, startedAt + 1_000)).toBe(
      "unavailable",
    );
  });

  it("returns null when unbound and scopes host and sandbox reads when bound", () => {
    expect(readHostExpiryObservation("host-1", "owner-1")).toBeNull();
    expect(readSandboxExpiryObservation("host-1", "sbx-1")).toBeNull();

    const startedAt = 1_700_000_000_000;
    bindHostExpiryObservation({
      readHost: (hostId, ownerId) =>
        hostId === "host-1" && ownerId === "owner-1"
          ? { state: "checking", startedAt, sandboxIds: ["sbx-1"] }
          : undefined,
      readSandbox: (hostId, sandboxId) =>
        hostId === "host-1" && sandboxId === "sbx-1"
          ? { state: "checking", startedAt, sandboxIds: ["sbx-1"] }
          : undefined,
    });

    expect(readHostExpiryObservation("host-1", "owner-1", startedAt + 8_000)).toEqual({
      state: "checking",
      since: new Date(startedAt).toISOString(),
    });
    expect(readHostExpiryObservation("host-1", "owner-2", startedAt + 8_000)).toBeNull();
    expect(
      readHostExpiryObservation("host-1", "owner-1", startedAt + STORAGE_HEALTH_STALE_MS),
    ).toEqual({
      state: "unavailable",
      since: new Date(startedAt).toISOString(),
    });
    expect(readSandboxExpiryObservation("host-1", "sbx-1", startedAt + 8_000)).toEqual({
      state: "checking",
      since: new Date(startedAt).toISOString(),
    });
    expect(readSandboxExpiryObservation("host-1", "sbx-2", startedAt + 8_000)).toBeNull();
    expect(
      readSandboxExpiryObservation("host-1", "sbx-1", startedAt + STORAGE_HEALTH_STALE_MS),
    ).toEqual({
      state: "unavailable",
      since: new Date(startedAt).toISOString(),
    });
  });
});
