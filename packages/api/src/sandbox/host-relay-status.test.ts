import { afterEach, expect, it, vi } from "vitest";
import { bindHostRelayStatus, hostRelayStatus } from "./host-relay-status";
import { requestDigestMetadata } from "./idempotency";

vi.mock("@wssp/env/server", () => ({
  env: { SANDBOX_REQUEST_HMAC_SECRET: "ab".repeat(32) },
}));

const now = new Date("2026-12-11T12:00:00Z");
const host = {
  id: "host-1",
  status: "CONNECTED" as const,
  lastHeartbeatAt: now,
  connectionEpoch: 3,
  inventoryAcknowledgedEpoch: 3,
  journalKeyAcknowledgedEpoch: 3,
  journalKeyVersion: 1,
  journalKeyId: requestDigestMetadata().requestDigestKeyId,
  quarantinedAt: null,
  deletionRequestedAt: null,
  relayUpdateOnly: false,
};

afterEach(() => bindHostRelayStatus(() => false));

it("waits for current reconciliation, inventory and key evidence", () => {
  bindHostRelayStatus((id, epoch) => id === host.id && epoch === host.connectionEpoch);
  expect(hostRelayStatus(host, now)).toBe("ready");
  expect(hostRelayStatus({ ...host, inventoryAcknowledgedEpoch: 2 }, now)).toBe("reconciling");
  expect(hostRelayStatus({ ...host, journalKeyAcknowledgedEpoch: 2 }, now)).toBe("reconciling");
  expect(hostRelayStatus({ ...host, journalKeyId: "old-key" }, now)).toBe("reconciling");
  expect(hostRelayStatus({ ...host, connectionEpoch: 4 }, now)).toBe("reconciling");
  bindHostRelayStatus(() => false);
  expect(hostRelayStatus(host, now)).toBe("reconciling");
});

it("does not advertise relay readiness for stale or update-only connections", () => {
  expect(hostRelayStatus({ ...host, lastHeartbeatAt: new Date(0) }, now)).toBe("stale");
  expect(hostRelayStatus({ ...host, relayUpdateOnly: true }, now)).toBe("update_only");
  expect(hostRelayStatus({ ...host, status: "DISCONNECTED" }, now)).toBe("offline");
});
