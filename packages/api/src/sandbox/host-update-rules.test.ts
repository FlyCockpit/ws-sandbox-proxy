import { helloUpdateSchema, RELEASE_GUARD_VERSION } from "@wssp/sandbox-contracts";
import { expect, it } from "vitest";
import type { HostUpdateFacts, HostUpdateRelease } from "./host-update-rules";
import {
  cleanHostUpdateDetail,
  compareHostVersions,
  hostUpdateBadge,
  hostUpdateBlockedReason,
  hostUpdateDeadline,
  hostUpdateProgressAllowed,
  orderHostUpdateBatch,
} from "./host-update-rules";

const update = helloUpdateSchema.parse({
  channel: 1,
  remote: "allowed",
  method: "self-replace",
  underService: true,
  target: "x86_64-unknown-linux-musl",
  guardVersion: RELEASE_GUARD_VERSION,
  pendingAction: null,
});
const row: HostUpdateFacts = {
  userId: "u",
  status: "CONNECTED",
  lastHeartbeatAt: new Date(),
  deletionRequestedAt: null,
  connectionEpoch: 1,
  daemonVersion: "1.0.0",
  daemonUpdate: update,
  remoteUpdatePolicy: "ALLOWED",
};
const live = { connectionEpoch: 1, update };
const release: HostUpdateRelease = {
  version: "1.1.0",
  available: true,
  artifacts: { [update.target]: "a".repeat(64) },
  digest: "digest",
};
it("admits only owned-current-session online, opted-in, supported hosts needing a published release", () => {
  expect(hostUpdateBlockedReason(row, live, release, false)).toBeNull();
  expect(
    hostUpdateBlockedReason({ ...row, lastHeartbeatAt: new Date(0) }, live, release, false),
  ).toBe("host_offline");
  expect(hostUpdateBlockedReason(row, null, release, false)).toBe("host_offline");
  expect(hostUpdateBlockedReason({ ...row, status: "DISCONNECTED" }, live, release, false)).toBe(
    "host_offline",
  );
  expect(hostUpdateBlockedReason(row, { ...live, connectionEpoch: 2 }, release, false)).toBe(
    "host_offline",
  );
  expect(hostUpdateBlockedReason(row, { ...live, update: null }, release, false)).toBe(
    "update_only_unavailable",
  );
  expect(hostUpdateBlockedReason({ ...row, remoteUpdatePolicy: "OFF" }, live, release, false)).toBe(
    "opted_out",
  );
  for (const changed of [{ remote: "off" }, { method: "cargo" }, { underService: false }]) {
    const ad = helloUpdateSchema.parse({ ...update, ...changed });
    expect(
      hostUpdateBlockedReason(
        { ...row, daemonUpdate: ad },
        { ...live, update: ad },
        release,
        false,
      ),
    ).not.toBeNull();
  }
  expect(hostUpdateBlockedReason({ ...row, daemonVersion: "1.1.0" }, live, release, false)).toBe(
    "already_current",
  );
  expect(hostUpdateBlockedReason({ ...row, daemonVersion: "2.0.0" }, live, release, false)).toBe(
    "downgrade",
  );
  expect(hostUpdateBlockedReason({ ...row, daemonVersion: "dev" }, live, release, false)).toBe(
    "version_mismatch",
  );
  expect(hostUpdateBlockedReason(row, live, { ...release, artifacts: {} }, false)).toBe(
    "release_unavailable",
  );
  expect(
    hostUpdateBlockedReason(
      { ...row, daemonUpdate: { ...update, target: "constructor" } },
      { ...live, update: { ...update, target: "constructor" } },
      release,
      false,
    ),
  ).toBe("update_only_unavailable");
  expect(hostUpdateBlockedReason(row, live, release, true)).toBe("in_progress");
});
it("compares prereleases numerically and ignores build metadata", () => {
  for (const [a, b] of [
    ["1.0.0", "1.1.0"],
    ["1.1.0-rc.2", "1.1.0-rc.10"],
    ["1.1.0-rc.1", "1.1.0"],
    ["1.1.0-1", "1.1.0-a"],
  ]) {
    expect(compareHostVersions(a!, b!)).toBe(-1);
    expect(compareHostVersions(b!, a!)).toBe(1);
  }
  expect(compareHostVersions("1.0.0+a", "1.0.0+b")).toBe(0);
  expect(compareHostVersions("1.0", "1.0.0")).toBeNull();
});
it("moves phases only forward, including final recovery from timeout", () => {
  expect(hostUpdateProgressAllowed("REQUESTED", "VERIFYING")).toBe(true);
  expect(hostUpdateProgressAllowed("VERIFYING", "DOWNLOADING")).toBe(false);
  expect(hostUpdateProgressAllowed("VERIFYING", "VERIFYING")).toBe(false);
  expect(hostUpdateProgressAllowed("VERIFYING", "FAILED")).toBe(true);
  expect(hostUpdateProgressAllowed("TIMED_OUT", "CONFIRMED")).toBe(true);
  expect(hostUpdateProgressAllowed("TIMED_OUT", "REFUSED")).toBe(false);
  expect(hostUpdateProgressAllowed("TIMED_OUT", "FAILED")).toBe(true);
  expect(hostUpdateProgressAllowed("TIMED_OUT", "ROLLED_BACK")).toBe(true);
  expect(hostUpdateProgressAllowed("TIMED_OUT", "RESTARTING")).toBe(false);
  expect(hostUpdateProgressAllowed("CONFIRMED", "FAILED")).toBe(false);
});
it("bounds deadlines by phase and sanitizes control/format text", () => {
  const now = new Date(0);
  expect(hostUpdateDeadline("REQUESTED", 180, now)?.getTime()).toBe(120000);
  expect(hostUpdateDeadline("VERIFYING", 180, now)?.getTime()).toBe(1200000);
  expect(hostUpdateDeadline("QUIESCING", 180, now)?.getTime()).toBe(3720000);
  expect(hostUpdateDeadline("QUIESCING", 180, now, 600)?.getTime()).toBe(720000);
  expect(hostUpdateDeadline("QUIESCING", 180, now, 9000)?.getTime()).toBe(3720000);
  expect(hostUpdateDeadline("SWAPPED", 180, now)?.getTime()).toBe(300000);
  expect(hostUpdateDeadline("FAILED", 180, now)).toBeNull();
  expect(cleanHostUpdateDetail("a\u0000b\u202ec\n")).toBe("abc");
  expect(cleanHostUpdateDetail("x".repeat(3000))).toHaveLength(2000);
});
it("canaries the fewest running sandboxes, with deterministic ties", () => {
  expect(
    orderHostUpdateBatch([
      { id: "c", label: "C", liveCount: 2 },
      { id: "b", label: "B", liveCount: 0 },
      { id: "a", label: "A", liveCount: 0 },
    ]),
  ).toEqual(["a", "b", "c"]);
});

it.each([
  [null, "manual"],
  [{ ...update, target: "aarch64-apple-darwin" }, "manual"],
  [{ ...update, method: "cargo" as const }, "manual"],
  [{ ...update, method: "homebrew" as const }, "manual"],
  [{ ...update, method: "unknown" as const }, "manual"],
  [{ ...update, underService: false }, "manual"],
  [{ ...update, disabled: true, remote: "off" as const }, "disabled"],
  [{ ...update, remote: "off" as const }, "opted_out"],
  [{ ...update, guardVersion: 0 }, "guard"],
  [update, "available"],
] as const)("classifies advertisement %j with the specific badge %s", (ad, badge) => {
  expect(hostUpdateBadge(ad, "ALLOWED")).toBe(badge);
  if (badge === "manual" || badge === "disabled" || badge === "opted_out") {
    expect(
      hostUpdateBlockedReason(
        { ...row, daemonUpdate: ad },
        { ...live, update: ad },
        release,
        false,
      ),
    ).not.toBeNull();
  }
});
it("uses disabled from either the stored or live advertisement and keeps policy OFF explicit", () => {
  const disabled = {
    ...update,
    disabled: true,
    disabledReason: "state unavailable",
    remote: "off" as const,
  };
  expect(hostUpdateBlockedReason({ ...row, daemonUpdate: disabled }, live, release, false)).toBe(
    "disabled",
  );
  expect(hostUpdateBlockedReason(row, { ...live, update: disabled }, release, false)).toBe(
    "disabled",
  );
  expect(hostUpdateBadge(update, "OFF")).toBe("opted_out");
  expect(
    hostUpdateBadge(update, "ALLOWED", {
      ...release,
      artifacts: { "aarch64-unknown-linux-musl": "b".repeat(64) },
    }),
  ).toBeNull();
  expect(hostUpdateBadge(update, "ALLOWED", release)).toBe("available");
});
