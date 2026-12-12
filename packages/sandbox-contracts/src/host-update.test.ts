import { describe, expect, it } from "vitest";
import type { z } from "zod";
import hello from "../../../crates/sandbox-protocol/fixtures/control_hello_daemon.json";
import fixtures from "../../../crates/sandbox-protocol/fixtures/control_host_update.json";
import guard from "../../../crates/sandbox-protocol/fixtures/release_guard_version.json";
import {
  compareReleaseVersions,
  frozenRelayHelloSchema,
  helloUpdateOnlySchema,
  helloUpdateSchema,
  hostUpdateAckSchema,
  hostUpdateHeartbeatPongSchema,
  hostUpdateHeartbeatSchema,
  hostUpdateOfferSchema,
  hostUpdateProgressSchema,
  hostUpdateStateSchema,
  RELEASE_GUARD_VERSION,
  UPDATE_CHANNEL_VERSION,
  updateVersionSchema,
} from "./host-update";
import { hostHelloV11Schema } from "./vm-size";

it.each([64, 65, 99])("orders %i-character releases for daemon registration", (length) => {
  const prerelease = `1.6.1-${"a".repeat(length - 6)}`;
  expect(compareReleaseVersions(prerelease, prerelease)).toBe(0);
  expect(compareReleaseVersions("1.6.0", prerelease)).toBe(-1);
  expect(compareReleaseVersions(`${prerelease.slice(0, -1)}b`, prerelease)).toBe(1);
  expect(updateVersionSchema.safeParse(prerelease).success).toBe(length <= 64);
});

describe("frozen host update channel", () => {
  it("pins the update and release guard versions to the Rust fixtures", () => {
    expect(UPDATE_CHANNEL_VERSION).toBe(fixtures.updateChannelVersion);
    expect(RELEASE_GUARD_VERSION).toBe(guard.releaseGuardVersion);
  });
  const schemas: Record<string, z.ZodType> = {
    helloUpdate: helloUpdateSchema,
    frozenHello: frozenRelayHelloSchema,
    helloUpdateOnly: helloUpdateOnlySchema,
    offer: hostUpdateOfferSchema,
    offerIgnoredFields: hostUpdateOfferSchema,
    ack: hostUpdateAckSchema,
    progress: hostUpdateProgressSchema,
    heartbeat: hostUpdateHeartbeatSchema,
    heartbeatPong: hostUpdateHeartbeatPongSchema,
    state: hostUpdateStateSchema,
  };
  // Discover all fixture groups, including boundary groups added by Rust.
  for (const [name, cases] of Object.entries(fixtures)) {
    if (!Array.isArray(cases)) continue;
    const valid = !name.startsWith("invalid");
    const base = valid ? name : name.slice(7).replace(/^./, (c) => c.toLowerCase());
    const schema = schemas[base];
    if (!schema) throw new Error(`Unmapped update fixture group: ${name}`);
    for (const [index, frame] of cases.entries())
      it(`${name}[${index}]`, () => expect(schema.safeParse(frame).success).toBe(valid));
  }
  it("pins hello IDs and connection epochs to frozen bounds", () => {
    for (const [length, valid] of [
      [128, true],
      [129, false],
    ] as const)
      expect(
        frozenRelayHelloSchema.safeParse({ ...fixtures.frozenHello[0], id: "h".repeat(length) })
          .success,
      ).toBe(valid);
    for (const [count, valid] of [
      [64, true],
      [65, false],
    ] as const)
      expect(
        frozenRelayHelloSchema.safeParse({ ...fixtures.frozenHello[0], id: "😀".repeat(count) })
          .success,
      ).toBe(valid);
    for (const [connectionEpoch, valid] of [
      [2147483647, true],
      [2147483648, false],
    ] as const)
      expect(
        helloUpdateOnlySchema.safeParse({ ...fixtures.helloUpdateOnly[0], connectionEpoch })
          .success,
      ).toBe(valid);
  });
  it("bounds progress detail in UTF-16 code units", () => {
    for (const [count, valid] of [
      [1000, true],
      [1001, false],
    ] as const)
      expect(
        hostUpdateProgressSchema.safeParse({ ...fixtures.progress[0], detail: "😀".repeat(count) })
          .success,
      ).toBe(valid);
  });
  it.each(["hostId", "version"] as const)("bounds frozen daemon.%s in UTF-16 units", (key) => {
    for (const [value, valid] of [
      ["h".repeat(128), true],
      ["h".repeat(129), false],
      ["😀".repeat(64), true],
      [`${"😀".repeat(64)}h`, false],
    ] as const)
      expect(
        frozenRelayHelloSchema.safeParse({
          ...fixtures.frozenHello[0],
          daemon: { hostId: "h", [key]: value },
        }).success,
      ).toBe(valid);
  });
  it("ignores every heartbeat field outside the frozen subset", () => {
    expect(
      hostUpdateHeartbeatSchema.parse({
        type: "heartbeat",
        id: "hb",
        sentAt: "future timestamp",
        policyReconciler: { future: [null, { shape: true }] },
        connectionEpoch: "unknown future shape",
      }),
    ).toEqual({ type: "heartbeat", id: "hb", sentAt: "future timestamp" });
  });
  it("allows @ in the structured guard path but refuses spaces", () => {
    for (const [directory, valid] of [
      ["user@host", true],
      ["user host", false],
    ] as const)
      expect(
        helloUpdateSchema.safeParse({
          ...fixtures.helloUpdate[1],
          pendingAction: {
            ...fixtures.helloUpdate[1]!.pendingAction,
            binary: `/home/${directory}/wssp-1.1.0`,
            version: "1.1.0",
          },
        }).success,
      ).toBe(valid);
  });
  it.each([frozenRelayHelloSchema, helloUpdateOnlySchema])(
    "bounds numeric major.minor protocol versions",
    (schema) => {
      const frame =
        schema === frozenRelayHelloSchema ? fixtures.frozenHello[0] : fixtures.helloUpdateOnly[0];
      for (const [protocolVersion, valid] of [
        ["", false],
        ["2.0", true],
        ["1", false],
        ["1.1.0", false],
        ["a.b", false],
        ["12345678901234.1", true],
        ["123456789012345.1", false],
        ["1234567890123456.1", false],
      ] as const)
        expect(schema.safeParse({ ...frame, protocolVersion }).success).toBe(valid);
    },
  );
  it("bounds pong IDs and receivedAt in UTF-16 units", () => {
    for (const [id, receivedAt, valid] of [
      ["", "now", false],
      ["h".repeat(129), "now", false],
      ["😀".repeat(64), "x".repeat(64), true],
      ["😀".repeat(64) + "h", "now", false],
      ["h", "", false],
      ["h", "x".repeat(65), false],
      ["h", "😀".repeat(32), true],
      ["h", "😀".repeat(32) + "x", false],
    ] as const)
      expect(
        hostUpdateHeartbeatPongSchema.safeParse({ type: "heartbeat.pong", id, receivedAt }).success,
      ).toBe(valid);
  });
  it.each([helloUpdateSchema, hostUpdateStateSchema])(
    "preserves disabled state and bounds its optional reason",
    (schema) => {
      for (const [disabledReason, valid] of [
        [undefined, true],
        ["state unavailable", true],
        ["x".repeat(200), true],
        ["x".repeat(201), false],
        ["😀".repeat(100), true],
        ["😀".repeat(101), false],
      ] as const) {
        const update = { ...fixtures.helloUpdate[0], disabled: true, disabledReason };
        const parsed = schema.safeParse(
          schema === helloUpdateSchema ? update : { type: "host.update.state", update },
        );
        expect(parsed.success).toBe(valid);
        if (parsed.success)
          expect("update" in parsed.data ? parsed.data.update : parsed.data).toMatchObject({
            disabled: true,
            ...(disabledReason === undefined ? {} : { disabledReason }),
          });
      }
    },
  );
  it("accepts dotted and uppercase Unix users while rejecting leading punctuation", () => {
    for (const [daemonUser, valid] of [
      ["host.user", true],
      ["Host.User-1", true],
      ["_host", true],
      ["-x", false],
      [".x", false],
      ["a".repeat(33), false],
    ] as const)
      expect(
        helloUpdateSchema.safeParse({
          ...fixtures.helloUpdate[1],
          pendingAction: { ...fixtures.helloUpdate[1]!.pendingAction, daemonUser },
        }).success,
      ).toBe(valid);
  });
  it("strips unknown channel keys at every level and defaults omitted nullable fields", () => {
    const update = helloUpdateSchema.parse({
      ...fixtures.helloUpdate[1],
      future: true,
      pendingAction: { ...fixtures.helloUpdate[1]!.pendingAction, future: true },
    });
    expect(update).not.toHaveProperty("future");
    expect(update.pendingAction).not.toHaveProperty("future");
    expect(helloUpdateSchema.parse(fixtures.helloUpdate[2])).toMatchObject({
      guardVersion: null,
      pendingAction: null,
    });
    expect(hostUpdateOfferSchema.parse(fixtures.offerIgnoredFields[0])).not.toHaveProperty(
      "artifactUrl",
    );
    for (const [schema, frame] of [
      [helloUpdateOnlySchema, fixtures.helloUpdateOnly[0]],
      [hostUpdateAckSchema, fixtures.ack[0]],
      [hostUpdateProgressSchema, fixtures.progress[0]],
      [hostUpdateStateSchema, fixtures.state[0]],
    ] as const)
      expect(schema.parse({ ...frame, future: true })).not.toHaveProperty("future");
  });
  it("accepts nullable optional channel fields as omission", () => {
    expect(
      hostUpdateProgressSchema.safeParse({ ...fixtures.progress[0], reason: null, detail: null })
        .success,
    ).toBe(true);
    expect(
      hostUpdateHeartbeatSchema.safeParse({ type: "heartbeat", id: "hb", sentAt: null }).success,
    ).toBe(true);
    expect(
      frozenRelayHelloSchema.safeParse({
        ...fixtures.frozenHello[0],
        daemon: { hostId: "h", version: null },
      }).success,
    ).toBe(true);
    expect(hostHelloV11Schema.safeParse({ ...hello, update: null }).success).toBe(true);
    const withNullDisabled = helloUpdateSchema.parse({
      ...fixtures.helloUpdate[0],
      disabled: null,
      disabledReason: null,
    });
    expect(withNullDisabled.disabled).toBeUndefined();
  });
  it("keeps strict full hello while accepting an optional update advertisement", () => {
    expect(
      hostHelloV11Schema.safeParse({ ...hello, update: fixtures.helloUpdate[2] }).success,
    ).toBe(true);
    expect(hostHelloV11Schema.safeParse({ ...hello, unknown: true }).success).toBe(false);
  });
  it("allows unrelated frozen hello fields on the daemon and envelope", () => {
    expect(
      frozenRelayHelloSchema.safeParse({
        ...fixtures.frozenHello[0],
        daemon: { ...fixtures.frozenHello[0]!.daemon, future: true },
      }).success,
    ).toBe(true);
  });
});
