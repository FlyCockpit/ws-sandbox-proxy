import { expect, it, vi } from "vitest";

vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep<typeof import("@wssp/db").default>(),
}));
vi.mock("@wssp/env/server", () => ({ env: {} }));

import hello from "../../../../crates/sandbox-protocol/fixtures/control_hello_daemon.json";
import updates from "../../../../crates/sandbox-protocol/fixtures/control_host_update.json";
import released from "../../../../crates/sandbox-protocol/fixtures/released_server_hello.json";
import { classifyRelayHello } from "./protocol.js";

it.each(["1.1", "2.0"])(
  "classifies 1.0 with a frozen channel as update-only against %s",
  (current) => {
    expect(classifyRelayHello(updates.frozenHello[0], current).kind).toBe("update_only");
    expect(classifyRelayHello(hello, current)).toEqual({ kind: "refuse", reason: "unsupported" });
    expect(
      classifyRelayHello({ ...updates.frozenHello[0], protocolVersion: "3.0" }, current),
    ).toEqual({ kind: "refuse", reason: "newer_than_server" });
  },
);
it("requires strict current hello but ignores unrelated fields for older protocols", () => {
  expect(classifyRelayHello(hello, "1.0").kind).toBe("full");
  expect(classifyRelayHello({ ...hello, unexpected: true }, "1.0").kind).toBe("refuse");
  expect(classifyRelayHello(updates.frozenHello[0], "1.0").kind).toBe("refuse");
});
it.each(["0.9", "01.0", "1.00", "1.0\n", "banana", "1", "-1.0", "99999999999999999.0"])(
  "fails closed for unknown version %s",
  (protocolVersion) => {
    expect(classifyRelayHello({ ...updates.frozenHello[0], protocolVersion }, "2.0")).toEqual({
      kind: "refuse",
      reason: "unsupported",
    });
  },
);

// Servers from 1.6 on (invariant: a newer daemon never locks itself out of an
// older server) drop unknown `daemon.capabilities` keys instead of refusing the
// hello. Dropped keys never reach the parsed hello, so they grant nothing.
it("drops unknown capability keys and keeps every other part of the hello strict", () => {
  const withCapabilities = (extra: Record<string, unknown>, drop?: string) => {
    const capabilities: Record<string, unknown> = { ...hello.daemon.capabilities, ...extra };
    if (drop) delete capabilities[drop];
    return { ...hello, daemon: { ...hello.daemon, capabilities } };
  };
  const future = withCapabilities({
    futureFeature: true,
    futureLimits: { max: 3 },
    hostTerminalFuture: "grant",
  });
  const parsed = classifyRelayHello(future, "1.0");
  expect(parsed.kind).toBe("full");
  if (parsed.kind !== "full") return;
  expect(parsed.hello).toEqual((classifyRelayHello(hello, "1.0") as typeof parsed).hello);
  for (const key of ["futureFeature", "futureLimits", "hostTerminalFuture"])
    expect(Object.hasOwn(parsed.hello.daemon.capabilities, key)).toBe(false);

  // Prototype keys from JSON are dropped like any other unknown key.
  const raw = JSON.parse(
    JSON.stringify(hello).replace(
      '"capabilities":{',
      '"capabilities":{"__proto__":{"hostCommands":true},"constructor":{"prototype":{"x":1}},',
    ),
  );
  const prototype = classifyRelayHello(raw, "1.0");
  expect(prototype.kind).toBe("full");
  if (prototype.kind === "full") {
    const capabilities = prototype.hello.daemon.capabilities as Record<string, unknown>;
    expect(capabilities.hostCommands).toBeUndefined();
    expect(Object.hasOwn(capabilities, "constructor")).toBe(false);
    expect(({} as Record<string, unknown>).hostCommands).toBeUndefined();
  }

  // Unknown keys inside a nested capability object are dropped the same way.
  const nested = classifyRelayHello(
    withCapabilities({ egress: { open: false, guard: false, extra: 1 } }),
    "1.0",
  );
  expect(nested.kind).toBe("full");
  if (nested.kind === "full")
    expect(nested.hello.daemon.capabilities.egress).toEqual({ open: false, guard: false });

  // Known keys stay validated; required keys stay required.
  for (const bad of [
    withCapabilities({ futureFeature: true }, "censusEntryResults"),
    withCapabilities({ futureFeature: true, bootIdentity: 2 }),
    withCapabilities({ futureFeature: true, egress: { open: "yes", guard: false, extra: 1 } }),
    withCapabilities({ futureFeature: true, hostCommands: true }),
    withCapabilities({ futureFeature: true, protocolVersion: "1.1" }),
    { ...hello, futureTopLevel: true },
    { ...hello, daemon: { ...hello.daemon, futureDaemonField: true } },
  ])
    expect(classifyRelayHello(bad, "1.0")).toEqual({ kind: "refuse", reason: "unsupported" });
});

// The daemon's maximal hellos (crates/sandbox-protocol/tests/released_server_hello.rs):
// this server accepts both dialects and keeps every capability of the hello2
// ones. `pnpm test:released-server` checks the released server's side.
it("accepts the daemon's maximal hellos in both dialects without losing a capability", () => {
  for (const sent of [...released.hello2, ...released.strict]) {
    const verdict = classifyRelayHello(sent, "1.0");
    expect(verdict.kind).toBe("full");
    if (verdict.kind === "full")
      expect(verdict.hello.daemon.capabilities).toEqual(sent.daemon.capabilities);
  }
});
