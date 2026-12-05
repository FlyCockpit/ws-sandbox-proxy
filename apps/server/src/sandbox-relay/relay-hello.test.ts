import { expect, it, vi } from "vitest";

vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep<typeof import("@wssp/db").default>(),
}));
vi.mock("@wssp/env/server", () => ({ env: {} }));

import hello from "../../../../crates/sandbox-protocol/fixtures/control_hello_daemon.json";
import updates from "../../../../crates/sandbox-protocol/fixtures/control_host_update.json";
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
