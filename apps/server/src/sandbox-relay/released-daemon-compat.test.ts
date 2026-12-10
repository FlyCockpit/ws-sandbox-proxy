import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveEffectiveGuestSudo } from "@wssp/api/sandbox/guest-sudo-policy";
import {
  admittedHostCapabilityEvidence,
  HOST_CAPABILITIES,
  helloHostCapabilities,
  helloHostCapabilityEvidence,
  MAIN_ONLY_HELLO_CAPABILITIES,
  MAIN_ONLY_HELLO_FIELDS,
  missingHostCapability,
  OPTIONAL_HELLO_CAPABILITIES,
  publishedImageCapabilities,
  runtimeBootsGuests,
  UNRELEASED_HOST_CAPABILITIES,
} from "@wssp/api/sandbox/host-capabilities";
import {
  expectedHostCapabilities,
  expectedMissingCapability,
  helloFixture,
  normalizeRecordedHello,
  RELEASED_CASE_NAMES,
  RELEASED_CASES,
  RELEASED_DAEMON,
  RELEASED_HELLO_PATTERN,
} from "@wssp/config/released-daemon";
import { knownRelayProtocolVersion, OPEN_EGRESS_POLICY } from "@wssp/sandbox-contracts";
import { describe, expect, it, vi } from "vitest";
import { resolveEffectiveEgress } from "../../../../packages/api/src/sandbox/egress-policy";
import releasedServer from "../../../../packages/config/src/released-server.json";
import { admittedImageFeatures } from "./inventory-reconcile";
import { classifyRelayHello, parseParsedDaemonControlFrame } from "./protocol";

vi.mock("@wssp/db", async () => {
  const { mockDeep } = await import("vitest-mock-extended");
  return { default: mockDeep<typeof import("@wssp/db").default>() };
});
vi.mock("@wssp/queue", () => ({ ensureRunnableJob: vi.fn() }));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("./session-manager.js", () => ({
  sandboxRelaySessionManager: {
    isHostConnected: vi.fn().mockReturnValue(true),
    dispatchOperation: vi.fn().mockReturnValue("sent"),
  },
}));

const mainCapabilities = HOST_CAPABILITIES.filter(
  (capability) => !UNRELEASED_HOST_CAPABILITIES.includes(capability),
);

for (const role of ["previous", "current", "main"] as const) {
  describe(`released daemon ${role}`, () => {
    const fixture = helloFixture(role);
    const parsed = classifyRelayHello(fixture, "1.0");
    // Do not silently drop a row whose fixture no longer parses.
    function hello() {
      if (parsed.kind !== "full") throw new Error(`${role}: ${JSON.stringify(parsed)}`);
      return parsed.hello;
    }
    const expected = expectedHostCapabilities(role, mainCapabilities);

    it("F1: server-extended hello parser preserves the whole recorded frame", () => {
      expect(
        parseParsedDaemonControlFrame(fixture, Buffer.byteLength(JSON.stringify(fixture)), "1.0"),
      ).toStrictEqual(fixture);
    });
    it("F2: hello is a full session, including the previous release", () => {
      expect(parsed.kind).toBe("full");
      expect(hello()).toStrictEqual(fixture);
    });
    it("F3: hello proves the explicit host capability verdict", () => {
      expect(helloHostCapabilities(hello().daemon)).toEqual(expected);
    });
    it("F4: stash then admission matches the release verdict for published requirements", () => {
      const daemon = hello().daemon;
      const admitted = admittedHostCapabilityEvidence(
        helloHostCapabilityEvidence(daemon),
        daemon.capabilities.runtimeKind,
      );
      expect(missingHostCapability(admitted, publishedImageCapabilities())).toBe(
        expectedMissingCapability(publishedImageCapabilities(), expected),
      );
    });
    it("F7: egress enforcement is advertised", () => {
      expect(hello().daemon.capabilities.egressPolicy).toBe(true);
    });
    it("F8: admission runtime boots guests", () => {
      expect(runtimeBootsGuests(hello().daemon.capabilities.runtimeKind)).toBe(true);
    });
    it("F9: hello and admitted image distribution support fetch", () => {
      const image = hello().daemon.capabilities.image;
      expect(image?.fetch).toBe(true);
      expect(
        admittedImageFeatures(
          { helloImage: image ?? null },
          { capBytes: 1024, usedBytes: 0, foreignUsedBytes: 0, captureStorageMarkers: [] },
        )?.fetch,
      ).toBe(true);
      expect(admittedImageFeatures({ helloImage: image ?? null }, undefined)).toBeNull();
    });
    it("F10: optional guestSudo and open egress serve own guests and degrade for others", () => {
      const caps = hello().daemon.capabilities;
      const sudoHost = {
        ownerId: "owner",
        guestSudo: caps.guestSudo === true,
        guestSudoForOthers: false,
      };
      expect(resolveEffectiveGuestSudo(true, sudoHost, "owner")).toEqual({
        effective: true,
        reason: null,
      });
      expect(resolveEffectiveGuestSudo(true, sudoHost, "other")).toEqual({
        effective: false,
        reason: "NODE_POLICY",
      });
      const host = { ownerId: "owner", egressOpen: caps.egress.open, openEgressForOthers: false };
      expect(resolveEffectiveEgress(OPEN_EGRESS_POLICY, host, "owner")).toMatchObject({
        effective: { policy: { mode: "open" } },
        reason: null,
      });
      expect(resolveEffectiveEgress(OPEN_EGRESS_POLICY, host, "other")).toMatchObject({
        effective: { policy: { mode: "allowlist" } },
        reason: "NODE_POLICY",
      });
      expect(resolveEffectiveGuestSudo(true, { ...sudoHost, guestSudo: false }, "owner")).toEqual({
        effective: false,
        reason: "HOST_UNSUPPORTED",
      });
      expect(
        resolveEffectiveEgress(OPEN_EGRESS_POLICY, { ...host, egressOpen: false }, "owner"),
      ).toMatchObject({
        effective: { policy: { mode: "allowlist" } },
        reason: "HOST_UNSUPPORTED",
      });
    });
    it("F11: exec/files use a known 1.0 relay protocol", () => {
      expect(hello().protocolVersion).toBe("1.0");
      expect(knownRelayProtocolVersion(hello().protocolVersion)).toBe(true);
    });
  });
}

it("C4: every released requirement has a released provider", () => {
  const current = classifyRelayHello(helloFixture("current"), "1.0");
  if (current.kind !== "full") throw new Error("Current released hello refused");
  const capabilities = RELEASED_DAEMON.current.hostCapabilities;
  expect(helloHostCapabilities(current.hello.daemon)).toEqual(capabilities);
  for (const capability of HOST_CAPABILITIES) {
    if (!UNRELEASED_HOST_CAPABILITIES.includes(capability)) {
      expect(capabilities).toContain(capability);
    }
  }
  expect(publishedImageCapabilities().length).toBeGreaterThan(0);
  for (const capability of publishedImageCapabilities()) {
    expect(UNRELEASED_HOST_CAPABILITIES).not.toContain(capability);
    expect(capabilities).toContain(capability);
  }
});

it("C2: the released-server matrix includes the current release with the same tag and commit", () => {
  const { version, tag, commit } = RELEASED_DAEMON.current;
  expect(releasedServer.releases).toContainEqual({ version, tag, commit });
  for (const release of releasedServer.releases)
    for (const role of ["current", "previous"] as const) {
      const daemon = RELEASED_DAEMON[role];
      if (daemon.version === release.version)
        expect({ tag: daemon.tag, commit: daemon.commit }).toEqual({
          tag: release.tag,
          commit: release.commit,
        });
    }
});

it("C2/C5: pinned release versions are final, ordered and match the recorded hellos", () => {
  for (const role of ["current", "previous"] as const) {
    const release = RELEASED_DAEMON[role];
    expect(release.version).toMatch(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);
    expect(release.tag).toBe(`v${release.version}`);
    expect(release.commit).toMatch(/^[a-f0-9]{40}$/);
    const parsed = classifyRelayHello(helloFixture(role), "1.0");
    if (parsed.kind !== "full") throw new Error(`${role}: hello refused`);
    expect(parsed.hello.daemon.version).toBe(release.version);
  }
  const current = RELEASED_DAEMON.current.version.split(".").map(Number);
  const previous = RELEASED_DAEMON.previous.version.split(".").map(Number);
  const firstDifferent = current.findIndex((part, index) => part !== previous[index]);
  expect(firstDifferent).toBeGreaterThanOrEqual(0);
  expect(current[firstDifferent]).toBeGreaterThan(previous[firstDifferent]!);
});

it("C2: normalization preserves unknown keys and every capability value", () => {
  const parsed = classifyRelayHello(helloFixture("main"), "1.0");
  if (parsed.kind !== "full") throw new Error("Main hello refused");
  const original = parsed.hello;
  const extended = { ...original, future: { enabled: true, path: "/tmp/random/file" } };
  expect(normalizeRecordedHello(extended)).toEqual({
    ...original,
    future: { enabled: true, path: "/tmp/recorded" },
  });
  expect(normalizeRecordedHello(normalizeRecordedHello(extended))).toEqual(
    normalizeRecordedHello(extended),
  );
});

it("C6: the single wire selector includes the contract and all five sampled paths", () => {
  const source = readFileSync(new URL("./cancel-wire.contract.test.ts", import.meta.url), "utf8");
  const names = [...source.matchAll(/\bit\(\s*"([^"\n]+)"/g)].map((match) => match[1]!);
  // Expand C14 from the actual it.each list; renaming or removing its row must fail.
  const c14 = /it\.each\(\[([^\]]+)\]\)\(\s*"(C14 [^"\n]+)"/.exec(source);
  expect(c14).not.toBeNull();
  for (const match of c14![1]!.matchAll(/"([^"\n]+)"/g)) {
    names.push(c14![2]!.replace("%s", match[1]!));
  }
  const selected = names.filter((name) => new RegExp(RELEASED_CASES).test(name));
  expect(selected.sort()).toEqual([...RELEASED_CASE_NAMES].sort());
  expect(selected.filter((name) => new RegExp(RELEASED_HELLO_PATTERN).test(name))).toHaveLength(1);
  expect(selected.filter((name) => name.startsWith("released daemon:"))).toHaveLength(2);
});

it("C5: immutable hello-1.4.1 remains a permanent negative vector after role rollover", () => {
  const fixture: unknown = JSON.parse(
    readFileSync(
      new URL("../../../../packages/config/src/released-daemon/hello-1.4.1.json", import.meta.url),
      "utf8",
    ),
  );
  const parsed = classifyRelayHello(fixture, "1.0");
  if (parsed.kind !== "full") throw new Error("1.4.1 hello refused");
  expect(helloHostCapabilities(parsed.hello.daemon)).toEqual([]);
});

it("C2: rotating releases preserves version-specific expectations across all matrix consumers", () => {
  const main = classifyRelayHello(helloFixture("main"), "1.0");
  if (main.kind !== "full") throw new Error("Main hello refused");
  const rotated = {
    previous: RELEASED_DAEMON.current,
    current: {
      version: "999.0.0",
      tag: "v999.0.0",
      commit: "a".repeat(40),
      hostCapabilities: mainCapabilities,
    },
  };
  const fixtures = {
    previous: helloFixture("current"),
    current: { ...main.hello, daemon: { ...main.hello.daemon, version: rotated.current.version } },
    main: main.hello,
  };
  expect(expectedHostCapabilities("previous", mainCapabilities, rotated)).toEqual(
    expectedHostCapabilities("current", mainCapabilities),
  );
  for (const role of ["previous", "current", "main"] as const) {
    const parsed = classifyRelayHello(fixtures[role], "1.0");
    if (parsed.kind !== "full") throw new Error(`${role}: rotated hello refused`);
    const expected = expectedHostCapabilities(role, mainCapabilities, rotated);
    expect(helloHostCapabilities(parsed.hello.daemon)).toEqual(expected);
    const admitted = admittedHostCapabilityEvidence(
      helloHostCapabilityEvidence(parsed.hello.daemon),
      parsed.hello.daemon.capabilities.runtimeKind,
    );
    expect(missingHostCapability(admitted, publishedImageCapabilities())).toBe(
      expectedMissingCapability(publishedImageCapabilities(), expected),
    );
  }
});

function recordedHello(role: "current" | "main") {
  const parsed = classifyRelayHello(helloFixture(role), "1.0");
  if (parsed.kind !== "full") throw new Error(`${role}: hello refused`);
  return parsed.hello;
}

it("C4: main-only hello keys have an explicit absence rule", () => {
  const main = recordedHello("main");
  const current = recordedHello("current");
  const additions = (next: object, released: object) =>
    Object.keys(next)
      .filter((key) => !Object.hasOwn(released, key))
      .sort();
  expect(additions(main, current)).toEqual(Object.keys(MAIN_ONLY_HELLO_FIELDS).sort());
  expect(additions(main.daemon.capabilities, current.daemon.capabilities)).toEqual(
    Object.keys(MAIN_ONLY_HELLO_CAPABILITIES).sort(),
  );
  for (const rule of [
    ...Object.values(MAIN_ONLY_HELLO_FIELDS),
    ...Object.values(MAIN_ONLY_HELLO_CAPABILITIES),
    ...Object.values(OPTIONAL_HELLO_CAPABILITIES),
  ]) {
    expect(rule.length).toBeGreaterThan(0);
  }
});

it("C4: every server hello capability read and stash key has recorded evidence or an absence rule", () => {
  const root = fileURLToPath(new URL("../../../../", import.meta.url));
  const allowed = new Set([
    ...Object.keys(recordedHello("current").daemon.capabilities),
    ...Object.keys(MAIN_ONLY_HELLO_CAPABILITIES),
    ...Object.keys(OPTIONAL_HELLO_CAPABILITIES),
  ]);
  function scan(dir: string) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) scan(path);
      else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
        // Lexical guard, not a TS parser: direct dot/optional-dot reads only. Destructuring,
        // computed keys and aliases need review. Exclude strings/comments and Map method calls
        // (the action registry also has a `capabilities.get`, unrelated to daemon hello).
        const source = readFileSync(path, "utf8").replace(
          /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g,
          " ",
        );
        for (const match of source.matchAll(
          /\bcapabilities\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)\b(?!\s*\()/g,
        )) {
          expect(allowed.has(match[1]!), `${path}: capabilities.${match[1]}`).toBe(true);
        }
      }
    }
  }
  scan(join(root, "apps/server/src/sandbox-relay"));
  scan(join(root, "packages/api/src/sandbox"));
  const stash = readFileSync(new URL("./host-hello.ts", import.meta.url), "utf8");
  const features = stash.slice(
    stash.indexOf("daemonFeatures: {"),
    stash.indexOf("imageCacheCapBytes:"),
  );
  for (const match of features.matchAll(/\bhello([A-Z]\w*)\s*:/g)) {
    const suffix = match[1]!;
    const key = suffix[0]!.toLowerCase() + suffix.slice(1);
    expect(allowed.has(key), `daemonFeatures.hello${suffix}`).toBe(true);
  }
});

it("C2: machine update metadata and only main's version are normalized without hiding keys", () => {
  const original = recordedHello("main");
  const machine = {
    ...original,
    daemon: { ...original.daemon, version: "999.0.0" },
    update: {
      ...original.update,
      method: "cargo",
      target: "aarch64-unknown-linux-gnu",
      underService: true,
      guardVersion: 99,
      futureUpdateKey: true,
    },
  };
  const expected = {
    ...original,
    update: { ...original.update, futureUpdateKey: true },
  };
  expect(normalizeRecordedHello(machine, "main")).toEqual(expected);
  expect(normalizeRecordedHello(machine, "current")).toEqual({
    ...expected,
    daemon: machine.daemon,
  });
  const withoutUpdate = { ...original };
  delete withoutUpdate.update;
  expect(normalizeRecordedHello(withoutUpdate, "main")).toEqual(withoutUpdate);
});
