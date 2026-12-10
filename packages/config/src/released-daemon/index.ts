import { readFileSync, writeFileSync } from "node:fs";
import record from "./released-daemon.json";
import wireCases from "./wire-cases.json";

export type Release = {
  version: string;
  tag: string;
  commit: string;
  hostCapabilities: readonly string[];
};
export type ReleaseRecord = { current: Release; previous: Release };

export const RELEASED_DAEMON: ReleaseRecord = record;
export type DaemonRole = "current" | "previous" | "main";
export const RELEASED_CASES = wireCases.pattern;
export const RELEASED_HELLO_PATTERN = wireCases.helloPattern;
export const RELEASED_CASE_NAMES = wireCases.names;
export const SERVER_CONTROL_REJECTION_LITERALS = wireCases.rejectionLiterals;

/** Expectations are release data, independent of helloHostCapabilities (the rule under test). */
export function expectedHostCapabilities(
  role: DaemonRole,
  mainCapabilities: readonly string[],
  releases: ReleaseRecord = RELEASED_DAEMON,
): readonly string[] {
  return role === "main" ? mainCapabilities : releases[role].hostCapabilities;
}

export function expectedMissingCapability(
  required: readonly string[],
  expected: readonly string[],
): string | null {
  return required.find((capability) => !expected.includes(capability)) ?? null;
}

/**
 * The recorded hello file of a role. The only computed path in the wire
 * suites' closure: `scripts/lib/wire-affected.ts` treats this whole directory
 * as their input, which is what it is.
 */
function helloFixtureUrl(role: DaemonRole): URL {
  const version = role === "main" ? "main" : RELEASED_DAEMON[role].version;
  return new URL(`./hello-${version}.json`, import.meta.url);
}

/** Raw wire JSON: parsing it here would hide schema drift and unknown keys. */
export function helloFixture(role: DaemonRole): unknown {
  return JSON.parse(readFileSync(helloFixtureUrl(role), "utf8"));
}

/** Write a normalized recorded hello (`--record`; never in CI). */
export function recordHelloFixture(role: DaemonRole, json: string): void {
  if (process.env.CI) throw new Error("Recording a hello is forbidden in CI");
  writeFileSync(helloFixtureUrl(role), json);
}

/**
 * Normalize identity/display, temporary paths and machine-derived update metadata.
 * Main is a development build: its version is volatile; capabilities must be advertised.
 * Incus-double capacity, policy revisions and ALL capability values stay intact.
 * Preserve unknown keys: adding or removing a field must fail the wire contract.
 */
export function normalizeRecordedHello(frame: unknown, role: DaemonRole = "current"): unknown {
  function visit(value: unknown, path: string[]): unknown {
    if (path.length === 1 && path[0] === "id") return "recorded-hello";
    const key = path.join(".");
    if (key === "daemon.label") return "Recorded host";
    if (key === "daemon.version" && role === "main") return "0.0.0-main";
    if (key === "update.method") return "unknown";
    if (key === "update.target") return "x86_64-unknown-linux-gnu";
    if (key === "update.underService") return false;
    if (key === "update.guardVersion") return null;
    if (typeof value === "string") {
      return value.replace(/\/(?:tmp|var\/tmp|private\/tmp)\/[^\s"']+/g, "/tmp/recorded");
    }
    if (Array.isArray(value)) {
      return value.map((entry, index) => visit(entry, [...path, `${index}`]));
    }
    if (value !== null && typeof value === "object") {
      return Object.fromEntries(
        Object.entries(value).map(([key, entry]) => [key, visit(entry, [...path, key])]),
      );
    }
    return value;
  }
  return visit(frame, []);
}
