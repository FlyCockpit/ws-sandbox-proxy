import { describe, expect, it } from "vitest";
import { createIdleBackoff, type PollingQueryLike } from "./poll-backoff";

function makeQuery<T>(
  data: T | undefined,
  dataUpdatedAt: number,
  status: "pending" | "error" | "success" = "success",
): PollingQueryLike<T> {
  return { state: { data, dataUpdatedAt, status } };
}

describe("createIdleBackoff", () => {
  it("backs off exponentially on unchanged fetches and resets when data changes", () => {
    const interval = createIdleBackoff<{ count: number }>({
      baseMs: 15_000,
      maxMs: 120_000,
    });
    const q = makeQuery({ count: 1 }, 1000);
    expect(interval(q)).toBe(15_000);
    // Repeated evaluation of the same snapshot does not double-step.
    expect(interval(q)).toBe(15_000);

    // Consecutive unchanged polls double up to maxMs.
    Object.assign(q.state, { data: { count: 1 }, dataUpdatedAt: 2000 });
    expect(interval(q)).toBe(30_000);
    Object.assign(q.state, { data: { count: 1 }, dataUpdatedAt: 3000 });
    expect(interval(q)).toBe(60_000);
    Object.assign(q.state, { data: { count: 1 }, dataUpdatedAt: 4000 });
    expect(interval(q)).toBe(120_000);
    Object.assign(q.state, { data: { count: 1 }, dataUpdatedAt: 5000 });
    expect(interval(q)).toBe(120_000);

    // Meaningful change resets immediately to baseMs.
    Object.assign(q.state, { data: { count: 2 }, dataUpdatedAt: 6000 });
    expect(interval(q)).toBe(15_000);
  });

  it("uses busyMs while active and resumes idle backoff once settled", () => {
    const interval = createIdleBackoff<{ active: boolean }>({
      baseMs: 15_000,
      maxMs: 60_000,
      busyMs: 3_000,
      isBusy: (data) => Boolean(data?.active),
    });
    const q = makeQuery({ active: true }, 1000);
    expect(interval(q)).toBe(3_000);
    Object.assign(q.state, { data: { active: true }, dataUpdatedAt: 2000 });
    expect(interval(q)).toBe(3_000);

    // Settled: starts fresh at baseMs, then backs off on unchanged polls.
    Object.assign(q.state, { data: { active: false }, dataUpdatedAt: 3000 });
    expect(interval(q)).toBe(15_000);
    Object.assign(q.state, { data: { active: false }, dataUpdatedAt: 4000 });
    expect(interval(q)).toBe(30_000);
  });

  it("supports custom fingerprints and dynamic caps (e.g. connected vs offline hosts)", () => {
    type HostList = { connected: boolean; heartbeatAt: number };
    const interval = createIdleBackoff<HostList>({
      baseMs: 15_000,
      maxMs: 120_000,
      maxMsFor: (data) => (data?.connected ? 25_000 : 120_000),
      fingerprint: (data) => String(data?.connected ?? "none"),
    });
    const q = makeQuery<HostList>({ connected: true, heartbeatAt: 100 }, 1000);
    expect(interval(q)).toBe(15_000);
    // Heartbeat moved, but meaningful state is unchanged → backs off to 25 s cap.
    Object.assign(q.state, { data: { connected: true, heartbeatAt: 200 }, dataUpdatedAt: 2000 });
    expect(interval(q)).toBe(25_000);

    // Disconnect changes fingerprint → resets to baseMs, then backs off up to 120 s.
    Object.assign(q.state, { data: { connected: false, heartbeatAt: 200 }, dataUpdatedAt: 3000 });
    expect(interval(q)).toBe(15_000);
    Object.assign(q.state, { data: { connected: false, heartbeatAt: 200 }, dataUpdatedAt: 4000 });
    expect(interval(q)).toBe(30_000);
    Object.assign(q.state, { data: { connected: false, heartbeatAt: 200 }, dataUpdatedAt: 5000 });
    expect(interval(q)).toBe(60_000);
    Object.assign(q.state, { data: { connected: false, heartbeatAt: 200 }, dataUpdatedAt: 6000 });
    expect(interval(q)).toBe(120_000);
  });

  it("backs off on query errors, resets on recovery, and stops when enabled returns false", () => {
    const interval = createIdleBackoff<number>({
      baseMs: 15_000,
      maxMs: 120_000,
      enabled: (n) => n !== 0,
    });
    const q = makeQuery<number>(1, 1000, "success");
    expect(interval(q)).toBe(15_000);
    Object.assign(q.state, { status: "error", dataUpdatedAt: 1000, errorUpdatedAt: 1500 });
    expect(interval(q)).toBe(30_000);
    Object.assign(q.state, { status: "error", dataUpdatedAt: 1000, errorUpdatedAt: 2500 });
    expect(interval(q)).toBe(60_000);
    Object.assign(q.state, { status: "error", dataUpdatedAt: 1000, errorUpdatedAt: 3500 });
    expect(interval(q)).toBe(120_000);

    // Recovery with the same data resets backoff to baseMs instead of inheriting error backoff.
    Object.assign(q.state, { data: 1, status: "success", dataUpdatedAt: 4000 });
    expect(interval(q)).toBe(15_000);
    // Subsequent unchanged healthy poll backs off normally from baseMs.
    Object.assign(q.state, { data: 1, status: "success", dataUpdatedAt: 5000 });
    expect(interval(q)).toBe(30_000);

    Object.assign(q.state, { data: 0, status: "success", dataUpdatedAt: 6000 });
    expect(interval(q)).toBe(false);
  });
});
