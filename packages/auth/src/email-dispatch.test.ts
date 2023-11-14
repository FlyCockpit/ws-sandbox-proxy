import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const errorLog = vi.hoisted(() => vi.fn());
vi.spyOn(console, "error").mockImplementation(errorLog);

// Fresh module state per test: the dispatcher's pending set is module-level.
vi.resetModules();
const dispatchModule = await import("./email-dispatch");
const { dispatchAuthEmail, drainAuthEmails, pendingAuthEmailCount } = dispatchModule;

beforeEach(() => {
  errorLog.mockClear();
});

afterEach(async () => {
  await drainAuthEmails(0);
});

describe("dispatchAuthEmail", () => {
  it("returns while the task is still pending", async () => {
    let finish!: () => void;
    let ran = false;
    dispatchAuthEmail({
      label: "test.blocking",
      run: () =>
        new Promise<void>((resolve) => {
          ran = true;
          finish = resolve;
        }),
    });
    expect(ran).toBe(true);
    expect(pendingAuthEmailCount()).toBe(1);
    finish!();
    await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(0));
  });

  it("drain waits for a pending task to complete", async () => {
    let finish!: () => void;
    const settled: string[] = [];
    dispatchAuthEmail({
      label: "test.drain",
      run: () =>
        new Promise<void>((resolve) => {
          settled.push("started");
          finish = resolve;
        }),
    });
    expect(settled).toEqual(["started"]);
    const drained = drainAuthEmails(1000);
    finish!();
    await drained;
    expect(pendingAuthEmailCount()).toBe(0);
  });

  it("swallows and logs a rejection by error name, never its value", async () => {
    dispatchAuthEmail({
      label: "test.failing",
      run: () => Promise.reject(new Error("user@corp.test https://reset/url?token=secret")),
    });
    await drainAuthEmails(1000);
    await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(0));
    expect(errorLog).toHaveBeenCalledTimes(1);
    const line = String(errorLog.mock.calls[0]?.[0]);
    expect(line).toContain("test.failing");
    expect(line).toContain("Error");
    expect(line).not.toContain("user@corp.test");
    expect(line).not.toContain("token");
    expect(line).not.toContain("secret");
  });

  it("never leaves an unhandled rejection behind", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (error: unknown) => unhandled.push(error);
    process.on("unhandledRejection", onUnhandled);
    try {
      dispatchAuthEmail({
        label: "test.unhandled",
        run: () => Promise.reject(new TypeError("no map")),
      });
      await drainAuthEmails(1000);
      await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(0));
      // Let microtasks (and any unhandled-rejection dispatch) settle.
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("bounds drain by the timeout even when the task hangs, and cleans up once it settles", async () => {
    vi.useFakeTimers();
    try {
      let finish!: () => void;
      dispatchAuthEmail({
        label: "test.hanging",
        run: () => new Promise<void>((resolve) => (finish = resolve)),
      });
      const drained = drainAuthEmails(1000);
      expect(pendingAuthEmailCount()).toBe(1);
      await vi.advanceTimersByTimeAsync(1000);
      await drained;
      expect(pendingAuthEmailCount()).toBe(1);
      expect(errorLog).not.toHaveBeenCalled();
      // Once the hung send eventually settles, the dispatcher drops it.
      finish();
      await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(0));
    } finally {
      vi.useRealTimers();
    }
  });

  it("resolves drain immediately with no pending tasks", async () => {
    expect(pendingAuthEmailCount()).toBe(0);
    await drainAuthEmails(0);
  });

  it("tracks concurrent tasks and settles only completed ones", async () => {
    const first = { finish: () => {} };
    const second = { finish: () => {} };
    const hold = (slot: { finish: () => void }) =>
      new Promise<void>((resolve) => {
        slot.finish = resolve;
      });
    dispatchAuthEmail({ label: "test.a", run: () => hold(first) });
    dispatchAuthEmail({ label: "test.b", run: () => hold(second) });
    expect(pendingAuthEmailCount()).toBe(2);
    first.finish();
    await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(1));
    second.finish();
    await vi.waitFor(() => expect(pendingAuthEmailCount()).toBe(0));
    await drainAuthEmails(1000);
  });
});
