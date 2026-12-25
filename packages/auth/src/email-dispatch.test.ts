import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const errorLog = vi.hoisted(() => vi.fn());
const warnLog = vi.hoisted(() => vi.fn());
vi.spyOn(console, "error").mockImplementation(errorLog);
vi.spyOn(console, "warn").mockImplementation(warnLog);

// Fresh module state per test: the dispatcher's active set and queue are module-level.
vi.resetModules();
const dispatchModule = await import("./email-dispatch");
const {
  DEFAULT_MAX_CONCURRENT,
  DEFAULT_MAX_QUEUED,
  dispatchAuthEmail,
  drainAuthEmails,
  pendingAuthEmailCount,
} = dispatchModule;

beforeEach(() => {
  errorLog.mockClear();
  warnLog.mockClear();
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

  it("caps concurrent active tasks at DEFAULT_MAX_CONCURRENT and starts queued waves as slots free", async () => {
    const total = DEFAULT_MAX_CONCURRENT + 5;
    let inFlight = 0;
    let maxInFlight = 0;
    let started = 0;
    const resolvers: (() => void)[] = [];

    for (let i = 0; i < total; i++) {
      dispatchAuthEmail({
        label: `test.cap.${i}`,
        run: () =>
          new Promise<void>((resolve) => {
            started += 1;
            inFlight += 1;
            maxInFlight = Math.max(maxInFlight, inFlight);
            resolvers.push(() => {
              inFlight -= 1;
              resolve();
            });
          }),
      });
    }

    expect(started).toBe(DEFAULT_MAX_CONCURRENT);
    expect(inFlight).toBe(DEFAULT_MAX_CONCURRENT);
    expect(pendingAuthEmailCount()).toBe(total);

    while (resolvers.length > 0) {
      const release = resolvers.shift()!;
      release();
      await Promise.resolve();
      await Promise.resolve();
    }

    await drainAuthEmails(1000);
    expect(started).toBe(total);
    expect(maxInFlight).toBe(DEFAULT_MAX_CONCURRENT);
    expect(pendingAuthEmailCount()).toBe(0);
  });

  it("drops excess tasks with a sanitized warning once the queue reaches DEFAULT_MAX_QUEUED", async () => {
    const activeResolvers: (() => void)[] = [];
    let queuedRan = 0;
    let overflowRan = 0;

    for (let i = 0; i < DEFAULT_MAX_CONCURRENT; i++) {
      dispatchAuthEmail({
        label: "test.fill-active",
        run: () =>
          new Promise<void>((resolve) => {
            activeResolvers.push(resolve);
          }),
      });
    }

    for (let i = 0; i < DEFAULT_MAX_QUEUED; i++) {
      dispatchAuthEmail({
        label: "test.fill-queue",
        run: async () => {
          queuedRan += 1;
        },
      });
    }

    expect(pendingAuthEmailCount()).toBe(DEFAULT_MAX_CONCURRENT + DEFAULT_MAX_QUEUED);
    expect(warnLog).not.toHaveBeenCalled();

    // Caller does not throw; excess is dropped and logged without secrets.
    dispatchAuthEmail({
      label: "test.overflow",
      run: async () => {
        overflowRan += 1;
      },
    });
    expect(pendingAuthEmailCount()).toBe(DEFAULT_MAX_CONCURRENT + DEFAULT_MAX_QUEUED);
    expect(warnLog).toHaveBeenCalledTimes(1);
    const warning = String(warnLog.mock.calls[0]?.[0]);
    expect(warning).toContain("test.overflow");
    expect(warning).toContain(String(DEFAULT_MAX_QUEUED));

    for (const resolve of activeResolvers) resolve();
    await drainAuthEmails(1000);

    expect(queuedRan).toBe(DEFAULT_MAX_QUEUED);
    expect(overflowRan).toBe(0);
    expect(pendingAuthEmailCount()).toBe(0);
  });

  it("loops drain across multiple queued waves and tasks enqueued during drain", async () => {
    const completed: string[] = [];
    const wave1Resolvers: (() => void)[] = [];

    for (let i = 0; i < DEFAULT_MAX_CONCURRENT; i++) {
      dispatchAuthEmail({
        label: `test.wave1.${i}`,
        run: () =>
          new Promise<void>((resolve) => {
            wave1Resolvers.push(() => {
              completed.push(`w1-${i}`);
              resolve();
            });
          }),
      });
    }

    // Queued wave 2 tasks, one of which enqueues a follow-up task during drain.
    for (let i = 0; i < 3; i++) {
      dispatchAuthEmail({
        label: `test.wave2.${i}`,
        run: async () => {
          await Promise.resolve();
          completed.push(`w2-${i}`);
          if (i === 2) {
            dispatchAuthEmail({
              label: "test.late",
              run: async () => {
                await Promise.resolve();
                completed.push("late");
              },
            });
          }
        },
      });
    }

    let drainResolved = false;
    const draining = drainAuthEmails(1000).then(() => {
      drainResolved = true;
    });

    await Promise.resolve();
    expect(drainResolved).toBe(false);

    for (const resolve of wave1Resolvers) resolve();
    await draining;

    expect(drainResolved).toBe(true);
    expect(completed).toContain("w2-0");
    expect(completed).toContain("w2-2");
    expect(completed).toContain("late");
    expect(pendingAuthEmailCount()).toBe(0);
  });

  it("enforces one overall deadline across queued waves rather than resetting per wave", async () => {
    vi.useFakeTimers();
    try {
      const wave1Resolvers: (() => void)[] = [];
      const wave2Resolvers: (() => void)[] = [];

      for (let i = 0; i < DEFAULT_MAX_CONCURRENT; i++) {
        dispatchAuthEmail({
          label: `test.deadline.w1.${i}`,
          run: () =>
            new Promise<void>((resolve) => {
              wave1Resolvers.push(resolve);
            }),
        });
      }
      dispatchAuthEmail({
        label: "test.deadline.w2",
        run: () =>
          new Promise<void>((resolve) => {
            wave2Resolvers.push(resolve);
          }),
      });

      let drainFinished = false;
      const draining = drainAuthEmails(1000).then(() => {
        drainFinished = true;
      });

      // Spend 600ms in wave 1, then release wave 1 so wave 2 starts.
      await vi.advanceTimersByTimeAsync(600);
      expect(drainFinished).toBe(false);
      for (const resolve of wave1Resolvers) resolve();
      await vi.advanceTimersByTimeAsync(0);
      expect(wave2Resolvers).toHaveLength(1);

      // Only 400ms remain on the single 1000ms deadline.
      await vi.advanceTimersByTimeAsync(399);
      expect(drainFinished).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await draining;
      expect(drainFinished).toBe(true);
      expect(pendingAuthEmailCount()).toBe(1);

      // Clean up the hung wave 2 task.
      for (const resolve of wave2Resolvers) resolve();
      await vi.advanceTimersByTimeAsync(0);
      expect(pendingAuthEmailCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
