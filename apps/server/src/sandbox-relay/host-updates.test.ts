import { expect, it, vi } from "vitest";

vi.mock("@wssp/api/sandbox/host-updates", () => ({
  bindHostUpdates: vi.fn(),
  expireHostUpdates: vi.fn(async () => 0),
}));
vi.mock("@wssp/api/sandbox/host-update-batches", () => ({
  advanceHostUpdateBatches: vi.fn(async () => {}),
}));
vi.mock("../host-update-release.js", () => ({ fetchHostUpdateRelease: vi.fn() }));
vi.mock("./session-manager.js", () => ({
  sandboxRelaySessionManager: { liveHostUpdate: vi.fn(), sendHostUpdate: vi.fn() },
}));

import { advanceHostUpdateBatches } from "@wssp/api/sandbox/host-update-batches";
import { expireHostUpdates } from "@wssp/api/sandbox/host-updates";
import { startHostUpdateSweep } from "./host-updates.js";

it("ticks every fifteen seconds and stops cleanly with the relay lifecycle", async () => {
  vi.useFakeTimers();
  try {
    const abort = new AbortController();
    const stop = startHostUpdateSweep(abort.signal);
    await vi.advanceTimersByTimeAsync(0);
    expect(expireHostUpdates).toHaveBeenCalledTimes(1);
    expect(advanceHostUpdateBatches).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(expireHostUpdates).toHaveBeenCalledTimes(2);
    abort.abort();
    await stop();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(expireHostUpdates).toHaveBeenCalledTimes(2);
  } finally {
    vi.useRealTimers();
  }
});
