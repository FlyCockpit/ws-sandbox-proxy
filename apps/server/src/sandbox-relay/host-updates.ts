import { advanceHostUpdateBatches } from "@wssp/api/sandbox/host-update-batches";
import { bindHostUpdates, expireHostUpdates } from "@wssp/api/sandbox/host-updates";
import { fetchHostUpdateRelease } from "../host-update-release.js";
import { sandboxRelaySessionManager } from "./session-manager.js";

/** Same lifecycle as the relay sweeps: one tick at a time; shutdown drains it. */
export function startHostUpdateSweep(signal: AbortSignal) {
  bindHostUpdates({
    release: fetchHostUpdateRelease,
    cachedRelease: fetchHostUpdateRelease.cached,
    live: (hostId, userId) => sandboxRelaySessionManager.liveHostUpdate(hostId, userId),
    send: (hostId, userId, epoch, offer) =>
      sandboxRelaySessionManager.sendHostUpdate(hostId, userId, epoch, offer),
  });
  let running: Promise<unknown> | undefined;
  const tick = () => {
    if (signal.aborted || running) return;
    running = (async () => {
      await expireHostUpdates();
      if (!signal.aborted) await advanceHostUpdateBatches();
    })()
      .catch((error: unknown) => {
        console.error(
          "[host-update] tick failed",
          error instanceof Error ? error.constructor.name : typeof error,
        );
      })
      .finally(() => {
        running = undefined;
      });
  };
  const timer = setInterval(tick, 15_000);
  timer.unref();
  const stop = async () => {
    clearInterval(timer);
    signal.removeEventListener("abort", onAbort);
    await running;
  };
  const onAbort = () => {
    void stop();
  };
  if (signal.aborted) void stop();
  else {
    signal.addEventListener("abort", onAbort, { once: true });
    tick();
  }
  return stop;
}
