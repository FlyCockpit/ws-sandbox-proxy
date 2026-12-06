/**
 * Buffers calls against a backend that is not loaded yet, then replays them in
 * order once it attaches. Used by the toast API so `toast.*` can be imported
 * eagerly while the toast library itself ships in a lazy chunk.
 *
 * Bounded: if the backend never attaches (its chunk failed to load), the oldest
 * buffered calls are dropped rather than growing without limit.
 */
export function createDeferredQueue<Backend>(maxPending = 50) {
  let backend: Backend | null = null;
  const pending: Array<(backend: Backend) => void> = [];

  return {
    run(call: (backend: Backend) => void) {
      if (backend) {
        call(backend);
        return;
      }
      if (pending.length >= maxPending) pending.shift();
      pending.push(call);
    },
    attach(next: Backend) {
      backend = next;
      for (const call of pending.splice(0)) call(next);
    },
    get pendingCount() {
      return pending.length;
    },
  };
}
