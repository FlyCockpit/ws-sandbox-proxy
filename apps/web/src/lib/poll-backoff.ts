/**
 * Shared idle-backoff scheduler for TanStack Query `refetchInterval` callbacks.
 *
 * Keeps active transitions responsive (`busyMs`), backs off exponentially when
 * consecutive polls return the same meaningful state (`baseMs -> ... -> maxMs`),
 * and resets immediately whenever state changes or becomes busy.
 *
 * Pair with `refetchIntervalInBackground: false` (set globally on the
 * QueryClient in `router.tsx` and explicitly on polling queries) so hidden tabs
 * pause polling completely and resume when visible again.
 */

export type PollingQueryLike<TData> = {
  readonly state: {
    readonly data: TData | undefined;
    readonly dataUpdatedAt: number;
    readonly errorUpdatedAt?: number;
    readonly status: "pending" | "error" | "success";
  };
};

export type IdleBackoffOptions<TData> = {
  /** Initial interval when idle (ms). */
  baseMs: number;
  /** Maximum interval after repeated unchanged polls (ms). */
  maxMs: number;
  /** Fast interval while work is actively moving (optional). */
  busyMs?: number;
  /** True when the current data has in-flight work that needs `busyMs`. */
  isBusy?: (data: TData | undefined) => boolean;
  /**
   * Optional dynamic cap for the current data (e.g. stay under a 30 s
   * heartbeat stale threshold while any host is connected, back off further
   * when none is). Defaults to `maxMs`.
   */
  maxMsFor?: (data: TData | undefined) => number;
  /**
   * Stable fingerprint of meaningful state; when two consecutive fetches share
   * a fingerprint, the interval backs off by `factor`. Defaults to
   * `JSON.stringify(data)`.
   */
  fingerprint?: (data: TData | undefined) => string;
  /** Multiplier per unchanged poll (default 2). */
  factor?: number;
  /** Return false to disable polling for the current data (optional). */
  enabled?: (data: TData | undefined) => boolean;
};

type BackoffState = {
  lastUpdatedAt: number;
  lastStatus: "pending" | "error" | "success";
  lastFingerprint: string | null;
  unchanged: number;
  lastInterval: number | false;
};

function defaultFingerprint(data: unknown): string {
  if (data === undefined) return "undefined";
  try {
    return JSON.stringify(data);
  } catch {
    return String(data);
  }
}

/**
 * Create a TanStack Query `refetchInterval` callback that backs off when
 * consecutive fetches produce unchanged data (or error), and resets on change
 * or busy state.
 *
 * State is keyed per `Query` instance in a `WeakMap` so calling the returned
 * function across multiple re-renders or observers with the same
 * `dataUpdatedAt` never double-steps the backoff counter.
 */
export function createIdleBackoff<TData>(
  options: IdleBackoffOptions<TData>,
): (query: PollingQueryLike<TData>) => number | false {
  const factor = options.factor ?? 2;
  const states = new WeakMap<object, BackoffState>();

  return (query: PollingQueryLike<TData>): number | false => {
    const { data, dataUpdatedAt, errorUpdatedAt, status } = query.state;
    if (options.enabled && !options.enabled(data)) {
      states.delete(query);
      return false;
    }

    const cap = Math.max(options.baseMs, options.maxMsFor ? options.maxMsFor(data) : options.maxMs);
    const snapshotAt = status === "error" ? (errorUpdatedAt ?? dataUpdatedAt) : dataUpdatedAt;
    const prev = states.get(query);

    // Same fetch snapshot re-evaluated on render/subscribe: keep cached delay
    // unless a dynamic cap or busy state tightened it.
    if (prev && prev.lastUpdatedAt === snapshotAt && prev.lastStatus === status) {
      if (typeof prev.lastInterval === "number" && prev.lastInterval > cap) {
        prev.lastInterval = cap;
      }
      return prev.lastInterval;
    }

    // Back off on errors (including 429) instead of hammering at base cadence.
    if (status === "error") {
      const unchanged = (prev?.unchanged ?? 0) + 1;
      const interval = Math.min(cap, Math.round(options.baseMs * factor ** unchanged));
      states.set(query, {
        lastUpdatedAt: snapshotAt,
        lastStatus: status,
        lastFingerprint: prev?.lastFingerprint ?? null,
        unchanged,
        lastInterval: interval,
      });
      return interval;
    }

    if (options.isBusy?.(data)) {
      const interval = options.busyMs ?? options.baseMs;
      states.set(query, {
        lastUpdatedAt: snapshotAt,
        lastStatus: status,
        lastFingerprint: null,
        unchanged: 0,
        lastInterval: interval,
      });
      return interval;
    }

    const fp = options.fingerprint ? options.fingerprint(data) : defaultFingerprint(data);
    if (
      !prev ||
      prev.lastUpdatedAt === 0 ||
      prev.lastFingerprint === null ||
      prev.lastStatus === "error"
    ) {
      states.set(query, {
        lastUpdatedAt: snapshotAt,
        lastStatus: status,
        lastFingerprint: fp,
        unchanged: 0,
        lastInterval: options.baseMs,
      });
      return options.baseMs;
    }

    const unchanged = fp === prev.lastFingerprint ? prev.unchanged + 1 : 0;
    const interval = Math.min(cap, Math.round(options.baseMs * factor ** unchanged));
    states.set(query, {
      lastUpdatedAt: snapshotAt,
      lastStatus: status,
      lastFingerprint: fp,
      unchanged,
      lastInterval: interval,
    });
    return interval;
  };
}
