import { DEFAULT_LOCALE, type Locale, localeFromPathname } from "./config";

const DEFAULT_RETRY_DELAY_MS = 250;
// Generous safety ceiling for genuinely wedged proxies or blackholed sockets:
// long enough that slow mobile networks (Slow 3G / throttled 4G) finish
// loading the ~10 kB locale chunk without triggering premature React #418
// fallback mismatches, while never leaving SSR HTML permanently inert.
const DEFAULT_STALL_TIMEOUT_MS = 15_000;

interface PrepareLocaleOptions {
  getPathname: () => string;
  ensureInitialized: () => Promise<void>;
  loadLocale: (locale: Locale) => Promise<void>;
  getLanguage: () => string | undefined;
  changeLanguage: (locale: Locale) => Promise<unknown>;
  isOffline?: () => boolean;
  onOffline?: (listener: () => void) => () => void;
  delay?: (ms: number) => Promise<void>;
  retryDelayMs?: number;
  stallTimeoutMs?: number;
  onFailure?: (locale: Locale, error: unknown) => void;
}

type LocaleHydrationOutcome = "default" | "ready" | "fallback";

type WaitResult =
  | { status: "loaded" }
  | { status: "rejected"; error: unknown }
  | { status: "stalled"; error: Error; pending: Promise<void> };

function defaultDelay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    globalThis.setTimeout(resolve, ms);
  });
}

function defaultIsOffline(): boolean {
  return typeof navigator !== "undefined" && navigator.onLine === false;
}

function defaultOnOffline(listener: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  window.addEventListener("offline", listener);
  return () => window.removeEventListener("offline", listener);
}

function reportFailure(
  onFailure: ((locale: Locale, error: unknown) => void) | undefined,
  locale: Locale,
  error: unknown,
): void {
  if (!onFailure) return;
  try {
    onFailure(locale, error);
  } catch {
    // Reporting must never prevent client hydration from proceeding.
  }
}

function awaitLoadWithRecovery(
  startLoad: () => Promise<void>,
  options: {
    isOffline: () => boolean;
    onOffline: (listener: () => void) => () => void;
    stallTimeoutMs: number;
  },
): Promise<WaitResult> {
  let pending: Promise<void>;
  try {
    pending = startLoad();
  } catch (error) {
    return Promise.resolve({ status: "rejected", error });
  }
  if (options.isOffline()) {
    return Promise.resolve({
      status: "stalled",
      error: new Error("Browser went offline while loading locale bundle"),
      pending,
    });
  }

  return new Promise<WaitResult>((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const unsubscribe = options.onOffline(() => {
      finish({
        status: "stalled",
        error: new Error("Browser went offline while loading locale bundle"),
        pending,
      });
    });

    const finish = (result: WaitResult) => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      unsubscribe();
      resolve(result);
    };

    if (options.stallTimeoutMs > 0) {
      timer = globalThis.setTimeout(() => {
        finish({
          status: "stalled",
          error: new Error(`Locale bundle load stalled after ${options.stallTimeoutMs}ms`),
          pending,
        });
      }, options.stallTimeoutMs);
    }

    pending.then(
      () => finish({ status: "loaded" }),
      (error: unknown) => finish({ status: "rejected", error }),
    );
  });
}

/**
 * Ensure the URL locale's bundles are registered before `hydrateRoot`.
 *
 * The server rendered non-default-locale pages with that locale's strings (via
 * `$lang`'s `beforeLoad` + `createRequestI18n`), but SSR'd matches do NOT
 * re-run `beforeLoad` on the client during hydration. Racing `loadLocale`
 * against a short 3 s timer caused slow mobile connections to hydrate SSR
 * localized HTML against English fallback strings (React #418 text mismatches).
 *
 * Instead, wait for i18n initialization and the locale chunk with a generous
 * stall ceiling (15 s) plus immediate recovery if the browser goes offline
 * mid-fetch, retrying once on a transient fetch rejection while online. If a
 * stalled fetch eventually finishes after fallback hydration, switch to the
 * URL locale so the UI updates without requiring a reload.
 */
export async function prepareLocaleForHydration(
  options: PrepareLocaleOptions,
): Promise<LocaleHydrationOutcome> {
  const segment = localeFromPathname(options.getPathname());
  const isOffline = options.isOffline ?? defaultIsOffline;
  const onOffline = options.onOffline ?? defaultOnOffline;
  const delay = options.delay ?? defaultDelay;
  const retryDelayMs = options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS;
  const stallTimeoutMs = options.stallTimeoutMs ?? DEFAULT_STALL_TIMEOUT_MS;

  try {
    await options.ensureInitialized();
  } catch (error) {
    reportFailure(options.onFailure, segment ?? DEFAULT_LOCALE, error);
    return "fallback";
  }

  if (!segment || segment === DEFAULT_LOCALE) {
    if (segment && options.getLanguage() !== segment) {
      try {
        await options.changeLanguage(segment);
      } catch (error) {
        reportFailure(options.onFailure, segment, error);
        return "fallback";
      }
    }
    return "default";
  }

  const attachLateSwitch = (pending: Promise<void>) => {
    void pending.then(
      () => {
        // Only apply a late-arriving locale bundle if the visitor is still on
        // a URL for that locale; never overwrite a subsequent language switch.
        if (localeFromPathname(options.getPathname()) !== segment) return;
        if (options.getLanguage() !== segment) {
          void Promise.resolve(options.changeLanguage(segment)).catch(() => {});
        }
      },
      () => {},
    );
  };

  const first = await awaitLoadWithRecovery(() => options.loadLocale(segment), {
    isOffline,
    onOffline,
    stallTimeoutMs,
  });

  if (first.status === "stalled") {
    attachLateSwitch(first.pending);
    reportFailure(options.onFailure, segment, first.error);
    return "fallback";
  }

  if (first.status === "rejected") {
    if (isOffline()) {
      reportFailure(options.onFailure, segment, first.error);
      return "fallback";
    }
    if (retryDelayMs > 0) await delay(retryDelayMs);
    if (isOffline()) {
      reportFailure(options.onFailure, segment, first.error);
      return "fallback";
    }
    const retry = await awaitLoadWithRecovery(() => options.loadLocale(segment), {
      isOffline,
      onOffline,
      stallTimeoutMs,
    });
    if (retry.status === "stalled") {
      attachLateSwitch(retry.pending);
      reportFailure(options.onFailure, segment, retry.error);
      return "fallback";
    }
    if (retry.status === "rejected") {
      reportFailure(options.onFailure, segment, retry.error);
      return "fallback";
    }
  }

  try {
    if (options.getLanguage() !== segment) {
      await options.changeLanguage(segment);
    }
  } catch (error) {
    reportFailure(options.onFailure, segment, error);
    return "fallback";
  }

  return "ready";
}
