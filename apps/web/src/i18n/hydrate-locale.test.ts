import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { afterEach, describe, expect, it, vi } from "vitest";
import { prepareLocaleForHydration } from "./hydrate-locale";
import { I18nReady } from "./I18nReady";

afterEach(() => {
  vi.useRealTimers();
  vi.doUnmock("i18next");
  vi.restoreAllMocks();
});

describe("prepareLocaleForHydration", () => {
  it("skips lazy loading for default locale and non-locale paths while aligning URL language", async () => {
    const loadLocale = vi.fn(async () => {});
    const changeLanguage = vi.fn(async () => {});
    const ensureInitialized = vi.fn(async () => {});

    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/",
        ensureInitialized,
        loadLocale,
        getLanguage: () => "en-US",
        changeLanguage,
      }),
    ).resolves.toBe("default");
    expect(loadLocale).not.toHaveBeenCalled();
    expect(changeLanguage).not.toHaveBeenCalled();

    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/en-US/settings",
        ensureInitialized,
        loadLocale,
        getLanguage: () => "es-MX",
        changeLanguage,
      }),
    ).resolves.toBe("default");
    expect(loadLocale).not.toHaveBeenCalled();
    expect(changeLanguage).toHaveBeenCalledExactlyOnceWith("en-US");
  });

  it("waits for a slow non-default locale fetch past 3 seconds without falling back prematurely", async () => {
    vi.useFakeTimers();
    let releaseLocale!: () => void;
    const events: string[] = [];
    const loadLocale = vi.fn(async () => {
      events.push("load-start");
      await new Promise<void>((resolve) => {
        releaseLocale = resolve;
      });
      events.push("load-end");
    });
    const changeLanguage = vi.fn(async () => {
      events.push("change-lang");
    });
    const onFailure = vi.fn();

    let settled = false;
    const hydration = prepareLocaleForHydration({
      getPathname: () => "/es-MX/login",
      ensureInitialized: async () => {
        events.push("init");
      },
      loadLocale,
      getLanguage: () => "en-US",
      changeLanguage,
      isOffline: () => false,
      onOffline: () => () => {},
      onFailure,
    }).then((outcome) => {
      settled = true;
      return outcome;
    });

    // Well past the old 3 s cutoff, slow mobile fetches still wait cleanly.
    await vi.advanceTimersByTimeAsync(10_000);
    expect(settled).toBe(false);
    expect(events).toEqual(["init", "load-start"]);

    releaseLocale();
    await expect(hydration).resolves.toBe("ready");
    expect(events).toEqual(["init", "load-start", "load-end", "change-lang"]);
    expect(loadLocale).toHaveBeenCalledExactlyOnceWith("es-MX");
    expect(changeLanguage).toHaveBeenCalledExactlyOnceWith("es-MX");
    expect(onFailure).not.toHaveBeenCalled();
  });

  it("recovers from a genuinely stalled load after the 15 s ceiling and switches if the URL still matches", async () => {
    vi.useFakeTimers();
    let releaseStalled!: () => void;
    const loadLocale = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          releaseStalled = resolve;
        }),
    );
    const changeLanguage = vi.fn(async () => {});
    const onFailure = vi.fn();
    const unsubscribe = vi.fn();

    const hydration = prepareLocaleForHydration({
      getPathname: () => "/es-MX/login",
      ensureInitialized: async () => {},
      loadLocale,
      getLanguage: () => "en-US",
      changeLanguage,
      isOffline: () => false,
      onOffline: () => unsubscribe,
      onFailure,
    });

    await vi.advanceTimersByTimeAsync(15_000);
    await expect(hydration).resolves.toBe("fallback");
    expect(unsubscribe).toHaveBeenCalledOnce();
    expect(onFailure).toHaveBeenCalledOnce();
    expect(changeLanguage).not.toHaveBeenCalled();

    // If the visitor is still on /es-MX when the stalled chunk arrives, switch cleanly.
    releaseStalled();
    await Promise.resolve();
    await Promise.resolve();
    expect(changeLanguage).toHaveBeenCalledExactlyOnceWith("es-MX");
  });

  it("does not overwrite a subsequent language choice when a stalled fetch settles later", async () => {
    vi.useFakeTimers();
    let releaseStalled!: () => void;
    let currentPath = "/es-MX/login";
    const loadLocale = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          releaseStalled = resolve;
        }),
    );
    const changeLanguage = vi.fn(async () => {});

    const hydration = prepareLocaleForHydration({
      getPathname: () => currentPath,
      ensureInitialized: async () => {},
      loadLocale,
      getLanguage: () => "en-US",
      changeLanguage,
      isOffline: () => false,
      onOffline: () => () => {},
    });

    await vi.advanceTimersByTimeAsync(15_000);
    await expect(hydration).resolves.toBe("fallback");

    // Visitor navigates to English before the original Spanish chunk finishes.
    currentPath = "/en-US/login";
    releaseStalled();
    await Promise.resolve();
    await Promise.resolve();
    expect(changeLanguage).not.toHaveBeenCalled();
  });

  it("releases a pending load immediately when the browser goes offline mid-fetch", async () => {
    let fireOffline!: () => void;
    const unsubscribe = vi.fn();
    const loadLocale = vi.fn(() => new Promise<void>(() => {}));
    const onFailure = vi.fn();

    const hydration = prepareLocaleForHydration({
      getPathname: () => "/es-MX/login",
      ensureInitialized: async () => {},
      loadLocale,
      getLanguage: () => "en-US",
      changeLanguage: vi.fn(async () => {}),
      isOffline: () => false,
      onOffline: (listener) => {
        fireOffline = listener;
        return unsubscribe;
      },
      onFailure,
    });

    await Promise.resolve();
    fireOffline();
    await expect(hydration).resolves.toBe("fallback");
    expect(unsubscribe).toHaveBeenCalledOnce();
    expect(onFailure).toHaveBeenCalledOnce();
  });

  it("retries once on a transient fetch rejection while online and succeeds cleanly", async () => {
    const loadLocale = vi
      .fn()
      .mockRejectedValueOnce(new Error("transient chunk blip"))
      .mockResolvedValueOnce(undefined);
    const delay = vi.fn(async () => {});
    const changeLanguage = vi.fn(async () => {});
    const onFailure = vi.fn();

    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/dashboard",
        ensureInitialized: async () => {},
        loadLocale,
        getLanguage: () => "es-MX",
        changeLanguage,
        isOffline: () => false,
        onOffline: () => () => {},
        delay,
        retryDelayMs: 250,
        onFailure,
      }),
    ).resolves.toBe("ready");

    expect(loadLocale).toHaveBeenCalledTimes(2);
    expect(delay).toHaveBeenCalledExactlyOnceWith(250);
    expect(changeLanguage).not.toHaveBeenCalled();
    expect(onFailure).not.toHaveBeenCalled();
  });

  it("falls back immediately without retrying when offline", async () => {
    const loadLocale = vi.fn(() => Promise.reject(new Error("offline")));
    const delay = vi.fn(async () => {});
    const changeLanguage = vi.fn(async () => {});
    const onFailure = vi.fn();

    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/dashboard",
        ensureInitialized: async () => {},
        loadLocale,
        getLanguage: () => "en-US",
        changeLanguage,
        isOffline: () => true,
        onOffline: () => () => {},
        delay,
        onFailure,
      }),
    ).resolves.toBe("fallback");

    expect(loadLocale).toHaveBeenCalledOnce();
    expect(delay).not.toHaveBeenCalled();
    expect(changeLanguage).not.toHaveBeenCalled();
    expect(onFailure).toHaveBeenCalledOnce();
  });

  it("falls back cleanly when both load attempts fail, init rejects, or changeLanguage rejects", async () => {
    const retryError = new Error("chunk 404");
    const loadLocale = vi
      .fn()
      .mockRejectedValueOnce(new Error("first 404"))
      .mockRejectedValueOnce(retryError);
    const onFailure = vi.fn(() => {
      throw new Error("logger failure must not abort hydration");
    });

    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/login",
        ensureInitialized: async () => {},
        loadLocale,
        getLanguage: () => "en-US",
        changeLanguage: vi.fn(async () => {}),
        isOffline: () => false,
        onOffline: () => () => {},
        retryDelayMs: 0,
        onFailure,
      }),
    ).resolves.toBe("fallback");
    expect(loadLocale).toHaveBeenCalledTimes(2);
    expect(onFailure).toHaveBeenCalledExactlyOnceWith("es-MX", retryError);

    const initError = new Error("init failed");
    const onInitFailure = vi.fn();
    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/login",
        ensureInitialized: async () => {
          throw initError;
        },
        loadLocale: vi.fn(async () => {}),
        getLanguage: () => "en-US",
        changeLanguage: vi.fn(async () => {}),
        onFailure: onInitFailure,
      }),
    ).resolves.toBe("fallback");
    expect(onInitFailure).toHaveBeenCalledExactlyOnceWith("es-MX", initError);

    const defaultChangeErr = new Error("default switch failed");
    const onDefaultChangeErr = vi.fn();
    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/en-US/settings",
        ensureInitialized: async () => {},
        loadLocale: vi.fn(async () => {}),
        getLanguage: () => "es-MX",
        changeLanguage: async () => {
          throw defaultChangeErr;
        },
        onFailure: onDefaultChangeErr,
      }),
    ).resolves.toBe("fallback");
    expect(onDefaultChangeErr).toHaveBeenCalledExactlyOnceWith("en-US", defaultChangeErr);

    const nonDefaultChangeErr = new Error("es-MX switch failed");
    const onNonDefaultChangeErr = vi.fn();
    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/settings",
        ensureInitialized: async () => {},
        loadLocale: vi.fn(async () => {}),
        getLanguage: () => "en-US",
        changeLanguage: async () => {
          throw nonDefaultChangeErr;
        },
        isOffline: () => false,
        onOffline: () => () => {},
        onFailure: onNonDefaultChangeErr,
      }),
    ).resolves.toBe("fallback");
    expect(onNonDefaultChangeErr).toHaveBeenCalledExactlyOnceWith("es-MX", nonDefaultChangeErr);
  });

  it("recovers real i18next initialization on async init rejection so I18nReady still renders", async () => {
    vi.resetModules();
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const realI18next = await vi.importActual<typeof import("i18next")>("i18next");
    const freshInstance = realI18next.default.createInstance();
    const realInit = freshInstance.init.bind(freshInstance);
    let firstCall = true;
    const initError = new Error("simulated async init rejection");
    vi.spyOn(freshInstance, "init").mockImplementation(((...args: Parameters<typeof realInit>) => {
      if (firstCall) {
        firstCall = false;
        return Promise.reject(initError);
      }
      return realInit(...args);
    }) as typeof freshInstance.init);

    vi.doMock("i18next", () => ({
      ...realI18next,
      default: freshInstance,
    }));

    const { default: recoveredI18n, ensureI18nInitialized } = await import("./index");
    const onFailure = vi.fn();
    await expect(
      prepareLocaleForHydration({
        getPathname: () => "/es-MX/login",
        ensureInitialized: ensureI18nInitialized,
        loadLocale: vi.fn(async () => {}),
        getLanguage: () => recoveredI18n.language,
        changeLanguage: (locale) => recoveredI18n.changeLanguage(locale),
        onFailure,
      }),
    ).resolves.toBe("fallback");

    expect(onFailure).toHaveBeenCalledExactlyOnceWith("es-MX", initError);
    expect(recoveredI18n.isInitialized).toBe(true);
    expect(recoveredI18n.language).toBe("en-US");
    expect(recoveredI18n.hasResourceBundle("en-US", "common")).toBe(true);

    const html = renderToStaticMarkup(
      createElement(
        I18nextProvider,
        { i18n: recoveredI18n },
        createElement(I18nReady, null, createElement("span", null, "recovered-shell")),
      ),
    );
    expect(html).toBe("<span>recovered-shell</span>");
    expect(errorSpy).toHaveBeenCalled();
  });
});
