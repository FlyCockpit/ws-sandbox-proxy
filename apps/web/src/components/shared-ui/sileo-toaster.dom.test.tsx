// @vitest-environment jsdom

import enCommon from "@wssp/locales/src/en-US/common.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import { invokeToastAction, Toaster, toast } from "@wssp/ui/components/sileo";
import { createInstance } from "i18next";
import { act, StrictMode, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { UiLabelsBridge } from "@/components/ui-labels-bridge";

vi.mock("sileo/styles.css", () => ({}));

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    value: () => ({
      matches: false,
      addEventListener() {},
      removeEventListener() {},
    }),
  });
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => {
    toast.clear();
    root.unmount();
  });
  container.remove();
  vi.unstubAllGlobals();
});

async function mountToaster(language?: "en-US" | "es-MX") {
  if (language) {
    const i18n = createInstance();
    await i18n.init({
      lng: language,
      resources: { "en-US": { common: enCommon }, "es-MX": { common: esCommon } },
      defaultNS: "common",
      interpolation: { escapeValue: false },
      react: { useSuspense: false },
    });
    await act(async () => {
      root.render(
        <I18nextProvider i18n={i18n}>
          <UiLabelsBridge>
            <Toaster position="bottom-center" />
          </UiLabelsBridge>
        </I18nextProvider>,
      );
    });
  } else {
    await act(async () => {
      root.render(<Toaster position="bottom-center" />);
    });
  }
  // Flush the lazy import of `./sileo-toaster`.
  await act(async () => {
    await import("@wssp/ui/components/sileo-toaster");
    await Promise.resolve();
  });
}

describe("Toaster action nesting", () => {
  it("renders action toasts as a single button control with no nested interactive descendants", async () => {
    await mountToaster();
    const onUndo = vi.fn();

    let toastId = "";
    act(() => {
      toastId = toast.success("User archived", {
        duration: 8000,
        action: { label: "Undo", onClick: onUndo },
      });
    });

    const toastEl = container.querySelector<HTMLButtonElement>("[data-sileo-toast]");
    expect(toastEl).not.toBeNull();
    expect(toastEl?.tagName).toBe("BUTTON");
    expect(toastEl?.getAttribute("aria-label")).toBe("User archived — Undo");
    expect(toastEl?.querySelectorAll("a, button, [role='button'], [tabindex]")).toHaveLength(0);

    const actionPill = toastEl?.querySelector<HTMLElement>("[data-sileo-button]");
    expect(actionPill?.tagName).toBe("SPAN");
    expect(actionPill?.getAttribute("data-state")).toBe("success");
    expect(actionPill?.getAttribute("data-toast-action-id")).toBe(toastId);
    expect(actionPill?.textContent).toBe("Undo");

    act(() => {
      actionPill?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(onUndo).toHaveBeenCalledTimes(1);

    act(() => {
      toastEl?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(onUndo).toHaveBeenCalledTimes(2);

    // Exiting (dismissed) toasts ignore late clicks.
    toastEl?.setAttribute("data-exiting", "true");
    act(() => {
      toastEl?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(onUndo).toHaveBeenCalledTimes(2);

    // Clearing removes registered action handlers.
    act(() => {
      toast.clear();
    });
    invokeToastAction(toastId);
    expect(onUndo).toHaveBeenCalledTimes(2);
  });

  it("moves overflowing message text into description under a short title alongside the action pill", async () => {
    await mountToaster("en-US");
    const onRetry = vi.fn();
    const long = "We couldn't reach the server while saving your changes. Try again.";

    act(() => {
      toast.error(long, { action: { label: "Try again", onClick: onRetry } });
    });

    const toastEl = container.querySelector<HTMLButtonElement>("[data-sileo-toast]");
    // WCAG 2.5.3 Label in Name: includes the visible localized title, full message, and action.
    expect(toastEl?.getAttribute("aria-label")).toBe(
      `${enCommon.toast.error}: ${long} — Try again`,
    );
    expect(toastEl?.querySelector("[data-sileo-title]")?.textContent).toBe(enCommon.toast.error);
    const desc = toastEl?.querySelector("[data-sileo-description]");
    expect(desc?.textContent).toContain(long);
    const actionPill = desc?.querySelector("[data-sileo-button]");
    expect(actionPill?.textContent).toBe("Try again");
    expect(toastEl?.querySelectorAll("a, button, [role='button'], [tabindex]")).toHaveLength(0);

    act(() => {
      actionPill?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("uses the localized Spanish status title in a promoted action toast's accessible name", async () => {
    await mountToaster("es-MX");
    const onUndo = vi.fn();
    const longEs =
      "No pudimos comunicarnos con el host al actualizar la duración de este sandbox. Inténtalo de nuevo.";

    act(() => {
      toast.success(longEs, { action: { label: "Deshacer", onClick: onUndo } });
    });

    const toastEl = container.querySelector<HTMLButtonElement>("[data-sileo-toast]");
    expect(toastEl?.querySelector("[data-sileo-title]")?.textContent).toBe(esCommon.toast.success);
    expect(toastEl?.getAttribute("aria-label")).toBe(
      `${esCommon.toast.success}: ${longEs} — Deshacer`,
    );
  });
});

function liveItems(channel: "polite" | "assertive"): string[] {
  return [...container.querySelectorAll(`[data-toast-live="${channel}"] p`)].map(
    (el) => el.textContent ?? "",
  );
}

function SiblingToastEmitter({ message }: { message: string }) {
  // effect:audited — test harness emits a toast during the commit passive-effect phase.
  useEffect(() => {
    toast.error(message);
  }, [message]);
  return null;
}

describe("Toaster readability, localization, and screen-reader announcements", () => {
  it("keeps short toasts in the compact pill without a description and announces politely once", async () => {
    await mountToaster("en-US");

    const polite = container.querySelector('[data-toast-live="polite"]');
    const assertive = container.querySelector('[data-toast-live="assertive"]');
    expect(polite?.getAttribute("role")).toBe("status");
    expect(polite?.getAttribute("aria-live")).toBe("polite");
    expect(polite?.getAttribute("aria-atomic")).toBe("false");
    expect(polite?.getAttribute("aria-relevant")).toBe("additions");
    expect(assertive?.getAttribute("role")).toBe("alert");
    expect(assertive?.getAttribute("aria-live")).toBe("assertive");
    expect(assertive?.getAttribute("aria-atomic")).toBe("false");
    expect(assertive?.getAttribute("aria-relevant")).toBe("additions");

    const elsewhere = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    elsewhere.id = "elsewhere";
    container.append(elsewhere);

    await act(async () => {
      toast.success("Saved");
      await Promise.resolve();
    });

    const toastEl = container.querySelector<HTMLButtonElement>("[data-sileo-toast]");
    expect(toastEl?.querySelector("[data-sileo-title]")?.textContent).toBe("Saved");
    expect(toastEl?.querySelector("[data-sileo-content]")).toBeNull();
    expect(toastEl?.querySelector("[data-sileo-description]")).toBeNull();
    expect(liveItems("polite")).toEqual(["Saved"]);
    expect(assertive?.textContent).toBe("");

    // Sileo's dynamic viewport is silenced and its decorative SVGs hidden so
    // assistive tech never double-announces or reads English icon titles;
    // SVGs outside the toast viewport are left untouched.
    const viewport = container.querySelector("[data-sileo-viewport]");
    expect(viewport?.getAttribute("aria-live")).toBe("off");
    expect(toastEl?.querySelector("[data-sileo-canvas]")?.getAttribute("aria-hidden")).toBe("true");
    expect(toastEl?.querySelector("[data-sileo-badge]")?.getAttribute("aria-hidden")).toBe("true");
    expect(elsewhere.hasAttribute("aria-hidden")).toBe(false);
  });

  it("renders long error messages under a localized short title and announces assertively once", async () => {
    await mountToaster("es-MX");
    const longEs = "Demasiados intentos. Espera unos minutos e inténtalo de nuevo.";

    await act(async () => {
      toast.error(longEs);
      await Promise.resolve();
    });

    const toastEl = container.querySelector<HTMLButtonElement>("[data-sileo-toast]");
    expect(toastEl?.querySelector("[data-sileo-title]")?.textContent).toBe(esCommon.toast.error);
    const desc = toastEl?.querySelector("[data-sileo-description]");
    expect(desc?.textContent).toBe(longEs);
    // The full message appears once in the visible DOM, never duplicated in the title.
    expect(toastEl?.querySelector("[data-sileo-title]")?.textContent).not.toContain(longEs);
    expect(liveItems("assertive")).toEqual([longEs]);
    expect(container.querySelector('[data-toast-live="polite"]')?.textContent).toBe("");
    expect(container.querySelector("[data-sileo-viewport]")?.getAttribute("aria-live")).toBe("off");
  });

  it("uses localized short titles for Spanish success, warning, info, and neutral toasts", async () => {
    await mountToaster("es-MX");
    const longEs =
      "Sin conexión. Este cambio se enviará cuando regrese la conexión. Mantén esta pestaña abierta.";

    act(() => {
      toast.success(longEs);
      toast.warning(longEs);
      toast.info(longEs);
      toast.message(longEs);
    });

    const titles = [...container.querySelectorAll("[data-sileo-title]")].map(
      (el) => el.textContent,
    );
    expect(titles).toEqual([
      esCommon.toast.success,
      esCommon.toast.warning,
      esCommon.toast.info,
      esCommon.toast.message,
    ]);
    const descriptions = [...container.querySelectorAll("[data-sileo-description]")].map(
      (el) => el.textContent,
    );
    expect(descriptions).toEqual([longEs, longEs, longEs, longEs]);
  });

  it("preserves synchronous burst announcements, identical repeats, dismiss, and clear", async () => {
    await mountToaster("en-US");

    let firstErrId = "";
    act(() => {
      firstErrId = toast.error("First error");
      toast.error("Second error");
      toast.success("Saved");
      toast.success("Saved");
    });

    expect(liveItems("assertive")).toEqual(["First error", "Second error"]);

    const politeItems = [...container.querySelectorAll('[data-toast-live="polite"] p')];
    expect(politeItems.map((el) => el.textContent)).toEqual(["Saved", "Saved"]);
    expect(politeItems[0]).not.toBe(politeItems[1]);

    act(() => {
      toast.dismiss(firstErrId);
    });
    expect(liveItems("assertive")).toEqual(["Second error"]);

    act(() => {
      toast.clear();
    });
    expect(container.querySelector('[data-toast-live="polite"]')?.textContent).toBe("");
    expect(container.querySelector('[data-toast-live="assertive"]')?.textContent).toBe("");
  });

  it("replays pre-mount announcements independently of the lazy visual backend and honors clear", async () => {
    // Fire toasts before <Toaster /> mounts (no visual backend attached yet).
    toast.error("Before mount 1");
    toast.error("Before mount 2");
    toast.success("Early notice");

    // Mount only eager <Toaster /> without waiting for LazySileoToaster.
    await act(async () => {
      root.render(<Toaster position="bottom-center" />);
      await Promise.resolve();
    });

    expect(liveItems("assertive")).toEqual(["Before mount 1", "Before mount 2"]);
    expect(liveItems("polite")).toEqual(["Early notice"]);

    // Pre-mount clear cancels queued announcements before a new Toaster mounts.
    act(() => {
      toast.clear();
      root.unmount();
    });
    root = createRoot(container);
    toast.error("Cancelled before mount");
    toast.clear();
    await act(async () => {
      root.render(<Toaster position="bottom-center" />);
      await Promise.resolve();
    });
    expect(container.querySelector('[data-toast-live="assertive"]')?.textContent).toBe("");
  });

  it("keeps strict FIFO order when a sibling effect emits after subscribe before replay flushes", async () => {
    toast.error("Queued first");

    // Toaster subscribes (scheduling the replay microtask) and SiblingToastEmitter's
    // passive effect fires in the same commit before that microtask executes.
    await act(async () => {
      root.render(
        <>
          <Toaster position="bottom-center" />
          <SiblingToastEmitter message="Immediate second" />
        </>,
      );
      await Promise.resolve();
    });

    expect(liveItems("assertive")).toEqual(["Queued first", "Immediate second"]);
  });

  it("replays pre-mount announcements once under StrictMode double-invocation", async () => {
    toast.error("StrictMode queued");

    await act(async () => {
      root.render(
        <StrictMode>
          <Toaster position="bottom-center" />
          <SiblingToastEmitter message="StrictMode sibling" />
        </StrictMode>,
      );
      await Promise.resolve();
    });

    const items = liveItems("assertive");
    expect(items[0]).toBe("StrictMode queued");
    expect(items.filter((text) => text === "StrictMode queued")).toHaveLength(1);
    expect(items).toContain("StrictMode sibling");
  });

  it("assigns one announcement owner across overlapping Toasters and drops history on remount", async () => {
    await mountToaster("en-US");
    const extraContainer = document.createElement("div");
    document.body.append(extraContainer);
    const extraRoot = createRoot(extraContainer);

    try {
      await act(async () => {
        extraRoot.render(<Toaster position="bottom-center" />);
      });

      act(() => {
        toast.error("Single announcement");
      });

      expect(liveItems("assertive")).toEqual(["Single announcement"]);
      expect(extraContainer.querySelector('[data-toast-live="assertive"]')?.textContent).toBe("");

      // Unmounting the first owner clears already-delivered history and hands
      // ownership to the remaining Toaster for future toasts only.
      act(() => {
        root.unmount();
      });
      expect(extraContainer.querySelector('[data-toast-live="assertive"]')?.textContent).toBe("");

      act(() => {
        toast.error("After handoff");
      });
      expect(
        [...extraContainer.querySelectorAll('[data-toast-live="assertive"] p')].map(
          (el) => el.textContent,
        ),
      ).toEqual(["After handoff"]);
    } finally {
      act(() => {
        extraRoot.unmount();
      });
      extraContainer.remove();
    }

    // Remounting without toast.clear() must not re-announce delivered history.
    root = createRoot(container);
    await act(async () => {
      root.render(<Toaster position="bottom-center" />);
      await Promise.resolve();
    });
    expect(liveItems("assertive")).toEqual([]);
  });
});
