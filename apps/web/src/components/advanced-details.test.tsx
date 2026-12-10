// @vitest-environment jsdom

import { act, cleanup, fireEvent, render } from "@testing-library/react";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AdvancedDetails } from "./advanced-details";

afterEach(() => cleanup());

async function initI18n() {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    ns: ["common"],
    defaultNS: "common",
    resources: { "en-US": { common: enCommon } },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
  return i18n;
}

async function renderNested() {
  const i18n = await initI18n();
  return render(
    <I18nextProvider i18n={i18n}>
      <AdvancedDetails summary="Outer" preview="outer-preview">
        <AdvancedDetails summary="Inner" preview="abc">
          <p>Inner body</p>
        </AdvancedDetails>
      </AdvancedDetails>
    </I18nextProvider>,
  );
}

describe("AdvancedDetails", () => {
  it("starts open with defaultOpen, stays closed without it, and passes data attributes through", async () => {
    const i18n = await initI18n();
    const { container } = render(
      <I18nextProvider i18n={i18n}>
        <AdvancedDetails summary="Reconnect" defaultOpen data-host-connect="">
          <p>Commands</p>
        </AdvancedDetails>
        <AdvancedDetails summary="Closed" defaultOpen={false}>
          <p>Hidden</p>
        </AdvancedDetails>
      </I18nextProvider>,
    );
    const [open, closed] = [
      ...container.querySelectorAll<HTMLDetailsElement>("[data-advanced-details]"),
    ];
    expect(open!.open).toBe(true);
    expect(open!.hasAttribute("data-host-connect")).toBe(true);
    expect(closed!.open).toBe(false);
  });

  it("treats defaultOpen as an initial state: later prop changes never open or close it", async () => {
    const i18n = await initI18n();
    const tree = (first: boolean, second: boolean) => (
      <I18nextProvider i18n={i18n}>
        <AdvancedDetails summary="First" defaultOpen={first}>
          <p>One</p>
        </AdvancedDetails>
        <AdvancedDetails summary="Second" defaultOpen={second}>
          <p>Two</p>
        </AdvancedDetails>
      </I18nextProvider>
    );
    const { container, rerender } = render(tree(true, false));
    const [first, second] = [
      ...container.querySelectorAll<HTMLDetailsElement>("[data-advanced-details]"),
    ];
    // A data refresh flips the caller's condition in both directions.
    for (const [a, b] of [
      [false, true],
      [true, false],
      [false, true],
    ] as const) {
      rerender(tree(a, b));
      expect(first!.open).toBe(true);
      expect(second!.open).toBe(false);
    }
  });

  it("keeps the reader's own toggle across rerenders, including one made by code", async () => {
    const i18n = await initI18n();
    const toggled = vi.fn();
    const tree = (defaultOpen: boolean) => (
      <I18nextProvider i18n={i18n}>
        <AdvancedDetails summary="Reconnect" defaultOpen={defaultOpen} onToggle={toggled}>
          <p>Commands</p>
        </AdvancedDetails>
      </I18nextProvider>
    );
    const { container, rerender } = render(tree(true));
    const details = container.querySelector<HTMLDetailsElement>("[data-advanced-details]")!;
    // The reader closes it (the browser flips `open`, then fires `toggle`).
    await act(async () => {
      details.open = false;
      fireEvent(details, new Event("toggle"));
    });
    expect(toggled).toHaveBeenCalled();
    rerender(tree(true));
    expect(details.open).toBe(false);
    rerender(tree(false));
    expect(details.open).toBe(false);
    // focusFirstInvalidField opens a closed section the same way.
    await act(async () => {
      details.open = true;
      fireEvent(details, new Event("toggle"));
    });
    rerender(tree(false));
    expect(details.open).toBe(true);
  });

  it("scopes open-state chevron rotation and preview hiding to direct-child summary without group/details", async () => {
    const { container } = await renderNested();
    const details = [...container.querySelectorAll<HTMLDetailsElement>("[data-advanced-details]")];
    expect(details).toHaveLength(2);
    const [outer, inner] = details;
    outer!.open = true;
    expect(outer!.open).toBe(true);
    expect(inner!.open).toBe(false);

    for (const element of [outer!, inner!]) {
      expect(element.className).toContain(
        "[&[open]>summary>[data-advanced-details-chevron]]:rotate-90",
      );
      expect(element.className).toContain(
        "[&[open]>summary_[data-advanced-details-preview]]:hidden",
      );
      expect(element.className).not.toContain("group/details");
    }

    const chevrons = [...container.querySelectorAll<SVGElement>("[data-advanced-details-chevron]")];
    expect(chevrons).toHaveLength(2);
    for (const chevron of chevrons) {
      const cls = chevron.getAttribute("class") ?? "";
      expect(cls).toContain("motion-reduce:transition-none");
      expect(cls).not.toContain("group-open/details:");
    }

    const previews = [
      ...container.querySelectorAll<HTMLElement>("[data-advanced-details-preview]"),
    ];
    expect(previews).toHaveLength(2);
    expect(previews[1]?.textContent).toBe("abc");
    for (const preview of previews) {
      expect(preview.className).not.toContain("group-open/details:");
    }
    expect(container.innerHTML).not.toContain("group/details");
    expect(container.innerHTML).not.toContain("group-open/details:");
  });
});
