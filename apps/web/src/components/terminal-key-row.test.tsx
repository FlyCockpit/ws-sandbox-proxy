// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import en from "@wssp/locales/src/en-US/terminal.json";
import es from "@wssp/locales/src/es-MX/terminal.json";
import { flushSync } from "react-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const locale = vi.hoisted(() => ({ value: "en-US" }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, options?: { state?: string }) => {
      const strings = locale.value === "es-MX" ? es : en;
      const path = key.replace("terminal:", "").split(".");
      let value: unknown = strings;
      for (const part of path) value = (value as Record<string, unknown>)[part];
      return typeof value === "string" ? value.replace("{{state}}", options?.state ?? "") : key;
    },
  }),
}));

import { HOLD_GRID_MS } from "@/lib/terminal-keys";

import { type KeyRowTerminal, TerminalKeyRow } from "./terminal-key-row";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});
describe.each([
  ["en-US", en],
  ["es-MX", es],
] as const)("%s", (lang, strings) => {
  it("shows a short latch label while preserving the full accessible name", () => {
    locale.value = lang;
    render(
      <TerminalKeyRow
        terminal={{
          sendKeys: () => true,
          focus: vi.fn(),
          hasFocus: () => false,
          applicationCursorKeys: () => false,
          setKeyFilter: vi.fn(),
        }}
      />,
    );
    const ctrl = screen.getByRole("button", { name: `Ctrl (${strings.keys.latch.off})` });
    fireEvent.keyDown(ctrl, { key: "Enter" });
    expect(ctrl.getAttribute("aria-label")).toBe(`Ctrl (${strings.keys.latch.once})`);
    expect(ctrl.textContent).toContain(strings.keys.latch.onceShort);
    expect(ctrl.textContent).not.toContain(strings.keys.latch.once);
  });

  // The gesture outlives renders, so its callbacks reach the props through a
  // ref. The ref is synced in a LAYOUT effect: the lift that completes the
  // first gesture runs inside the same act() as a re-render, before passive
  // effects would flush, so it must read the NEW callback — a plain
  // useEffect sync would leave the first render's callback readable here.
  it("sends the first gesture after a re-render with the new session", () => {
    locale.value = lang;
    vi.useFakeTimers();
    const sentFirst: string[] = [];
    const sentSecond: string[] = [];
    const makeTerminal = (into: string[]): KeyRowTerminal => ({
      sendKeys: (data) => {
        into.push(data);
        return true;
      },
      focus: vi.fn(),
      hasFocus: () => false,
      applicationCursorKeys: () => false,
      setKeyFilter: vi.fn(),
    });
    const view = render(<TerminalKeyRow terminal={makeTerminal(sentFirst)} />);
    const ctrl = () => document.querySelector('[data-terminal-key="Ctrl"]') as HTMLElement;
    // Hold Ctrl long enough to open the letter grid (the state flushes at the
    // act boundary, the gesture keeps the grid open while held).
    act(() => {
      fireEvent.pointerDown(ctrl());
      vi.advanceTimersByTime(HOLD_GRID_MS);
    });
    document.elementFromPoint = () => document.querySelector<HTMLElement>("[data-grid-key='c']");
    try {
      // A fresh session object, as the terminal panel passes on a re-render:
      // flushSync commits it (and its layout ref sync) right away, then the
      // slide and lift land before passive effects could flush.
      const second = makeTerminal(sentSecond);
      flushSync(() => {
        view.rerender(<TerminalKeyRow terminal={second} />);
      });
      fireEvent.pointerMove(ctrl(), { clientX: 1, clientY: 1 });
      fireEvent.pointerUp(ctrl());
    } finally {
      delete (document as Partial<Document>).elementFromPoint;
    }
    // The lift sent through the NEW callback: Ctrl+C for the new session, and
    // the first session was never touched.
    expect(sentSecond).toContain("\x03");
    expect(sentFirst).toEqual([]);
  });
});
