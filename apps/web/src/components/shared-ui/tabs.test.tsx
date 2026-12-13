// @vitest-environment jsdom

import { Tabs, TabsContent, TabsList, TabsTrigger } from "@wssp/ui/components/tabs";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let container: HTMLDivElement;
let root: ReturnType<typeof createRoot>;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
  act(() => {
    root.render(
      <Tabs defaultValue="overview">
        <TabsList aria-label="Details">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="terminal">Terminal</TabsTrigger>
          <TabsTrigger value="activity">Activity</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">Overview content</TabsContent>
        <TabsContent value="terminal" keepMounted>
          Terminal content
        </TabsContent>
        <TabsContent value="activity">Activity content</TabsContent>
      </Tabs>,
    );
  });
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
});

const triggers = () => [...container.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
const panelFor = (tab: HTMLButtonElement) =>
  document.getElementById(tab.getAttribute("aria-controls") ?? "");

describe("Tabs", () => {
  it("hides an inactive kept-mounted panel and reuses it when selected again", () => {
    const [overview, terminal, activity] = triggers();
    const kept = panelFor(terminal!);
    expect(kept?.hidden).toBe(true);
    expect(panelFor(activity!)).toBeNull();
    act(() => terminal!.click());
    expect(panelFor(terminal!)).toBe(kept);
    expect(kept?.hidden).toBe(false);
    expect(kept?.getAttribute("aria-labelledby")).toBe(terminal!.id);
    expect(panelFor(overview!)).toBeNull();
    act(() => overview!.click());
    expect(kept?.hidden).toBe(true);
    expect(kept?.isConnected).toBe(true);
  });

  it("moves focus between tabs with the horizontal arrows", async () => {
    const [overview, terminal] = triggers();
    act(() => overview!.focus());
    await act(async () => {
      overview!.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      await new Promise(requestAnimationFrame);
    });
    expect(document.activeElement).toBe(terminal);
    expect(overview?.getAttribute("aria-selected")).toBe("true");
    expect(overview?.tabIndex).toBe(-1);
    expect(terminal?.tabIndex).toBe(0);
    await act(async () => {
      terminal!.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
      await new Promise(requestAnimationFrame);
    });
    expect(document.activeElement).toBe(overview);
  });
});
