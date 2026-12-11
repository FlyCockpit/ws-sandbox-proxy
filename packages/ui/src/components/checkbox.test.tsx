import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Checkbox } from "./checkbox";

/**
 * No DOM in this package's tests: the markup is rendered statically, so this
 * covers the classes a state renders with. The colours are checked in a browser.
 */
const classesOf = (markup: string) =>
  (
    /data-slot="checkbox"[^>]*class="([^"]*)"|class="([^"]*)"[^>]*data-slot="checkbox"/.exec(
      markup,
    ) ?? []
  )
    .slice(1)
    .find(Boolean)
    ?.split(/\s+/) ?? [];

describe("Checkbox", () => {
  // Dark mode gives the empty box its own fill (dark:bg-input/30), which wins
  // over an unprefixed state fill: each filled state needs its dark fill too,
  // or a mixed box reads as empty.
  it("fills a mixed box in dark mode like a checked one", () => {
    const classes = classesOf(renderToStaticMarkup(<Checkbox indeterminate aria-label="All" />));
    expect(classes).toContain("dark:bg-input/30");
    for (const state of ["data-checked", "data-indeterminate"])
      expect(classes).toContain(`dark:${state}:bg-primary`);
    expect(classes).toContain("dark:data-indeterminate:border-primary");
    expect(classes).toContain("dark:data-indeterminate:text-primary-foreground");
  });

  it("marks a mixed box as mixed", () => {
    const markup = renderToStaticMarkup(<Checkbox indeterminate aria-label="All" />);
    expect(markup).toContain('aria-checked="mixed"');
    expect(markup).toContain("data-indeterminate");
  });
});
