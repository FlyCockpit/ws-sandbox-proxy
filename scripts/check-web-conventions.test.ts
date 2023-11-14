/**
 * Fixtures for scripts/check-web-conventions.ts (G8 shell, G9 theme, G10 text size, G11
 * overscroll chaining). Run by the check-agent-rules self-test
 * (`pnpm policy:checks:self-test`), or alone:
 * node --test scripts/check-web-conventions.test.ts
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { checkWebConventions, scanWebCss, scanWebSource } from "./check-web-conventions.ts";

// A git hook (or any caller) may export GIT_DIR, GIT_INDEX_FILE and the like;
// inherited by the scratch repositories' git calls (here and in
// checkWebConventions), they would point at the caller's repository. Drop every
// GIT_* variable, stop discovery at the temp dir, and turn hooks off for every
// git call in this process and its children (a global core.hooksPath must not
// judge these repos; `git init` and `git add` run hooks too).
for (const name of Object.keys(process.env)) if (name.startsWith("GIT_")) delete process.env[name];
process.env.GIT_CEILING_DIRECTORIES = tmpdir();
process.env.GIT_CONFIG_COUNT = "1";
process.env.GIT_CONFIG_KEY_0 = "core.hooksPath";
process.env.GIT_CONFIG_VALUE_0 = "/dev/null";

const FILE = "apps/web/src/components/example.tsx";
function rules(source: string, file = FILE): string[] {
  return scanWebSource(file, source).map((finding) => finding.rule);
}
function accepts(source: string, file = FILE): void {
  assert.deepEqual(scanWebSource(file, source), [], source);
}
function rejects(rule: string, source: string, file = FILE): void {
  assert.ok(rules(source, file).includes(rule), source);
}

describe("scanWebSource G8: the shells own the scroller and the footer", () => {
  it("rejects a scrollbar gutter on the page scroller and a footer in a route file", () => {
    rejects(
      "G8",
      '<main id="main-content" className="min-h-0 overflow-y-auto overflow-x-clip [scrollbar-gutter:stable]" />',
      "apps/web/src/components/public-shell.tsx",
    );
    rejects("G8", '<main className="md:[scrollbar-gutter:stable_both-edges]" />');
    rejects("G8", '<main style={{ scrollbarGutter: "stable" }} />');
    rejects("G8", 'const s = { scrollbarGutter: "stable both-edges" }; <main style={{ ...s }} />');
    rejects("G8", '<main style={wide ? { scrollbarGutter: "stable" } : undefined} />');
    rejects("G8", "<footer>links</footer>", "apps/web/src/routes/$lang/_public/index.tsx");
    rejects("G8", '<footer className="mt-auto" />', "apps/web/src/routes/$lang/_app/route.tsx");
    const blog = "apps/web/src/routes/$lang/_public/blog/$slug.tsx";
    rejects("G8", "<div><article>Body</article><footer>links</footer></div>", blog);
    rejects("G8", "<main><footer>links</footer></main>", blog);
  });
  it("accepts a footer that belongs to an article, section or other sectioning element in a route", () => {
    const blog = "apps/web/src/routes/$lang/_public/blog/$slug.tsx";
    accepts("<article><h1>Post</h1><footer>By Ada</footer></article>", blog);
    accepts("<section><div><footer>Updated today</footer></div></section>", blog);
    accepts("<blockquote><p>Quote</p><footer>Ada</footer></blockquote>", blog);
    accepts("<figure><img alt='' /><footer>Credit</footer></figure>", blog);
  });
  it("accepts a gutter on a nested pane, an explicit auto gutter and the shared footer component", () => {
    accepts('<main className="[scrollbar-gutter:auto]" />');
    accepts('<main style={{ scrollbarGutter: "auto" }} />');
    accepts(
      '<div style={{ scrollbarGutter: "stable" }} />',
      "apps/web/src/components/inbox-pane.tsx",
    );
    accepts(
      '<div className="min-h-0 overflow-y-auto overflow-x-clip [scrollbar-gutter:stable]" />',
      "apps/web/src/components/inbox-pane.tsx",
    );
    accepts('<footer className="border-t" />', "apps/web/src/components/public-footer.tsx");
  });
});

describe("scanWebSource G10: text scales and stays at least 12px", () => {
  it("rejects px font sizes, px branches, viewport units and rem/em/% sizes below 12px", () => {
    for (const token of [
      "text-[10px]",
      "text-[13px]",
      "md:text-[18px]",
      "text-[10px]/4",
      "text-[10px]/[120%]",
      "text-[length:11px]",
      "text-[0.625rem]",
      "text-[.7em]",
      "text-[0.9em]",
      "[&_code]:text-[0.9em]",
      "text-[length:calc(0.9em)]",
      "text-[max(0.9em,0.5rem)]",
      "text-[min(1rem,2vw)]",
      "text-[clamp(10px,1vw,2rem)]",
      "text-[clamp(0.625rem,1vw,2rem)]",
      "text-[length:2vw]",
      "text-[2vw]",
      "text-[length:50%]",
      "text-[max(100px,0.75rem)]",
      "text-[clamp(0.75rem,1vw,24px)]",
      "text-[length:0.1ic]",
      "text-[length:0.5rch]",
      "[font-size:10px]",
      "md:[font-size:0.5rem]",
    ])
      rejects("G10", `<span className="${token} font-medium" />`);
    rejects("G10", '<span className={cn("uppercase", compact && "text-[11px]")} />');
    // Class lists outside a className attribute: cva() variants, constants, other props.
    rejects(
      "G10",
      'const badge = cva("inline-flex", { variants: { size: { sm: "text-[10px]" } } });',
    );
    rejects("G10", "const LABEL = `truncate text-[11px]`;");
    rejects("G10", '<Code preClassName="text-[10px]" />');
  });
  it("accepts the type scale, rem sizes from 0.75 and non-size text utilities", () => {
    for (const token of [
      "text-xs",
      "text-sm/relaxed",
      "text-[0.75rem]",
      "text-[1.1em]",
      "text-[max(0.9em,0.75rem)]",
      "[&_:not(pre)>code]:text-[length:max(0.9em,0.75rem)]",
      "text-[max(0.9em,_0.75rem)]",
      "text-[clamp(0.75rem,1vw,2rem)]",
      "text-[1.125rem]",
      "text-[length:125%]",
      "[font-size:0.875rem]",
      "text-[color:color-mix(in_srgb,var(--foreground)_50%,transparent)]",
      "text-[color-mix(in_oklab,var(--foreground)_60%,transparent)]",
      "text-[var(--step)]",
      "text-[length:var(--step)]",
      "text-(--step)",
      "min-h-[44px]",
    ])
      accepts(`<span className="${token}" />`);
    accepts('<span className="text-[10px]" />', "apps/web/src/components/example.test.tsx");
  });
});

describe("scanWebSource G9: surfaces follow the app theme", () => {
  it("rejects literal colour classes and prefers-color-scheme in app source", () => {
    for (const token of [
      "bg-[#f2f2f2]",
      "text-[rgb(0,0,0)]",
      "dark:bg-[oklch(0.2_0_0)]",
      "border-[color:#fff]",
      "fill-[hsl(0_0%_100%)]",
      "[background-color:#fff]",
      "bg-[linear-gradient(#fff,#000)]",
      "shadow-[0_0_2px_#fff]",
      "md:[color:rgb(0_0_0)]",
    ])
      rejects("G9", `<div className="${token}" />`);
    rejects("G9", 'const dark = matchMedia("(prefers-color-scheme: dark)").matches;');
    rejects("G9", '<div style={{ backgroundColor: "#fff", color: "#000" }} />');
    rejects("G9", 'const bg = "rgb(0 0 0)"; <div style={{ background: bg }} />');
    rejects("G9", 'const styles = { backgroundColor: "#fff" }; <div style={styles} />');
    rejects("G9", 'const base = { color: "#000" }; <div style={{ ...base, margin: 0 }} />');
    rejects("G9", '<div style={{ clipPath: "url(#fade)", color: "#fade" }} />');
    rejects("G9", '<div style={{ background: "url(#grad) #fff" }} />');
    rejects("G9", 'const dark = true; <div style={{ color: dark ? "#fff" : "#000" }} />');
    rejects("G9", '<div style={{ color: custom || "#fff" }} />');
    rejects("G9", '<div style={{ border: "1px solid " + "#fff" }} />');
    rejects("G9", 'const c = "#fff"; <div style={{ border: "1px solid " + c }} />');
    rejects("G9", 'const c = "rgb(0 "; <div style={{ color: c + "0 0)" }} />');
    rejects("G9", '<div style={dark ? { color: "#fff" } : undefined} />');
    rejects("G9", '<div style={{ ...(dark && { background: "rgb(0 0 0)" }) }} />');
    const interpolation = "$" + '{dark ? "#fff" : "#000"}';
    rejects("G9", `<div style={{ border: \`1px solid ${interpolation}\` }} />`);
    rejects(
      "G9",
      "const q = `(prefers-color-scheme: dark)`;",
      "packages/ui/src/components/toaster.tsx",
    );
  });
  it("rejects named colours where they paint, in classes, inline styles and cva definitions", () => {
    rejects("G9", '<div className="bg-[white]" />');
    rejects("G9", '<div className="[color:black]" />');
    rejects("G9", '<div className="shadow-[0_0_2px_white]" />');
    rejects("G9", '<div style={{ backgroundColor: "white" }} />');
    rejects("G9", '<div style={{ border: "1px solid " + "Red" }} />');
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const v = cva("bg-[#fff]"); <div className={v()} />',
    );
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const v = cva("px-2", { variants: { tone: { loud: "text-[red]" } }, compoundVariants: [{ tone: "loud", className: "md:bg-[oklch(1_0_0)]" }] });',
    );
  });

  it("follows bindings into cva definitions and reports where the class is written", () => {
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const base = "bg-[#fff]"; const v = cva(base);',
    );
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const tones = { loud: "text-[white]" }; const v = cva("px-2", { variants: { tone: { ...tones } } });',
    );
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const extra = ["p-1", "bg-[rgb(0_0_0)]"]; const v = cva(["m-1", ...extra]);',
    );
    const findings = scanWebSource(
      FILE,
      'import { cva } from "class-variance-authority";\nconst base = "bg-[#fff]";\nconst v = cva(base);',
    );
    assert.deepEqual(
      findings.map((f) => [f.rule, f.line]),
      [["G9", 2]],
    );
    accepts(
      'import { cva } from "class-variance-authority";\n// theme-exempt: QR code must stay dark on white\nconst base = "bg-[#fff]";\nconst v = cva(base);',
    );
  });

  it("checks clsx-style dictionary keys in cva and spread class lists (G8 and G9)", () => {
    rejects(
      "G9",
      'import { cva } from "class-variance-authority"; const v = cva({ "bg-[#fff]": true });',
    );
    rejects("G9", 'const classes = ["bg-[#fff]"]; <div className={cn(...classes)} />');
    rejects("G9", 'const base = ["bg-[white]"]; <div className={[...base, "p-2"].join(" ")} />');
    rejects("G9", 'const base = ["bg-[white]"]; <div className={cn([...base, "p-2"])} />');
    rejects(
      "G8",
      'const classes = ["overflow-y-auto", "[scrollbar-gutter:stable]"]; <main className={cn(...classes)} />',
    );
    accepts('const classes = ["bg-muted", "p-2"]; <div className={cn(...classes)} />');
  });

  it("accepts colour names that do not paint and cva definitions with tokens", () => {
    accepts("<div className=\"whitespace-nowrap grid-cols-[minmax(0,1fr)] content-['white']\" />");
    accepts(
      '<div style={{ whiteSpace: "nowrap", animationName: "orange", fontFamily: "Red Hat" }} />',
    );
    accepts('<div style={{ color: "currentColor", background: "transparent" }} />');
    accepts(
      'import { cva } from "class-variance-authority"; const v = cva("bg-primary text-primary-foreground", { variants: { tone: { muted: "bg-muted/50" } } });',
    );
  });

  it("accepts tokens, opacity modifiers, comments and tests", () => {
    for (const token of [
      "bg-popover",
      "text-foreground",
      "bg-black/10",
      "bg-[var(--popover)]",
      "dark:bg-input/30",
      "text-(--state-success)",
      "bg-[url(#fade)]",
      "[mask-image:url(#mask-1)]",
      "shadow-[0_0_2px_var(--foreground)]",
      "[&:has(#main-content)]:bg-muted",
      "grid-cols-[minmax(0,1fr)]",
    ])
      accepts(`<div className="${token}" />`);
    accepts('<div style={{ color: "var(--foreground)", paddingTop: "var(--safe-area-top)" }} />');
    accepts('const swatch = { color: "#fff" }; // data, not a style');
    accepts('<div style={{ color: dark ? "var(--foreground)" : "var(--muted-foreground)" }} />');
    accepts('<div style={{ border: "1px solid " + "var(--border)" }} />');
    accepts('<div style={{ clipPath: "url(#fade)", mask: "url( \'#m\' )" }} />');
    accepts('<div style={{ maskImage: `url("#fade-mask")` }} />');
    accepts('<div style={{ clipPath: "url(/shapes.svg#fade)", mask: "url(\'/m.svg#a\')" }} />');
    accepts('<><a href="#main-content">Skip</a><a href="#fade">Top</a></>');
    accepts("// unlike the OS prefers-color-scheme, the stored choice wins\nconst x = 1;");
    accepts(
      'const q = "(prefers-color-scheme: dark)";',
      "apps/web/src/components/theme-provider.test.tsx",
    );
  });
});

describe("scanWebSource G11: nested scroll boxes chain to the page", () => {
  it("rejects vertical overscroll containment on a nested scroll box", () => {
    for (const token of [
      "overscroll-contain",
      "overscroll-y-contain",
      "overscroll-none",
      "overscroll-y-none",
      "md:overscroll-contain",
      "!overscroll-contain",
      "overscroll-contain!",
      "max-md:overscroll-y-none",
      "[overscroll-behavior:contain]",
      "[overscroll-behavior-y:none]",
    ])
      rejects("G11", `<div className="max-h-[20rem] overflow-y-auto ${token}" />`);
    rejects("G11", '<div className={cn("overflow-y-auto", compact && "overscroll-contain")} />');
    rejects(
      "G11",
      'const COMMAND_PRE_CLASS = "max-h-[20rem] overflow-y-auto overscroll-y-contain";\n<pre className={COMMAND_PRE_CLASS} />',
    );
    rejects("G11", '<Code preClassName="overflow-y-auto overscroll-contain" />');
    rejects(
      "G11",
      'import { cva } from "class-variance-authority"; const v = cva("overflow-y-auto", { variants: { size: { sm: "overscroll-contain" } } });',
    );
    rejects(
      "G11",
      '/** A long command scrolls inside its box. */\nconst COMMAND_PRE_CLASS = "overflow-y-auto overscroll-y-contain";',
    );
    // The same rule through a React inline style: camelCase keys, vertical axis only.
    rejects("G11", '<div style={{ overscrollBehavior: "contain" }} />');
    rejects("G11", '<div style={{ overscrollBehaviorY: "none" }} />');
    rejects("G11", 'const s = { overscrollBehavior: "contain" };\n<div style={{ ...s }} />');
  });
  it("reads the two-value axis as <x> <y>, the same order as overflow", () => {
    const css = "apps/web/src/index.css";
    // Two values: the LAST one is the vertical axis.
    rejects("G11", '<div className="overflow-y-auto [overscroll-behavior:auto_contain]" />');
    rejects("G11", '<div className="overflow-y-auto [overscroll-behavior:auto_none]" />');
    rejects("G11", '<div style={{ overscrollBehavior: "auto contain" }} />');
    rejects("G11", '<div style={{ overscrollBehavior: "auto none" }} />');
    assert.equal(scanWebCss(css, ".pane { overscroll-behavior: auto contain; }")[0]?.rule, "G11");
    // …and the FIRST is horizontal: containment there chains vertically and passes.
    accepts('<div className="overflow-y-auto [overscroll-behavior:contain_auto]" />');
    accepts('<div className="overflow-y-auto [overscroll-behavior:none_auto]" />');
    accepts('<div style={{ overscrollBehavior: "contain auto" }} />');
    assert.equal(scanWebCss(css, ".pane { overscroll-behavior: contain auto; }").length, 0);
    // A single value sets both axes.
    rejects("G11", '<div className="overflow-y-auto [overscroll-behavior:contain]" />');
    accepts('<div className="overflow-y-auto [overscroll-behavior-x:contain]" />');
    assert.equal(
      scanWebCss(css, ".pane { overscroll-behavior: contain auto !important; }").length,
      0,
    );
    assert.equal(
      scanWebCss(css, ".pane { overscroll-behavior: auto contain !important; }")[0]?.rule,
      "G11",
    );
  });
  it("exempts a pane only when the mark is unconditional, and accepts containment gated on it", () => {
    // A pane's containment hangs off the mark, so it applies exactly while the mark is on.
    accepts(
      '<div data-overscroll-pane={fullscreen ? "" : undefined} className="overflow-y-auto data-[overscroll-pane]:overscroll-contain" />',
    );
    accepts(
      '<div data-overscroll-pane={pane ? "" : undefined} className="overflow-y-auto [&[data-overscroll-pane]]:overscroll-contain" />',
    );
    // The gate holds at any other variant, and after it.
    accepts('<div className="overflow-y-auto md:data-[overscroll-pane]:overscroll-contain" />');
    accepts('<div className="overflow-y-auto data-[overscroll-pane]:md:overscroll-contain" />');
    // A variant naming any other data attribute, or a pane value, gates nothing.
    rejects(
      "G11",
      '<div className="overflow-y-auto data-[overscroll-pane=false]:overscroll-contain" />',
    );
    rejects(
      "G11",
      '<div className="overflow-y-auto data-[overscroll-panes]:overscroll-contain" />',
    );
    // A conditional mark excuses nothing: an ungated utility is still a trap.
    rejects(
      "G11",
      '<div data-overscroll-pane={fullscreen ? "" : undefined} className="overflow-y-auto overscroll-contain" />',
    );
    rejects(
      "G11",
      '<div data-overscroll-pane={pane ? "" : undefined} className="overflow-y-auto overscroll-y-contain" />',
    );
    rejects(
      "G11",
      'const on = open; <div data-overscroll-pane={on} className="overflow-y-auto overscroll-contain" />',
    );
    rejects(
      "G11",
      'const P = "h-full overflow-y-auto overscroll-contain";\n<div data-overscroll-pane={fullscreen ? "" : undefined} className={P} />',
    );
    // A pane that always is one still contains: its mark is unconditional.
    accepts('<div data-overscroll-pane="" className="overflow-y-auto overscroll-contain" />');
    accepts('<aside data-overscroll-pane className="overflow-y-auto overscroll-contain" />');
    accepts('<div data-overscroll-pane={""} className="overflow-y-auto overscroll-contain" />');
    rejects(
      "G11",
      '<div data-overscroll-pane={false} className="overflow-y-auto overscroll-contain" />',
    );
    // Another data variant is not the pane mark, so it gates nothing.
    rejects("G11", '<div className="overflow-y-auto data-[other]:overscroll-contain" />');
  });
  it("rejects the CSS declaration outside the page shells and marked panes", () => {
    const css = "apps/web/src/index.css";
    for (const source of [
      ".pane { overscroll-behavior: contain; }",
      ".pane { overscroll-behavior: none; }",
      ".pane { overscroll-behavior-y: contain; }",
      ".pane { overscroll-behavior: contain none; }",
      "@layer base { .pane { overscroll-behavior-y: none; } }",
      ".pane { @apply overflow-y-auto overscroll-contain; }",
    ])
      assert.equal(scanWebCss(css, source)[0]?.rule, "G11", source);
    for (const source of [
      "html { overscroll-behavior: none; }",
      "@layer base { html, body { overscroll-behavior: none; } }",
      "main { overscroll-behavior-y: contain; }",
      "#main-content { overscroll-behavior: contain; }",
      "[data-overscroll-pane] { overscroll-behavior: contain; }",
      ".pane { overscroll-behavior-x: contain; }",
      ".pane { overscroll-behavior: auto; }",
      "[data-overscroll-pane] { @apply overscroll-contain; }",
    ])
      assert.equal(scanWebCss(css, source).length, 0, source);
    // One selector of a list styling a nested box fails it: `main, .pane` also styles `.pane`.
    for (const source of [
      ".pane, [data-overscroll-pane] { overscroll-behavior: contain; }",
      "main, .pane { overscroll-behavior: contain; }",
      "#main-content, .pane { overscroll-behavior-y: none; }",
    ])
      assert.equal(scanWebCss(css, source)[0]?.rule, "G11", source);
  });
  it("gates a pane's CSS on the mark: a rule on the pane element alone is not the page scroll", () => {
    const css = "apps/web/src/index.css";
    assert.equal(
      scanWebCss(css, "[data-overscroll-pane] { overscroll-behavior: contain; }").length,
      0,
    );
    assert.equal(
      scanWebCss(css, ".pane,[data-overscroll-pane] { overscroll-behavior-y: contain; }")[0]?.rule,
      "G11",
    );
  });
  it("accepts a standalone viewport pane, the page shells and the modal overlays", () => {
    accepts('<div data-overscroll-pane="" className="overflow-y-auto overscroll-contain" />');
    accepts(
      '<aside data-overscroll-pane className="h-[100cqh] overflow-y-auto overscroll-contain" />',
    );
    accepts(
      'const PANE = "data-[overscroll-pane]:overscroll-contain";\n<div data-overscroll-pane={fullscreen ? "" : undefined} className={cn({ online: true }, PANE)} />',
    );
    accepts('<main className="min-h-0 overflow-y-auto overflow-x-clip overscroll-contain" />');
    accepts('<div id="main-content" className="overflow-y-auto overscroll-contain" />');
    accepts(
      '<main id="main-content" className="overflow-y-auto overscroll-contain" />',
      "apps/web/src/components/app-shell.tsx",
    );
    accepts(
      '<div className="overflow-y-auto overscroll-contain" />',
      "packages/ui/src/components/dialog.tsx",
    );
    for (const modal of ["alert-dialog", "sheet", "drawer", "responsive-dialog"])
      accepts(
        '<div className="overflow-y-auto overscroll-contain" />',
        `packages/ui/src/components/${modal}.tsx`,
      );
    // Horizontally scrolling strips (code, tabs, wide tables) keep containment.
    for (const token of [
      "overscroll-x-contain",
      "overscroll-x-none",
      "[overscroll-behavior-x:contain]",
    ])
      accepts(`<div className="max-w-full overflow-x-auto overflow-y-hidden ${token}" />`);
    accepts('<div className="max-h-[20rem] overflow-y-auto md:overscroll-auto" />');
    accepts('<div style={{ overscrollBehaviorX: "contain" }} />');
    accepts('<div style={{ overscrollBehavior: "auto" }} />');
    accepts('<div data-overscroll-pane="" style={{ overscrollBehaviorY: "contain" }} />');
  });
  it("settles a shared class constant at the string, and only for the elements that use it", () => {
    const pane = 'const PANE_CLASS = "h-full overflow-y-auto overscroll-contain";';
    // The same constant on a marked pane and nowhere else is that pane's own class.
    accepts(`${pane}\n<div data-overscroll-pane="" className={PANE_CLASS} />`);
    // …on a nested box too, it is a trap, reported once for the constant.
    const findings = scanWebSource(
      FILE,
      `${pane}\nconst both = (<><aside data-overscroll-pane="" className={PANE_CLASS} /><div className={PANE_CLASS} /></>);`,
    );
    assert.deepEqual(
      findings.map((f) => [f.rule, f.line]),
      [["G11", 1]],
    );
  });
  it("does not treat a pane attribute that never reaches the DOM as an exemption", () => {
    rejects(
      "G11",
      '<div data-overscroll-pane={false} className="overflow-y-auto overscroll-contain" />',
    );
    rejects(
      "G11",
      '<div data-overscroll-pane={null} className="overflow-y-auto overscroll-contain" />',
    );
    rejects(
      "G11",
      'const marked = false; <div data-overscroll-pane={undefined} className="overflow-y-auto overscroll-contain" />',
    );
  });
  it("reports the fix in the message", () => {
    const [finding] = scanWebSource(FILE, '<div className="overflow-y-auto overscroll-contain" />');
    assert.equal(finding?.rule, "G11");
    assert.match(finding?.message ?? "", /remove vertical overscroll containment/);
    assert.match(finding?.message ?? "", /data-overscroll-pane/);
    assert.match(finding?.message ?? "", /docs\/design\/shell-rules\.md § Shell rules/);
  });
});

describe("scanWebCss", () => {
  const file = "packages/ui/src/styles/example.css";
  it("keeps literal colours and color-scheme queries in the theme's token file (G9)", () => {
    const app = "apps/web/src/index.css";
    for (const css of [
      ".toast { background: #f2f2f2; }",
      ".toast { color: rgba(0, 0, 0, 0.5); }",
      ":root { --brand: oklch(0.5 0.1 200); }",
      "@media (prefers-color-scheme: dark) { .x { color: var(--foreground); } }",
    ])
      assert.ok(
        scanWebCss(app, css).some((f) => f.rule === "G9"),
        css,
      );
    assert.equal(
      scanWebCss(app, ".x { color: var(--foreground); background: transparent; }").length,
      0,
    );
    assert.equal(scanWebCss(app, '/* #fff */ .x { content: "#fff"; }').length, 0);
    for (const css of [
      ".x { clip-path: url(#fade); }",
      ".x { clip-path: url(/shapes.svg#fade); }",
      ".x { mask: url( #mask-1 ); fill: url('#grad'); }",
      "#fade { color: var(--foreground); }",
      "a[href='#fade'] { color: var(--primary); }",
    ])
      assert.equal(scanWebCss(app, css).length, 0, css);
    for (const css of [
      ".toast { background: white; }",
      ".x { border: 1px solid Black; }",
      ".x { --surface: white; }",
    ])
      assert.ok(
        scanWebCss(app, css).some((f) => f.rule === "G9"),
        css,
      );
    for (const css of [
      ".x { white-space: nowrap; animation: orange 1s; }",
      '.x { content: "white"; font-family: "Red Hat"; color: currentColor; }',
    ])
      assert.equal(scanWebCss(app, css).length, 0, css);
    for (const css of [".x { fill: url(#grad) #fade; }", ".x { color: #ABCDEF; }"])
      assert.ok(
        scanWebCss(app, css).some((f) => f.rule === "G9"),
        css,
      );
    assert.equal(
      scanWebCss("packages/ui/src/styles/globals.css", ":root { --popover: oklch(1 0 0); }").length,
      0,
    );
  });
  it("skips G9 on a line marked theme-exempt with a reason, and only there", () => {
    accepts(
      '// theme-exempt: QR codes stay dark on white so phones can scan them\nconst qr = <div style={{ background: "#fff" }} />;',
    );
    accepts(
      'const qr = <div className="bg-[#fff]" />; // theme-exempt: QR codes must stay dark on white',
    );
    accepts(
      'const qr = (\n  <div\n    style={{\n      // theme-exempt: QR codes stay dark on white to scan\n      backgroundColor: "#fff",\n    }}\n  />\n);',
    );
    rejects(
      "G9",
      'const qr = (\n  <div\n    style={{\n      // theme-exempt: QR codes stay dark on white to scan\n      backgroundColor: "#fff",\n      color: "#000",\n    }}\n  />\n);',
    );
    accepts(
      'const qr = (\n  <div\n    className={cn(\n      "p-2",\n      // theme-exempt: QR codes stay dark on white to scan\n      "bg-[#fff]",\n    )}\n  />\n);',
    );
    rejects("G9", '// theme-exempt:\nconst qr = <div style={{ background: "#fff" }} />;');
    rejects(
      "G9",
      '// theme-exempt: QR codes stay dark on white\nconst a = 1;\nconst qr = <div style={{ background: "#fff" }} />;',
    );
    const app = "apps/web/src/index.css";
    assert.equal(
      scanWebCss(
        app,
        "/* theme-exempt: the board is the same in both themes */\n.sq { background: #f0d9b5; }",
      ).length,
      0,
    );
    assert.ok(
      scanWebSource(
        FILE,
        '// theme-exempt: fixed art\n<main className="[scrollbar-gutter:stable]" />',
      ).some((f) => f.rule === "G8"),
      "theme-exempt never silences other rules",
    );
  });
  it("rejects a scrollbar gutter on the page scroller (G8)", () => {
    for (const css of [
      "main { scrollbar-gutter: stable; }",
      "#main-content { scrollbar-gutter: stable both-edges; }",
      ".shell > main:not(.x) { scrollbar-gutter: stable; }",
      ".pane, main:is(.a, .b) { scrollbar-gutter: stable; }",
    ])
      assert.equal(scanWebCss("apps/web/src/index.css", css)[0]?.rule, "G8", css);
    for (const css of [
      ".pane { scrollbar-gutter: stable; }",
      "main .pane { scrollbar-gutter: stable; }",
      "#main-content > .list { scrollbar-gutter: stable; }",
      "main { scrollbar-gutter: auto; }",
      "main { scrollbar-gutter: auto !important; }",
      ".pane:not(#main-content) { scrollbar-gutter: stable; }",
      ".pane:not(main, #main-content) { scrollbar-gutter: stable; }",
    ])
      assert.equal(scanWebCss("apps/web/src/index.css", css).length, 0, css);
  });
  it("fails malformed source closed", () => {
    assert.equal(scanWebCss(file, ".a { color: var(--foreground);")[0]?.rule, "parse");
    assert.equal(scanWebCss(file, ".a { } }")[0]?.rule, "parse");
    assert.equal(rules("const = {{{")[0], "parse");
  });
  it("parses a generic arrow in a .ts file (no JSX there)", () => {
    accepts("export const keep = <T>(value: T): T => value;", "apps/web/src/lib/example.ts");
  });
});

describe("checkWebConventions source enumeration and diagnostics", () => {
  it("enumerates tracked plus non-ignored untracked web source, ignoring deleted and ignored paths", () => {
    const root = mkdtempSync(join(tmpdir(), "web-conventions-"));
    const write = (file: string, source: string) => {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), source);
    };
    try {
      // Isolated temporary Git index only; never touches the user's index or creates commits.
      execFileSync("git", ["init", "--quiet", root]);
      write(".gitignore", "ignored/\napps/web/src/components/ignored.tsx\n");
      write(FILE, '<div className="bg-[#fff]" />');
      execFileSync("git", ["add", FILE], { cwd: root });
      write("apps/web/src/routes/untracked.tsx", "<footer>links</footer>");
      write(
        "packages/ui/src/components/untracked.tsx",
        '<main className="[scrollbar-gutter:stable]" />',
      );
      write("packages/ui/src/styles/example.css", ".x { color: #fff; }");
      write("tools/extra/example.tsx", '<div className="bg-[#fff]" />');
      write("apps/web/src/components/ignored.tsx", '<div className="bg-[#fff]" />');
      write("ignored/example.css", ".x { color: #fff; }");
      write("apps/web/src/deleted.ts", "const value = 1;");
      execFileSync("git", ["add", "apps/web/src/deleted.ts"], { cwd: root });
      rmSync(join(root, "apps/web/src/deleted.ts"));
      const findings = checkWebConventions(root);
      assert.equal(findings.length, 4, findings.join("\n"));
      for (const finding of findings) {
        assert.match(finding, /^[^:]+:\d+ G[89]: /);
        assert.match(finding, /Fix:/);
        assert.match(finding, /docs\/design\/shell-rules\.md § Shell rules/);
      }
      assert.ok(
        findings.every((finding) => !finding.includes("ignored") && !finding.includes("deleted")),
      );
      write("apps/web/src/broken.ts", "const = {{{");
      assert.ok(
        checkWebConventions(root).some((finding) => finding.includes("broken.ts:1 parse:")),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
  it("fails Git enumeration errors closed", () => {
    const root = mkdtempSync(join(tmpdir(), "web-conventions-no-git-"));
    try {
      assert.match(checkWebConventions(root).join("\n"), /Cannot enumerate.*Fix Git access/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
