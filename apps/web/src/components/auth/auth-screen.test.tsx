import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { AuthCard, PoolInviteNotice } from "./auth-screen";

/**
 * On phones the auth card starts just under the header and is flat (no
 * surface, ring or inner padding), so the login page's sign-up link stays
 * above the BottomNav at 320×568; from `sm` up it is the centred card as
 * before. Static markup pins the classes; the real geometry is checked in a
 * browser.
 */
const classesOf = (html: string, pattern: RegExp) => html.match(pattern)?.[1]?.split(" ") ?? [];

describe("auth card", () => {
  const html = renderToStaticMarkup(
    <AuthCard title="Welcome" description="Sign in">
      <p>form</p>
    </AuthCard>,
  );

  it("starts under the header on phones and centres from sm: up", () => {
    const screen = classesOf(html, /^<div class="([^"]*)"/);
    expect(screen).toEqual(
      expect.arrayContaining([
        "min-h-[80svh]",
        "items-center",
        "max-sm:min-h-0",
        "max-sm:items-start",
        "max-sm:pt-3",
        "max-sm:pb-4",
      ]),
    );
  });

  it("is flat on phones without clipping the inputs' focus rings", () => {
    expect(classesOf(html, /data-slot="card"[^>]*class="([^"]*)"/)).toEqual(
      expect.arrayContaining([
        "max-sm:overflow-visible",
        "max-sm:bg-transparent",
        "max-sm:py-0",
        "max-sm:ring-0",
      ]),
    );
    expect(classesOf(html, /data-slot="card-header" class="([^"]*)"/)).toContain("max-sm:px-0");
    expect(classesOf(html, /data-slot="card-content" class="([^"]*)"/)).toContain("max-sm:px-0");
  });

  it("gives the page one h1, its title, inside the unchanged card title", () => {
    expect(html.match(/<h1\b/g)).toHaveLength(1);
    expect(html).toMatch(/data-slot="card-title"[^>]*><h1>Welcome<\/h1><\/div>/);
    // No eyebrow unless a flow asks for one.
    expect(html).not.toContain("data-auth-eyebrow");
  });

  it("shows a step eyebrow above the title without adding a heading", () => {
    const stepped = renderToStaticMarkup(
      <AuthCard eyebrow="Step 1 of 2" title="Welcome" description="Sign in">
        <p>form</p>
      </AuthCard>,
    );
    expect(stepped.match(/<h1\b/g)).toHaveLength(1);
    expect(stepped).toMatch(
      /<p data-auth-eyebrow=""[^>]*>Step 1 of 2<\/p><div data-slot="card-title"/,
    );
  });
});

describe("pool invitation notice", () => {
  it("is a bordered note that carries only its text", () => {
    const html = renderToStaticMarkup(<PoolInviteNotice>Reopen your link</PoolInviteNotice>);
    expect(html).toMatch(
      /^<div role="note" data-pool-invite-notice="" class="[^"]*">Reopen your link<\/div>$/,
    );
    expect(classesOf(html, /class="([^"]*)"/)).toEqual(
      expect.arrayContaining(["border", "border-border", "text-sm", "text-foreground"]),
    );
    // A note, never a link target: the invitation secret stays out of the DOM.
    expect(html).not.toMatch(/href|id=/);
  });
});
