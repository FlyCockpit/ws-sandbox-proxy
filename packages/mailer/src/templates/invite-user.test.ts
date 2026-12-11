import { describe, expect, it } from "vitest";

import { renderInviteUser } from "./invite-user";

describe("renderInviteUser", () => {
  const baseArgs = {
    name: "Jane Doe",
    email: "jane@example.com",
    acceptUrl: "https://example.com/en-US/reset-password?invite=1&token=fixture-token",
    expiresInDays: 7,
  };

  it("returns the en-US bundle for locale='en-US'", () => {
    const { subject, html } = renderInviteUser({ ...baseArgs, locale: "en-US" });

    expect(subject).toBe("You've been invited");
    expect(html).toContain('<html lang="en-US">');
    expect(html).toContain("You've been invited");
    expect(html).toContain("Jane Doe");
    expect(html).toContain("jane@example.com");
    expect(html).toContain(
      "https://example.com/en-US/reset-password?invite=1&amp;token=fixture-token",
    );
    expect(html).toContain("Email"); // label
    expect(html).not.toMatch(/temporary password/i);
    expect(html).toContain("Accept invitation"); // CTA
    // What the link does, how long it works, and the next step once it expired.
    expect(html).toContain("confirm this email address and choose your password");
    expect(html).toContain("works for 7 days");
    expect(html).toContain("ask the administrator who invited you for a new link");
  });

  it("returns the Spanish bundle for locale='es-MX'", () => {
    const { subject, html } = renderInviteUser({ ...baseArgs, locale: "es-MX" });

    expect(subject).not.toBe("");
    expect(html).toContain('<html lang="es-MX">');
    // The user-supplied data passes through the body regardless of locale.
    expect(html).toContain("Jane Doe");
    expect(html).toContain("jane@example.com");
    expect(html).toContain(
      "https://example.com/en-US/reset-password?invite=1&amp;token=fixture-token",
    );
    // The en-US CTA literal should not survive (would indicate fallback to
    // en-US per-key, i.e. unpopulated bundle).
    expect(html).not.toContain("Accept invitation");
    expect(html).toContain("durante 7 días");
    expect(html).toContain("y elegir tu contraseña");
    expect(html).not.toMatch(/contraseña temporal/i);
  });

  it.each(["en-US", "es-MX"])("matches the %s invitation email snapshot", async (locale) => {
    const args = { ...baseArgs, locale, acceptUrl: baseArgs.acceptUrl.replace("en-US", locale) };
    await expect(renderInviteUser(args).html).toMatchFileSnapshot(
      `./__snapshots__/invite-user.${locale}.html`,
    );
  });

  it("falls back to en-US for an unsupported locale", () => {
    const { subject, html } = renderInviteUser({ ...baseArgs, locale: "fr-FR" });

    expect(subject).toBe("You've been invited");
    expect(html).toContain('<html lang="en-US">');
    expect(html).toContain("Accept invitation");
  });

  it("HTML-escapes user-provided values to defeat injection", () => {
    const { html } = renderInviteUser({
      ...baseArgs,
      name: '<script>alert("xss")</script>',
      email: 'evil"@example.com',
      locale: "en-US",
    });

    expect(html).not.toContain('<script>alert("xss")</script>');
    expect(html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    expect(html).toContain("evil&quot;@example.com");
  });

  it("escapes sign-in href attribute values", () => {
    const { html } = renderInviteUser({
      ...baseArgs,
      acceptUrl: "https://example.com/login?email=jane%40example.com&next=%2Fadmin",
      locale: "en-US",
    });

    expect(html).toContain(
      'href="https://example.com/login?email=jane%40example.com&amp;next=%2Fadmin"',
    );
  });

  it("rejects non-http sign-in URLs", () => {
    expect(() =>
      renderInviteUser({
        ...baseArgs,
        acceptUrl: "data:text/html,<script>alert(1)</script>",
        locale: "en-US",
      }),
    ).toThrow("Email link must use HTTP or HTTPS.");
  });
});
