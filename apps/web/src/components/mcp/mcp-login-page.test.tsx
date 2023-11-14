// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/agents.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import es from "@wssp/locales/src/es-MX/agents.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import { createInstance } from "i18next";
import { renderToString } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";

const fake = vi.hoisted(() => ({
  authenticated: false,
  sessionPending: false,
  sessionError: false,
  refetch: vi.fn(),
  proceed: vi.fn(),
  signOut: vi.fn(),
  undo: vi.fn(),
  leave: vi.fn(),
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: { oauth2: { continue: fake.proceed }, signOut: fake.signOut },
}));
vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state: {
      status: fake.sessionPending
        ? "pending"
        : fake.sessionError
          ? "error"
          : fake.authenticated
            ? "authenticated"
            : "anonymous",
    },
    actions: { refetch: fake.refetch },
  }),
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({
    to,
    search,
    className,
    children,
  }: {
    to: string;
    search?: { redirectTo: string };
    className?: string;
    children: React.ReactNode;
  }) => (
    <a href={to} data-redirect={search?.redirectTo} className={className}>
      {children}
    </a>
  ),
}));

vi.mock("@/lib/document-identity", () => ({
  markExplicitSignOut: () => fake.undo,
  leaveDocument: fake.leave,
}));

import { McpLoginPage } from "./mcp-login-page";

afterEach(() => {
  cleanup();
  fake.authenticated = false;
  fake.sessionPending = false;
  fake.sessionError = false;
  vi.clearAllMocks();
  window.history.replaceState(null, "", "/");
});
async function createI18n(lang = "en-US") {
  const i18n = createInstance();
  await i18n.init({
    lng: lang,
    resources: {
      "en-US": { agents: en, common: enCommon },
      "es-MX": { agents: es, common: esCommon },
    },
  });
  return i18n;
}
async function mount(
  lang = "en-US",
  search: Record<string, unknown> = { client_id: "client", scope: "sandboxes:read", sig: "signed" },
) {
  const i18n = await createI18n(lang);
  const client = new QueryClient();
  client.setQueryData(["private"], "retained");
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <McpLoginPage lang={lang} search={search} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  return client;
}
it.each([
  ["en-US", en, enCommon],
  ["es-MX", es, esCommon],
] as const)(
  "%s offers a session retry after a failed session check",
  async (lang, strings, common) => {
    fake.sessionError = true;
    await mount(lang);
    expect(screen.getByText(strings.login.sessionCheckFailed)).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain(strings.login.sessionCheckFailed);
    expect(screen.queryByText(strings.consent.invalid)).toBeNull();
    const retry = screen.getByRole("button", { name: common.actions.tryAgain });
    expect(retry.className).toContain("min-h-[44px]");
    await userEvent.setup().click(retry);
    expect(fake.refetch).toHaveBeenCalledOnce();
    expect(fake.proceed).not.toHaveBeenCalled();
  },
);
it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)(
  "%s retains invalid-request guidance for an unusable request",
  async (lang, strings) => {
    fake.sessionError = true;
    await mount(lang, { client_id: "client", scope: "sandboxes:read" });
    expect(screen.getByRole("alert").textContent).toBe(strings.consent.invalid);
    expect(screen.queryByText(strings.login.sessionCheckFailed)).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
    // Framed like the live steps: a heading and a way back into the app.
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(
      strings.consent.invalidTitle,
    );
    expect(screen.getByRole("link", { name: strings.consent.backToApp }).getAttribute("href")).toBe(
      "/$lang/dashboard/sandboxes",
    );
  },
);
it("gives the page a styled heading and a button-sized sign-in action", async () => {
  await mount();
  expect(screen.getByRole("heading", { level: 1 }).className).toContain("text-xl");
  const signIn = screen.getByRole("link", { name: en.login.signIn });
  expect(signIn.getAttribute("href")).toBe("/$lang/login");
  expect(signIn.className).not.toContain("underline ");
  expect(signIn.className).toMatch(/\bh-11\b|min-h-11|min-h-\[44px\]/);
});
it("frames the session check with a named status and no premature sign-in action", async () => {
  fake.sessionPending = true;
  await mount();
  const heading = screen.getByRole("heading", { name: en.login.title });
  expect(heading.closest("section")?.className).toContain("rounded-xl");
  expect(screen.getByRole("status").textContent).toBe(en.login.checkingSession);
  expect(screen.queryByRole("link", { name: en.login.signIn })).toBeNull();
  expect(fake.proceed).not.toHaveBeenCalled();
});
it("keeps the signed raw query, including repeated ba_param values, across login", async () => {
  const raw =
    "?client_id=client&scope=sandboxes%3Aread&ba_param=client_id&ba_param=scope&sig=signed";
  window.history.replaceState(null, "", `/en-US/mcp-login${raw}`);
  await mount();
  expect(screen.getByRole("link", { name: en.login.signIn }).getAttribute("data-redirect")).toBe(
    `/en-US/mcp-login${raw}`,
  );
});
it("starts the sign-in redirect empty on the server like the browser's first paint", async () => {
  const raw =
    "?client_id=client&scope=sandboxes%3Aread&ba_param=client_id&ba_param=scope&sig=signed";
  window.history.replaceState(null, "", `/en-US/mcp-login${raw}`);
  const html = renderToString(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={await createI18n()}>
        <McpLoginPage
          lang="en-US"
          search={{ client_id: "client", scope: "sandboxes:read", sig: "signed" }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  // The link is there, but the raw query only fills in after hydration:
  // the server markup must not depend on the address bar, so both sides
  // start without a redirect instead of disagreeing about one.
  expect(html).toContain('href="/$lang/login"');
  expect(html).toContain(en.login.signIn);
  expect(html).not.toContain("data-redirect");
});
it("keeps Continue framed and focused while excluding other actions until it fails", async () => {
  fake.authenticated = true;
  let settle: (value: unknown) => void = () => {};
  fake.proceed.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  await mount();
  expect(fake.proceed).not.toHaveBeenCalled();
  const user = userEvent.setup();
  const proceed = screen.getByRole("button", { name: en.login.continue });
  const signOut = screen.getByRole("button", { name: en.login.reauthenticate });
  const heading = screen.getByRole("heading", { name: en.login.title });
  await user.click(proceed);
  expect(screen.getByRole("heading", { name: en.login.title })).toBe(heading);
  expect(screen.getByRole("status").textContent).toBe(en.login.continuing);
  expect(document.activeElement).toBe(proceed);
  expect(proceed.getAttribute("aria-disabled")).toBe("true");
  expect(signOut.getAttribute("aria-disabled")).toBe("true");
  await user.keyboard("{Enter}");
  await user.click(signOut);
  expect(fake.proceed).toHaveBeenCalledExactlyOnceWith({ postLogin: true });
  expect(fake.signOut).not.toHaveBeenCalled();
  await act(async () => settle({ error: { code: "invalid_signature" } }));
  expect(screen.getByRole("alert")).toHaveProperty("textContent", en.consent.invalid);
  expect(proceed.getAttribute("aria-disabled")).toBe("false");
});
it("offers fresh sign-in for revoked generations and retains private state when signout fails", async () => {
  fake.authenticated = true;
  let settle: (value: unknown) => void = () => {};
  fake.signOut.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  const client = await mount();
  const user = userEvent.setup();
  const signOut = screen.getByRole("button", { name: en.login.reauthenticate });
  await user.click(signOut);
  expect(screen.getByRole("heading", { name: en.login.title })).toBeTruthy();
  expect(screen.getByRole("status").textContent).toBe(en.login.signingOut);
  expect(document.activeElement).toBe(signOut);
  await user.click(screen.getByRole("button", { name: en.login.continue }));
  expect(fake.proceed).not.toHaveBeenCalled();
  await vi.waitFor(() =>
    expect(fake.signOut).toHaveBeenCalledExactlyOnceWith({ disableRedirect: true }),
  );
  await act(async () => settle({ error: { code: "NETWORK_ERROR" } }));
  expect(await screen.findByText(en.login.reauthFailed)).toBeTruthy();
  expect(signOut.getAttribute("aria-disabled")).toBe("false");
  expect(fake.undo).toHaveBeenCalledOnce();
  expect(fake.leave).not.toHaveBeenCalled();
  expect(client.getQueryData(["private"])).toBe("retained");
});
it.each([
  ["current transaction", undefined, true],
  ["different route", "/en-US/dashboard/sandboxes", true],
  ["different signed query", "/en-US/mcp-login?client_id=client&sig=replacement", true],
  ["failed after leaving", "/en-US/dashboard/sandboxes", false],
] as const)("commits delayed login reauthentication for %s", async (_case, next, success) => {
  fake.authenticated = true;
  const raw =
    "?client_id=client&scope=sandboxes%3Aread&ba_param=client_id&ba_param=scope&sig=signed";
  window.history.replaceState(null, "", `/en-US/mcp-login${raw}`);
  let settle: (value: unknown) => void = () => {};
  fake.signOut.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  const client = await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: en.login.reauthenticate }));
  await vi.waitFor(() =>
    expect(fake.signOut).toHaveBeenCalledExactlyOnceWith({ disableRedirect: true }),
  );
  expect(fake.leave).not.toHaveBeenCalled();
  if (next) window.history.pushState(null, "", next);
  await act(async () => settle({ error: success ? null : { status: 503 } }));
  if (success) {
    const destination = next
      ? "/en-US/login"
      : `/en-US/login?redirectTo=${encodeURIComponent(`/en-US/mcp-login${raw}`)}`;
    expect(fake.leave).toHaveBeenCalledExactlyOnceWith(destination);
    expect(fake.undo).not.toHaveBeenCalled();
  } else {
    expect(fake.leave).not.toHaveBeenCalled();
    expect(fake.undo).toHaveBeenCalledOnce();
    expect(screen.queryByText(en.login.reauthFailed)).toBeNull();
    expect(client.getQueryData(["private"])).toBe("retained");
  }
});
