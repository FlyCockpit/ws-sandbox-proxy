// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAgents from "@wssp/locales/src/en-US/agents.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const fake = vi.hoisted(() => ({ consent: vi.fn(), publicClient: vi.fn(), signOut: vi.fn() }));
vi.mock("@/lib/explicit-sign-out", () => ({ signOutAndLeave: fake.signOut }));
vi.mock("@/lib/auth-client", () => ({
  authClient: { oauth2: { consent: fake.consent, publicClient: fake.publicClient } },
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("@/utils/orpc", () => {
  const picker = (name: string) => ({
    infiniteOptions: (options: {
      initialPageParam: unknown;
      getNextPageParam: (page: { nextCursor: null }) => unknown;
    }) => ({
      queryKey: [name],
      ...options,
      queryFn: async () => ({ items: [], nextCursor: null }),
    }),
  });
  return {
    orpc: {
      sdkKeys: { list: { key: () => ["keys"] } },
      sandboxHosts: { listHosts: picker("hosts") },
      sandboxTemplates: { listRevisionChoices: picker("templates") },
      sandboxPools: { listUsable: picker("pools") },
    },
  };
});

import { McpConsentPage } from "./mcp-consent-page";

beforeEach(() => {
  vi.clearAllMocks();
  fake.publicClient.mockResolvedValue({
    data: { client_name: "Helpful Agent", client_id: "client" },
  });
  fake.consent.mockResolvedValue({ data: { redirect: false } });
});
afterEach(cleanup);
async function mount(scope = "sandboxes:read hosts:read hosts:execute offline_access") {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { agents: enAgents, sdkKeys: enSdkKeys, credentials: enCredentials } },
    interpolation: { escapeValue: false },
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <McpConsentPage
          lang="en-US"
          search={{
            client_id: "client",
            sig: "signed",
            scope,
            redirect_uri: "https://agent.example/cb",
          }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  await screen.findByText("Helpful Agent is requesting access to your account.");
}
it("submits only the selected requested scopes, with host scopes off and own-only on by default", async () => {
  await mount();
  expect(screen.getByRole("checkbox", { name: /hosts:read$/ }).getAttribute("aria-checked")).toBe(
    "false",
  );
  expect(
    screen.getByRole("checkbox", { name: /hosts:execute$/ }).getAttribute("aria-checked"),
  ).toBe("false");
  expect(
    screen
      .getByRole("checkbox", { name: enSdkKeys.form.ownSandboxesOnly })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect(screen.queryByRole("checkbox", { name: /sandboxes:destroy$/ })).toBeNull();
  const user = userEvent.setup();
  await user.click(screen.getByRole("checkbox", { name: /hosts:read$/ }));
  await user.click(screen.getByRole("checkbox", { name: enAgents.consent.offline }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({
        accept: true,
        scope: "hosts:read sandboxes:read",
        ownSandboxesOnly: true,
        resourceMode: "ALL_OWNED",
      }),
    ),
  );
});
it("allows an app whose registered name has a bidi or line-break character (the name rule covers typed names only)", async () => {
  fake.publicClient.mockResolvedValue({
    data: { client_name: "Helpful\u202e Agent\n", client_id: "client" },
  });
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { agents: enAgents, sdkKeys: enSdkKeys, credentials: enCredentials } },
    interpolation: { escapeValue: false },
  });
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <I18nextProvider i18n={i18n}>
        <McpConsentPage
          lang="en-US"
          search={{
            client_id: "client",
            sig: "signed",
            scope: "sandboxes:read",
            redirect_uri: "https://agent.example/cb",
          }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({ accept: true, scope: "sandboxes:read" }),
    ),
  );
});
it("denies with only the decision, without minting a credential", async () => {
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.deny }));
  await waitFor(() => expect(fake.consent).toHaveBeenCalledWith({ accept: false }));
  expect(await screen.findByText(enAgents.consent.denied)).toBeTruthy();
});
it("shows the setup group with its hint, leaves setup:write off even when requested, and grants it only when ticked", async () => {
  await mount("pools:read hosts:read setup:write");
  const group = document.querySelector<HTMLElement>('[data-scope-group="setup"]');
  expect(group).not.toBeNull();
  expect(group?.textContent).toContain(enSdkKeys.scopeGroup.setup);
  expect(group?.querySelector('[data-scope-group-hint="setup"]')?.textContent).toBe(
    enSdkKeys.scopeGroupHint.setup,
  );
  const setup = screen.getByRole("checkbox", { name: /setup:write$/ });
  expect(setup.getAttribute("aria-checked")).toBe("false");
  expect(screen.getByRole("checkbox", { name: /pools:read$/ }).getAttribute("aria-checked")).toBe(
    "true",
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(expect.objectContaining({ scope: "pools:read" })),
  );
  fake.consent.mockClear();
  cleanup();
  await mount("pools:read hosts:read setup:write");
  await user.click(screen.getByRole("checkbox", { name: /setup:write$/ }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({ scope: "pools:read setup:write" }),
    ),
  );
});

it.each([
  ["consent_stale", 403, false],
  ["grant_revoked", 403, true],
  ["session_expired", 401, true],
  ["account_not_ready", 403, false],
] as const)("a %s refusal says exactly what to do next", async (reason, status, signOut) => {
  fake.consent.mockResolvedValue({
    data: null,
    error: { status, error: "access_denied", reason },
  });
  fake.signOut.mockResolvedValue({ ok: true });
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(await screen.findByText(enAgents.consent.refused[reason])).toBeTruthy();
  expect(screen.queryByText(enAgents.consent.invalid)).toBeNull();
  const button = screen.queryByRole("button", { name: enAgents.login.reauthenticate });
  expect(!!button).toBe(signOut);
  if (button) {
    await userEvent.setup().click(button);
    await waitFor(() => expect(fake.signOut).toHaveBeenCalledTimes(1));
    expect(fake.signOut.mock.calls[0]![0]).toMatch(
      /^\/en-US\/login\?redirectTo=%2Fen-US%2Fmcp-login/,
    );
  }
});
it.each(["selection_invalid", "consent_busy"] as const)(
  "a %s refusal returns to the review with the reason, so Allow can be chosen again",
  async (reason) => {
    fake.consent.mockResolvedValueOnce({
      data: null,
      error: { status: reason === "consent_busy" ? 409 : 400, error: "invalid_request", reason },
    });
    await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
    expect(await screen.findByText(enAgents.consent.refused[reason])).toBeTruthy();
    await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
    await waitFor(() => expect(fake.consent).toHaveBeenCalledTimes(2));
  },
);
it("an unexplained failure keeps the generic start-again message", async () => {
  fake.consent.mockResolvedValue({ data: null, error: { status: 500, error: "server_error" } });
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(await screen.findByText(enAgents.consent.invalid)).toBeTruthy();
});
it("a recoverable refusal keeps the person's narrower selection for Allow again", async () => {
  fake.consent.mockResolvedValueOnce({
    data: null,
    error: { status: 400, error: "invalid_request", reason: "selection_invalid" },
  });
  await mount("sandboxes:read pools:read");
  const user = userEvent.setup();
  // Narrow: untick pools:read (both start ticked).
  await user.click(screen.getByRole("checkbox", { name: /pools:read$/ }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(await screen.findByText(enAgents.consent.refused.selection_invalid)).toBeTruthy();
  expect(screen.getByRole("checkbox", { name: /pools:read$/ }).getAttribute("aria-checked")).toBe(
    "false",
  );
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() => expect(fake.consent).toHaveBeenCalledTimes(2));
  expect(fake.consent.mock.calls[1]![0]).toMatchObject({ scope: "sandboxes:read" });
  expect(fake.consent.mock.calls[0]![0]).toMatchObject({ scope: "sandboxes:read" });
});
