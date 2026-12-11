// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import enSettings from "@wssp/locales/src/en-US/settings.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";

const server = vi.hoisted(() => ({ revoke: vi.fn(async () => ({})), input: vi.fn() }));
vi.mock("@wssp/env/web", () => ({ env: { VITE_SERVER_URL: "https://example.test" } }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => <a href="/">{children}</a>,
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("@/components/hosts/add-host-page", () => ({
  Command: ({ value }: { value: string }) => <code>{value}</code>,
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    sdkKeys: {
      list: {
        key: () => ["keys"],
        infiniteOptions: (options: object) => ({
          ...options,
          ...(() => {
            server.input((options as { input: (cursor: undefined) => unknown }).input(undefined));
            return {};
          })(),
          queryKey: ["keys"],
          queryFn: async () => ({
            items: [
              {
                id: "1",
                name: "Laptop",
                origin: "CLI_LOGIN",
                scopes: ["files:write"],
                poolMode: "ALL_USABLE",
                poolAllowlist: [],
                createdAt: new Date(),
                expiresAt: null,
                lastUsedAt: null,
              },
              {
                id: "2",
                name: "Desktop",
                origin: "CLI_LOGIN",
                scopes: ["sandboxes:create"],
                poolMode: "ALL_USABLE",
                poolAllowlist: [],
                createdAt: new Date(),
                expiresAt: null,
                lastUsedAt: null,
              },
            ],
            nextCursor: null,
          }),
        }),
      },
      revoke: { call: server.revoke },
    },
  },
}));
const { CliPage } = await import("./cli-page");
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});
it("shows commands and CLI sessions and requires typed confirmation to revoke", async () => {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: {
      "en-US": {
        settings: enSettings,
        sdkKeys: enSdkKeys,
        credentials: enCredentials,
        common: enCommon,
      },
    },
    interpolation: { escapeValue: false },
  });
  render(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <CliPage lang="en-US" />
      </QueryClientProvider>
    </I18nextProvider>,
  );
  expect(
    screen.getByText(
      "curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 https://example.test/install.sh | sh",
    ),
  ).toBeTruthy();
  expect(screen.getByText("wssp login --server https://example.test --access write")).toBeTruthy();
  expect(await screen.findByText("Laptop")).toBeTruthy();
  expect(server.input).toHaveBeenCalledWith({
    limit: expect.any(Number),
    cursor: undefined,
    origin: "CLI_LOGIN",
    activeOnly: true,
  });
  const sessions = [...document.querySelectorAll<HTMLElement>("[data-cli-session]")];
  expect(sessions.map((session) => session.querySelector("dd")?.textContent)).toEqual([
    enSettings.cli.read,
    enSettings.cli.write,
  ]);
  expect(within(sessions[0]!).getByText(enSettings.cli.access).tagName).toBe("DT");
  // Each row's revoke names its session; the visible label names the object.
  const revoke = screen.getByRole("button", { name: "Revoke session: Laptop" });
  expect(revoke.textContent).toBe("Revoke session");
  expect(screen.getByRole("button", { name: "Revoke session: Desktop" })).toBeTruthy();
  await userEvent.click(revoke);
  const dialog = within(screen.getByRole("alertdialog"));
  // The name to type can be copied, as on SDK keys.
  expect(dialog.getByRole("button", { name: enSettings.cli.copyName })).toBeTruthy();
  const button = dialog.getByRole("button", { name: "Revoke session" });
  expect(button.hasAttribute("disabled")).toBe(true);
  await userEvent.type(dialog.getByLabelText(enSettings.cli.typePrompt), "Laptop");
  await userEvent.click(button);
  await waitFor(() => expect(server.revoke).toHaveBeenCalledWith({ id: "1" }));
});
