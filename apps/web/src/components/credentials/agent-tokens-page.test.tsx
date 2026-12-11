// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import enAgents from "@wssp/locales/src/en-US/agents.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import esAgents from "@wssp/locales/src/es-MX/agents.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esCredentials from "@wssp/locales/src/es-MX/credentials.json";
import esSdkKeys from "@wssp/locales/src/es-MX/sdkKeys.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  items: [] as unknown[],
  revoke: vi.fn(),
}));
vi.mock("@wssp/env/web", () => ({ env: { VITE_SERVER_URL: "https://example.test" } }));
vi.mock("./sdk-keys-page", () => ({
  SdkKeysPage: ({ agentDetails }: { agentDetails: (showSetup: boolean) => React.ReactNode }) =>
    agentDetails(false),
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({ useTwoFactorRedirectOnError: () => {} }));
vi.mock("@/utils/orpc", () => ({ orpc: { mcpGrants: { list: { infiniteOptions: () => ({}) } } } }));
vi.mock("@tanstack/react-query", () => ({
  useInfiniteQuery: () => ({
    data: { pages: [{ items: state.items }] },
    isPending: false,
    isError: false,
  }),
  useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}));
vi.mock("@/components/credentials/credential-parts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/components/credentials/credential-parts")>()),
  useRevoke: () => {
    const [confirming, setConfirming] = React.useState(false);
    return {
      confirming,
      setConfirming,
      problem: null,
      mutation: { isPending: false, mutate: state.revoke },
    };
  },
}));
vi.mock("@/components/query-boundary", () => ({
  QueryBoundary: ({
    query,
    children,
  }: {
    query: { data: unknown };
    children: (data: unknown) => React.ReactNode;
  }) => children(query.data),
}));

import * as React from "react";
import { AgentTokensPage } from "./agent-tokens-page";

const bundles = {
  "en-US": { agents: enAgents, common: enCommon, credentials: enCredentials, sdkKeys: enSdkKeys },
  "es-MX": { agents: esAgents, common: esCommon, credentials: esCredentials, sdkKeys: esSdkKeys },
};
type Lang = keyof typeof bundles;

async function show(
  lang: Lang,
  clientName: string | null,
  lastUsedAt: Date | null = null,
  scopes: string[] = [],
  none = false,
) {
  state.items = none
    ? []
    : [
        {
          id: "g1",
          clientId: "client",
          clientName,
          createdAt: new Date(Date.now() - 3 * 3_600_000),
          SdkKey: {
            scopes,
            ownSandboxesOnly: false,
            resourceMode: "ALL_OWNED",
            poolMode: "ALL_USABLE",
            lastUsedAt,
          },
        },
      ];
  const i18n = createInstance();
  await i18n.init({
    lng: lang,
    resources: { [lang]: bundles[lang] },
    interpolation: { escapeValue: false },
  });
  render(
    <I18nextProvider i18n={i18n}>
      <AgentTokensPage lang={lang} />
    </I18nextProvider>,
  );
}

beforeEach(() => state.revoke.mockReset());
afterEach(cleanup);

const long = `${"W".repeat(63)}…`;
const markup = '<img src=x onerror="alert(1)">';
for (const lang of ["en-US", "es-MX"] as const) {
  const { agents, credentials } = bundles[lang];
  const fallback = agents.apps.unnamed;
  it.each([
    ["Claude Code", "Claude Code"],
    [long, "w".repeat(32)],
    [markup, "img-src-x-onerror-alert-1"],
    ["{{name}} $t(agents:title)", "name-t-agents-title"],
    ["\u667a\u80fd\u52a9\u624b", lang === "en-US" ? "mcp-application" : "aplicacion-mcp"],
    [null, lang === "en-US" ? "MCP application" : "aplicacion-mcp"],
  ])(`${lang}: names the connected app %s and confirms with %s`, async (clientName, word) => {
    await show(lang, clientName);
    const name = clientName ?? fallback;
    expect(screen.getByText(name).tagName).toBe("BDI");
    expect(document.querySelector("img")).toBeNull();
    fireEvent.click(
      screen.getByRole("button", {
        name: credentials.revoke.fullActionNamed
          .replace("{{action}}", agents.apps.revokeAction)
          .replace("{{name}}", () => name),
      }),
    );
    const dialog = within(screen.getByRole("alertdialog"));
    expect(dialog.getByRole("button", { name: agents.apps.copyWord })).toBeTruthy();
    const input = dialog.getByLabelText(
      word === name ? agents.apps.typePrompt : agents.apps.typePromptWord,
    );
    const confirm = dialog.getByRole("button", {
      name: agents.apps.revokeAction,
    }) as HTMLButtonElement;
    fireEvent.change(input, { target: { value: `${word}x` } });
    expect(confirm.disabled).toBe(true);
    fireEvent.change(input, { target: { value: word } });
    expect(confirm.disabled).toBe(false);
    fireEvent.click(confirm);
    expect(state.revoke).toHaveBeenCalledExactlyOnceWith("g1");
  });

  it(`${lang}: names the app in the revoke title, translates its scopes and keeps apps above setup`, async () => {
    await show(lang, "Claude Code", null, ["sandboxes:create", "future:scope"]);
    const chips = [...document.querySelectorAll("[data-scope]")];
    expect(chips.map((chip) => chip.textContent)).toEqual([
      bundles[lang].sdkKeys.scopeTitle.sandboxes.create,
      "future:scope",
    ]);
    expect(chips[0]?.getAttribute("title")).toBe("sandboxes:create");
    const connect = document.querySelector<HTMLDetailsElement>("[data-connect-agent]")!;
    expect(connect.open).toBe(false);
    expect(within(connect).getByText(agents.connect.title)).toBeTruthy();
    expect(within(connect).getByText(agents.connect.claudeLabel)).toBeTruthy();
    const apps = screen.getByRole("heading", { name: agents.apps.title });
    expect(apps.compareDocumentPosition(connect) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const revoke = screen.getByRole("button", {
      name: credentials.revoke.fullActionNamed
        .replace("{{action}}", agents.apps.revokeAction)
        .replace("{{name}}", "Claude Code"),
    });
    expect(revoke.textContent).toBe(agents.apps.revokeAction);
    fireEvent.click(revoke);
    expect(
      within(screen.getByRole("alertdialog")).getByText(
        agents.apps.revokeTitle.replace("{{name}}", "Claude Code"),
      ),
    ).toBeTruthy();
  });

  it(`${lang}: an account with no connected app says how one appears`, async () => {
    await show(lang, null, null, [], true);
    expect(screen.getByText(agents.apps.emptyTitle)).toBeTruthy();
    expect(screen.getByText(agents.apps.emptyDescription)).toBeTruthy();
  });

  it(`${lang}: shows when the connected app was last used`, async () => {
    await show(lang, "Claude Code", new Date(Date.now() - 2 * 3_600_000));
    expect(document.querySelector("[data-last-used]")?.textContent).toBe(
      lang === "en-US" ? "2 hours ago" : "hace 2 horas",
    );
    cleanup();
    await show(lang, "Claude Code");
    expect(document.querySelector("[data-last-used]")?.textContent).toBe(
      credentials.dates.neverUsed,
    );
  });
}
