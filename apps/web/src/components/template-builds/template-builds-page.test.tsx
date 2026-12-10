// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enDashboard from "@wssp/locales/src/en-US/dashboard.json";
import enTemplates from "@wssp/locales/src/en-US/templates.json";
import { createInstance, type i18n as I18n } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { TemplateBuildsSearch } from "@/lib/template-build-rules";

const server = vi.hoisted(() => ({
  items: [] as Record<string, unknown>[],
}));

vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => vi.fn(),
  Link: ({ children, className, to }: { children: ReactNode; className?: string; to?: string }) => (
    <a className={className} href="#link" data-to={to}>
      {children}
    </a>
  ),
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    templateBuilds: {
      list: {
        infiniteOptions: (options: {
          input: (cursor: string | undefined) => Record<string, unknown>;
          initialPageParam: unknown;
          getNextPageParam: (page: { nextCursor: string | null }) => unknown;
        }) => ({
          queryKey: ["templateBuilds", "list", options.input(undefined)],
          initialPageParam: options.initialPageParam,
          getNextPageParam: options.getNextPageParam,
          queryFn: async () => ({ items: structuredClone(server.items), nextCursor: null }),
        }),
      },
    },
  },
}));

import { TemplateBuildsPage } from "./template-builds-page";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["common", "dashboard", "templates"],
    defaultNS: "common",
    resources: {
      "en-US": { common: enCommon, dashboard: enDashboard, templates: enTemplates },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

beforeEach(() => {
  server.items = [];
});
afterEach(() => cleanup());

function renderPage(search: TemplateBuildsSearch = {}, onSearchChange = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <TemplateBuildsPage lang="en-US" search={search} onSearchChange={onSearchChange} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  return { onSearchChange };
}

describe("TemplateBuildsPage", () => {
  it("shows first-use empty state with Build a template link when unfiltered", async () => {
    renderPage();
    expect(await screen.findByText(enTemplates.builds.empty.title)).toBeTruthy();
    expect(screen.getByText(enTemplates.builds.empty.description)).toBeTruthy();
    expect(screen.getAllByRole("link", { name: enTemplates.builds.newAction })).toHaveLength(2);
    expect(
      screen.queryByRole("button", { name: enTemplates.builds.empty.clearFilters }),
    ).toBeNull();
  });

  it("shows filtered empty state with Clear filters calling onSearchChange({})", async () => {
    const user = userEvent.setup();
    const onSearchChange = vi.fn();
    renderPage({ state: "FAILED" }, onSearchChange);
    expect(await screen.findByText(enTemplates.builds.empty.filteredTitle)).toBeTruthy();
    expect(screen.getByText(enTemplates.builds.empty.filteredDescription)).toBeTruthy();
    expect(screen.queryByText(enTemplates.builds.empty.title)).toBeNull();
    await user.click(screen.getByRole("button", { name: enTemplates.builds.empty.clearFilters }));
    expect(onSearchChange).toHaveBeenCalledWith({});
  });

  it("isolates bidi control characters in filtered template names", async () => {
    server.items = [
      {
        id: "build_1",
        templateId: "tpl_rtl",
        templateName: "RTL\u202Ename",
        templateSlug: "rtl-name",
        templateCanBuild: true,
        tag: "latest",
        state: "SUCCEEDED",
        phase: null,
        stepIndex: 0,
        steps: [],
        errorCode: null,
        createdAt: "2026-11-03T10:00:00.000Z",
      },
    ];
    renderPage({ templateId: "tpl_rtl" });
    const filter = await screen.findByText(/Only template/);
    expect(filter.closest('[data-slot="bidi-text"]')).toBeTruthy();
  });
});
