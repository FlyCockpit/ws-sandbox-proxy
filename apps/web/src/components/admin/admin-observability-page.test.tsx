vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enOperations from "@wssp/locales/src/en-US/operations.json";
import enSandboxes from "@wssp/locales/src/en-US/sandboxes.json";
import { createInstance, type i18n as I18n } from "i18next";
import { useState } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import {
  DEFAULT_OBSERVABILITY_SEARCH,
  type ObservabilitySearch,
  parseObservabilitySearch,
} from "@/lib/admin-observability-search";

/**
 * Admin observability against a scripted keyset-paging server. Real TanStack
 * Query and en-US strings; the URL search is held by a test harness.
 */

type Call = { procedure: string; input: Record<string, unknown> | undefined };

const server = vi.hoisted(() => ({
  calls: [] as Call[],
  hostPages: {} as Record<string, { items: unknown[]; nextCursor: string | null }>,
  sandboxes: [] as unknown[],
  operations: [] as unknown[],
  listError: null as unknown,
  users: [] as { id: string; name: string; email: string }[],
  /** Lease counts and the two webhook failure counts the counters report. */
  leases: 0,
  webhookFailures: 0,
  endpointState: "sustained_failures" as "enabled" | "sustained_failures",
  /** When set, the webhook endpoint list fails to load. */
  endpointsError: null as unknown,
  /** When set, the webhook endpoint list does not answer until it resolves. */
  endpointsGate: null as Promise<void> | null,
  /** When set, the counters read fails (the lists still load). */
  countersError: null as unknown,
  countersGate: null as Promise<void> | null,
}));

vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

vi.mock("@/components/admin/maintenance-status", () => ({
  MaintenanceStatus: () => <div data-testid="maintenance" />,
}));

vi.mock("@/utils/orpc", () => {
  const list = (
    procedure: string,
    respond: (input: Record<string, unknown> | undefined) => unknown,
  ) => ({
    queryOptions: ({ input }: { input?: Record<string, unknown> } = {}) => ({
      queryKey: ["adminObservability", procedure, input],
      queryFn: async () => {
        server.calls.push({ procedure, input });
        if (server.listError) throw server.listError;
        if (procedure === "counters") {
          if (server.countersGate) await server.countersGate;
          if (server.countersError) throw server.countersError;
        }
        return structuredClone(respond(input));
      },
    }),
  });
  return {
    orpc: {
      users: {
        list: {
          call: async (input: { search?: string; limit: number }) => {
            server.calls.push({ procedure: "users.list", input });
            const query = input.search?.toLowerCase() ?? "";
            return {
              users: server.users.filter(
                (user) =>
                  user.name.toLowerCase().includes(query) ||
                  user.email.toLowerCase().includes(query),
              ),
              nextCursor: null,
            };
          },
        },
      },
      adminObservability: {
        counters: list("counters", () => ({
          users: 3,
          hosts: 2,
          sandboxes: 5,
          operations: 1200,
          leases: {
            expiredPending: server.leases,
            unacknowledgedRenewals: server.leases && server.leases + 1,
            hostEnforced: server.leases && server.leases + 2,
            quarantinedHosts: server.leases && server.leases + 3,
            relayOutbox: server.leases && server.leases + 4,
          },
          queues: [],
          webhooks: {
            endpoints: 4,
            enabled: 3,
            disabledForFailures: server.webhookFailures,
            deliveries24h: {
              PENDING: 2,
              IN_FLIGHT: 0,
              SUCCEEDED: 9,
              FAILED: server.webhookFailures,
              CANCELLED: 0,
            },
            oldestPendingAgeSeconds: 30,
            errorClasses24h: [],
          },
        })),
        // Metadata-only webhook endpoint list (host, never path or query).
        listWebhookEndpoints: {
          infiniteOptions: (options: {
            initialPageParam: unknown;
            getNextPageParam: (page: { nextCursor: string | null }) => unknown;
          }) => ({
            queryKey: ["adminObservability", "listWebhookEndpoints"],
            initialPageParam: options.initialPageParam,
            getNextPageParam: options.getNextPageParam,
            queryFn: async () => {
              if (server.endpointsGate) await server.endpointsGate;
              if (server.endpointsError) throw server.endpointsError;
              return {
                items: [
                  {
                    id: "whe-1",
                    ownerId: "owner-9",
                    owner: { name: "Grace", email: "grace@example.test" },
                    createdAt: new Date(0),
                    host: "hooks.example.com",
                    state: server.endpointState,
                    consecutiveFailures: server.endpointState === "sustained_failures" ? 21 : 0,
                    failingSince: null,
                    lastSuccessAt: null,
                  },
                ],
                nextCursor: null,
              };
            },
          }),
        },
        listHosts: list(
          "listHosts",
          (input) =>
            server.hostPages[String(input?.cursor ?? "")] ?? { items: [], nextCursor: null },
        ),
        listSandboxes: list("listSandboxes", () => ({ items: server.sandboxes, nextCursor: null })),
        listOperations: list("listOperations", () => ({
          items: server.operations,
          nextCursor: null,
        })),
      },
    },
  };
});

import { AdminObservabilityPage } from "./admin-observability-page";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common", "operations", "sandboxes"],
    defaultNS: "admin",
    resources: {
      "en-US": {
        admin: enAdmin,
        common: enCommon,
        operations: enOperations,
        sandboxes: enSandboxes,
      },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

const OWNER = { name: "Ada Lovelace", email: "ada@example.test" };

// The owner picker's command list measures itself; jsdom has neither API.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= NoopResizeObserver as unknown as typeof ResizeObserver;
Element.prototype.scrollIntoView ??= () => {};

function host(id: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    userId: "owner-1",
    owner: OWNER,
    createdAt: new Date("2026-02-01T00:00:00.000Z"),
    status: "CONNECTED",
    lastHeartbeatAt: new Date("2026-02-01T00:00:00.000Z"),
    draining: false,
    quarantinedAt: null,
    liveCount: 1,
    rootCount: 2,
    daemonVcpuBudget: 8,
    vcpuReserved: 3,
    memoryReservedMiB: 3072,
    daemonMemoryBudgetMiB: 2048,
    daemonMaxCpuCount: 4,
    ...overrides,
  };
}

let currentSearch: ObservabilitySearch = DEFAULT_OBSERVABILITY_SEARCH;

function Harness({ initial }: { initial: ObservabilitySearch }) {
  const [search, setSearch] = useState(initial);
  currentSearch = search;
  return (
    <AdminObservabilityPage
      search={search}
      onSearch={(patch) =>
        // Round-trip through the real URL parser, as the route does.
        setSearch((prev) => parseObservabilitySearch({ ...prev, ...patch }))
      }
    />
  );
}

let client: QueryClient;
/** A counters refetch, as window focus or the totals' Try again would do. */
const refetchCounters = () =>
  act(() => client.refetchQueries({ queryKey: ["adminObservability", "counters"] }));

function mount(initial: Partial<ObservabilitySearch> = {}) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <Harness initial={{ ...DEFAULT_OBSERVABILITY_SEARCH, ...initial }} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

const hostCalls = () => server.calls.filter((call) => call.procedure === "listHosts");
const rowIds = () =>
  [...document.querySelectorAll("tr[data-row-id]")].map((row) => row.getAttribute("data-row-id"));

beforeEach(() => {
  server.calls = [];
  server.listError = null;
  server.users = [];
  // The long-standing fixture: every lease count and both failure counts non-zero.
  server.leases = 11;
  server.webhookFailures = 1;
  server.endpointState = "sustained_failures";
  server.endpointsError = null;
  server.endpointsGate = null;
  server.countersError = null;
  server.countersGate = null;
  server.sandboxes = [];
  server.operations = [];
  server.hostPages = {
    "": { items: [host("h-3"), host("h-2")], nextCursor: "cursor-2" },
    "cursor-2": {
      items: [host("h-1", { status: "REVOKED", draining: true, quarantinedAt: new Date() })],
      nextCursor: null,
    },
  };
});
afterEach(() => cleanup());

describe("admin observability", () => {
  it("matches the operations loading columns to the rendered table headers", async () => {
    server.operations = [
      {
        id: "op-1",
        userId: "owner-1",
        owner: OWNER,
        kind: "CREATE_SANDBOX",
        state: "QUEUED",
        generation: 1,
        sandboxId: "sbx-1",
        updatedAt: new Date(),
      },
    ];
    mount({ tab: "operations" });
    const skeletonRows = [...document.querySelectorAll<HTMLElement>("section [style]")].filter(
      (element) => element.style.gridTemplateColumns,
    );
    expect(skeletonRows).toHaveLength(6);
    const loadingColumns = skeletonRows.map((row) => row.children.length);
    await screen.findByText("op-1");
    const headers = screen.getAllByRole("columnheader");
    expect(headers).toHaveLength(6);
    expect(loadingColumns).toEqual(Array(6).fill(headers.length));
  });

  it("shows the totals and pages hosts forward and back with keyset cursors", async () => {
    const u = userEvent.setup();
    mount();
    expect((await screen.findByText("1,200")).getAttribute("data-counter")).toBe("operations");
    const leases = screen.getByRole("region", { name: enAdmin.observability.leases.title });
    // Non-zero backlog opens its section and marks each count that is not zero.
    const leaseSection = leases.closest<HTMLDetailsElement>("details[data-admin-leases]")!;
    await waitFor(() => expect(leaseSection.open).toBe(true));
    expect(leases.querySelectorAll("[data-counter-attention]")).toHaveLength(5);
    expect(
      [...leases.querySelectorAll("[data-counter]")].map((tile) => [
        tile.getAttribute("data-counter"),
        tile.textContent,
      ]),
    ).toEqual([
      ["expiredPending", "11"],
      ["unacknowledgedRenewals", "12"],
      ["hostEnforced", "13"],
      ["quarantinedHosts", "14"],
      ["relayOutbox", "15"],
    ]);
    expect(leases.textContent).toContain(enAdmin.observability.leases.quarantinedHosts);
    await screen.findByText("h-3");
    expect(rowIds()).toEqual(["h-3", "h-2"]);
    expect(screen.getByText("Page 1")).toBeTruthy();
    const previous = screen.getByRole("button", { name: enAdmin.observability.previous });
    expect(previous).toHaveProperty("disabled", true);

    await u.click(screen.getByRole("button", { name: enAdmin.observability.next }));
    await screen.findByText("h-1");
    expect(rowIds()).toEqual(["h-1"]);
    expect(screen.getByText("Page 2")).toBeTruthy();
    expect(screen.getByText(enAdmin.observability.hostStatus.REVOKED)).toBeTruthy();
    expect(screen.getByText(enAdmin.observability.draining)).toBeTruthy();
    expect(screen.getByText(enAdmin.observability.quarantined)).toBeTruthy();
    expect(screen.getByRole("button", { name: enAdmin.observability.next })).toHaveProperty(
      "disabled",
      true,
    );
    expect(hostCalls().map((call) => call.input?.cursor)).toEqual([undefined, "cursor-2"]);

    await u.click(screen.getByRole("button", { name: enAdmin.observability.previous }));
    await waitFor(() => expect(rowIds()).toEqual(["h-3", "h-2"]));
    expect(screen.getByText("Page 1")).toBeTruthy();
    for (const call of hostCalls()) expect(call.input?.limit).toBe(25);
  });

  it("resets to the first page when a filter changes and sends only exact filters", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("h-3");
    await u.click(screen.getByRole("button", { name: enAdmin.observability.next }));
    await screen.findByText("h-1");

    // Clicking an owner id narrows the view to that owner.
    const ownerButton = screen.getByRole("button", {
      name: enAdmin.observability.filterByOwner.replace("{{name}}", "Ada Lovelace"),
    });
    // The accessible name starts with the visible text (WCAG 2.5.3).
    expect(ownerButton.getAttribute("aria-label")?.startsWith(ownerButton.textContent ?? "-")).toBe(
      true,
    );
    await u.click(ownerButton);
    expect(currentSearch.owner).toBe("owner-1");
    await waitFor(() =>
      expect(hostCalls().at(-1)?.input).toEqual({
        limit: 25,
        cursor: undefined,
        ownerId: "owner-1",
        status: undefined,
      }),
    );
    expect(await screen.findByText("Page 1")).toBeTruthy();
  });

  it("filters by an owner picked by name or email, and shows them by name", async () => {
    server.users = [
      { id: "owner-9", name: "Grace Hopper", email: "grace@example.test" },
      { id: "owner-1", name: "Ada Lovelace", email: "ada@example.test" },
    ];
    const u = userEvent.setup();
    mount();
    await screen.findByText("h-3");
    await u.click(screen.getByRole("combobox", { name: enAdmin.observability.filters.owner }));
    await u.type(
      await screen.findByPlaceholderText(enAdmin.observability.filters.ownerSearch),
      "grace",
    );
    await u.click(await screen.findByRole("option", { name: /Grace Hopper/ }));
    expect(currentSearch.owner).toBe("owner-9");
    await waitFor(() => expect(hostCalls().at(-1)?.input?.ownerId).toBe("owner-9"));
    expect(document.querySelector('[data-owner-filter="owner-9"]')?.textContent).toContain(
      "Grace Hopper (grace@example.test)",
    );
    await u.click(screen.getByRole("button", { name: enAdmin.observability.filters.ownerClear }));
    expect(currentSearch.owner).toBe("");
  });

  it("does not query with an id no row could have, and says why", async () => {
    mount({ owner: "bad id!" });
    expect(await screen.findByText(enAdmin.observability.filters.fixToSearch)).toBeTruthy();
    expect(screen.getByText(enAdmin.observability.filters.invalidId)).toBeTruthy();
    expect(
      document.querySelector('[data-owner-filter] [aria-invalid="true"]')?.textContent,
    ).toContain("bad id!");
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 400));
    });
    expect(hostCalls()).toHaveLength(0);
  });

  it("links a host to its sandboxes and renders metadata only", async () => {
    const u = userEvent.setup();
    server.sandboxes = [
      {
        id: "sbx-1",
        userId: "owner-1",
        owner: OWNER,
        createdAt: new Date("2026-02-01T00:00:00.000Z"),
        sandboxHostId: "h-3",
        templateId: "tpl-1",
        templateRevisionId: "tpl-1",
        originPoolId: null,
        state: "READY",
        generation: 7,
        cpuCount: 2,
        memoryMiB: 3072,
        diskGiB: 32,
        name: "quiet-otter",
        hostLabel: "rack-2",
        templateLabel: "Ubuntu 24.04",
      },
    ];
    mount();
    await screen.findByText("h-3");
    await u.click(
      screen.getByRole("button", {
        name: enAdmin.observability.showHostSandboxes.replace("{{target}}", "h-3"),
      }),
    );
    await screen.findByText("sbx-1");
    expect(currentSearch).toMatchObject({ tab: "sandboxes", host: "h-3" });
    const call = server.calls.filter((entry) => entry.procedure === "listSandboxes").at(-1);
    expect(call?.input).toEqual({
      limit: 25,
      cursor: undefined,
      ownerId: undefined,
      hostId: "h-3",
      state: undefined,
    });
    expect(screen.getByText(enSandboxes.state.READY)).toBeTruthy();
    expect(screen.getByText("Generation 7")).toBeTruthy();
    expect(screen.getByText("2 vCPU · 3,072 MiB · 32 GiB")).toBeTruthy();
    // Row actions name what they act on, starting with their visible text.
    const sandboxRow = document.querySelector('tr[data-row-id="sbx-1"]') as HTMLElement;
    expect(
      within(sandboxRow).getByRole("button", { name: "Operations for quiet-otter" }).textContent,
    ).toBe(enAdmin.observability.rowActions.operations);
    expect(
      within(sandboxRow).getByRole("button", { name: "Filter by host rack-2" }).textContent,
    ).toBe(enAdmin.observability.rowActions.filterByHost);
    // Owner-chosen names sit above their id chips.
    const row = document.querySelector('tr[data-row-id="sbx-1"]') as HTMLElement;
    const names = [...row.querySelectorAll("[data-admin-name]")].map((node) => node.textContent);
    expect(names).toEqual(["quiet-otter", "rack-2", "Ubuntu 24.04"]);
  });

  it("shows a host's label above its id, and a sandbox's name on its operations", async () => {
    server.hostPages = {
      "": { items: [host("h-9", { label: "Basement box" }), host("h-8")], nextCursor: null },
    };
    mount();
    await screen.findByText("h-9");
    const labelled = document.querySelector('tr[data-row-id="h-9"] [data-admin-name]');
    expect(labelled?.textContent).toBe("Basement box");
    expect(document.querySelector('tr[data-row-id="h-8"] [data-admin-name]')).toBeNull();
    cleanup();
    server.operations = [
      {
        id: "op-1",
        userId: "owner-1",
        owner: OWNER,
        createdAt: new Date("2026-02-01T00:00:00.000Z"),
        updatedAt: new Date("2026-02-01T00:00:00.000Z"),
        sandboxId: "sbx-1",
        sandboxName: "quiet-otter",
        kind: "RUN_COMMAND",
        state: "RUNNING",
        generation: 1,
      },
    ];
    mount({ tab: "operations" });
    await screen.findByText("op-1");
    expect(document.querySelector('tr[data-row-id="op-1"] [data-admin-name]')?.textContent).toBe(
      "quiet-otter",
    );
  });

  it("shows filter labels, not raw values, and clears one tab's filters when switching tabs (M7-S15)", async () => {
    const u = userEvent.setup();
    mount({ hostStatus: "STALE" });
    await screen.findByText("h-3");
    const trigger = screen.getByLabelText(enAdmin.observability.filters.hostStatus);
    expect(trigger.textContent).toContain(enAdmin.observability.hostStatus.STALE);
    expect(trigger.textContent).not.toContain("STALE");

    await u.click(screen.getByRole("button", { name: enAdmin.observability.tabs.sandboxes }));
    expect(currentSearch).toMatchObject({ tab: "sandboxes", hostStatus: "all" });
    const stateTrigger = screen.getByLabelText(enAdmin.observability.filters.sandboxState);
    expect(stateTrigger.textContent).toContain(enAdmin.observability.filters.allStates);
    expect(stateTrigger.textContent).not.toMatch(/\ball\b/);
  });

  it("keeps wide tables in their own horizontal scroller with touch-sized controls", async () => {
    mount();
    await screen.findByText("h-3");
    const table = document.querySelector("table")!;
    expect(table.parentElement?.className).toContain("overflow-x-auto");
    for (const name of [enAdmin.observability.previous, enAdmin.observability.next]) {
      expect(screen.getByRole("button", { name }).className).toContain("min-h-[44px]");
    }
    for (const button of within(table).getAllByRole("button")) {
      expect(button.className).toContain("min-h-[44px]");
    }
  });

  it("shows a retry instead of an empty table when a page fails", async () => {
    server.listError = new Error("network");
    mount();
    expect((await screen.findAllByText(enAdmin.observability.loadFailed)).length).toBeGreaterThan(
      0,
    );
    expect(screen.queryByText(enAdmin.observability.emptyUnfiltered.hosts)).toBeNull();
    expect(screen.queryByText(enAdmin.observability.emptyFiltered.hosts)).toBeNull();
    expect(
      screen.getAllByRole("button", { name: enCommon.actions.tryAgain }).length,
    ).toBeGreaterThan(0);
  });

  it("tells an empty list from a filtered one, and Clear filters recovers", async () => {
    server.hostPages = { "": { items: [], nextCursor: null } };
    const u = userEvent.setup();
    mount();
    expect(await screen.findByText(enAdmin.observability.emptyUnfiltered.hosts)).toBeTruthy();
    expect(screen.queryByRole("button", { name: enAdmin.observability.filters.clear })).toBeNull();
    cleanup();

    mount({ hostStatus: "STALE" });
    const title = await screen.findByText(enAdmin.observability.emptyFiltered.hosts);
    const empty = title.closest("section") as HTMLElement;
    // Two clear controls are on screen (filter bar and empty state); they do
    // the same thing under different names, both starting with the visible words.
    const clears = screen.getAllByRole("button", { name: /^Clear filters/ });
    expect(clears.map((button) => button.getAttribute("aria-label") ?? button.textContent)).toEqual(
      [enAdmin.observability.filters.clear, enAdmin.observability.emptyFilteredClear.hosts],
    );
    expect(clears[1]?.textContent).toBe(enAdmin.observability.filters.clear);
    await u.click(
      within(empty).getByRole("button", { name: enAdmin.observability.emptyFilteredClear.hosts }),
    );
    expect(currentSearch.hostStatus).toBe("all");
    expect(await screen.findByText(enAdmin.observability.emptyUnfiltered.hosts)).toBeTruthy();
  });

  it("an owner picked from a webhook endpoint on Maintenance opens that owner's hosts", async () => {
    const u = userEvent.setup();
    mount({ tab: "maintenance" });
    await screen.findByTestId("maintenance");
    const endpoint = await waitFor(() => {
      const found = document.querySelector<HTMLElement>('[data-webhook-endpoint="whe-1"]');
      if (!found) throw new Error("no endpoint");
      return found;
    });
    await u.click(
      within(endpoint).getByRole("button", {
        name: enAdmin.observability.filterByOwner.replace("{{name}}", "Grace"),
      }),
    );
    expect(currentSearch).toMatchObject({ tab: "hosts", owner: "owner-9" });
    await waitFor(() => expect(hostCalls().at(-1)?.input?.ownerId).toBe("owner-9"));
  });

  it("puts maintenance status inside observability", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("h-3");
    await u.click(screen.getByRole("button", { name: enAdmin.observability.tabs.maintenance }));
    expect(await screen.findByTestId("maintenance")).toBeTruthy();
    expect(currentSearch.tab).toBe("maintenance");
  });
});

it("shows webhook counters and endpoint hosts as metadata only", async () => {
  mount();
  expect(await screen.findByText("hooks.example.com")).toBeTruthy();
  const row = document.querySelector('[data-webhook-endpoint="whe-1"]');
  expect(row?.textContent).toContain(enAdmin.observability.webhooks.state.sustained_failures);
  expect(row?.textContent).not.toMatch(/\/|\?|token/);
  expect(document.querySelector('[data-counter="disabledForFailures"]')?.textContent).toBe("1");
  // Failures open the webhook section; its list says "domain", not "host".
  const section = row?.closest<HTMLDetailsElement>("details[data-admin-webhooks]");
  expect(section?.querySelector("summary")?.textContent).toContain(
    enAdmin.observability.webhooks.title,
  );
  await waitFor(() => expect(section?.open).toBe(true));
  expect(
    screen.getByRole("heading", { name: enAdmin.observability.webhooks.listLabel }),
  ).toBeTruthy();
  expect(enAdmin.observability.webhooks.listLabel).not.toMatch(/host/i);
  const tile = (key: string) =>
    document.querySelector<HTMLElement>(`[data-counter="${key}"]`)?.parentElement;
  expect(tile("disabledForFailures")?.dataset.counterAttention).toBe("");
  // Healthy counts are not marked.
  expect(tile("endpoints")?.dataset.counterAttention).toBeUndefined();
});

it("shows owners by name with ids in copy chips, full labels, durations and singular counts", async () => {
  server.hostPages = {
    "": { items: [host("h-9", { liveCount: 1, rootCount: 1 })], nextCursor: null },
  };
  const u = userEvent.setup();
  mount();
  const row = await waitFor(() => {
    const found = document.querySelector<HTMLElement>('tr[data-row-id="h-9"]');
    if (!found) throw new Error("no row");
    return found;
  });
  // The owner's name comes first and filters; the id sits in a copy chip.
  expect(within(row).getByText("Ada Lovelace")).toBeTruthy();
  expect(within(row).getByText("ada@example.test")).toBeTruthy();
  expect(within(row).getByRole("button", { name: "Copy owner ID" })).toBeTruthy();
  expect(within(row).getByRole("button", { name: "Copy host ID" })).toBeTruthy();
  expect(row.textContent).toContain("1 live sandbox · 1 stopped sandbox disk");
  // Connected is the same green as on the Hosts page.
  expect(within(row).getByText(enAdmin.observability.hostStatus.CONNECTED).className).toContain(
    "emerald",
  );
  // KPI labels wrap instead of truncating; the oldest pending delivery is a duration.
  const oldest = document.querySelector('[data-counter="oldestPending"]');
  expect(oldest?.textContent).toBe("30 sec");
  const label = oldest?.parentElement?.querySelector("p");
  expect(label?.textContent).toBe(enAdmin.observability.webhooks.oldestPending);
  expect(label?.className).not.toContain("truncate");
  // Clicking the owner's name narrows to them and the filter shows the name.
  await u.click(
    within(row).getByRole("button", {
      name: enAdmin.observability.filterByOwner.replace("{{name}}", "Ada Lovelace"),
    }),
  );
  expect(currentSearch.owner).toBe("owner-1");
  expect(document.querySelector('[data-owner-filter="owner-1"]')?.textContent).toContain(
    "Ada Lovelace (ada@example.test)",
  );
});

it("formats ages as coarse durations", async () => {
  const { formatAgeSeconds } = await import("@/lib/admin-observability-search");
  expect(formatAgeSeconds(30, "en-US")).toBe("30 sec");
  expect(formatAgeSeconds(125, "en-US")).toBe("2 min");
  expect(formatAgeSeconds(3 * 3600 + 5 * 60, "en-US")).toBe("3 hr 5 min");
  expect(formatAgeSeconds(2 * 86400 + 4 * 3600, "en-US")).toBe("2 days 4 hr");
});

describe("observability counter sections belong to the reader once shown", () => {
  const section = (name: "leases" | "webhooks") =>
    waitFor(() => {
      const found = document.querySelector<HTMLDetailsElement>(`details[data-admin-${name}]`);
      if (!found) throw new Error(`no ${name} section`);
      return found;
    });
  const preview = (details: HTMLDetailsElement) =>
    details.querySelector("summary [data-attention-preview]")?.textContent;
  const toggle = async (u: ReturnType<typeof userEvent.setup>, details: HTMLDetailsElement) => {
    const summary = details.querySelector("summary") as HTMLElement;
    summary.tabIndex = 0; // jsdom does not make <summary> focusable by itself
    await u.click(summary);
    summary.focus();
    return summary;
  };

  it.each([
    { name: "leases", from: "clear", to: "anomaly" },
    { name: "leases", from: "anomaly", to: "clear" },
    { name: "webhooks", from: "clear", to: "anomaly" },
    { name: "webhooks", from: "anomaly", to: "clear" },
  ] as const)(
    "a hand-toggled $name section survives a refetch from $from to $to",
    async ({ name, from, to }) => {
      const set = (state: "clear" | "anomaly") => {
        server.leases = state === "anomaly" ? 11 : 0;
        server.webhookFailures = state === "anomaly" ? 1 : 0;
      };
      set(from);
      server.endpointState = "enabled";
      let release = () => {};
      server.endpointsGate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const u = userEvent.setup();
      mount();
      const details = await section(name);
      // Seeded from the counts known at mount: open only when something is wrong.
      expect(details.open).toBe(from === "anomaly");
      const summary = await toggle(u, details);
      await waitFor(() => expect(details.open).toBe(from !== "anomaly"));
      expect(document.activeElement).toBe(summary);

      await act(async () => release());
      set(to);
      await refetchCounters();
      // The new counts arrived (the tiles show them)…
      const tile = name === "leases" ? "expiredPending" : "failed24h";
      await waitFor(() =>
        expect(document.querySelector(`[data-counter="${tile}"]`)?.textContent).toBe(
          to === "anomaly" ? (name === "leases" ? "11" : "1") : "0",
        ),
      );
      // …and nothing moved: same element, same open state, same focus.
      expect(document.querySelector(`details[data-admin-${name}]`)).toBe(details);
      expect(details.isConnected).toBe(true);
      expect(details.open).toBe(from !== "anomaly");
      expect(document.activeElement).toBe(summary);
      expect(summary.isConnected).toBe(true);
    },
  );

  it("a closed section whose counts become non-zero says so in its summary", async () => {
    server.leases = 0;
    server.webhookFailures = 0;
    server.endpointState = "enabled";
    mount();
    const leases = await section("leases");
    const webhooks = await section("webhooks");
    expect(leases.open).toBe(false);
    expect(webhooks.open).toBe(false);
    expect(preview(leases)).toBeUndefined();
    expect(preview(webhooks)).toBeUndefined();
    expect(leases.querySelector("summary")?.textContent).toContain(
      enAdmin.observability.nothingWaiting,
    );
    await waitFor(() =>
      expect(webhooks.querySelector("summary")?.textContent).toContain(
        enAdmin.observability.webhooks.noFailures,
      ),
    );

    server.leases = 7;
    server.webhookFailures = 2;
    await refetchCounters();
    await waitFor(() => expect(preview(leases)).toBe("5 counts need attention"));
    expect(preview(webhooks)).toBe("2 counts need attention");
    // Still closed, and no longer claiming all is well.
    expect(leases.open).toBe(false);
    expect(webhooks.open).toBe(false);
    expect(leases.querySelector("summary")?.textContent).not.toContain(
      enAdmin.observability.nothingWaiting,
    );
    expect(webhooks.querySelector("summary")?.textContent).not.toContain(
      enAdmin.observability.webhooks.noFailures,
    );
    // The marker is the same amber as the tiles it counts.
    expect(leases.querySelector("summary [data-attention-preview] span")?.className).toContain(
      "amber",
    );

    server.leases = 0;
    server.webhookFailures = 0;
    await refetchCounters();
    await waitFor(() => expect(preview(leases)).toBeUndefined());
    expect(preview(webhooks)).toBeUndefined();
  });

  it("a failure count shows while the endpoint list has not answered", async () => {
    server.leases = 0;
    server.webhookFailures = 2;
    let release = () => {};
    server.endpointsGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    mount();
    // Mounted and seeded on the counters alone: open, with the count.
    const webhooks = await section("webhooks");
    expect(webhooks.open).toBe(true);
    expect(webhooks.querySelector('[data-counter="failed24h"]')?.textContent).toBe("2");
    expect(client.getQueryState(["adminObservability", "listWebhookEndpoints"])?.status).toBe(
      "pending",
    );
    expect(within(webhooks).queryByText("hooks.example.com")).toBeNull();
    const summary = await toggle(user, webhooks);
    await waitFor(() => expect(webhooks.open).toBe(false));
    // The list answers later, inside the same section, without reopening it.
    await act(async () => release());
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    expect(document.querySelector("details[data-admin-webhooks]")).toBe(webhooks);
    expect(webhooks.open).toBe(false);
    expect(document.activeElement).toBe(summary);
  });

  it("shows unhealthy endpoints with counters pending and keeps the explicit toggle on their arrival", async () => {
    server.webhookFailures = 0;
    let release = () => {};
    server.countersGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    mount();
    const webhooks = await section("webhooks");
    expect(webhooks.open).toBe(true);
    const endpoint = within(
      webhooks.querySelector<HTMLElement>('[data-webhook-endpoint="whe-1"]')!,
    );
    expect(endpoint.getByText("hooks.example.com")).toBeTruthy();
    expect(
      endpoint.getByText(enAdmin.observability.webhooks.state.sustained_failures),
    ).toBeTruthy();
    expect(endpoint.getByText("21 consecutive failures")).toBeTruthy();
    expect(webhooks.querySelector('[data-counter="failed24h"]')).toBeNull();
    expect(document.querySelector("details[data-admin-leases]")).toBeNull();
    const summary = await toggle(user, webhooks);
    await waitFor(() => expect(webhooks.open).toBe(false));
    expect(preview(webhooks)).toBe(enAdmin.observability.webhooks.listAttentionPreview);

    await act(async () => release());
    await waitFor(() =>
      expect(webhooks.querySelector('[data-counter="failed24h"]')?.textContent).toBe("0"),
    );
    expect(document.querySelector("details[data-admin-webhooks]")).toBe(webhooks);
    expect(webhooks.open).toBe(false);
    expect(document.activeElement).toBe(summary);
    expect(preview(webhooks)).toBe(enAdmin.observability.webhooks.listAttentionPreview);
  });

  it("shows unhealthy endpoints after a failed first counters read and recovers in place", async () => {
    server.leases = 7;
    server.webhookFailures = 2;
    server.countersError = new Error("network");
    mount();
    expect(await screen.findByText(enAdmin.observability.summaryLoadFailed)).toBeTruthy();
    const webhooks = await section("webhooks");
    expect(webhooks.open).toBe(true);
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    expect(document.querySelector("details[data-admin-leases]")).toBeNull();
    expect(webhooks.querySelector('[data-counter="failed24h"]')).toBeNull();
    server.countersError = null;
    await refetchCounters();
    expect((await section("leases")).open).toBe(true);
    expect(document.querySelector("details[data-admin-webhooks]")).toBe(webhooks);
    expect(webhooks.open).toBe(true);
    expect(webhooks.querySelector('[data-counter="failed24h"]')?.textContent).toBe("2");
  });

  it("makes an endpoint failure retryable before the counters have answered", async () => {
    server.webhookFailures = 0;
    server.endpointsError = new Error("network");
    let release = () => {};
    server.countersGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    mount();
    expect(await screen.findByText(enAdmin.observability.webhooks.loadFailed)).toBeTruthy();
    expect(document.querySelector("details[data-admin-webhooks]")).toBeNull();

    server.endpointsError = null;
    await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
    await waitFor(() =>
      expect(screen.queryByText(enAdmin.observability.webhooks.loadFailed)).toBeNull(),
    );
    const webhooks = await section("webhooks");
    expect(webhooks.open).toBe(true);
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    expect(webhooks.querySelector('[data-counter="failed24h"]')).toBeNull();

    await act(async () => release());
    expect(document.querySelector("details[data-admin-webhooks]")).toBe(webhooks);
    expect(webhooks.open).toBe(true);
  });

  it("clears warm counter projections on denial through a failed retry and restores them on success", async () => {
    mount();
    const leases = await section("leases");
    const webhooks = await section("webhooks");
    const total = () => document.querySelector('[data-counter="users"]');
    const lease = () => leases.querySelector('[data-counter="expiredPending"]');
    const webhook = () => webhooks.querySelector('[data-counter="failed24h"]');
    await waitFor(() => expect(webhook()?.textContent).toBe("1"));

    server.countersError = new Error("network");
    await refetchCounters();
    expect(await screen.findByText(enAdmin.observability.summaryLoadFailed)).toBeTruthy();
    expect(lease()?.textContent).toBe("11");
    expect(webhook()?.textContent).toBe("1");

    for (const error of [{ code: "NOT_FOUND" }, new Error("network")]) {
      server.countersError = error;
      await refetchCounters();
      await waitFor(() => {
        expect(webhook()).toBeNull();
        expect(client.getQueryData(["adminObservability", "counters", undefined])).toBeUndefined();
      });
      expect(lease()).toBeNull();
      expect(total()).toBeNull();
      expect(preview(leases)).toBeUndefined();
      expect(preview(webhooks)).toBe(enAdmin.observability.webhooks.listAttentionPreview);
      expect(within(webhooks).getByText("hooks.example.com")).toBeTruthy();
    }

    server.countersError = null;
    await refetchCounters();
    await waitFor(() => expect(webhook()?.textContent).toBe("1"));
    expect(lease()?.textContent).toBe("11");
    expect(total()?.textContent).toBe("3");
  });

  it("keeps denied webhook rows hidden through a failed retry while counters remain readable", async () => {
    mount();
    const webhooks = await section("webhooks");
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    const queryKey = ["adminObservability", "listWebhookEndpoints"];

    for (const error of [{ status: 403 }, new Error("network")]) {
      server.endpointsError = error;
      await act(() => client.refetchQueries({ queryKey }));
      expect(
        await within(webhooks).findByText(enAdmin.observability.webhooks.loadFailed),
      ).toBeTruthy();
      expect(within(webhooks).queryByText("hooks.example.com")).toBeNull();
      expect(client.getQueryData(queryKey)).toBeUndefined();
      expect(webhooks.querySelector('[data-counter="failed24h"]')?.textContent).toBe("1");
    }

    server.endpointsError = null;
    await act(() => client.refetchQueries({ queryKey }));
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    expect(webhooks.open).toBe(true);
  });

  it("a failed endpoint list is named by the closed summary, and a successful retry keeps the list in view", async () => {
    server.leases = 0;
    server.webhookFailures = 0;
    server.endpointsError = new Error("network");
    const u = userEvent.setup();
    mount();
    const webhooks = await section("webhooks");
    // The list failing does not open the section; the summary says so instead.
    expect(webhooks.open).toBe(false);
    await waitFor(() =>
      expect(preview(webhooks)).toBe(enAdmin.observability.webhooks.listFailedPreview),
    );
    await toggle(u, webhooks);
    await waitFor(() => expect(webhooks.open).toBe(true));
    expect(within(webhooks).getByText(enAdmin.observability.webhooks.loadFailed)).toBeTruthy();

    server.endpointsError = null;
    await u.click(within(webhooks).getByRole("button", { name: enCommon.actions.tryAgain }));
    expect(await within(webhooks).findByText("hooks.example.com")).toBeTruthy();
    // Same section, still open, with the list the admin asked for.
    expect(document.querySelector("details[data-admin-webhooks]")).toBe(webhooks);
    expect(webhooks.isConnected).toBe(true);
    expect(webhooks.open).toBe(true);
    expect(preview(webhooks)).toBe(enAdmin.observability.webhooks.listAttentionPreview);
  });

  it("names both problems when a failure count and a failed endpoint list coincide", async () => {
    server.leases = 0;
    server.webhookFailures = 3;
    server.endpointsError = new Error("network");
    const u = userEvent.setup();
    mount();
    const webhooks = await section("webhooks");
    await toggle(u, webhooks);
    await waitFor(() => expect(webhooks.open).toBe(false));
    await waitFor(() =>
      expect(preview(webhooks)).toBe(
        `2 counts need attention · ${enAdmin.observability.webhooks.listFailedPreview}`,
      ),
    );
  });
});
