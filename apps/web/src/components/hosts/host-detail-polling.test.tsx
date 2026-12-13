// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enDashboard from "@wssp/locales/src/en-US/dashboard.json";
import enHosts from "@wssp/locales/src/en-US/hosts.json";
import enTerminal from "@wssp/locales/src/en-US/terminal.json";
import { createInstance, type i18n as I18n } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { resetUpdateServer, updateServer } from "@/test/host-update";

const state = vi.hoisted(() => ({
  getHostCalls: 0,
  hangNextFetch: false,
  host: null as Record<string, unknown> | null,
}));

vi.mock("@wssp/env/web", () => ({ env: { VITE_SERVER_URL: "https://app.example.test" } }));
vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state: { status: "authenticated", session: { user: { twoFactorEnabled: true } } },
  }),
}));
vi.mock("@/hooks/use-sensitive-access-unavailable", () => ({
  useSensitiveAccessUnavailable: () => false,
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a className={className} href="/en-US/settings/hosts">
      {children}
    </a>
  ),
}));
vi.mock("./host-agent-access", () => ({
  HostAgentAccess: () => null,
  QueuedHostCommands: () => null,
}));
vi.mock("./host-audit-list", () => ({ HostAuditList: () => null }));
vi.mock("./host-image-cache-card", () => ({ HostImageCacheCard: () => null }));
vi.mock("@/utils/orpc", async () => {
  const { hostUpdateTestApi } = await import("@/test/host-update");
  return {
    orpc: {
      sandboxHosts: {
        update: hostUpdateTestApi.sandboxHosts.update,
        listHosts: { key: () => ["sandboxHosts", "listHosts"] },
        getHost: {
          key: () => ["sandboxHosts", "getHost"],
          queryOptions: () => ({
            queryKey: ["sandboxHosts", "getHost", "host-1"],
            queryFn: async () => {
              state.getHostCalls += 1;
              if (state.hangNextFetch) {
                return new Promise(() => undefined);
              }
              return structuredClone(state.host);
            },
          }),
        },
        updateHost: { mutationOptions: () => ({ mutationFn: vi.fn() }) },
        setHostDraining: { mutationOptions: () => ({ mutationFn: vi.fn() }) },
        forgetHost: { mutationOptions: () => ({ mutationFn: vi.fn() }) },
        deleteHost: { mutationOptions: () => ({ mutationFn: vi.fn() }) },
        listHostGuests: {
          infiniteOptions: () => ({
            queryKey: ["sandboxHosts", "listHostGuests", "host-1"],
            initialPageParam: undefined as string | undefined,
            getNextPageParam: () => undefined,
            queryFn: async () => ({ items: [], nextCursor: null }),
          }),
        },
      },
      hostTerminals: {
        createSession: { call: vi.fn() },
        raiseHostTerminalTotp: { mutationOptions: () => ({ mutationFn: vi.fn() }) },
      },
    },
  };
});

import { HostDetailPage } from "./host-detail-page";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["common", "dashboard", "hosts", "terminal"],
    defaultNS: "common",
    resources: {
      "en-US": {
        common: enCommon,
        dashboard: enDashboard,
        hosts: enHosts,
        terminal: enTerminal,
      },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

function makeHostDetail(now: number) {
  return {
    id: "host-1",
    slug: "desk-01",
    label: "Desk",
    status: "CONNECTED",
    lastConnectedAt: new Date(now - 60_000),
    lastHeartbeatAt: new Date(now - 1_000),
    deletionRequestedAt: null,
    quarantinedAt: null,
    quarantineReason: null,
    connectionCount: 1,
    retainedRootCount: 0,
    liveCount: 0,
    liveSandboxCount: 0,
    drained: false,
    draining: false,
    drainOffload: false,
    egressEnforcement: true,
    egressOpen: true,
    openEgressForOthers: false,
    guestSudoForOthers: true,
    egressGuard: { ok: true, reason: null, leaseActive: true },
    daemonRuntime: "INCUS_KVM",
    daemonVersion: "1.0.0",
    createdAt: new Date(now - 3600_000),
    updatedAt: new Date(now),
    lease: null,
    terminalPolicy: { hostTerminal: false, requireHostTerminalTotp: true, policyRevision: 1 },
    recentAudit: [],
    capacity: {
      memoryBudgetMiB: 4096,
      memoryReservedMiB: 2048,
      memoryAvailableMiB: 2048,
      memoryOvercommittedMiB: 0,
      maxCpuCount: 4,
      maxMemoryMiB: 4096,
      current: true,
      vcpuBudget: 8,
      vcpuReserved: 2,
      vcpuAvailable: 6,
      vcpuOvercommitted: 0,
    },
    storagePools: [
      {
        id: "storage-1",
        name: "default",
        marker: "m",
        capacityGiB: 819,
        totalBasedCapacityGiB: 819,
        capacitySource: "implicit",
        derivationTotalBytes: 1024 * 2 ** 30,
        derivationFreeBytes: 900 * 2 ** 30,
        derivationCommittedBytes: 0,
        derivationActualBytes: 0,
        derivationHeadroomBytes: 10 * 2 ** 30,
        implicitCeilingGiB: 819,
        draining: false,
        health: "healthy",
        reason: null,
        totalBytes: 1024 * 2 ** 40,
        usedBytes: 0,
        freeBytes: 1024 * 2 ** 40,
        diskReservedGiB: 99,
        reportedAt: new Date(now - 1_000).toISOString(),
      },
    ],
  };
}

beforeEach(() => {
  state.getHostCalls = 0;
  state.hangNextFetch = false;
  resetUpdateServer();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

it("HostDetailPage shares one update.overview query with HostUpdateCard and marks storage stale when a refetch hangs past freshness", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const base = Date.now();
  state.host = makeHostDetail(base);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });

  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <HostDetailPage hostId="host-1" lang="en-US" tab="capacity" onTabChange={() => {}} />
      </I18nextProvider>
    </QueryClientProvider>,
  );

  await screen.findByRole("heading", { name: "Desk" });
  expect(state.getHostCalls).toBe(1);
  // HostDetailPage passes overview={updates} to HostUpdateCard: only one overview fetch.
  expect(updateServer.calls.mock.calls.filter(([name]) => name === "overview")).toHaveLength(1);
  expect(document.querySelector('[data-storage-problem="storage-1"]')).toBeNull();

  // Next poll hangs indefinitely (never rejects, so isError stays false).
  state.hangNextFetch = true;
  // Advance past the 10 s poll trigger + 10 s fetch grace + 15 s storage stale threshold.
  await act(async () => {
    await vi.advanceTimersByTimeAsync(21_000);
  });
  expect(state.getHostCalls).toBe(2);

  const problem = document.querySelector<HTMLElement>('[data-storage-problem="storage-1"]');
  expect(problem).not.toBeNull();
  expect(within(problem!).getByText(enHosts.storage.stale)).toBeTruthy();
});
