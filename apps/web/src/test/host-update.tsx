import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enErrors from "@wssp/locales/src/en-US/errors.json";
import enHosts from "@wssp/locales/src/en-US/hosts.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { vi } from "vitest";
import type { HostUpdateAttempt, HostUpdateOverview, HostUpdateView } from "@/lib/host-update";

/**
 * Sibling copy buttons must be told apart by name: every button in `region`
 * whose accessible name starts with the locale's "Copy" verb has a name no
 * other one shares. Returns the names, so a caller can also pin the count.
 */
export function distinctCopyButtonNames(region: ParentNode, verb: "Copy" | "Copiar"): string[] {
  const names = [...region.querySelectorAll<HTMLElement>("button[aria-label]")]
    .map((button) => button.getAttribute("aria-label") ?? "")
    .filter((name) => name.startsWith(verb));
  const repeated = names.filter((name, index) => names.indexOf(name) !== index);
  if (repeated.length > 0)
    throw new Error(`Copy buttons share an accessible name: ${[...new Set(repeated)].join(", ")}`);
  return names;
}

export function updateAttempt(overrides: Partial<HostUpdateAttempt> = {}): HostUpdateAttempt {
  return {
    id: "update-1",
    hostId: "host-1",
    fromVersion: "1.0.0",
    toVersion: "1.1.0",
    phase: "CONFIRMED",
    reason: null,
    detail: null,
    createdAt: new Date(),
    endedAt: new Date(),
    deadlineAt: null,
    ...overrides,
  };
}

export function updateHost(overrides: Partial<HostUpdateView> = {}): HostUpdateView {
  return {
    id: "host-1",
    createdAt: new Date(),
    hostId: "host-1",
    label: "Build host",
    version: "1.0.0",
    updateOnly: false,
    remote: "allowed",
    policy: "ALLOWED",
    method: "self-replace",
    underService: true,
    eligible: true,
    blockedReason: null,
    updateAvailable: true,
    badge: "available",
    active: null,
    lastEnded: null,
    pendingAction: null,
    guardVersion: 1,
    requiredGuardVersion: 1,
    manualUpdate: false,
    disabledReason: null,
    ...overrides,
  };
}

export function updateOverview(overrides: Partial<HostUpdateOverview> = {}): HostUpdateOverview {
  return {
    hosts: [updateHost()],
    nextCursor: null,
    release: { version: "1.1.0", available: true },
    batch: null,
    ...overrides,
  };
}

export function updateBatch(
  overrides: Partial<NonNullable<HostUpdateOverview["batch"]>> = {},
): NonNullable<HostUpdateOverview["batch"]> {
  return {
    id: "batch-1",
    hostIds: ["host-1", "host-2"],
    position: 0,
    targetVersion: "1.1.0",
    state: "RUNNING",
    stopReason: null,
    createdAt: new Date(),
    updatedAt: new Date(),
    endedAt: null,
    ...overrides,
  };
}

export const updateServer = {
  data: updateOverview(),
  pages: new Map<string, HostUpdateOverview>(),
  readError: null as unknown,
  writeError: null as unknown,
  pending: false,
  calls: vi.fn(),
};

export function resetUpdateServer() {
  updateServer.data = updateOverview();
  updateServer.pages.clear();
  updateServer.readError = null;
  updateServer.writeError = null;
  updateServer.pending = false;
  updateServer.calls.mockClear();
}

const mutation = (name: string) => ({
  mutationOptions: () => ({
    mutationFn: async (input: unknown) => {
      updateServer.calls(name, input);
      if (updateServer.writeError) throw updateServer.writeError;
      if (
        name === "setPolicy" &&
        input &&
        typeof input === "object" &&
        "policy" in input &&
        (input.policy === "ALLOWED" || input.policy === "OFF")
      ) {
        updateServer.data.hosts[0] = updateHost({
          ...updateServer.data.hosts[0],
          policy: input.policy,
        });
      }
      return { ok: true };
    },
  }),
});

export const hostUpdateTestApi = {
  sandboxHosts: {
    listHosts: { key: () => ["listHosts"] },
    getHost: { key: () => ["getHost"] },
    update: {
      overview: {
        key: () => ["hostUpdates"],
        queryOptions: () => ({ queryKey: ["hostUpdates"] }),
        call: async (input: { limit: number; cursor?: string }) => {
          updateServer.calls("overview", input);
          if (updateServer.readError) throw updateServer.readError;
          if (updateServer.pending) return new Promise<HostUpdateOverview>(() => {});
          return input.cursor
            ? (updateServer.pages.get(input.cursor) ?? updateOverview({ hosts: [] }))
            : updateServer.data;
        },
      },
      start: mutation("start"),
      startAll: mutation("startAll"),
      stopAll: mutation("stopAll"),
      setPolicy: mutation("setPolicy"),
    },
  },
};

export async function mountHostUpdates(element: ReactNode) {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { hosts: enHosts, common: enCommon, errors: enErrors } },
    interpolation: { escapeValue: false },
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } },
  });
  const result = render(element, {
    wrapper: ({ children }) => (
      <QueryClientProvider client={client}>
        <I18nextProvider i18n={i18n}>{children}</I18nextProvider>
      </QueryClientProvider>
    ),
  });
  return { ...result, client };
}
