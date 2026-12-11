// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const server = vi.hoisted(() => ({
  appConfig: { emailEnabled: true } as Record<string, unknown>,
  adminGet: { imageStoreMode: "s3" } as Record<string, unknown>,
  dataKey: { configured: true } as Record<string, unknown>,
  backups: { configured: false, status: null } as Record<string, unknown>,
  tunnel: { configured: false, apiUrl: null } as Record<string, unknown>,
  /** A read named here does not answer until its promise resolves. */
  gates: {} as Record<string, Promise<void> | undefined>,
}));
type Read = Exclude<keyof typeof server, "gates">;
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));
vi.mock("@wssp/env/web", () => ({ env: {} }));
vi.mock("@/utils/orpc", () => {
  const options = (key: Read) => ({
    queryOptions: () => ({
      queryKey: [key],
      queryFn: async () => {
        await server.gates[key];
        const failure = server[key].fail;
        if (failure) throw failure === true ? new Error("unavailable") : failure;
        return server[key];
      },
    }),
  });
  return {
    orpc: {
      appConfig: options("appConfig"),
      settings: { adminGet: options("adminGet") },
      adminDataKeys: { status: options("dataKey") },
      queue: { backupStatus: options("backups") },
      adminTunnel: { get: options("tunnel") },
    },
  };
});

import { AdminPolicySummary } from "./admin-policy-summary";
import { DeploymentSetupCard } from "./deployment-setup-card";

beforeEach(() => {
  server.appConfig = { emailEnabled: true };
  server.adminGet = { imageStoreMode: "s3" };
  server.dataKey = { configured: true };
  server.backups = { configured: false, status: null };
  server.tunnel = { configured: false, apiUrl: null };
  server.gates = {};
});
afterEach(cleanup);

/** Holds one read open; call the result to let it answer. */
function gate(read: Read) {
  let release = () => {};
  server.gates[read] = new Promise<void>((resolve) => {
    release = resolve;
  });
  return release;
}

async function renderCard(policySummary = false) {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common"],
    defaultNS: "admin",
    resources: { "en-US": { admin: enAdmin, common: enCommon } },
    interpolation: { escapeValue: false },
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: policySummary ? 1 : false, retryDelay: 0 } },
  });
  const view = render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        {policySummary ? <AdminPolicySummary lang="en-US" /> : null}
        <DeploymentSetupCard lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  return { ...view, client };
}

async function mount() {
  const view = await renderCard();
  // Before any status has answered there is one "checking" line and no row,
  // no fold and no all-clear claim.
  expect(view.container.querySelectorAll("[data-setup-pending]").length).toBe(1);
  expect(view.container.querySelector("[data-setup-settled]")).toBeNull();
  expect(view.container.querySelector("[data-setup-row]")).toBeNull();
  expect(view.container.querySelector("[data-setup-all-clear]")).toBeNull();
  await waitFor(() => expect(view.container.querySelector("[data-setup-pending]")).toBeNull());
  expect(view.container.querySelectorAll('[data-setup-state="loading"]').length).toBe(0);
  return view;
}

const state = (container: HTMLElement, row: string) =>
  container.querySelector(`[data-setup-row="${row}"]`)?.getAttribute("data-setup-state");

it("marks a fully configured deployment and leaves optional features optional", async () => {
  const { container } = await mount();
  expect(state(container, "email")).toBe("ok");
  expect(state(container, "image-store")).toBe("ok");
  expect(state(container, "data-key")).toBe("ok");
  expect(state(container, "backups")).toBe("optional");
  expect(state(container, "tunnels")).toBe("optional");
  expect(screen.getByText(enAdmin.setup.imageStore.s3)).toBeTruthy();
  // No docs base configured: the link goes to the repository's docs.
  expect(screen.getByRole("link", { name: enAdmin.setup.docsLink }).getAttribute("href")).toBe(
    "https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/operations/environment-variables.md",
  );
});

it("names what a missing email, image store or data key turns off", async () => {
  server.appConfig = { emailEnabled: false };
  server.adminGet = { imageStoreMode: "peer" };
  server.dataKey = { configured: false };
  server.backups = { configured: true, status: { state: "misconfigured", reason: "x" } };
  server.tunnel = { configured: true, apiUrl: "https://tunnel.example.test" };
  const { container } = await mount();
  expect(state(container, "email")).toBe("missing");
  expect(screen.getByText(enAdmin.setup.email.missing)).toBeTruthy();
  expect(state(container, "image-store")).toBe("missing");
  expect(screen.getByText(enAdmin.setup.imageStore.peer)).toBeTruthy();
  expect(state(container, "data-key")).toBe("missing");
  expect(state(container, "backups")).toBe("problem");
  expect(screen.getByText(enAdmin.setup.maintenanceLink)).toBeTruthy();
  expect(state(container, "tunnels")).toBe("ok");
  expect(screen.getByText("Configured to use https://tunnel.example.test.")).toBeTruthy();
});

it("shows an unknown state when a status cannot be read, with its own Try again", async () => {
  server.dataKey = { fail: true };
  const user = userEvent.setup();
  const { container } = await mount();
  expect(state(container, "data-key")).toBe("unknown");
  const row = container.querySelector<HTMLElement>('[data-setup-row="data-key"]')!;
  // It stays in view (not folded away) and never asks for a page reload.
  expect(row.closest("details")).toBeNull();
  expect(row.textContent).toContain(enAdmin.setup.unknown);
  expect(row.textContent).not.toMatch(/reload/i);
  server.dataKey = { configured: true };
  const release = gate("dataKey");
  await user.click(
    within(row).getByRole("button", {
      name: enAdmin.setup.retryAriaLabel.replace("{{title}}", enAdmin.setup.dataKey.title),
    }),
  );
  // The retry is that row's own business: the card never goes back to its skeleton.
  await waitFor(() => expect(state(container, "data-key")).toBe("loading"));
  expect(container.querySelector("[data-setup-pending]")).toBeNull();
  expect(container.querySelector('[data-setup-row="email"]')).not.toBeNull();
  expect(container.querySelector("[data-setup-all-clear]")).toBeNull();
  release();
  await waitFor(() => expect(state(container, "data-key")).toBe("ok"));
  expect(container.querySelector("[data-setup-pending]")).toBeNull();
  expect(container.querySelector("[data-setup-all-clear]")?.textContent).toBe(
    enAdmin.setup.allClear,
  );
  // Answered where it was asked: the same row, still in view, not folded away.
  expect(container.querySelector('[data-setup-row="data-key"]')).toBe(row);
  expect(row.closest("details")).toBeNull();
});

const layerOne = (container: HTMLElement) =>
  [...container.querySelectorAll<HTMLElement>("[data-setup-row]")].filter(
    (row) => row.closest("details") === null,
  );

it("shows a known problem while another status is still unread, and never moves a shown row", async () => {
  server.adminGet = { imageStoreMode: "s3", setupKeySet: true };
  server.appConfig = { emailEnabled: false };
  const release = gate("tunnel");
  const { container } = await renderCard();
  // Four reads answered, the fifth has not: the problems are already in view.
  await waitFor(() => expect(state(container, "email")).toBe("missing"));
  await waitFor(() => expect(state(container, "setup-key")).toBe("problem"));
  expect(screen.getByText(enAdmin.setup.setupKey.set)).toBeTruthy();
  expect(screen.getByText(enAdmin.setup.email.missing)).toBeTruthy();
  const before = layerOne(container);
  expect(before.map((row) => row.dataset.setupRow)).toEqual(["setup-key", "email"]);
  // No healthy row is in view, and nothing is claimed about the unread status:
  // one "checking" line (a single status region), no fold, no all-clear.
  const checking = container.querySelectorAll("[data-setup-pending]");
  expect(checking.length).toBe(1);
  expect(checking[0]?.getAttribute("role")).toBe("status");
  expect(checking[0]?.textContent).toBe(enAdmin.setup.checking);
  expect(screen.getAllByRole("status").length).toBe(1);
  expect(container.querySelector('[data-setup-state="loading"]')).toBeNull();
  expect(container.querySelector("[data-setup-settled]")).toBeNull();
  expect(container.querySelector("[data-setup-all-clear]")).toBeNull();

  release();
  await waitFor(() => expect(container.querySelector("[data-setup-pending]")).toBeNull());
  // The last answer was healthy: it went into the fold with the other healthy
  // rows, and the rows already in view are the same elements in the same order.
  const after = layerOne(container);
  expect(after.length).toBe(before.length);
  for (const [index, row] of before.entries()) expect(after[index]).toBe(row);
  const fold = container.querySelector<HTMLDetailsElement>("details[data-setup-settled]")!;
  expect(fold.open).toBe(false);
  expect(
    [...fold.querySelectorAll<HTMLElement>("[data-setup-row]")].map((row) => row.dataset.setupRow),
  ).toEqual(["image-store", "data-key", "backups", "tunnels"]);
});

it("keeps an unread status separate from a late failure and its retry", async () => {
  const releaseBackups = gate("backups");
  const releaseTunnel = gate("tunnel");
  const user = userEvent.setup();
  const { container, client } = await renderCard();
  await waitFor(() => {
    for (const read of ["appConfig", "adminGet", "dataKey"]) {
      expect(client.getQueryState([read])?.status).toBe("success");
    }
  });
  // Everything else is healthy, so nothing is in view yet, and no claim is made.
  expect(layerOne(container)).toEqual([]);
  expect(container.querySelectorAll("[data-setup-pending]").length).toBe(1);
  expect(container.querySelector("[data-setup-all-clear]")).toBeNull();
  expect(container.querySelector("[data-setup-settled]")).toBeNull();

  // A failed read can already be retried while the tunnel read is still pending.
  server.backups = { fail: true };
  releaseBackups();
  await waitFor(() => expect(state(container, "backups")).toBe("unknown"));
  expect(layerOne(container).map((row) => row.dataset.setupRow)).toEqual(["backups"]);
  expect(container.querySelectorAll("[data-setup-pending]").length).toBe(1);
  server.backups = { configured: false, status: null };
  await user.click(
    screen.getByRole("button", {
      name: enAdmin.setup.retryAriaLabel.replace("{{title}}", enAdmin.setup.backups.title),
    }),
  );
  await waitFor(() => expect(state(container, "backups")).toBe("optional"));
  expect(container.querySelector("[data-setup-all-clear]")).toBeNull();

  releaseTunnel();
  await waitFor(() => expect(container.querySelector("[data-setup-pending]")).toBeNull());
  expect(container.querySelector("[data-setup-all-clear]")?.textContent).toBe(
    enAdmin.setup.allClear,
  );
  expect(container.querySelector("details[data-setup-settled]")).not.toBeNull();
});

it("folds configured and optional services away and keeps what needs attention in view", async () => {
  server.appConfig = { emailEnabled: false };
  server.dataKey = { configured: true };
  server.backups = { configured: false, status: null };
  server.tunnel = { configured: false, apiUrl: null };
  server.adminGet = { imageStoreMode: "s3" };
  const { container } = await mount();
  const settled = container.querySelector<HTMLDetailsElement>("details[data-setup-settled]")!;
  expect(settled.open).toBe(false);
  expect(settled.querySelector("summary")?.textContent).toContain(enAdmin.setup.settledSummary);
  expect(settled.querySelector("summary")?.textContent).toContain("4 items");
  const inside = (row: string) =>
    container.querySelector(`[data-setup-row="${row}"]`)?.closest("details") === settled;
  expect(inside("email")).toBe(false);
  for (const row of ["image-store", "data-key", "backups", "tunnels"]) {
    expect(inside(row)).toBe(true);
  }
  expect(container.querySelector("[data-setup-all-clear]")).toBeNull();
  cleanup();

  server.appConfig = { emailEnabled: true };
  const healthy = await mount();
  expect(healthy.container.querySelector("[data-setup-all-clear]")?.textContent).toBe(
    enAdmin.setup.allClear,
  );
});

it.each([
  [{ state: "stale", ageHours: 40, maxAgeHours: 26 }, "problem", "problem"],
  [{ state: "empty" }, "problem", "problem"],
  [null, "problem", "unknown"],
  [{ state: "fresh", ageHours: 2, maxAgeHours: 26 }, "ok", "ok"],
])("only a fresh backup reads as healthy (%j)", async (status, rowState, copy) => {
  server.dataKey = { configured: true };
  server.backups = { configured: true, status };
  const { container } = await mount();
  expect(state(container, "backups")).toBe(rowState);
  expect(
    screen.getByText(enAdmin.setup.backups[copy as "ok" | "problem" | "unknown"]),
  ).toBeTruthy();
  if (rowState === "problem") expect(screen.getByText(enAdmin.setup.maintenanceLink)).toBeTruthy();
});

it("tells an admin to remove a SETUP_KEY that is still set, and says nothing otherwise", async () => {
  server.dataKey = { configured: true };
  server.backups = { configured: false, status: null };
  server.adminGet = { imageStoreMode: "s3", setupKeySet: false };
  const quiet = await mount();
  expect(state(quiet.container, "setup-key")).toBeUndefined();
  cleanup();

  server.adminGet = { imageStoreMode: "s3", setupKeySet: true };
  const { container } = await mount();
  expect(state(container, "setup-key")).toBe("problem");
  expect(screen.getByText(enAdmin.setup.setupKey.set)).toBeTruthy();
  // It leads the list, in view: it is the one thing to do after the first sign-in.
  expect(container.querySelector('[data-setup-row="setup-key"]')?.closest("details")).toBeNull();
  expect(container.querySelector("[data-setup-row]")?.getAttribute("data-setup-row")).toBe(
    "setup-key",
  );
});

it("hides denied setup key indicators through a failed retry and restores them after success", async () => {
  server.adminGet = { imageStoreMode: "s3", setupKeySet: true };
  const { client, container } = await mount();
  const refetch = () =>
    act(() =>
      client.refetchQueries({
        predicate: ({ queryKey: [key] }) => key === "adminGet" || key === "dataKey",
      }),
    );
  expect(state(container, "setup-key")).toBe("problem");
  expect(state(container, "data-key")).toBe("ok");

  server.adminGet = { fail: true };
  await refetch();
  await waitFor(() => expect(state(container, "image-store")).toBe("unknown"));
  expect(state(container, "setup-key")).toBe("problem");

  for (const fail of [{ code: "NOT_FOUND" }, new Error("unavailable")]) {
    server.adminGet = { fail };
    server.dataKey = { fail };
    await refetch();
    await waitFor(() => expect(state(container, "data-key")).toBe("unknown"));
    expect(state(container, "setup-key")).toBeUndefined();
    expect(state(container, "image-store")).toBe("unknown");
    expect(client.getQueryData(["adminGet"])).toBeUndefined();
    expect(client.getQueryData(["dataKey"])).toBeUndefined();
  }

  server.adminGet = { imageStoreMode: "s3", setupKeySet: true };
  server.dataKey = { configured: true };
  await refetch();
  await waitFor(() => {
    expect(state(container, "setup-key")).toBe("problem");
    expect(state(container, "data-key")).toBe("ok");
    expect(state(container, "image-store")).toBe("ok");
  });
});

it("evicts the shared setup indicator when a policy summary retry is denied", async () => {
  server.adminGet = { imageStoreMode: "s3", setupKeySet: true };
  const { client } = await renderCard(true);
  expect(await screen.findByText(enAdmin.setup.setupKey.set)).toBeTruthy();
  server.adminGet.fail = new Error("Temporary settings lookup failure");
  await act(() => client.refetchQueries({ queryKey: ["adminGet"] }));
  const retryMessage = await screen.findByText(enAdmin.overview.policyLoadFailed);
  expect(screen.getByText(enAdmin.setup.setupKey.set)).toBeTruthy();

  const user = userEvent.setup();
  server.adminGet.fail = { code: "NOT_FOUND" };
  await user.click(
    within(retryMessage.parentElement!).getByRole("button", {
      name: enCommon.actions.tryAgain,
    }),
  );
  await waitFor(() => expect(client.getQueryData(["adminGet"])).toBeUndefined());
  expect(screen.queryByText(enAdmin.setup.setupKey.set)).toBeNull();
});
