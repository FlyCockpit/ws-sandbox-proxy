// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance, type i18n as I18n } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The admin data-key card against a scripted server: real TanStack Query and
 * en-US strings. Kids, counts and epochs only.
 */

const K1 = "1111111111111111";
const K2 = "2222222222222222";
const R1 = "aaaaaaaaaaaaaaaa";
const R2 = "bbbbbbbbbbbbbbbb";

type Read = "status" | "listReturnKeys" | "listReturnKeyBlockers";

const server = vi.hoisted(() => ({
  status: null as unknown,
  returnKeys: [] as unknown[],
  blockers: [] as unknown[],
  mutations: [] as { procedure: string; input: unknown }[],
  fail: null as unknown,
  fetches: {} as Record<string, number>,
  readErrors: {} as Partial<Record<Read, unknown>>,
  statusGate: null as Promise<void> | null,
  returnKeysGate: null as Promise<void> | null,
  returnKeysCursor: null as string | null,
  blockersCursor: null as string | null,
}));

vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

vi.mock("@/utils/orpc", () => {
  const read = async (name: Read) => {
    server.fetches[name] = (server.fetches[name] ?? 0) + 1;
    const error = server.readErrors[name];
    if (name === "status" && server.statusGate) await server.statusGate;
    if (name === "listReturnKeys" && server.returnKeysGate) await server.returnKeysGate;
    if (error) throw error;
  };
  const query = (name: Read, respond: () => unknown) => ({
    queryOptions: () => ({
      queryKey: ["adminDataKeys", name],
      queryFn: async () => {
        const data = structuredClone(respond());
        await read(name);
        return data;
      },
    }),
  });
  const infinite = (name: Read, respond: () => unknown[]) => ({
    infiniteOptions: (options: {
      initialPageParam: unknown;
      getNextPageParam: (page: { nextCursor: string | null }) => unknown;
    }) => ({
      queryKey: ["adminDataKeys", name],
      initialPageParam: options.initialPageParam,
      getNextPageParam: options.getNextPageParam,
      queryFn: async () => {
        await read(name);
        return {
          items: structuredClone(respond()),
          nextCursor: name === "listReturnKeys" ? server.returnKeysCursor : server.blockersCursor,
        };
      },
    }),
  });
  const mutation = (procedure: string) => ({
    mutationOptions: () => ({
      mutationFn: async (input: unknown) => {
        server.mutations.push({ procedure, input });
        if (server.fail) {
          const error = server.fail;
          server.fail = null;
          throw error;
        }
        return {};
      },
    }),
  });
  return {
    orpc: {
      adminDataKeys: {
        key: () => ["adminDataKeys"],
        status: query("status", () => server.status),
        listReturnKeys: infinite("listReturnKeys", () => server.returnKeys),
        listReturnKeyBlockers: infinite("listReturnKeyBlockers", () => server.blockers),
        promote: mutation("promote"),
        rotateReturnKey: mutation("rotateReturnKey"),
        destroyReturnKey: mutation("destroyReturnKey"),
        declareHostLost: mutation("declareHostLost"),
      },
    },
  };
});

import { toast } from "@wssp/ui/components/sileo";

import { DataKeyCard } from "./data-key-card";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common"],
    defaultNS: "admin",
    resources: { "en-US": { admin: enAdmin, common: enCommon } },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

function statusFixture(overrides: Record<string, unknown> = {}) {
  return {
    configured: true,
    epoch: {
      currentKid: K1,
      previousKid: null,
      epoch: "1",
      switchedAt: "2026-11-03T00:00:00.000Z",
    },
    counts: [],
    kids: [
      { kid: K1, rows: 12, current: true, safeToRemove: false },
      { kid: K2, rows: 0, current: false, safeToRemove: true },
    ],
    held: [K1, K2],
    heartbeats: [{ role: "worker", keysHeld: [K1, K2], at: "2026-11-03T00:00:00.000Z" }],
    returnKey: { currentKidR: R2, currentEpoch: "2" },
    ...overrides,
  };
}

function returnKey(kidR: string, extra: Record<string, unknown> = {}) {
  return {
    kidR,
    epoch: "1",
    rootKid: K1,
    createdAt: new Date(0),
    retiredAt: null,
    destroyedAt: null,
    blockingHosts: 0,
    blockingHostsCapped: false,
    quarantined: 0,
    ...extra,
  };
}

/** Waits until `selector` matches (a null match keeps waiting). */
function findElement(selector: string) {
  return waitFor(() => {
    const element = document.querySelector(selector);
    if (!element) throw new Error(`missing ${selector}`);
    return element as HTMLElement;
  });
}

function mount(retry: false | number = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry, retryDelay: 0 } } });
  const view = render(<DataKeyCard />, {
    wrapper: ({ children }) => (
      <QueryClientProvider client={client}>
        <I18nextProvider i18n={i18n}>{children}</I18nextProvider>
      </QueryClientProvider>
    ),
  });
  return { ...view, client };
}

type User = ReturnType<typeof userEvent.setup>;

async function openPromote(user: User) {
  const row = await findElement(`tr[data-kid="${K2}"]`);
  await user.click(within(row).getByRole("button", { name: `Promote key ${K2}` }));
  return "Promote key";
}

async function openRotate(user: User) {
  await user.click(await screen.findByRole("button", { name: "Rotate return key" }));
  return "Rotate return key";
}

async function openDestroy(user: User) {
  const row = await findElement(`li[data-return-key="${R1}"]`);
  await user.click(within(row).getByRole("button", { name: "Destroy return key" }));
  const dialog = await screen.findByRole("alertdialog");
  await user.type(within(dialog).getByLabelText(enAdmin.dataKey.returnKeys.destroyPrompt), R1);
  return "Destroy key anyway";
}

async function openDeclareLost(user: User) {
  const row = await findElement(`li[data-return-key="${R1}"]`);
  await user.click(within(row).getByRole("button", { name: "Show blocking hosts" }));
  const host = await findElement('li[data-blocking-host="host-7"]');
  await user.click(within(host).getByRole("button", { name: "Declare host lost" }));
  return "Declare host lost";
}

beforeEach(() => {
  server.status = statusFixture();
  server.returnKeys = [
    returnKey(R2, { epoch: "2" }),
    returnKey(R1, { retiredAt: new Date(1), blockingHosts: 1, quarantined: 2 }),
  ];
  server.blockers = [{ hostId: "host-7", issuedAt: new Date(0), ackedAt: null, drainedAt: null }];
  server.mutations = [];
  server.fail = null;
  server.fetches = {};
  server.readErrors = {};
  server.statusGate = null;
  server.returnKeysGate = null;
  server.returnKeysCursor = null;
  server.blockersCursor = null;
  vi.mocked(toast.error).mockReset();
});
afterEach(cleanup);

describe("DataKeyCard", () => {
  it("shows the epoch, per-kid rows and states, and advisory heartbeats", async () => {
    mount();
    expect(await screen.findByText(`Epoch 1: writers seal under ${K1}.`)).toBeTruthy();
    const current = document.querySelector(`tr[data-kid="${K1}"]`) as HTMLElement;
    expect(within(current).getByText("12")).toBeTruthy();
    expect(within(current).getByText(/^Current/)).toBeTruthy();
    // Only a held, non-current kid can be promoted.
    expect(within(current).queryByRole("button", { name: /^Promote key/ })).toBeNull();
    expect(
      within(document.querySelector(`tr[data-kid="${K2}"]`) as HTMLElement).getByRole("button", {
        name: /^Promote key/,
      }),
    ).toBeTruthy();
    const other = document.querySelector(`tr[data-kid="${K2}"]`) as HTMLElement;
    expect(within(other).getByText(/^Safe to remove/)).toBeTruthy();
    expect(screen.getByText(`Worker: ${K1}, ${K2}`)).toBeTruthy();
    expect(screen.getByText(/Advisory only/)).toBeTruthy();
  });

  it("says the key is missing when the server has none", async () => {
    server.status = statusFixture({
      configured: false,
      epoch: null,
      kids: [],
      held: [],
      heartbeats: null,
      returnKey: null,
    });
    server.returnKeys = [];
    mount();
    expect(await screen.findByText(/DATA_ENCRYPTION_KEY is not set/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Rotate return key" })).toBeNull();
  });

  it("promotes after confirmation and shows a typed refusal inside the dialog", async () => {
    const user = userEvent.setup();
    mount();
    const other = await findElement(`tr[data-kid="${K2}"]`);
    server.fail = {
      code: "CONFLICT",
      data: { code: "admin.data_key_refused", reason: "key_not_held" },
    };
    // The row button names its key; the confirm button names the action.
    await user.click(within(other).getByRole("button", { name: `Promote key ${K2}` }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Promote key" }));
    expect(await within(dialog).findByText(/This server does not hold that key/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Promote key" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(server.mutations).toEqual([
      { procedure: "promote", input: { kid: K2 } },
      { procedure: "promote", input: { kid: K2 } },
    ]);
  });

  it("rotates the return key after confirmation", async () => {
    const user = userEvent.setup();
    mount();
    await user.click(await screen.findByRole("button", { name: "Rotate return key" }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: "Rotate return key" }));
    await waitFor(() =>
      expect(server.mutations.map((m) => m.procedure)).toEqual(["rotateReturnKey"]),
    );
  });

  it("destroys a retired key only after the kid is typed, and says destroy anyway with quarantined captures", async () => {
    const user = userEvent.setup();
    mount();
    const row = await findElement(`li[data-return-key="${R1}"]`);
    expect(within(row).getByText("1 host still blocks destruction")).toBeTruthy();
    expect(within(row).getByText("2 quarantined captures")).toBeTruthy();
    // The current key offers no destroy.
    const currentRow = document.querySelector(`li[data-return-key="${R2}"]`) as HTMLElement;
    expect(within(currentRow).queryByRole("button", { name: "Destroy return key" })).toBeNull();

    await user.click(within(row).getByRole("button", { name: "Destroy return key" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(/2 quarantined captures are sealed to it/)).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: "Destroy key anyway" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    const typed = within(dialog).getByLabelText(enAdmin.dataKey.returnKeys.destroyPrompt);
    // The token is shown above the field, never as its placeholder (it would look prefilled).
    expect(typed.getAttribute("placeholder")).toBeNull();
    await user.type(typed, R1);
    expect((confirm as HTMLButtonElement).disabled).toBe(false);
    await user.click(confirm);
    await waitFor(() =>
      expect(server.mutations).toEqual([
        {
          procedure: "destroyReturnKey",
          input: { kidR: R1, confirmKidR: R1, destroyQuarantined: true },
        },
      ]),
    );
  });

  it("keeps the destroy dialog open on a refusal and explains it there", async () => {
    const user = userEvent.setup();
    mount();
    const row = await findElement(`li[data-return-key="${R1}"]`);
    await user.click(within(row).getByRole("button", { name: "Destroy return key" }));
    const dialog = await screen.findByRole("alertdialog");
    const typed = within(dialog).getByLabelText(enAdmin.dataKey.returnKeys.destroyPrompt);
    await user.type(typed, R1);
    server.fail = {
      code: "CONFLICT",
      data: { code: "admin.data_key_refused", reason: "host_not_drained" },
    };
    await user.click(within(dialog).getByRole("button", { name: "Destroy key anyway" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toBe(enAdmin.dataKey.refusals.host_not_drained);
    expect(screen.getByRole("alertdialog")).toBeTruthy();
    // Each attempt is typed again; cancelling clears the refusal.
    expect((typed as HTMLInputElement).value).toBe("");
    await user.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(within(row).queryByRole("alert")).toBeNull();
  });

  it("a destroy refused for new quarantined captures refreshes the dialog, and the retyped attempt destroys anyway", async () => {
    // The row was loaded before anything was quarantined.
    server.returnKeys = [
      returnKey(R2, { epoch: "2" }),
      returnKey(R1, { retiredAt: new Date(1), quarantined: 0 }),
    ];
    const user = userEvent.setup();
    const { client } = mount();
    const row = await findElement(`li[data-return-key="${R1}"]`);
    await user.click(within(row).getByRole("button", { name: "Destroy return key" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(enAdmin.dataKey.returnKeys.destroyDescription)).toBeTruthy();
    const typed = (element: HTMLElement) =>
      within(element).getByLabelText<HTMLInputElement>(enAdmin.dataKey.returnKeys.destroyPrompt);
    await user.type(typed(dialog), R1);
    // Refuse the plain attempt while the key-list refresh is still in flight.
    let release = () => {};
    server.returnKeysGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.returnKeys = [
      returnKey(R2, { epoch: "2" }),
      returnKey(R1, { retiredAt: new Date(1), quarantined: 2 }),
    ];
    server.fail = {
      code: "CONFLICT",
      data: { code: "admin.data_key_refused", reason: "quarantined_envelopes" },
    };
    await user.click(within(dialog).getByRole("button", { name: "Destroy return key" }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      enAdmin.dataKey.refusals.quarantined_envelopes,
    );
    await user.type(typed(dialog), R1);
    expect(typed(dialog).value).toBe(R1);

    release();
    const upgraded = await waitFor(() => {
      const current = screen.getByRole("alertdialog");
      expect(within(current).getByText(/2 quarantined captures are sealed to it/)).toBeTruthy();
      return current;
    });
    const anyway = within(upgraded).getByRole<HTMLButtonElement>("button", {
      name: "Destroy key anyway",
    });
    expect(within(upgraded).getByRole("alert").textContent).toBe(
      enAdmin.dataKey.refusals.quarantined_envelopes,
    );
    expect(typed(upgraded).value).toBe("");
    expect(anyway.disabled).toBe(true);

    await user.type(typed(upgraded), R1);
    // A later count within the same consequence leaves the confirmed input alone.
    server.returnKeys = [
      returnKey(R2, { epoch: "2" }),
      returnKey(R1, { retiredAt: new Date(1), quarantined: 3 }),
    ];
    await act(() => client.refetchQueries({ queryKey: ["adminDataKeys", "listReturnKeys"] }));
    expect(
      await within(upgraded).findByText(/3 quarantined captures are sealed to it/),
    ).toBeTruthy();
    expect(typed(upgraded).value).toBe(R1);
    expect(anyway.disabled).toBe(false);
    await user.click(anyway);
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(server.mutations.map((m) => m.input)).toEqual([
      { kidR: R1, confirmKidR: R1, destroyQuarantined: false },
      { kidR: R1, confirmKidR: R1, destroyQuarantined: true },
    ]);
  });

  it("closes the destroy dialog and says why when the key is already destroyed", async () => {
    const user = userEvent.setup();
    mount();
    const row = await findElement(`li[data-return-key="${R1}"]`);
    await user.click(within(row).getByRole("button", { name: "Destroy return key" }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByLabelText(enAdmin.dataKey.returnKeys.destroyPrompt), R1);
    // Another admin destroyed it meanwhile.
    server.returnKeys = [
      returnKey(R2, { epoch: "2" }),
      returnKey(R1, { retiredAt: new Date(1), destroyedAt: new Date(2) }),
    ];
    server.fail = {
      code: "CONFLICT",
      data: { code: "admin.data_key_refused", reason: "already_destroyed" },
    };
    await user.click(within(dialog).getByRole("button", { name: "Destroy key anyway" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(toast.error).toHaveBeenCalledWith(enAdmin.dataKey.refusals.already_destroyed);
    // The refreshed row offers no destroy any more.
    await waitFor(() =>
      expect(within(row).queryByRole("button", { name: "Destroy return key" })).toBeNull(),
    );
  });

  // Every key mutation shares one refusal handler: it always refetches, and
  // closes the dialog when nothing is left to confirm or access is denied.
  it.each([
    {
      action: "promote",
      reason: "key_not_held",
      stays: true,
      open: openPromote,
    },
    {
      action: "rotate",
      reason: "not_initialized",
      stays: true,
      open: openRotate,
    },
    {
      action: "declare host lost",
      reason: "already_declared",
      stays: false,
      open: openDeclareLost,
    },
    {
      action: "declare host lost",
      reason: "not_found",
      stays: false,
      open: openDeclareLost,
    },
  ])("a refused $action ($reason) refetches the key state", async ({ reason, stays, open }) => {
    const user = userEvent.setup();
    mount();
    const confirm = await open(user);
    const dialog = await screen.findByRole("alertdialog");
    const before = { ...server.fetches };
    server.fail = { code: "CONFLICT", data: { code: "admin.data_key_refused", reason } };
    await user.click(within(dialog).getByRole("button", { name: confirm }));
    const text = enAdmin.dataKey.refusals[reason as keyof typeof enAdmin.dataKey.refusals];
    if (stays) {
      expect((await within(dialog).findByRole("alert")).textContent).toBe(text);
      expect(toast.error).not.toHaveBeenCalled();
    } else {
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      expect(toast.error).toHaveBeenCalledWith(text);
    }
    await waitFor(() => {
      expect(server.fetches.status).toBeGreaterThan(before.status ?? 0);
      expect(server.fetches.listReturnKeys).toBeGreaterThan(before.listReturnKeys ?? 0);
    });
  });

  it.each([
    { action: "promote", open: openPromote, reads: ["status"] },
    { action: "rotate", open: openRotate, reads: ["status", "listReturnKeys"] },
    { action: "destroy", open: openDestroy, reads: ["listReturnKeys"] },
    { action: "declare host lost", open: openDeclareLost, reads: ["listReturnKeyBlockers"] },
  ] as const)(
    "keeps the $action dialog and its refusal after background reads exhaust retries",
    async ({ open, reads }) => {
      const user = userEvent.setup();
      const { client } = mount(1);
      const confirm = await open(user);
      const row = await findElement(`li[data-return-key="${R1}"]`);
      const dialog = await screen.findByRole("alertdialog");
      const before = { ...server.fetches };
      for (const read of reads) server.readErrors[read] = new Error("network");
      server.fail = new Error("network");

      await user.click(within(dialog).getByRole("button", { name: confirm }));
      await waitFor(() => {
        for (const read of reads) {
          expect(client.getQueryState(["adminDataKeys", read])?.status).toBe("error");
          expect(server.fetches[read]).toBe((before[read] ?? 0) + 2);
        }
      });
      await waitFor(() =>
        expect(screen.getAllByText(enAdmin.dataKey.refreshFailed).length).toBe(reads.length),
      );
      expect(screen.getByRole("alertdialog")).toBe(dialog);
      expect(within(dialog).getByRole("alert").textContent).toBe(enAdmin.dataKey.refusals.generic);
      expect(screen.getByTestId("data-key-card")).toBeTruthy();
      expect(row.isConnected).toBe(true);
      expect(server.mutations.length).toBe(1);

      await user.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      server.readErrors = {};
      for (const message of screen.getAllByText(enAdmin.dataKey.refreshFailed)) {
        await user.click(
          within(message.parentElement!).getByRole("button", { name: enCommon.actions.tryAgain }),
        );
      }
      await waitFor(() => expect(screen.queryByText(enAdmin.dataKey.refreshFailed)).toBeNull());
      expect(row.isConnected).toBe(true);
      expect(screen.queryByRole("alertdialog")).toBeNull();
    },
  );

  it.each(["listReturnKeys", "listReturnKeyBlockers"] as const)(
    "drops stored pages when loading more %s is denied",
    async (read) => {
      const user = userEvent.setup();
      if (read === "listReturnKeys") server.returnKeysCursor = "next-key";
      else server.blockersCursor = "next-host";
      const { client } = mount();
      const row = await findElement(`li[data-return-key="${R1}"]`);
      if (read === "listReturnKeyBlockers") {
        await user.click(within(row).getByRole("button", { name: "Show blocking hosts" }));
        await findElement('li[data-blocking-host="host-7"]');
      }
      const key = ["adminDataKeys", read];
      expect(client.getQueryData(key)).toBeDefined();
      server.readErrors[read] = { code: "NOT_FOUND" };
      await user.click(screen.getByRole("button", { name: enCommon.actions.loadMore }));

      expect(await screen.findByText(enAdmin.dataKey.loadFailed)).toBeTruthy();
      expect(client.getQueryData(key)).toBeUndefined();
      expect(screen.queryByText(enCommon.actions.loadMore)).toBeNull();
      expect(document.querySelector('li[data-blocking-host="host-7"]')).toBeNull();
      expect(row.isConnected).toBe(read === "listReturnKeyBlockers");

      delete server.readErrors[read];
      await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
      expect(await screen.findByRole("button", { name: enCommon.actions.loadMore })).toBeTruthy();
    },
  );

  it.each([
    {
      read: "status",
      open: openPromote,
      selector: `tr[data-kid="${K2}"]`,
      error: { code: "UNAUTHORIZED" },
    },
    {
      read: "listReturnKeys",
      open: openDestroy,
      selector: `li[data-return-key="${R1}"]`,
      error: { code: "FORBIDDEN" },
    },
    {
      read: "listReturnKeyBlockers",
      open: openDeclareLost,
      selector: 'li[data-blocking-host="host-7"]',
      error: { code: "NOT_FOUND" },
    },
  ] as const)(
    "keeps $read and its confirmation hidden after denial and a failed retry, then recovers closed",
    async ({ read, open, selector, error }) => {
      const user = userEvent.setup();
      if (read === "listReturnKeys") server.returnKeysCursor = "next-key";
      if (read === "listReturnKeyBlockers") server.blockersCursor = "next-host";
      const { client } = mount(1);
      await open(user);
      const cached = await findElement(selector);
      expect(await screen.findByRole("alertdialog")).toBeTruthy();
      if (read !== "status") {
        expect(screen.getByText(enCommon.actions.loadMore)).toBeTruthy();
      }

      const key = ["adminDataKeys", read];
      const before = server.fetches[read] ?? 0;
      expect(client.getQueryData(key)).toBeDefined();
      server.readErrors[read] = error;
      await act(() => client.refetchQueries({ queryKey: key }));
      expect(await screen.findByText(enAdmin.dataKey.loadFailed)).toBeTruthy();
      expect(server.fetches[read]).toBe(before + 1);
      expect(cached.isConnected).toBe(false);
      expect(screen.queryByRole("alertdialog")).toBeNull();
      expect(screen.queryByText(enAdmin.dataKey.refreshFailed)).toBeNull();
      expect(screen.queryByRole("button", { name: enCommon.actions.loadMore })).toBeNull();

      server.readErrors[read] = new Error("network");
      await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
      await waitFor(() => {
        expect(server.fetches[read]).toBe(before + 3);
        expect(client.getQueryState(key)?.fetchStatus).toBe("idle");
      });
      expect(document.querySelector(selector)).toBeNull();
      expect(client.getQueryData(key)).toBeUndefined();
      expect(screen.getByText(enAdmin.dataKey.loadFailed)).toBeTruthy();
      expect(screen.queryByRole("alertdialog")).toBeNull();
      expect(screen.queryByRole("button", { name: enCommon.actions.loadMore })).toBeNull();

      server.readErrors = {};
      await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
      expect(await findElement(selector)).not.toBe(cached);
      expect(screen.queryByRole("alertdialog")).toBeNull();
      expect(server.mutations).toEqual([]);
    },
  );

  it.each([
    { action: "promote", procedure: "promote", open: openPromote },
    { action: "rotate", procedure: "rotateReturnKey", open: openRotate },
    { action: "destroy", procedure: "destroyReturnKey", open: openDestroy },
    { action: "declare host lost", procedure: "declareHostLost", open: openDeclareLost },
  ])(
    "a denied $action closes immediately and waits for newly authorized key facts",
    async ({ procedure, open }) => {
      const user = userEvent.setup();
      const { client, rerender } = mount();
      const confirm = await open(user);
      const dialog = await screen.findByRole("alertdialog");
      const keyFacts = await findElement(`tr[data-kid="${K2}"]`);
      const statusKey = ["adminDataKeys", "status"];

      // A status read is already in flight when the write is denied.
      let releaseOld = () => {};
      server.statusGate = new Promise<void>((resolve) => {
        releaseOld = resolve;
      });
      act(() => {
        void client.refetchQueries({ queryKey: statusKey });
      });
      const before = server.fetches.status ?? 0;
      expect(client.getQueryState(statusKey)?.fetchStatus).toBe("fetching");
      server.status = statusFixture({ epoch: null });

      let releaseFresh = () => {};
      server.statusGate = new Promise<void>((resolve) => {
        releaseFresh = resolve;
      });
      server.readErrors.status = new Error("network");
      server.fail = { code: "NOT_FOUND" };
      await user.click(within(dialog).getByRole("button", { name: confirm }));
      await waitFor(() => {
        expect(server.fetches.status).toBeGreaterThan(before);
        expect(screen.queryByRole("alertdialog")).toBeNull();
        expect(keyFacts.isConnected).toBe(false);
      });
      expect(client.getQueryData(statusKey)).toBeUndefined();
      expect(server.mutations.map((mutation) => mutation.procedure)).toEqual([procedure]);

      // Query's cancelled refetch can wait on the replacement request. Release
      // the mock response itself so the test can control their delivery order.
      const finishOldRead = () => act(async () => releaseOld());
      // Cover old responses arriving on either side of the fresh success.
      if (procedure !== "promote") await finishOldRead();
      expect(screen.queryByTestId("data-key-card")).toBeNull();
      expect(client.getQueryData(statusKey)).toBeUndefined();

      await act(async () => releaseFresh());
      expect(await screen.findByText(enAdmin.dataKey.loadFailed)).toBeTruthy();
      rerender(<></>);
      rerender(<DataKeyCard />);
      expect(await screen.findByText(enAdmin.dataKey.loadFailed)).toBeTruthy();
      expect(screen.queryByTestId("data-key-card")).toBeNull();
      expect(screen.queryByRole("alertdialog")).toBeNull();

      server.readErrors = {};
      await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
      expect(await findElement(`tr[data-kid="${K2}"]`)).not.toBe(keyFacts);
      if (procedure === "promote") await finishOldRead();
      expect(screen.getByText(enAdmin.dataKey.noEpoch)).toBeTruthy();
      expect(await findElement(`li[data-return-key="${R1}"]`)).toBeTruthy();
      expect(screen.queryByRole("alertdialog")).toBeNull();
    },
  );

  it("lists blocking hosts and declares one lost after confirmation", async () => {
    const user = userEvent.setup();
    mount();
    const row = await findElement(`li[data-return-key="${R1}"]`);
    await user.click(within(row).getByRole("button", { name: "Show blocking hosts" }));
    const host = await findElement('li[data-blocking-host="host-7"]');
    expect(within(host).getByText("Has not confirmed a newer key yet")).toBeTruthy();
    await user.click(within(host).getByRole("button", { name: "Declare host lost" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(/Host host-7 will never reconnect/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Declare host lost" }));
    await waitFor(() =>
      expect(server.mutations).toEqual([
        { procedure: "declareHostLost", input: { kidR: R1, hostId: "host-7" } },
      ]),
    );
  });

  it("renders no key material", async () => {
    mount();
    await screen.findByText(`Epoch 1: writers seal under ${K1}.`);
    expect(document.body.textContent).not.toMatch(/[0-9a-f]{64}/);
  });
});
