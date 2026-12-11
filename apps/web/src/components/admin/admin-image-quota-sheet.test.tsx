// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

/** Admin per-account quota overrides, including the offloaded-disk cap. */

const server = vi.hoisted(() => ({
  quota: {
    storedGiBMax: null as number | null,
    downloadsPerHourMax: null as number | null,
    concurrentBuildsMax: null as number | null,
    buildMinutesPerMonthMax: null as number | null,
    offloadGiBMax: 40 as number | null,
    updatedAt: null,
  },
  writes: [] as unknown[],
  /** When set, a save waits for it (a save in flight). */
  hold: null as Promise<void> | null,
  /** When set, the next save is refused with it. */
  fail: null as unknown,
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    users: {
      imageQuota: {
        key: () => ["imageQuota"],
        queryOptions: () => ({ queryKey: ["imageQuota"], queryFn: async () => server.quota }),
      },
      setImageQuota: {
        mutationOptions: () => ({
          mutationFn: async (input: unknown) => {
            server.writes.push(input);
            if (server.hold) await server.hold;
            if (server.fail) {
              const error = server.fail;
              server.fail = null;
              throw error;
            }
            return { success: true };
          },
        }),
      },
    },
  },
}));

import { AdminImageQuotaSheet } from "./admin-image-quota-sheet";

beforeEach(() => {
  server.writes = [];
  server.hold = null;
  server.fail = null;
  toast.success.mockReset();
  server.quota.offloadGiBMax = 40;
});
afterEach(cleanup);

async function mount(onClose: () => void = () => {}) {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common"],
    defaultNS: "admin",
    resources: { "en-US": { admin: enAdmin, common: enCommon } },
    interpolation: { escapeValue: false },
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={i18n}>
        <AdminImageQuotaSheet
          user={{ id: "user-1", name: "Ada", email: "ada@example.test" }}
          onClose={onClose}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

it("shows the offloaded-disk override and saves a cleared one as the deployment limit", async () => {
  const user = userEvent.setup();
  await mount();
  const field = (await screen.findByLabelText(enAdmin.imageQuota.offload)) as HTMLInputElement;
  expect(field.value).toBe("40");
  expect(field.getAttribute("autocomplete")).toBe("off");
  await user.clear(field);
  await user.click(screen.getByRole("button", { name: enCommon.actions.saveChanges }));
  await waitFor(() => expect(server.writes).toHaveLength(1));
  expect(server.writes[0]).toMatchObject({ userId: "user-1", offloadGiBMax: null });
  expect(toast.success).toHaveBeenCalledWith(enAdmin.imageQuota.saved);
});

it("keeps the actions in the sheet footer, outside the scrolling body", async () => {
  await mount();
  await screen.findByLabelText(enAdmin.imageQuota.offload);
  const footer = document.querySelector('[data-slot="sheet-footer"]')!;
  expect(
    within(footer as HTMLElement).getByRole("button", { name: enCommon.actions.cancel }),
  ).toBeTruthy();
  expect(
    within(footer as HTMLElement).getByRole("button", { name: enCommon.actions.saveChanges }),
  ).toBeTruthy();
  expect(footer.closest('[data-slot="sheet-body"]')).toBeNull();
  expect(screen.getByLabelText(enAdmin.imageQuota.stored)).toBeTruthy();
});

it("refuses an out-of-range offload cap without a request", async () => {
  const user = userEvent.setup();
  await mount();
  const field = (await screen.findByLabelText(enAdmin.imageQuota.offload)) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "1048577");
  await user.click(screen.getByRole("button", { name: enCommon.actions.saveChanges }));
  // The browser's own range check (max) or the form schema stops it first.
  expect(field.validity.valid).toBe(false);
  await new Promise((resolve) => setTimeout(resolve, 50));
  expect(server.writes).toEqual([]);
});

it("cannot be dismissed while a save is in flight", async () => {
  const user = userEvent.setup();
  let release = () => {};
  server.hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  const onClose = vi.fn();
  await mount(onClose);
  await screen.findByLabelText(enAdmin.imageQuota.offload);
  await user.click(screen.getByRole("button", { name: enCommon.actions.saveChanges }));
  await waitFor(() => expect(server.writes).toHaveLength(1));
  const cancel = screen.getByRole("button", { name: enCommon.actions.cancel });
  await waitFor(() => expect(cancel).toHaveProperty("disabled", true));
  await user.keyboard("{Escape}");
  await user.click(screen.getByRole("button", { name: enCommon.actions.close }));
  expect(onClose).not.toHaveBeenCalled();
  release();
  // The save's own success closes it.
  await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
});

it("a refused save stays in the sheet with the problem, and the sheet can be dismissed again", async () => {
  const user = userEvent.setup();
  let release = () => {};
  server.hold = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.fail = Object.assign(new Error("refused"), { code: "INTERNAL_SERVER_ERROR" });
  const onClose = vi.fn();
  await mount(onClose);
  await screen.findByLabelText(enAdmin.imageQuota.offload);
  await user.click(screen.getByRole("button", { name: enCommon.actions.saveChanges }));
  await waitFor(() => expect(server.writes).toHaveLength(1));
  const cancel = screen.getByRole("button", { name: enCommon.actions.cancel });
  await waitFor(() => expect(cancel).toHaveProperty("disabled", true));
  release();
  // Refused: the reason is shown where the admin is, nothing closed or toasted.
  expect((await screen.findByRole("alert")).textContent).not.toBe("");
  expect(onClose).not.toHaveBeenCalled();
  expect(toast.success).not.toHaveBeenCalled();
  // The guard is released on a refusal too, not only on success.
  await waitFor(() => expect(cancel).toHaveProperty("disabled", false));
  expect(screen.getByRole("button", { name: enCommon.actions.saveChanges })).toHaveProperty(
    "disabled",
    false,
  );
  await user.keyboard("{Escape}");
  await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
});
