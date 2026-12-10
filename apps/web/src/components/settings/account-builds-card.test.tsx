// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import common from "@wssp/locales/src/en-US/common.json";
import en from "@wssp/locales/src/en-US/settings.json";
import templates from "@wssp/locales/src/en-US/templates.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import es from "@wssp/locales/src/es-MX/settings.json";
import esTemplates from "@wssp/locales/src/es-MX/templates.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";

const server = vi.hoisted(() => ({
  allowForeignBuilds: false,
  save: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));
vi.mock("@/hooks/use-image-policy-saved", () => ({ useImagePolicySaved: () => () => {} }));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    templateBuilds: {
      usage: {
        queryOptions: () => ({
          queryKey: ["templateBuilds", "usage"],
          queryFn: async () => ({
            enabled: true,
            reason: null,
            maxConcurrent: 2,
            minutesPerMonth: 600,
            usage: { activeBuilds: 0, minutesUsedThisMonth: 12 },
            allowForeignBuilds: server.allowForeignBuilds,
          }),
        }),
      },
    },
    settings: {
      setImagePolicy: { mutationOptions: () => ({ mutationFn: server.save }) },
    },
  },
}));

import { AccountBuildsCard } from "./account-builds-card";

afterEach(() => {
  cleanup();
  server.allowForeignBuilds = false;
  server.save.mockReset();
  toast.success.mockReset();
  toast.error.mockReset();
});

async function mount(lang: "en-US" | "es-MX" = "en-US") {
  const i18n = createInstance();
  await i18n.init({
    lng: lang,
    resources: {
      "en-US": { settings: en, templates, common },
      "es-MX": { settings: es, templates: esTemplates, common: esCommon },
    },
    interpolation: { escapeValue: false },
  });
  return render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
        })
      }
    >
      <I18nextProvider i18n={i18n}>
        <AccountBuildsCard />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)(
  "%s: the switch is labelled, described and sits after its label",
  async (lang, copy) => {
    await mount(lang);
    const toggle = await screen.findByRole("switch", { name: copy.builds.foreign });
    const hint = document.getElementById(toggle.getAttribute("aria-describedby") ?? "");
    expect(hint?.textContent).toBe(copy.builds.foreignHint);
    // Label and hint come first in the row; the switch is on the trailing edge.
    const row = hint!.parentElement!.parentElement!;
    expect(row.firstElementChild?.contains(hint)).toBe(true);
    expect(row.lastElementChild?.contains(toggle)).toBe(true);
  },
);

it("turning it on asks first, names the action, and closes only once it is saved", async () => {
  let finish: (() => void) | undefined;
  server.save.mockImplementation(
    () =>
      new Promise<Record<string, never>>((resolve) => {
        finish = () => resolve({});
      }),
  );
  const user = userEvent.setup();
  await mount();
  await user.click(await screen.findByRole("switch", { name: en.builds.foreign }));
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText(en.builds.confirmDescription)).toBeTruthy();
  expect(en.builds.confirm).toBe("Allow builds on other hosts");
  expect(server.save).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole("button", { name: en.builds.confirm }));
  await waitFor(() => expect(server.save).toHaveBeenCalledTimes(1));
  expect(server.save.mock.calls[0]?.[0]).toEqual({
    allowForeignBuilds: true,
    acknowledgeForeignBuilds: true,
  });
  // Still open while the request is in flight; neither button can be pressed twice.
  expect(screen.getByRole("alertdialog")).toBeTruthy();
  for (const button of within(screen.getByRole("alertdialog")).getAllByRole("button"))
    expect((button as HTMLButtonElement).disabled).toBe(true);
  finish?.();
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  expect(toast.success).toHaveBeenCalledWith(en.builds.saved);
});

it("a failed save keeps the confirmation open with the error in it, and a retry works", async () => {
  server.save.mockRejectedValueOnce(new Error("private-server-detail"));
  server.save.mockResolvedValueOnce({});
  const user = userEvent.setup();
  await mount();
  await user.click(await screen.findByRole("switch", { name: en.builds.foreign }));
  const dialog = await screen.findByRole("alertdialog");
  await user.click(within(dialog).getByRole("button", { name: en.builds.confirm }));
  const alert = await within(dialog).findByRole("alert");
  expect(alert.textContent).toBe(en.builds.saveError);
  expect(en.builds.saveError).toMatch(/try again/i);
  expect(document.body.textContent).not.toContain("private-server-detail");
  // Shown once, in the dialog, not also as a toast.
  expect(toast.error).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole("button", { name: en.builds.confirm }));
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  expect(server.save).toHaveBeenCalledTimes(2);
});

it("turning it off needs no confirmation; a failure is reported", async () => {
  server.allowForeignBuilds = true;
  server.save.mockRejectedValueOnce(new Error("nope"));
  const user = userEvent.setup();
  await mount();
  const toggle = await screen.findByRole("switch", { name: en.builds.foreign });
  await waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("true"));
  await user.click(toggle);
  await waitFor(() =>
    expect(server.save).toHaveBeenCalledWith({ allowForeignBuilds: false }, expect.anything()),
  );
  expect(screen.queryByRole("alertdialog")).toBeNull();
  await waitFor(() => expect(toast.error).toHaveBeenCalledWith(en.builds.saveError));
});

// Build VMs never carry guest sudo: root steps run as root, not through sudo.
it.each([
  ["en-US", en, /as root inside a build VM/],
  ["es-MX", es, /como root dentro de una VM de compilación/],
] as const)(
  "%s foreign-builds hint says root, never sudo, and keeps the S3 store",
  (_lang, copy, root) => {
    expect(copy.builds.foreignHint).toMatch(root);
    expect(copy.builds.foreignHint).not.toMatch(/sudo/i);
    expect(copy.builds.foreignHint).toContain("S3");
  },
);
