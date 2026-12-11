// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import enAuth from "@wssp/locales/src/en-US/auth.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enSettings from "@wssp/locales/src/en-US/settings.json";
import enValidation from "@wssp/locales/src/en-US/validation.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";

const fixture = vi.hoisted(() => ({
  query: {
    data: undefined as { operationalAlerts: boolean } | undefined,
    isPending: false,
    isError: false,
    error: null as unknown,
    refetch: vi.fn(),
  },
  mutate: vi.fn(),
  queryOptions: [] as { enabled?: boolean }[],
}));
vi.mock("@tanstack/react-query", () => ({
  useQuery: (options: { enabled?: boolean }) => {
    fixture.queryOptions.push(options);
    return fixture.query;
  },
  useMutation: () => ({ mutate: fixture.mutate, isPending: false }),
  useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}));
vi.mock("@/lib/auth-client", () => ({ authClient: { updateUser: vi.fn() } }));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    settings: {
      myNotificationPreferences: { queryOptions: () => ({}), queryKey: () => [] },
      updateMyNotificationPreferences: { mutationOptions: () => ({}) },
    },
  },
}));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

import { authClient } from "@/lib/auth-client";
import { ProfileSettings } from "./profile-settings";

const i18n = createInstance();
beforeAll(async () => {
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    resources: {
      "en-US": { common: enCommon, settings: enSettings, auth: enAuth, validation: enValidation },
    },
    react: { useSuspense: false },
  });
});
beforeEach(() => {
  fixture.query = {
    data: undefined,
    isPending: false,
    isError: false,
    error: null,
    refetch: vi.fn(),
  };
  fixture.mutate.mockClear();
  fixture.queryOptions = [];
});
afterEach(cleanup);
const tree = () => (
  <I18nextProvider i18n={i18n}>
    <ProfileSettings user={{ email: "owner@example.test", name: "Owner", role: "admin" }} />
  </I18nextProvider>
);

it("does not fabricate a checked preference before loading or after a first-load failure", () => {
  fixture.query.isPending = true;
  const view = render(tree());
  expect(screen.queryByRole("checkbox")).toBeNull();
  fixture.query.isPending = false;
  fixture.query.isError = true;
  fixture.query.error = new Error("offline");
  view.rerender(tree());
  expect(screen.queryByRole("checkbox")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
  expect(fixture.query.refetch).toHaveBeenCalledOnce();
  expect(fixture.mutate).not.toHaveBeenCalled();
});
it("retains the actual false value on a transient failure, with a retry", () => {
  fixture.query.data = { operationalAlerts: false };
  const view = render(tree());
  expect(screen.getByRole("checkbox").getAttribute("aria-checked")).toBe("false");
  fixture.query.isError = true;
  fixture.query.error = new Error("offline");
  view.rerender(tree());
  expect(screen.getByRole("checkbox").getAttribute("aria-checked")).toBe("false");
  expect(screen.getByRole("button", { name: enCommon.actions.tryAgain })).toBeTruthy();
});
it.each([401, 403, 404])("hides the saved preference after access loss (%s)", (status) => {
  fixture.query.data = { operationalAlerts: true };
  const view = render(tree());
  expect(screen.getByRole("checkbox").getAttribute("aria-checked")).toBe("true");
  fixture.query.isError = true;
  fixture.query.error = { status };
  view.rerender(tree());
  expect(screen.queryByRole("checkbox")).toBeNull();
});

it("refuses a profile name containing a direction control", async () => {
  render(tree());
  fireEvent.change(screen.getByLabelText(enAuth.fields.name), { target: { value: "a\u202eb" } });
  fireEvent.submit(screen.getByLabelText(enAuth.fields.name).closest("form")!);
  expect(await screen.findByText(/U\+202E/)).toBeTruthy();
  await waitFor(() => expect(authClient.updateUser).not.toHaveBeenCalled());
});

it("asks for the admin-only alert preference only for an admin", () => {
  render(tree());
  expect(fixture.queryOptions.at(-1)?.enabled).toBe(true);
  cleanup();
  fixture.queryOptions = [];
  render(
    <I18nextProvider i18n={i18n}>
      <ProfileSettings user={{ email: "dev@example.test", name: "Dev", role: "user" }} />
    </I18nextProvider>,
  );
  expect(fixture.queryOptions.length).toBeGreaterThan(0);
  expect(fixture.queryOptions.every((options) => options.enabled === false)).toBe(true);
  expect(screen.queryByRole("checkbox")).toBeNull();
});

it("labels the read-only email and describes it with its hint", () => {
  render(tree());
  const email = screen.getByLabelText(enAuth.fields.email) as HTMLInputElement;
  expect(email.disabled).toBe(true);
  expect(email.getAttribute("autocomplete")).toBe("email");
  expect(document.getElementById(email.getAttribute("aria-describedby")!)?.textContent).toBe(
    enSettings.profile.emailReadonly,
  );
});

it("explains a too-short name in words, marks the field and keeps the 44px save button", async () => {
  render(tree());
  const name = screen.getByLabelText(enAuth.fields.name);
  fireEvent.change(name, { target: { value: "a" } });
  fireEvent.submit(name.closest("form")!);
  expect((await screen.findByRole("alert")).textContent).toBe("Use at least 2 characters.");
  expect(name.getAttribute("aria-invalid")).toBe("true");
  expect(name.closest("form")?.noValidate).toBe(true);
  expect(screen.getByRole("button", { name: enCommon.actions.saveChanges }).className).toContain(
    "h-11",
  );
  expect(authClient.updateUser).not.toHaveBeenCalled();
});
