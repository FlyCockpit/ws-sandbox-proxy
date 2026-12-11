// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import esAdmin from "@wssp/locales/src/es-MX/admin.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esCredentials from "@wssp/locales/src/es-MX/credentials.json";
import { createInstance, type i18n as I18n } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Admin users page against a scripted fake server: real TanStack Query, real
 * en-US strings, real dialogs. Refusals carry the admin error codes the real
 * procedures attach (`@wssp/api/lib/admin-error-codes`).
 */

type FakeUser = {
  id: string;
  email: string;
  name: string;
  role: string;
  emailVerified: boolean;
  banned: boolean | null;
  banReason: string | null;
  createdAt: Date;
  cliLogins: { logins: number; instances: number };
};

const INVITE_URL = "https://app.example.test/en-US/reset-password?invite=1&token=test-invite";

const server = vi.hoisted(() => ({
  users: [] as FakeUser[],
  invites: [] as { id: string; email: string; name: string }[],
  calls: [] as { procedure: string; input: unknown }[],
  nextError: null as unknown,
  inviteAfterError: null as { id: string; name: string; email: string } | null,
  emailSent: true,
}));

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));

// The reveal dialog's leave guard holds router navigation; this page is
// mounted without a router, so the guard reports what it was asked to do.
const leaveGuard = vi.hoisted(() => ({
  active: [] as boolean[],
  /** Stands in for a held navigation: the guard's question is on screen. */
  blocked: false,
}));
vi.mock("@/hooks/use-leave-guard", () => ({
  useLeaveGuard: (active: boolean) => {
    leaveGuard.active.push(active);
    return { blocked: active && leaveGuard.blocked, stay: () => {}, leave: () => {} };
  },
}));

vi.mock("@/utils/orpc", () => {
  const record = (procedure: string, input: unknown) => server.calls.push({ procedure, input });
  const mutation = (
    procedure: string,
    apply: (input: { userId: string; inviteId: string }) => unknown,
  ) => ({
    mutationOptions: () => ({
      mutationFn: async (input: { userId: string; inviteId: string }) => {
        record(procedure, input);
        if (server.nextError) {
          if (procedure === "invite" && server.inviteAfterError) {
            server.invites.push(server.inviteAfterError);
          }
          const error = server.nextError;
          server.nextError = null;
          throw error;
        }
        return apply(input);
      },
    }),
  });
  const find = (id: string) => server.users.find((user) => user.id === id)!;
  return {
    orpc: {
      users: {
        key: () => ["users"],
        list: {
          infiniteOptions: (options: {
            input: (cursor: string | undefined) => unknown;
            initialPageParam: unknown;
            getNextPageParam: (page: { nextCursor: string | null }) => unknown;
          }) => ({
            // Keyed by its input and filtered by the search, as the real list is.
            queryKey: ["users", "list", options.input(undefined)],
            initialPageParam: options.initialPageParam,
            getNextPageParam: options.getNextPageParam,
            queryFn: async ({ pageParam }: { pageParam: string | undefined }) => {
              const input = options.input(pageParam) as { search?: string };
              record("list", input);
              const query = input.search?.toLowerCase() ?? "";
              return {
                users: structuredClone(
                  server.users.filter(
                    (user) =>
                      user.name.toLowerCase().includes(query) ||
                      user.email.toLowerCase().includes(query),
                  ),
                ),
                nextCursor: null,
              };
            },
          }),
        },
        setRole: mutation("setRole", (input) => {
          find(input.userId).role = (input as unknown as { role: string }).role;
          return { success: true };
        }),
        archive: mutation("archive", (input) => {
          find(input.userId).banned = true;
          return { success: true };
        }),
        unarchive: mutation("unarchive", (input) => {
          find(input.userId).banned = false;
          return { success: true };
        }),
        remove: mutation("remove", (input) => {
          server.users = server.users.filter((user) => user.id !== input.userId);
          return { success: true };
        }),
        pendingInvites: {
          infiniteOptions: (options: { initialPageParam: unknown; getNextPageParam: unknown }) => ({
            ...options,
            queryKey: ["users", "pendingInvites"],
            queryFn: async () => ({ invites: server.invites.slice(), nextCursor: null }),
          }),
        },
        invite: mutation("invite", () => ({
          inviteId: "new",
          inviteUrl: server.emailSent ? null : INVITE_URL,
        })),
        resendInvite: mutation("resendInvite", () => ({
          inviteId: "renewed",
          inviteUrl: server.emailSent ? null : INVITE_URL,
        })),
        revokeInvite: mutation("revokeInvite", ({ inviteId }) => {
          server.invites = server.invites.filter((invite) => invite.id !== inviteId);
          return { success: true };
        }),
      },
    },
  };
});

import { ARCHIVE_UNDO_TOAST_MS } from "@/hooks/archive-undo";

import { AdminUsersPage } from "./admin-users-page";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common", "errors", "credentials"],
    defaultNS: "admin",
    resources: {
      "en-US": { admin: enAdmin, common: enCommon, credentials: enCredentials },
      "es-MX": { admin: esAdmin, common: esCommon, credentials: esCredentials },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

function user(overrides: Partial<FakeUser>): FakeUser {
  return {
    id: "u-1",
    email: "one@example.com",
    name: "One",
    role: "user",
    emailVerified: true,
    banned: false,
    banReason: null,
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
    cliLogins: { logins: 0, instances: 0 },
    ...overrides,
  };
}

function refusal(code: string, extra: Record<string, unknown> = {}, orpcCode = "CONFLICT") {
  return Object.assign(new Error("refused"), { code: orpcCode, data: { code, ...extra } });
}

function mount() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <AdminUsersPage currentUserId="me" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

const row = (id: string) => document.querySelector<HTMLElement>(`li[data-user-id="${id}"]`)!;
const calls = (procedure: string) => server.calls.filter((call) => call.procedure === procedure);

async function openAction(id: string, name: string, item: string) {
  const u = userEvent.setup();
  await u.click(
    within(row(id)).getByRole("button", {
      name: enAdmin.users.actionsAriaLabel.replace("{{name}}", name),
    }),
  );
  await u.click(await screen.findByRole("menuitem", { name: item }));
  return u;
}

beforeEach(() => {
  server.users = [
    user({ id: "me", email: "me@example.com", name: "Me", role: "admin" }),
    user({ id: "admin-2", email: "two@example.com", name: "Two", role: "admin" }),
    user({ id: "u-1" }),
  ];
  server.calls = [];
  server.nextError = null;
  server.emailSent = true;
  server.invites = [];
  server.inviteAfterError = null;
  leaveGuard.active = [];
  leaveGuard.blocked = false;
  toast.success.mockReset();
  toast.error.mockReset();
});
afterEach(() => cleanup());

describe("admin users mutations", () => {
  it("sends a role change only after confirmation and shows the last-admin refusal in the dialog", async () => {
    mount();
    await screen.findByText("Two");
    const u = await openAction("admin-2", "Two", enAdmin.users.demoteToUser);
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText("Remove Two's admin role?")).toBeTruthy();
    expect(calls("setRole")).toHaveLength(0);

    server.nextError = refusal("admin.last_admin");
    await u.click(within(dialog).getByRole("button", { name: enAdmin.users.confirm.demoteAction }));
    expect(await within(dialog).findByRole("alert")).toHaveProperty(
      "textContent",
      enAdmin.problems.lastAdmin,
    );
    expect(calls("setRole")).toEqual([
      { procedure: "setRole", input: { userId: "admin-2", role: "user" } },
    ]);
    // The refusal refetched the list; the role is unchanged.
    await waitFor(() => expect(calls("list").length).toBeGreaterThan(1));
    expect(server.users.find((entry) => entry.id === "admin-2")?.role).toBe("admin");
    expect(toast.success).not.toHaveBeenCalled();
  });

  it("closes the confirmation after a successful archive", async () => {
    mount();
    await screen.findByText("One");
    const u = await openAction("u-1", "One", enAdmin.users.archiveUser);
    const dialog = await screen.findByRole("alertdialog");
    await u.click(
      within(dialog).getByRole("button", { name: enAdmin.users.confirm.archiveAction }),
    );
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(toast.success).toHaveBeenCalledWith(enAdmin.users.userArchived, {
      duration: ARCHIVE_UNDO_TOAST_MS,
      action: { label: enCommon.actions.undo, onClick: expect.any(Function) },
    });
    expect(calls("archive")).toEqual([{ procedure: "archive", input: { userId: "u-1" } }]);
    expect(calls("unarchive")).toHaveLength(0);
  });

  it("the archive toast's Undo restores that user and refreshes the list", async () => {
    mount();
    await screen.findByText("One");
    const u = await openAction("u-1", "One", enAdmin.users.archiveUser);
    const dialog = await screen.findByRole("alertdialog");
    await u.click(
      within(dialog).getByRole("button", { name: enAdmin.users.confirm.archiveAction }),
    );
    await waitFor(() => expect(toast.success).toHaveBeenCalledTimes(1));
    expect(server.users.find((entry) => entry.id === "u-1")?.banned).toBe(true);
    const [, options] = toast.success.mock.calls[0] as unknown as [
      string,
      { action: { onClick: () => void } },
    ];
    const listsBefore = calls("list").length;
    act(() => options.action.onClick());
    await waitFor(() =>
      expect(calls("unarchive")).toEqual([{ procedure: "unarchive", input: { userId: "u-1" } }]),
    );
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith(enAdmin.users.userRestored));
    expect(server.users.find((entry) => entry.id === "u-1")?.banned).toBe(false);
    await waitFor(() => expect(calls("list").length).toBeGreaterThan(listsBefore));
  });

  it("cancelling a confirmation sends nothing", async () => {
    mount();
    await screen.findByText("One");
    const u = await openAction("u-1", "One", enAdmin.users.promoteToAdmin);
    const dialog = await screen.findByRole("alertdialog");
    await u.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(calls("setRole")).toHaveLength(0);
  });

  it("offers no self-demotion, self-archive or self-delete", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("Me");
    await u.click(
      within(row("me")).getByRole("button", {
        name: enAdmin.users.actionsAriaLabel.replace("{{name}}", "Me"),
      }),
    );
    for (const label of [
      enAdmin.users.demoteToUser,
      enAdmin.users.archiveUser,
      enAdmin.users.deleteAction,
    ]) {
      const item = await screen.findByRole("menuitem", { name: label });
      expect(item.getAttribute("aria-disabled")).toBe("true");
    }
  });

  it("keeps the delete dialog open and names each cleanup blocker when deletion is refused", async () => {
    mount();
    await screen.findByText("One");
    const u = await openAction("u-1", "One", enAdmin.users.deleteAction);
    const dialog = await screen.findByRole("alertdialog");
    // The confirm button names what it deletes.
    const confirm = within(dialog).getByRole("button", {
      name: enAdmin.users.deleteConfirmAction,
    });
    expect(confirm).toHaveProperty("disabled", true);
    await u.type(within(dialog).getByRole("textbox"), "one@example.com");

    server.nextError = refusal("admin.account_deletion_blocked", {
      blockers: ["hosts", "operations", "not-a-kind"],
    });
    await u.click(confirm);
    const alert = await within(dialog).findByRole("alert");
    expect(
      alert.querySelector("[data-deletion-blockers]")?.getAttribute("data-deletion-blockers"),
    ).toBe("hosts,operations");
    // The refusal describes the typed field it sits under.
    expect(within(dialog).getByRole("textbox").getAttribute("aria-describedby")).toBe(alert.id);
    expect(alert.textContent).toContain(enAdmin.problems.deletionBlocked);
    expect(alert.textContent).toContain(enAdmin.blockers.hosts);
    expect(alert.textContent).toContain(enAdmin.blockers.operations);
    expect(alert.textContent).not.toContain("not-a-kind");
    expect(screen.getByRole("alertdialog")).toBeTruthy();
    expect(server.users.some((entry) => entry.id === "u-1")).toBe(true);

    // The refused attempt used up the typed email: confirm is disabled until
    // it is typed again (each attempt is confirmed on its own).
    expect((within(dialog).getByRole("textbox") as HTMLInputElement).value).toBe("");
    expect(confirm).toHaveProperty("disabled", true);
    // Once the owner has cleaned up, the same dialog deletes on retry.
    await u.type(within(dialog).getByRole("textbox"), "one@example.com");
    await u.click(confirm);
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(toast.success).toHaveBeenCalledWith(enAdmin.users.userDeleted);
    expect(calls("remove")).toHaveLength(2);
  });

  it("explains a deletion that raced with resource changes as retryable", async () => {
    mount();
    await screen.findByText("One");
    const u = await openAction("u-1", "One", enAdmin.users.deleteAction);
    const dialog = await screen.findByRole("alertdialog");
    await u.type(within(dialog).getByRole("textbox"), "one@example.com");
    server.nextError = refusal("admin.account_deletion_blocked", { blockers: [] });
    await u.click(within(dialog).getByRole("button", { name: enAdmin.users.deleteConfirmAction }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      enAdmin.problems.deletionChanged,
    );
  });

  it("explains a lost admin session on restore instead of a generic failure", async () => {
    server.users = [user({ id: "u-1", banned: true })];
    mount();
    await screen.findByText("One");
    server.nextError = Object.assign(new Error("Not found"), { code: "NOT_FOUND" });
    await openAction("u-1", "One", enAdmin.users.restoreUser);
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith(enAdmin.problems.accessLost));
  });

  it("shows an invite refusal inline and keeps the dialog open", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const dialog = await screen.findByRole("dialog");
    await u.type(within(dialog).getByLabelText(enAdmin.users.nameLabel), "Dup");
    await u.type(within(dialog).getByLabelText(enAdmin.users.emailLabel), "dup@example.com");
    server.nextError = refusal("admin.email_taken");
    await u.click(within(dialog).getByRole("button", { name: enAdmin.users.sendInvite }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      enAdmin.problems.emailTaken,
    );
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("an invite with a bad email shows it under the field, and the corrected invite is sent", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const dialog = await screen.findByRole("dialog");
    await u.type(within(dialog).getByLabelText(enAdmin.users.nameLabel), "New");
    const email = within(dialog).getByLabelText(enAdmin.users.emailLabel);
    await u.type(email, "not-an-email");
    await waitFor(() => expect(email.getAttribute("aria-invalid")).toBe("true"));
    expect(calls("invite")).toHaveLength(0);
    await u.clear(email);
    await u.type(email, "new@example.com");
    await waitFor(() => expect(email.getAttribute("aria-invalid")).not.toBe("true"));
    await u.click(within(dialog).getByRole("button", { name: enAdmin.users.sendInvite }));
    await waitFor(() => expect(calls("invite")).toHaveLength(1));
    // The email language defaults to the admin's own UI language.
    expect(calls("invite")[0]?.input).toMatchObject({
      name: "New",
      email: "new@example.com",
      locale: "en-US",
    });
  });

  it("the invite's email language defaults to the admin's UI language and can be changed", async () => {
    await i18n.changeLanguage("es-MX");
    try {
      const u = userEvent.setup();
      mount();
      await screen.findByText("One");
      await u.click(screen.getByRole("button", { name: esAdmin.users.invite }));
      const dialog = await screen.findByRole("dialog");
      const language = within(dialog).getByLabelText(esAdmin.users.localeLabel);
      expect(language.textContent).toContain("Español (México)");
      expect(language.getAttribute("aria-describedby")).toBeTruthy();
      expect(document.getElementById(language.getAttribute("aria-describedby")!)?.textContent).toBe(
        esAdmin.users.localeDescription,
      );
      await u.click(language);
      await u.click(await screen.findByRole("option", { name: "English (US)" }));
      await waitFor(() => expect(language.textContent).toContain("English (US)"));
      await u.type(within(dialog).getByLabelText(esAdmin.users.nameLabel), "New");
      await u.type(within(dialog).getByLabelText(esAdmin.users.emailLabel), "new@example.com");
      await u.click(within(dialog).getByRole("button", { name: esAdmin.users.sendInvite }));
      await waitFor(() => expect(calls("invite")).toHaveLength(1));
      expect(calls("invite")[0]?.input).toMatchObject({ locale: "en-US" });
    } finally {
      await i18n.changeLanguage("en-US");
    }
  });

  it("shows the manual invitation link masked, with Show and Copy", async () => {
    server.emailSent = false;
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const form = await screen.findByRole("dialog");
    await u.type(within(form).getByLabelText(enAdmin.users.nameLabel), "New");
    await u.type(within(form).getByLabelText(enAdmin.users.emailLabel), "new@example.com");
    await u.click(within(form).getByRole("button", { name: enAdmin.users.sendInvite }));
    const reveal = await screen.findByRole("dialog", { name: enAdmin.users.revealNotEmailedTitle });
    expect(reveal.textContent).toContain("new@example.com");
    const value = () => reveal.querySelector("[data-secret-value]")!;
    // Masked by default: the link is not in the dialog's text.
    expect(value().textContent).not.toContain(INVITE_URL);
    expect(reveal.textContent).not.toContain(INVITE_URL);
    expect(within(reveal).getByText(enAdmin.users.inviteLinkHint)).toBeTruthy();
    await u.click(within(reveal).getByRole("button", { name: enAdmin.users.copyInviteLink }));
    expect(await navigator.clipboard.readText()).toBe(INVITE_URL);
    expect(value().textContent).not.toContain(INVITE_URL);
    const show = within(reveal).getByRole("button", { name: enCredentials.reveal.show });
    expect(show.getAttribute("aria-pressed")).toBe("false");
    await u.click(show);
    expect(value().textContent).toBe(INVITE_URL);
    await u.click(within(reveal).getByRole("button", { name: enCredentials.reveal.hide }));
    expect(value().textContent).not.toContain(INVITE_URL);
    // Leaving the page is guarded while the link is on screen, and
    // Escape does not throw it away.
    expect(leaveGuard.active.at(-1)).toBe(true);
    await u.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: enAdmin.users.revealNotEmailedTitle })).toBeTruthy();
    await u.click(within(reveal).getByRole("button", { name: enAdmin.users.savedInviteLink }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: enAdmin.users.revealNotEmailedTitle }),
      ).toBeNull(),
    );
    expect(leaveGuard.active.at(-1)).toBe(false);
  });

  it("announces successful email delivery without a reveal dialog", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const form = await screen.findByRole("dialog");
    await u.type(within(form).getByLabelText(enAdmin.users.nameLabel), "New");
    await u.type(within(form).getByLabelText(enAdmin.users.emailLabel), "new@example.com");
    await u.click(within(form).getByRole("button", { name: enAdmin.users.sendInvite }));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith(enAdmin.users.revealTitle));
    expect(screen.queryByRole("dialog", { name: enAdmin.users.revealNotEmailedTitle })).toBeNull();
    expect(leaveGuard.active.at(-1)).toBe(false);
  });

  it("refreshes the pending list after a committed issue returns a delivery error", async () => {
    server.nextError = { code: "SERVICE_UNAVAILABLE", status: 503 };
    server.inviteAfterError = { id: "pending", name: "New", email: "new@example.com" };
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const form = await screen.findByRole("dialog");
    await u.type(within(form).getByLabelText(enAdmin.users.nameLabel), "New");
    await u.type(within(form).getByLabelText(enAdmin.users.emailLabel), "new@example.com");
    await u.click(within(form).getByRole("button", { name: enAdmin.users.sendInvite }));
    expect(await within(form).findByRole("alert")).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: enAdmin.users.revealNotEmailedTitle })).toBeNull();
    await u.click(within(form).getByRole("button", { name: enCommon.actions.close }));
    expect(await screen.findByText("new@example.com")).toBeTruthy();
    expect(screen.getByRole("button", { name: enAdmin.users.resendInvite })).toBeTruthy();
    expect(screen.getByRole("button", { name: enAdmin.users.revokeInvite })).toBeTruthy();
  });

  it("resends a pending invitation and confirms before revoking it", async () => {
    server.invites = [{ id: "pending", name: "Jane", email: "jane@example.test" }];
    const u = userEvent.setup();
    mount();
    await u.click(await screen.findByRole("button", { name: enAdmin.users.resendInvite }));
    await waitFor(() => expect(calls("resendInvite")[0]?.input).toEqual({ inviteId: "pending" }));
    await u.click(screen.getByRole("button", { name: enAdmin.users.revokeInvite }));
    expect(calls("revokeInvite")).toHaveLength(0);
    const confirm = await screen.findByRole("alertdialog");
    await u.click(within(confirm).getByRole("button", { name: enAdmin.users.revokeInvite }));
    await waitFor(() => expect(screen.queryByText("jane@example.test")).toBeNull());
    expect(calls("revokeInvite")[0]?.input).toEqual({ inviteId: "pending" });
  });

  it("tells the admin what the admin role grants before the invite is sent", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog.querySelector("form")?.noValidate).toBe(true);
    expect(within(dialog).queryByText(enAdmin.users.roleAdminNote)).toBeNull();
    // The email language is one level down, closed, showing its value.
    const advanced = dialog.querySelector<HTMLDetailsElement>("details[data-advanced-details]")!;
    expect(advanced.open).toBe(false);
    expect(advanced.querySelector("summary")?.textContent).toContain(enAdmin.users.localeLabel);
    expect(advanced.querySelector("summary")?.textContent).toContain("English (US)");
    const role = within(dialog).getByLabelText(enAdmin.users.roleLabel);
    await u.click(role);
    await u.click(await screen.findByRole("option", { name: enAdmin.users.roleAdmin }));
    const note = await within(dialog).findByText(enAdmin.users.roleAdminNote);
    expect(role.getAttribute("aria-describedby")).toBe(note.id);
  });
});

describe("admin users list states", () => {
  it("titles the list after the open tab and separates delete from the other actions", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    expect(screen.getByText(enAdmin.users.allUsers)).toBeTruthy();
    await u.click(screen.getByRole("button", { name: enAdmin.users.tabArchived }));
    expect(await screen.findByText(enAdmin.users.archivedUsers)).toBeTruthy();
    await u.click(screen.getByRole("button", { name: enAdmin.users.tabActive }));
    expect(await screen.findByText(enAdmin.users.activeUsers)).toBeTruthy();
    // The tabs never shrink beside the search box (no clipped "Archived").
    const tabs = screen.getByRole("group", { name: enAdmin.users.statusFilterAriaLabel });
    expect(tabs.parentElement?.className).toContain("shrink-0");

    await screen.findByText("One");
    await u.click(
      within(row("u-1")).getByRole("button", {
        name: enAdmin.users.actionsAriaLabel.replace("{{name}}", "One"),
      }),
    );
    const remove = await screen.findByRole("menuitem", { name: enAdmin.users.deleteAction });
    expect(remove.getAttribute("data-variant")).toBe("destructive");
    expect(remove.previousElementSibling?.getAttribute("role")).toBe("separator");
  });

  it("an empty archived tab says so and leads back to all users, without an invite", async () => {
    server.users = [];
    const u = userEvent.setup();
    mount();
    // No users at all: the first-use state offers the invite.
    expect(await screen.findByText(enAdmin.users.noUsersYet)).toBeTruthy();
    expect(screen.getByText(enAdmin.users.emptyAllDescription)).toBeTruthy();
    expect(screen.getAllByRole("button", { name: enAdmin.users.invite })).toHaveLength(2);

    await u.click(screen.getByRole("button", { name: enAdmin.users.tabArchived }));
    expect(await screen.findByText(enAdmin.users.noArchived)).toBeTruthy();
    expect(screen.getByText(enAdmin.users.emptyArchivedDescription)).toBeTruthy();
    expect(screen.getAllByRole("button", { name: enAdmin.users.invite })).toHaveLength(1);
    await u.click(screen.getByRole("button", { name: enAdmin.users.showAllUsers }));
    expect(await screen.findByText(enAdmin.users.noUsersYet)).toBeTruthy();
    expect(calls("list").at(-1)?.input).toMatchObject({ status: "all" });
  });

  it("a search with no match offers Clear filters, which resets the search and the tab", async () => {
    server.users = [];
    const u = userEvent.setup();
    mount();
    await screen.findByText(enAdmin.users.noUsersYet);
    await u.click(screen.getByRole("button", { name: enAdmin.users.tabActive }));
    const search = screen.getByRole("searchbox", { name: enAdmin.users.searchPlaceholder });
    await u.type(search, "nobody");
    expect(await screen.findByText(enAdmin.users.noMatch)).toBeTruthy();
    expect(screen.getByText(enAdmin.users.emptySearchDescription)).toBeTruthy();
    await u.click(screen.getByRole("button", { name: enAdmin.users.clearFilters }));
    expect((search as HTMLInputElement).value).toBe("");
    expect(await screen.findByText(enAdmin.users.noUsersYet)).toBeTruthy();
    expect(screen.getByText(enAdmin.users.allUsers)).toBeTruthy();
  });

  it("clearing a search that matched nothing never claims the deployment has no users", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      mount();
      await screen.findByText("One");
      const search = screen.getByRole("searchbox", { name: enAdmin.users.searchPlaceholder });
      await u.type(search, "nobody");
      await act(() => vi.advanceTimersByTimeAsync(300));
      expect(await screen.findByText(enAdmin.users.noMatch)).toBeTruthy();
      expect(calls("list").at(-1)?.input).toMatchObject({ search: "nobody", status: "all" });

      // Every frame from the click until the full list is back.
      const seen: string[] = [];
      const observer = new MutationObserver(() => seen.push(document.body.textContent ?? ""));
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
      await u.click(screen.getByRole("button", { name: enAdmin.users.clearFilters }));
      seen.push(document.body.textContent ?? "");
      // Inside the debounce window: the old search's empty result is not relabelled.
      expect(screen.queryByText(enAdmin.users.noUsersYet)).toBeNull();
      await act(() => vi.advanceTimersByTimeAsync(400));
      expect(await screen.findByText("One")).toBeTruthy();
      observer.disconnect();
      expect(seen.length).toBeGreaterThan(0);
      expect(seen.some((text) => text.includes(enAdmin.users.noUsersYet))).toBe(false);
      // Clearing asks for the unfiltered list at once, not the old search again.
      expect(calls("list").at(-1)?.input).not.toHaveProperty("search", "nobody");

      // The same holds for emptying the box by hand.
      await u.type(search, "nobody");
      await act(() => vi.advanceTimersByTimeAsync(300));
      await screen.findByText(enAdmin.users.noMatch);
      await u.clear(search);
      expect(screen.queryByText(enAdmin.users.noUsersYet)).toBeNull();
      expect(screen.queryByText(enAdmin.users.noMatch)).toBeNull();
      expect(await screen.findByText("One")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });

  it("labels the invite role select and formats join dates in the UI locale (M7-S15, M7-S16)", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText("One");
    await u.click(screen.getByRole("button", { name: enAdmin.users.invite }));
    const dialog = await screen.findByRole("dialog");
    const role = within(dialog).getByLabelText(enAdmin.users.roleLabel);
    expect(role.textContent).toContain(enAdmin.users.roleUser);
    expect(role.textContent).not.toMatch(/\buser\b/);
    await u.keyboard("{Escape}");
    cleanup();

    await i18n.changeLanguage("es-MX");
    try {
      mount();
      await screen.findByText("One");
      const joined = row("u-1").querySelector("time");
      expect(joined?.textContent).toBe(
        new Intl.DateTimeFormat("es-MX", { dateStyle: "medium" }).format(
          new Date("2026-01-01T00:00:00.000Z"),
        ),
      );
      expect(joined?.textContent).not.toBe(
        new Date("2026-01-01T00:00:00.000Z").toLocaleDateString("en-US"),
      );
    } finally {
      await i18n.changeLanguage("en-US");
    }
  });
});
