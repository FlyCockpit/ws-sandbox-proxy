// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/hosts.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { capturePoolInviteFragment, clearPoolInviteToken } from "@/lib/pool-invite";

vi.mock("@/components/settings/settings-back-link", () => ({ SettingsBackLink: () => null }));
const accept = vi.hoisted(() => vi.fn());
const preview = vi.hoisted(() => vi.fn());
vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state: { status: "authenticated", session: { user: { email: "accepting@example.test" } } },
  }),
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({
    children,
    to,
    search,
  }: {
    children: ReactNode;
    to: string;
    search?: Record<string, string>;
  }) => <a href={`${to}${search ? `?${new URLSearchParams(search)}` : ""}`}>{children}</a>,
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    sandboxPools: {
      key: () => ["pools"],
      acceptInvite: { call: accept },
      previewInvite: { call: preview },
    },
  },
}));

import { AcceptPoolInvite } from "./accept-pool-invite";

const invitation = {
  poolLabel: "Team pool",
  inviterName: "Ada Owner",
  addressedToYou: true,
  expiresAt: new Date(Date.now() + 86_400_000),
};
beforeEach(() => {
  preview.mockResolvedValue(invitation);
});
afterEach(() => {
  cleanup();
  clearPoolInviteToken();
  accept.mockReset();
  preview.mockReset();
});
it("shows accepting account and forwarding semantics before explicit mode-bound acceptance; token never enters cache or redirect", async () => {
  const token = `wssp_inv_${"v".repeat(43)}`;
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#${token}`);
  capturePoolInviteFragment();
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  const client = new QueryClient();
  const user = userEvent.setup();
  accept.mockResolvedValue({ shareId: "opaque-share" });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(accept).not.toHaveBeenCalled();
  expect(screen.getByText(/accepting@example.test/)).toBeTruthy();
  // The pool and the inviter, read by the secret, before anything is accepted.
  expect(
    await screen.findByText(
      en.sharing.invitedBy.replace("{{inviter}}", "Ada Owner").replace("{{pool}}", "Team pool"),
    ),
  ).toBeTruthy();
  expect(preview).toHaveBeenCalledWith({ token });
  expect(screen.getByText(en.sharing.forwarding)).toBeTruthy();
  // Addressed to this account: the method is a closed disclosure that names
  // the default, and each method still explains itself inside it.
  const method = await waitFor(() => {
    const node = document.querySelector<HTMLDetailsElement>("[data-accept-mode-details]");
    expect(node).not.toBeNull();
    return node!;
  });
  expect(method.open).toBe(false);
  // The summary and the legend inside it are different names.
  expect(method.querySelector("summary")?.textContent).toBe(
    `${en.sharing.acceptModeChange}${en.sharing.emailMode}`,
  );
  expect(within(method).getByRole("group", { name: en.sharing.acceptMode })).toBeTruthy();
  expect(en.sharing.acceptModeChange).not.toBe(en.sharing.acceptMode);
  expect(within(method).getByText(en.sharing.emailModeHint)).toBeTruthy();
  expect(within(method).getByText(en.sharing.bearerHint)).toBeTruthy();
  await user.click(screen.getByRole("radio", { name: en.sharing.bearer }));
  await user.click(screen.getByRole("button", { name: en.sharing.accept }));
  await waitFor(() => expect(accept).toHaveBeenCalledWith({ token, mode: "bearer" }));
  await screen.findByText(en.sharing.accepted);
  // Success leads on: the shared tab and the sandboxes list, and the
  // "open the link again" status (the secret is now cleared) is not shown.
  expect(screen.getByRole("link", { name: en.sharing.openShared }).getAttribute("href")).toBe(
    "/$lang/settings/pools?tab=shared",
  );
  expect(screen.getByRole("link", { name: en.sharing.goSandboxes })).toBeTruthy();
  expect(screen.queryByText(en.sharing.reopen)).toBeNull();
  expect(JSON.stringify(client.getQueryCache().getAll())).not.toContain(token);
  expect(JSON.stringify(client.getMutationCache().getAll())).not.toContain(token);
  expect(document.body.textContent).not.toContain(token);
  expect(window.location.href).not.toContain(token);
});

it.each([
  ["TOO_MANY_REQUESTS", en.sharing.acceptRateLimited],
  ["UNAUTHORIZED", en.sharing.acceptSignedOut],
  ["FORBIDDEN", en.sharing.acceptForbidden],
  ["NOT_FOUND", en.sharing.acceptUnavailable],
  ["CONFLICT", en.sharing.acceptConflict],
  ["INTERNAL_SERVER_ERROR", en.sharing.failed],
])("maps %s acceptance refusals without displaying server details", async (code, message) => {
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#wssp_inv_${"v".repeat(43)}`);
  capturePoolInviteFragment();
  accept.mockRejectedValue({ code, message: "private server detail" });
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  const button = screen.getByRole("button", { name: en.sharing.accept }) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  await userEvent.setup().click(button);
  expect((await screen.findByRole("alert")).textContent).toBe(message);
});

it("without the link's secret, says to open the invitation link and cannot accept", async () => {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  // No dead form: one message saying what to do, and a way onward.
  const missing = document.querySelector<HTMLElement>("[data-pool-invite-missing]")!;
  expect(within(missing).getByText(en.sharing.reopenTitle)).toBeTruthy();
  expect(within(missing).getByText(en.sharing.reopen)).toBeTruthy();
  expect(
    within(missing).getByRole("link", { name: en.sharing.openShared }).getAttribute("href"),
  ).toBe("/$lang/settings/pools?tab=shared");
  expect(screen.queryByRole("button", { name: en.sharing.accept })).toBeNull();
  expect(screen.queryByRole("radio")).toBeNull();
  expect(preview).not.toHaveBeenCalled();
});

it("an invitation sent to another address defaults to bearer acceptance and says why", async () => {
  const token = `wssp_inv_${"w".repeat(43)}`;
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#${token}`);
  capturePoolInviteFragment();
  preview.mockResolvedValue({ ...invitation, addressedToYou: false });
  accept.mockResolvedValue({ shareId: "opaque-share" });
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(await screen.findByText(en.sharing.notAddressedToYou)).toBeTruthy();
  expect((screen.getByRole("radio", { name: en.sharing.bearer }) as HTMLInputElement).checked).toBe(
    true,
  );
  // The choice matters here, so it is not folded away.
  expect(document.querySelector("[data-accept-mode-details]")).toBeNull();
  expect(screen.getByRole("radio", { name: en.sharing.bearer }).closest("details")).toBeNull();
  await userEvent.setup().click(screen.getByRole("button", { name: en.sharing.accept }));
  await waitFor(() => expect(accept).toHaveBeenCalledWith({ token, mode: "bearer" }));
  expect(JSON.stringify(client.getQueryCache().getAll())).not.toContain(token);
});

it.each([
  ["addressed to this account", true],
  ["addressed to another email", false],
] as const)(
  "mounts the method radios once, after the preview settles (%s)",
  async (_name, addressedToYou) => {
    window.history.replaceState(
      null,
      "",
      `/en-US/settings/pools/invite#wssp_inv_${"m".repeat(43)}`,
    );
    capturePoolInviteFragment();
    let settle: (value: typeof invitation) => void = () => {};
    preview.mockReturnValue(
      new Promise<typeof invitation>((resolve) => {
        settle = resolve;
      }),
    );
    const i18n = createInstance();
    await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
    // Every radio that ever enters the document, to catch a remount.
    const seen = new Set<Node>();
    const observer = new MutationObserver((records) => {
      for (const record of records)
        for (const node of record.addedNodes)
          if (node instanceof HTMLElement)
            for (const radio of node.querySelectorAll('input[type="radio"]')) seen.add(radio);
    });
    observer.observe(document.body, { childList: true, subtree: true });
    render(
      <QueryClientProvider client={new QueryClient()}>
        <I18nextProvider i18n={i18n}>
          <AcceptPoolInvite lang="en-US" />
        </I18nextProvider>
      </QueryClientProvider>,
    );
    // While the preview loads: a placeholder, no radios, and nothing to accept yet.
    expect(document.querySelector("[data-accept-mode-pending]")).not.toBeNull();
    expect(screen.queryAllByRole("radio")).toHaveLength(0);
    expect(
      (screen.getByRole("button", { name: en.sharing.accept }) as HTMLButtonElement).disabled,
    ).toBe(true);
    settle({ ...invitation, addressedToYou });
    const radios = await screen.findAllByRole("radio");
    expect(radios).toHaveLength(2);
    expect(document.querySelector("[data-accept-mode-pending]")).toBeNull();
    expect(radios[0]!.closest("details") !== null).toBe(addressedToYou);
    await waitFor(() =>
      expect(
        (screen.getByRole("button", { name: en.sharing.accept }) as HTMLButtonElement).disabled,
      ).toBe(false),
    );
    observer.disconnect();
    expect(seen.size).toBe(2);
    for (const radio of radios) expect(seen.has(radio)).toBe(true);
  },
);

it("an invitation that cannot be previewed says so, without server details", async () => {
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#wssp_inv_${"x".repeat(43)}`);
  capturePoolInviteFragment();
  preview.mockRejectedValue({ code: "CONFLICT", message: "private server detail" });
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(await screen.findByText(en.sharing.previewUnavailable)).toBeTruthy();
  expect(document.body.textContent).not.toContain("private server detail");
  // A failed preview still settles: the method shows in the open and accepting is possible.
  expect(screen.getAllByRole("radio")).toHaveLength(2);
  expect(document.querySelector("[data-accept-mode-details]")).toBeNull();
  expect(
    (screen.getByRole("button", { name: en.sharing.accept }) as HTMLButtonElement).disabled,
  ).toBe(false);
});

it("a newly captured invitation replaces the preview and is the one accepted", async () => {
  const first = `wssp_inv_${"a".repeat(43)}`;
  const second = `wssp_inv_${"b".repeat(43)}`;
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#${first}`);
  capturePoolInviteFragment();
  preview.mockImplementation(async ({ token }: { token: string }) =>
    token === first ? invitation : { ...invitation, poolLabel: "Other pool" },
  );
  accept.mockResolvedValue({ shareId: "opaque-share" });
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { hosts: en } } });
  const client = new QueryClient();
  const user = userEvent.setup();
  const tree = () => (
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <AcceptPoolInvite lang="en-US" />
      </I18nextProvider>
    </QueryClientProvider>
  );
  const view = render(tree());
  const line = (pool: string) =>
    en.sharing.invitedBy.replace("{{inviter}}", "Ada Owner").replace("{{pool}}", pool);
  expect(await screen.findByText(line("Team pool"))).toBeTruthy();
  // Same-document navigation to another invitation, then any re-render.
  window.history.replaceState(null, "", `/en-US/settings/pools/invite#${second}`);
  capturePoolInviteFragment();
  view.rerender(tree());
  expect(await screen.findByText(line("Other pool"))).toBeTruthy();
  expect(screen.queryByText(line("Team pool"))).toBeNull();
  await user.click(screen.getByRole("button", { name: en.sharing.accept }));
  await waitFor(() => expect(accept).toHaveBeenCalledWith({ token: second, mode: "email" }));
  // The secret never became part of a query key.
  expect(
    JSON.stringify(
      client
        .getQueryCache()
        .getAll()
        .map((q) => q.queryKey),
    ),
  ).not.toContain("wssp_inv_");
});
