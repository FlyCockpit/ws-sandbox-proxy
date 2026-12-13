// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enHosts from "@wssp/locales/src/en-US/hosts.json";
import en from "@wssp/locales/src/en-US/terminal.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import es from "@wssp/locales/src/es-MX/terminal.json";
import { TabsContent } from "@wssp/ui/components/tabs";
import { createInstance } from "i18next";
import { useState } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { FakeTerminalView, FakeWebSocket, flush } from "@/test/terminal-fakes";

const deletingHost = vi.hoisted(() => ({ current: false }));
const mint = vi.hoisted(() => vi.fn());
const raise = vi.hoisted(() => vi.fn());
const factor = vi.hoisted(() => ({ enabled: true }));
const sensitive = vi.hoisted(() => ({ unavailable: false }));
vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state: { status: "authenticated", session: { user: { twoFactorEnabled: factor.enabled } } },
  }),
}));
vi.mock("@wssp/env/web", () => ({ env: { VITE_SERVER_URL: "https://app.example.test" } }));
vi.mock("@/hooks/use-sensitive-access-unavailable", () => ({
  useSensitiveAccessUnavailable: () => sensitive.unavailable,
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("@/hooks/use-host-update-overview", () => ({ useHostUpdateOverview: () => ({}) }));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: React.ReactNode }) => (
    <a href="/en-US/settings/security">{children}</a>
  ),
}));
vi.mock("./hosts-page", () => ({
  HostCard: () => <TabsContent value="overview">Host overview</TabsContent>,
}));
vi.mock("./host-agent-access", () => ({
  HostAgentAccess: () => null,
  QueuedHostCommands: () => null,
}));
vi.mock("./host-audit-list", () => ({ HostAuditList: () => null }));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    sandboxHosts: {
      getHost: {
        key: () => ["host"],
        queryOptions: () => ({
          queryKey: ["host"],
          queryFn: async () => ({
            id: "host-1",
            label: "Desk",
            slug: "desk",
            deletionRequestedAt: deletingHost.current ? new Date() : null,
            terminalPolicy: {
              hostTerminal: true,
              requireHostTerminalTotp: false,
              policyRevision: 3,
            },
            status: "DISCONNECTED",
            storagePools: [],
            recentAudit: [],
          }),
        }),
      },
      listHostGuests: {
        infiniteOptions: () => ({
          queryKey: ["guests"],
          initialPageParam: undefined,
          getNextPageParam: () => undefined,
          queryFn: async () => ({ items: [], nextCursor: null }),
        }),
      },
    },
    hostTerminals: {
      createSession: { call: mint },
      raiseHostTerminalTotp: { mutationOptions: () => ({ mutationFn: raise }) },
    },
  },
}));
vi.mock("@/lib/xterm-view", async () => {
  const { FakeTerminalView: View } = await import("@/test/terminal-fakes");
  return { createTerminalView: () => new View() };
});

import { HostDetailPage, type HostSection, HostTerminal } from "./host-detail-page";

beforeEach(() => {
  factor.enabled = true;
  deletingHost.current = false;
  sensitive.unavailable = false;
  mint.mockReset();
  raise.mockReset();
  FakeWebSocket.reset();
  FakeTerminalView.reset();
  vi.stubGlobal("WebSocket", FakeWebSocket);
});
it.each(["en-US", "es-MX"])(
  "%s shows enrollment as the blocker on an enabled host",
  async (lang) => {
    factor.enabled = false;
    const copy = lang === "en-US" ? en : es;
    await mount(true, lang);
    expect(screen.getByText(copy.host.enrollment)).toBeTruthy();
    expect(screen.queryByText(copy.host.unavailable)).toBeNull();
    // Only someone without an authenticator is sent to set one up.
    expect(screen.getByRole("link", { name: copy.host.enroll })).toBeTruthy();
    expect(screen.getByRole("button", { name: copy.actions.attach }).hasAttribute("disabled")).toBe(
      true,
    );
    expect(mint).not.toHaveBeenCalled();
  },
);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
async function mount(
  required = true,
  lang = "en-US",
  policy = true,
  typeCommand?: string,
  pretypeOnAttach = false,
) {
  const i18n = createInstance();
  await i18n.init({
    lng: lang,
    resources: {
      "en-US": { terminal: en, common: enCommon },
      "es-MX": { terminal: es, common: esCommon },
    },
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const view = render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <HostTerminal
          hostId="host-1"
          lang={lang}
          typeCommand={typeCommand}
          pretypeOnAttach={pretypeOnAttach}
          policy={
            policy
              ? { hostTerminal: true, requireHostTerminalTotp: required, policyRevision: 3 }
              : null
          }
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  return { ...view, client };
}
function Detail({ initialTab }: { initialTab: HostSection }) {
  const [tab, setTab] = useState(initialTab);
  return <HostDetailPage hostId="host-1" lang="en-US" tab={tab} onTabChange={setTab} />;
}

async function mountDetail(initialTab: HostSection) {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { terminal: en, hosts: enHosts, common: enCommon } },
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <Detail initialTab={initialTab} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

it("keeps the live host terminal attached on returning to Access", async () => {
  mint.mockResolvedValue({
    path: "/api/dashboard/hosts/host-1/terminal/ws",
    protocols: ["wssp.terminal.v1", "wssp.host-terminal.ticket.transient"],
  });
  const user = userEvent.setup();
  await mountDetail("access");
  const panel = await screen.findByRole("tabpanel", { name: enHosts.sections.access });
  expect(mint).not.toHaveBeenCalled();
  await user.click(within(panel).getByRole("button", { name: en.actions.attach }));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
  const socket = FakeWebSocket.last();
  await act(async () => {
    socket.serverOpen();
    socket.serverText({ type: "ready", rows: 30, cols: 100 });
  });

  await user.click(screen.getByRole("tab", { name: enHosts.sections.overview }));
  expect(panel.hasAttribute("hidden")).toBe(true);
  expect(socket.closedByClient).toBeNull();
  await user.click(screen.getByRole("tab", { name: enHosts.sections.access }));
  expect(screen.getByRole("tabpanel", { name: enHosts.sections.access })).toBe(panel);
  expect(panel.querySelector("[data-terminal-status]")?.getAttribute("data-terminal-status")).toBe(
    "attached",
  );
  expect(mint).toHaveBeenCalledTimes(1);
});

it("selects Overview when a deleting host is opened at ?tab=network", async () => {
  deletingHost.current = true;
  await mountDetail("network");
  expect(
    (await screen.findByRole("tab", { name: enHosts.sections.overview })).getAttribute(
      "aria-selected",
    ),
  ).toBe("true");
  expect(screen.queryByRole("tab", { name: enHosts.sections.network })).toBeNull();
  expect(screen.getByRole("tabpanel", { name: enHosts.sections.overview })).toBeTruthy();
});

it.each(["en-US", "es-MX"])(
  "%s requires explicit attach, clears proof on refusal, explains enrollment/cooldown and leaves no secret in caches",
  async (lang) => {
    const copy = lang === "en-US" ? en : es;
    const user = userEvent.setup();
    mint.mockRejectedValueOnce({ code: "FORBIDDEN", data: { reason: "cooldown" } });
    const { client } = await mount(true, lang);
    expect(mint).not.toHaveBeenCalled();
    expect(FakeTerminalView.instances).toHaveLength(0);
    // Two-factor is already on: no "Set up an authenticator" link.
    expect(screen.queryByRole("link", { name: copy.host.enroll })).toBeNull();
    const code = screen.getByLabelText(copy.host.code);
    expect(code.getAttribute("autocomplete")).toBe("one-time-code");
    await user.type(code, "654321");
    await user.click(screen.getByRole("button", { name: copy.actions.attach }));
    await screen.findByText(copy.host.cooldown);
    expect((screen.getByLabelText(copy.host.code) as HTMLInputElement).value).toBe("");
    expect(mint).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(client.getQueryCache().getAll())).not.toContain("654321");
    expect(JSON.stringify(client.getMutationCache().getAll())).not.toContain("654321");
    expect(document.body.textContent).not.toContain("654321");
  },
);
it("a refused host upgrade never classifies by minting another proof; manual retry needs a new code and ticket", async () => {
  const user = userEvent.setup();
  mint.mockResolvedValue({
    path: "/api/dashboard/hosts/host-1/terminal/ws",
    protocols: ["wssp.terminal.v1", "wssp.host-terminal.ticket.transient"],
  });
  const { client } = await mount();
  await user.type(screen.getByLabelText(en.host.code), "123456");
  await user.click(screen.getByRole("button", { name: en.actions.attach }));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
  await act(async () => {
    FakeWebSocket.last().serverClose(1006);
    await flush();
  });
  expect(mint).toHaveBeenCalledTimes(1);
  expect(
    (screen.getByRole("button", { name: en.actions.reattach }) as HTMLButtonElement).disabled,
  ).toBe(true);
  await user.type(screen.getByLabelText(en.host.code), "234567");
  await user.click(screen.getByRole("button", { name: en.actions.reattach }));
  await waitFor(() => expect(mint).toHaveBeenCalledTimes(2));
  expect(mint.mock.calls[1]?.[0].code).toBe("234567");
  expect(JSON.stringify(client.getQueryCache().getAll())).not.toContain("transient");
  expect(JSON.stringify(client.getMutationCache().getAll())).not.toContain("transient");
});
it("optional mode attaches without a code and online raise stays unconfirmed until ACK; offline raise is unavailable", async () => {
  const user = userEvent.setup();
  mint.mockRejectedValue({ code: "FORBIDDEN" });
  let acknowledge: () => void = () => {};
  raise.mockImplementation(
    () =>
      new Promise<{ confirmed: boolean }>((resolve) => {
        acknowledge = () => resolve({ confirmed: true });
      }),
  );
  const view = await mount(false);
  expect(screen.queryByLabelText(en.host.code)).toBeNull();
  await user.click(screen.getByRole("button", { name: en.actions.attach }));
  await waitFor(() => expect(mint).toHaveBeenCalledTimes(1));
  expect(mint.mock.calls[0]?.[0]).not.toHaveProperty("code");
  expect(screen.getAllByText(en.host.optional)).toHaveLength(1);
  await user.click(screen.getByRole("button", { name: en.host.raise }));
  const confirmDialog = await screen.findByRole("alertdialog");
  await user.click(within(confirmDialog).getByRole("button", { name: en.host.raiseConfirmAction }));
  await screen.findByText(en.host.unconfirmed);
  expect(screen.queryByText(en.host.confirmed)).toBeNull();
  await act(async () => acknowledge());
  await screen.findByText(en.host.confirmed);
  view.unmount();
  await mount(false, "en-US", false);
  expect(screen.queryByRole("button", { name: en.host.raise })).toBeNull();
  expect(screen.queryByLabelText(en.host.code)).toBeNull();
  expect(screen.getAllByText(en.host.offline)).toHaveLength(1);
});

it("cancelling the Require authenticator code confirmation dialog sends no mutation", async () => {
  const user = userEvent.setup();
  await mount(false);
  await user.click(screen.getByRole("button", { name: en.host.raise }));
  const dialog = await screen.findByRole("alertdialog");
  await user.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
  expect(raise).not.toHaveBeenCalled();
});

it("impersonation shows the sensitive-access message instead of 'Host terminal refused'", async () => {
  sensitive.unavailable = true;
  await mount();
  expect(screen.getByText(en.host.sensitiveAccessUnavailable)).toBeTruthy();
  expect(screen.queryByText(en.host.refused)).toBeNull();
});

it("a timeout response with confirmed false remains unconfirmed", async () => {
  raise.mockResolvedValue({ confirmed: false });
  const user = userEvent.setup();
  await mount(false);
  await user.click(screen.getByRole("button", { name: en.host.raise }));
  const dialog = await screen.findByRole("alertdialog");
  await user.click(within(dialog).getByRole("button", { name: en.host.raiseConfirmAction }));
  await screen.findByText(en.host.unconfirmed);
  expect(screen.queryByText(en.host.confirmed)).toBeNull();
});

async function attachHostTerminal(command: string) {
  mint.mockResolvedValue({
    path: "/api/dashboard/hosts/host-1/terminal/ws",
    protocols: ["wssp.terminal.v1", "wssp.host-terminal.ticket.transient"],
  });
  await mount(false, "en-US", true, command, true);
  expect(mint).not.toHaveBeenCalled();
  await userEvent.setup().click(screen.getByRole("button", { name: en.actions.attach }));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
  await act(async () => {
    FakeWebSocket.last().serverOpen();
    FakeWebSocket.last().serverText({ type: "ready", rows: 30, cols: 100 });
    await flush();
  });
  const view = FakeTerminalView.instances[0];
  if (!view) throw new Error("no view");
  return view;
}
it.each(["env -u ENV /bin/sh -c 'echo safe'", "env -u ENV /bin/sh -c 'printf a\n\tprintf b'"])(
  "pre-types a queued wrapper once per terminal, only after the shell turns bracketed paste on: %s",
  async (command) => {
    const view = await attachHostTerminal(command);
    // Attached, but the shell has not asked for bracketed paste: nothing typed.
    expect(view.pasted).toEqual([]);
    // No Type button: a second paste could join the first one's last line.
    expect(screen.queryByRole("button", { name: en.actions.type })).toBeNull();
    await act(async () => {
      view.setBracketed(true);
      await flush();
    });
    expect(view.pasted).toEqual([command]);
    // One bracketed paste, nothing after it: no Enter.
    const sent = FakeWebSocket.last().sentBinary.map((chunk) => new TextDecoder().decode(chunk));
    expect(sent).toEqual([`\x1b[200~${command.replaceAll("\n", "\r")}\x1b[201~`]);
    // Prompt redrawn, mode toggled: still typed once in this terminal.
    await act(async () => {
      view.setBracketed(false);
      view.setBracketed(true);
      FakeWebSocket.last().serverText({ type: "ready", rows: 30, cols: 100 });
      await flush();
    });
    expect(view.pasted).toHaveLength(1);
    expect(FakeWebSocket.last().sentBinary).toHaveLength(1);
  },
);

it("a fresh terminal (End session, Connect again) types the queued wrapper again, once", async () => {
  const first = await attachHostTerminal("echo a");
  await act(async () => {
    first.setBracketed(true);
    await flush();
  });
  expect(first.pasted).toEqual(["echo a"]);
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: en.actions.endSession }));
  await user.click(
    within(screen.getByRole("alertdialog")).getByRole("button", { name: en.actions.endSession }),
  );
  await user.click(await screen.findByRole("button", { name: en.actions.reattach }));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
  await act(async () => {
    FakeWebSocket.last().serverOpen();
    FakeWebSocket.last().serverText({ type: "ready", rows: 30, cols: 100 });
    await flush();
  });
  const second = FakeTerminalView.last();
  expect(second).not.toBe(first);
  expect(second.pasted).toEqual([]);
  await act(async () => {
    second.setBracketed(true);
    await flush();
  });
  expect(second.pasted).toEqual(["echo a"]);
  expect(first.pasted).toHaveLength(1);
});

it("never pre-types after the person typed in the terminal, and says what to do instead", async () => {
  const view = await attachHostTerminal("echo a");
  // In dash: an open quote and Enter, then output turns the mode on.
  await act(async () => {
    view.type('echo "\r');
    view.setBracketed(true);
    await flush();
  });
  expect(view.pasted).toEqual([]);
  expect(screen.getByText(en.pretype.typedFirst)).toBeTruthy();
});

it("types a single-line wrapper into a shell without bracketed paste after the grace, with no Enter", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["setTimeout", "clearTimeout", "Date"] });
  const command = "env -u ENV /bin/sh -c 'echo safe'";
  const view = await attachHostTerminal(command);
  // A bash prompt would turn bracketed paste on within the grace.
  await act(async () => {
    vi.advanceTimersByTime(1_900);
    await flush();
  });
  expect(view.pasted).toEqual([]);
  await act(async () => {
    vi.advanceTimersByTime(200);
    await flush();
  });
  // /bin/sh (dash) never does: the one line is typed as is, without an Enter.
  expect(view.pasted).toEqual([command]);
  const sent = () =>
    FakeWebSocket.last().sentBinary.map((chunk) => new TextDecoder().decode(chunk));
  expect(sent()).toEqual([command]);
  expect(screen.queryByText(en.pretype.unsupported)).toBeNull();
  expect(screen.queryByText(en.pretype.typedFirst)).toBeNull();
  // Typed once: a later prompt with bracketed paste types nothing more.
  await act(async () => {
    view.setBracketed(true);
    vi.advanceTimersByTime(5_000);
    await flush();
  });
  expect(sent()).toHaveLength(1);
});

it("never types a single line after the grace once the person typed", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["setTimeout", "clearTimeout", "Date"] });
  const view = await attachHostTerminal("echo a");
  await act(async () => {
    view.type("x");
    vi.advanceTimersByTime(2_100);
    await flush();
  });
  expect(view.pasted).toEqual([]);
  expect(FakeWebSocket.last().sentBinary.map((c) => new TextDecoder().decode(c))).toEqual(["x"]);
  expect(screen.getByText(en.pretype.typedFirst)).toBeTruthy();
});

it.each(["echo unsafe\n", "echo café", "echo \x1b[201~ id"])(
  "never pre-types a queued wrapper the content rule refuses: %j",
  async (command) => {
    const view = await attachHostTerminal(command);
    await act(async () => {
      view.setBracketed(true);
      await flush();
    });
    expect(view.pasted).toEqual([]);
    expect(FakeWebSocket.last().sentBinary).toHaveLength(0);
  },
);

it("a multi-line wrapper: says why when the shell never turns bracketed paste on, and types it once it does", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["setTimeout", "clearTimeout", "Date"] });
  const command = "env -u ENV /bin/sh -c 'printf a\n\tprintf b'";
  const view = await attachHostTerminal(command);
  // A prompt normally turns it on at once: no reason during the short grace.
  expect(screen.queryByText(en.pretype.unsupported)).toBeNull();
  await act(async () => {
    vi.advanceTimersByTime(2_100);
    await flush();
  });
  expect(screen.getByText(en.pretype.unsupported)).toBeTruthy();
  // Never typed without bracketed paste, however long it waits.
  await act(async () => {
    vi.advanceTimersByTime(10_000);
    await flush();
  });
  expect(view.pasted).toEqual([]);
  expect(FakeWebSocket.last().sentBinary).toHaveLength(0);
  // The prompt is redrawn with bracketed paste on: no reload needed.
  await act(async () => {
    view.setBracketed(true);
    await flush();
  });
  expect(screen.queryByText(en.pretype.unsupported)).toBeNull();
  expect(view.pasted).toEqual([command]);
});

it("once typed, a shell running the command (bracketed paste off) is not reported as unsupported", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["setTimeout", "clearTimeout", "Date"] });
  const view = await attachHostTerminal("echo a");
  await act(async () => {
    view.setBracketed(true);
    await flush();
  });
  expect(view.pasted).toEqual(["echo a"]);
  // The person pressed Enter: the shell turns bracketed paste off while it runs.
  await act(async () => {
    view.setBracketed(false);
    vi.advanceTimersByTime(5_000);
    await flush();
  });
  expect(screen.queryByText(en.pretype.unsupported)).toBeNull();
});

it.each(["en-US", "es-MX"])("%s: the shell reasons are shown translated", async (lang) => {
  const copy = lang === "en-US" ? en : es;
  vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ["setTimeout", "clearTimeout", "Date"] });
  mint.mockResolvedValue({
    path: "/api/dashboard/hosts/host-1/terminal/ws",
    protocols: ["wssp.terminal.v1", "wssp.host-terminal.ticket.transient"],
  });
  await mount(false, lang, true, "echo a\necho b", true);
  await userEvent
    .setup({ advanceTimers: vi.advanceTimersByTime })
    .click(screen.getByRole("button", { name: copy.actions.attach }));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
  await act(async () => {
    FakeWebSocket.last().serverOpen();
    FakeWebSocket.last().serverText({ type: "ready", rows: 30, cols: 100 });
    await flush();
  });
  await act(async () => {
    vi.advanceTimersByTime(2_100);
    await flush();
  });
  expect(screen.getByText(copy.pretype.unsupported)).toBeTruthy();
  await act(async () => {
    FakeTerminalView.last().type("x");
    await flush();
  });
  expect(screen.getByText(copy.pretype.typedFirst)).toBeTruthy();
  if (lang === "es-MX")
    for (const key of ["unsupported", "typedFirst"] as const)
      expect(es.pretype[key]).not.toBe(en.pretype[key]);
});

it("host terminals off at the node: no code form or Attach, just how to turn them on", async () => {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { terminal: en } } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nextProvider i18n={i18n}>
        <HostTerminal
          hostId="host-1"
          lang="en-US"
          policy={{ hostTerminal: false, requireHostTerminalTotp: true, policyRevision: 3 }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect(screen.getByText(en.host.offHint)).toBeTruthy();
  expect(screen.getByText("wssp host config set-host-terminal on")).toBeTruthy();
  expect(screen.queryByLabelText(en.host.code)).toBeNull();
  expect(screen.queryByRole("button", { name: en.actions.attach })).toBeNull();
  // Said once, not as both a status line and a panel note.
  expect(screen.queryByText(en.host.disabled)).toBeNull();
  expect(screen.queryByText(en.host.required)).toBeNull();
});

it("HostTerminal TOTP raise dialog resets stale failure on reopen and closes if policy becomes required", async () => {
  const user = userEvent.setup();
  raise.mockRejectedValueOnce(new Error("host offline"));
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { terminal: en, common: enCommon } },
  });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const view = render(
    <QueryClientProvider client={queryClient}>
      <I18nextProvider i18n={i18n}>
        <HostTerminal
          hostId="host-1"
          lang="en-US"
          policy={{ hostTerminal: true, requireHostTerminalTotp: false, policyRevision: 1 }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  await user.click(screen.getByRole("button", { name: en.host.raise }));
  await user.click(await screen.findByRole("button", { name: en.host.raiseConfirmAction }));
  expect(await screen.findByText(en.host.raiseFailed)).toBeTruthy();
  // Reopening clears the stale error alert.
  await user.click(screen.getByRole("button", { name: en.host.raise }));
  expect(screen.queryByText(en.host.raiseFailed)).toBeNull();
  expect(await screen.findByRole("alertdialog")).toBeTruthy();
  // If policy flips to required while dialog is open, the dialog closes.
  view.rerender(
    <QueryClientProvider client={queryClient}>
      <I18nextProvider i18n={i18n}>
        <HostTerminal
          hostId="host-1"
          lang="en-US"
          policy={{ hostTerminal: true, requireHostTerminalTotp: true, policyRevision: 2 }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
});
