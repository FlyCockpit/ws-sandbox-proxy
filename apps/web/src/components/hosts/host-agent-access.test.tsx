// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/agents.json";
import hostsEn from "@wssp/locales/src/en-US/hosts.json";
import es from "@wssp/locales/src/es-MX/agents.json";
import hostsEs from "@wssp/locales/src/es-MX/hosts.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { distinctCopyButtonNames } from "@/test/host-update";

const fake = vi.hoisted(() => ({
  lowerCommands: vi.fn(),
  lowerTerminal: vi.fn(),
  liftCommands: vi.fn(),
  liftTerminal: vi.fn(),
  run: vi.fn(),
  dismiss: vi.fn(),
  terminal: vi.fn(),
  queueItems: null as unknown[] | null,
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("./host-detail-page", () => ({
  HostTerminal: (props: { typeCommand: string }) => {
    fake.terminal(props);
    return <div data-testid="terminal" data-command={props.typeCommand} />;
  },
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    sandboxHosts: {
      getHost: { key: () => ["host"] },
      lowerAgentHostCommands: { call: fake.lowerCommands },
      lowerHostTerminal: { call: fake.lowerTerminal },
      liftAgentHostCommandsVeto: { call: fake.liftCommands },
      liftHostTerminalVeto: { call: fake.liftTerminal },
    },
    hostQueuedCommands: {
      list: {
        key: () => ["queue"],
        infiniteOptions: (options: {
          initialPageParam: unknown;
          getNextPageParam: (page: { nextCursor: null }) => unknown;
        }) => ({
          queryKey: ["queue"],
          ...options,
          queryFn: async () => ({
            nextCursor: null,
            items: fake.queueItems ?? [
              {
                id: "q1",
                command: "echo hello",
                reason: "inspect",
                credential: { kind: "AGENT_TOKEN", name: "agent" },
                state: "QUEUED",
                expiresAt: new Date(Date.now() + 3600000).toISOString(),
              },
            ],
          }),
        }),
      },
      run: { mutationOptions: () => ({ mutationFn: fake.run }) },
      dismiss: { mutationOptions: () => ({ mutationFn: fake.dismiss }) },
    },
  },
}));

import { queuedHostCommandWrapper as wrap } from "@wssp/api/sandbox/host-queued-wrapper";
import { HostAgentAccess, QueuedHostCommands, queuedCommandCopyReason } from "./host-agent-access";

beforeEach(() => {
  vi.clearAllMocks();
  fake.queueItems = null;
  fake.liftCommands.mockResolvedValue({ ok: true });
  fake.liftTerminal.mockResolvedValue({ ok: true });
  fake.lowerCommands.mockResolvedValue({ confirmed: false });
  fake.lowerTerminal.mockResolvedValue({ confirmed: true });
});
afterEach(cleanup);
const policy = { hostTerminal: true, requireHostTerminalTotp: false, policyRevision: 1, epoch: 1 };
async function mount(element: React.ReactNode, lng = "en-US") {
  const i18n = createInstance();
  await i18n.init({
    lng,
    resources: {
      "en-US": { agents: en, hosts: hostsEn },
      "es-MX": { agents: es, hosts: hostsEs },
    },
    interpolation: { escapeValue: false },
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>{element}</I18nextProvider>
    </QueryClientProvider>,
  );
}
const host = {
  id: "h1",
  status: "CONNECTED" as const,
  agentAccess: { owned: true as const, hostCommands: true, hostFiles: false },
  agentPolicy: {
    hostCommands: true,
    hostFiles: false,
    hostCommandMaxMs: 600000,
    agentPolicyRevision: 1,
    lowerPending: false,
  },
  terminalPolicy: policy,
  agentHostCommandsVetoedAt: null,
  hostTerminalVetoedAt: null,
};
it("requires confirmation before lowering commands and uses the commands endpoint", async () => {
  await mount(<HostAgentAccess host={host} lang="en-US" />);
  const user = userEvent.setup();
  await user.click(
    screen.getByRole("button", {
      name: en.host.turnOffNamed.replace("{{setting}}", en.host.commands),
    }),
  );
  expect(fake.lowerCommands).not.toHaveBeenCalled();
  await user.click(
    within(screen.getByRole("alertdialog")).getByRole("button", { name: en.host.turnOff }),
  );
  await waitFor(() => expect(fake.lowerCommands).toHaveBeenCalledWith({ id: "h1" }));
  expect(fake.lowerTerminal).not.toHaveBeenCalled();
});
it("shows durable vetoes and prevents another lowering action", async () => {
  await mount(
    <HostAgentAccess
      host={{
        ...host,
        agentHostCommandsVetoedAt: new Date(),
        hostTerminalVetoedAt: new Date(),
      }}
      lang="en-US"
    />,
  );
  expect(screen.getAllByText(en.host.vetoed)).toHaveLength(2);
  expect(screen.queryByRole("button", { name: /Turn off:/ })).toBeNull();
});
it("cancels terminal lowering without changing the node", async () => {
  await mount(<HostAgentAccess host={host} lang="en-US" />);
  const user = userEvent.setup();
  await user.click(
    screen.getByRole("button", {
      name: en.host.turnOffNamed.replace("{{setting}}", en.host.terminal),
    }),
  );
  await user.click(
    within(screen.getByRole("alertdialog")).getByRole("button", { name: en.host.cancel }),
  );
  expect(fake.lowerTerminal).not.toHaveBeenCalled();
});
it.each([wrap("echo hello"), wrap("printf a\n\tprintf 'b'\nprintf c")])(
  "hands a wrapper to the host terminal unchanged: %j",
  async (wrapper) => {
    fake.run.mockResolvedValue({ typedCommand: wrapper, hostTerminalAvailable: true });
    await mount(<QueuedHostCommands hostId="h1" lang="en-US" policy={policy} />);
    await userEvent.setup().click(await screen.findByRole("button", { name: en.queue.run }));
    const terminal = await screen.findByTestId("terminal");
    expect(terminal.getAttribute("data-command")).toBe(wrapper);
    expect(fake.terminal).toHaveBeenCalledWith(expect.objectContaining({ pretypeOnAttach: true }));
    expect(screen.getByText(en.queue.reviewHint)).toBeTruthy();
    // Shown in full before anything is typed: every line, wrapped, in a
    // scroller the keyboard can reach.
    const pre = screen.getByRole("region", { name: en.queue.wrapperLabel });
    expect(pre.textContent).toBe(wrapper);
    expect(pre.getAttribute("tabindex")).toBe("0");
    expect(pre.className).toContain("whitespace-pre-wrap");
    expect(pre.className).toContain("overflow-y-auto");
    const lines = wrapper.split("\n").length;
    const dialog = screen.getByRole("dialog");
    if (lines > 1) expect(screen.getByText(`${lines} lines.`, { exact: false })).toBeTruthy();
    else expect(dialog.querySelector("[data-queue-lines]")).toBeNull();
  },
);
it.each([
  ["en-US", `${wrap("echo hello")}\n`, true, "unsafe"],
  ["en-US", wrap("echo café"), true, "unsafe"],
  ["en-US", wrap("echo \x1b[201~ id"), true, "unsafe"],
  // Not the server's wrapper shape: never typed, even if printable.
  ["en-US", "printf a\nprintf b", true, "unsafe"],
  ["en-US", wrap("x".repeat(17_000)), true, "tooLarge"],
  ["en-US", wrap("printf a\nprintf b"), false, "terminal"],
  ["es-MX", wrap("echo hello\r"), true, "unsafe"],
  ["es-MX", wrap("x".repeat(17_000)), true, "tooLarge"],
  ["es-MX", wrap("echo hello"), false, "terminal"],
] as const)(
  "%s shows the copy fallback and its reason for %j (terminal=%s)",
  async (lang, typedCommand, hostTerminalAvailable, reason) => {
    const copy = lang === "en-US" ? en : es;
    fake.run.mockResolvedValue({ typedCommand, hostTerminalAvailable });
    const user = userEvent.setup();
    const write = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    await mount(<QueuedHostCommands hostId="h1" lang={lang} policy={policy} />, lang);
    await user.click(await screen.findByRole("button", { name: copy.queue.run }));
    expect(await screen.findByText(copy.queue.copyReason[reason])).toBeTruthy();
    expect(screen.queryByText(copy.queue.reviewHint)).toBeNull();
    await user.click(await screen.findByRole("button", { name: copy.queue.copy }));
    expect(write).toHaveBeenCalledWith(typedCommand);
    expect(fake.terminal).not.toHaveBeenCalled();
  },
);
it("explains the copy fallback in Spanish for every reason", () => {
  for (const reason of ["unsafe", "tooLarge", "terminal"] as const) {
    expect(es.queue.copyReason[reason]).not.toBe(en.queue.copyReason[reason]);
    expect(es.queue.copyReason[reason]).toMatch(/Copia el comando/);
  }
});
it("the copy reason: terminal first, then the content rule and the wrapper shape", () => {
  expect(queuedCommandCopyReason(wrap("echo hi"), true)).toBeNull();
  expect(queuedCommandCopyReason(wrap("printf a\n\tprintf b"), true)).toBeNull();
  expect(queuedCommandCopyReason(wrap("echo hi"), false)).toBe("terminal");
  expect(queuedCommandCopyReason(wrap("echo \x1b[201~"), false)).toBe("terminal");
  for (let code = 0; code < 32; code++) {
    if (code === 9 || code === 10) continue;
    expect(queuedCommandCopyReason(wrap(`echo a${String.fromCharCode(code)}b`), true)).toBe(
      "unsafe",
    );
  }
  expect(queuedCommandCopyReason(wrap("echo hi\x7f"), true)).toBe("unsafe");
  expect(queuedCommandCopyReason("", true)).toBe("unsafe");
  expect(queuedCommandCopyReason("echo hi", true)).toBe("unsafe");
  expect(queuedCommandCopyReason(wrap("a".repeat(17_000)), true)).toBe("tooLarge");
});

it.each(["commands", "terminal"] as const)(
  "requires confirmation before lifting the %s veto without enabling the node",
  async (setting) => {
    await mount(
      <HostAgentAccess
        lang="en-US"
        host={{
          ...host,
          agentHostCommandsVetoedAt: new Date(),
          hostTerminalVetoedAt: new Date(),
          agentPolicy: { ...host.agentPolicy, hostCommands: false, nodeHostCommands: false },
          terminalPolicy: { ...policy, hostTerminal: false, nodeHostTerminal: false },
        }}
      />,
    );
    expect(screen.getAllByText(en.host.off)).toHaveLength(2);
    expect(screen.queryAllByRole("alert")).toHaveLength(0);
    const user = userEvent.setup();
    await user.click(
      screen.getByRole("button", {
        name: en.host.allowAgainNamed.replace("{{setting}}", en.host[setting]),
      }),
    );
    const dialog = screen.getByRole("alertdialog");
    expect(within(dialog).getByText(en.host.liftDescription)).toBeDefined();
    expect(fake.liftCommands).not.toHaveBeenCalled();
    expect(fake.liftTerminal).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: en.host.allowAgain }));
    await waitFor(() =>
      expect(setting === "commands" ? fake.liftCommands : fake.liftTerminal).toHaveBeenCalledWith({
        id: "h1",
      }),
    );
    expect(fake.lowerCommands).not.toHaveBeenCalled();
    expect(fake.lowerTerminal).not.toHaveBeenCalled();
  },
);
it("warns when raw node reports are on while effective access is vetoed", async () => {
  await mount(
    <HostAgentAccess
      lang="en-US"
      host={{
        ...host,
        agentHostCommandsVetoedAt: new Date(),
        hostTerminalVetoedAt: new Date(),
        agentPolicy: { ...host.agentPolicy, hostCommands: false, nodeHostCommands: true },
        terminalPolicy: { ...policy, hostTerminal: false, nodeHostTerminal: true },
      }}
    />,
  );
  expect(screen.getAllByRole("alert")).toHaveLength(2);
  for (const setting of ["commands", "terminal"] as const) {
    const command =
      setting === "commands"
        ? "wssp host config set-agent-host-commands off"
        : "wssp host config set-host-terminal off";
    expect(screen.getByText(en.host.tamperWarning.replace("{{command}}", command))).toBeDefined();
    expect(
      screen
        .getByRole("button", {
          name: en.host.allowAgainNamed.replace("{{setting}}", en.host[setting]),
        })
        .hasAttribute("disabled"),
    ).toBe(true);
  }
});

it.each(["offline", "missing raw report"])(
  "disables Allow again for %s even when effective policy is off",
  async (state) => {
    await mount(
      <HostAgentAccess
        lang="en-US"
        host={{
          ...host,
          agentHostCommandsVetoedAt: new Date(),
          hostTerminalVetoedAt: new Date(),
          agentPolicy: state === "offline" ? null : { ...host.agentPolicy, hostCommands: false },
          terminalPolicy: state === "offline" ? null : { ...policy, hostTerminal: false },
        }}
      />,
    );
    for (const setting of ["commands", "terminal"] as const) {
      const button = screen.getByRole("button", {
        name: en.host.allowAgainNamed.replace("{{setting}}", en.host[setting]),
      });
      expect(button.hasAttribute("disabled")).toBe(true);
      expect(
        document.getElementById(button.getAttribute("aria-describedby") ?? "")?.textContent,
      ).toContain("online and report this setting off");
      await userEvent.setup().click(button);
    }
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(fake.liftCommands).not.toHaveBeenCalled();
    expect(fake.liftTerminal).not.toHaveBeenCalled();
  },
);

it.each(["DISCONNECTED", "STALE", "REVOKED"] as const)(
  "disables Allow again for a %s host even with remembered off reports",
  async (status) => {
    await mount(
      <HostAgentAccess
        lang="en-US"
        host={{
          ...host,
          status,
          agentHostCommandsVetoedAt: new Date(),
          hostTerminalVetoedAt: new Date(),
          agentPolicy: { ...host.agentPolicy, hostCommands: false, nodeHostCommands: false },
          terminalPolicy: { ...policy, hostTerminal: false, nodeHostTerminal: false },
        }}
      />,
    );
    for (const setting of ["commands", "terminal"] as const) {
      expect(
        screen
          .getByRole("button", {
            name: en.host.allowAgainNamed.replace("{{setting}}", en.host[setting]),
          })
          .hasAttribute("disabled"),
      ).toBe(true);
    }
  },
);

it("warns that host access runs as the daemon user, with no mode control", async () => {
  await mount(
    <HostAgentAccess
      host={{ ...host, agentAccess: { owned: true, hostCommands: true, hostFiles: false } }}
      lang="en-US"
    />,
  );
  expect(screen.getByText(en.consent.hostWarning)).toBeDefined();
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("switch")).toBeNull();
});

it("an Off setting offers Keep off, never Turn off, and its confirmation says what it does", async () => {
  await mount(
    <HostAgentAccess
      host={{
        ...host,
        agentPolicy: { ...host.agentPolicy, hostCommands: false },
        terminalPolicy: { ...policy, hostTerminal: false },
      }}
      lang="en-US"
    />,
  );
  const user = userEvent.setup();
  const commands = document.querySelector<HTMLElement>('[data-agent-setting="commands"]')!;
  expect(within(commands).getByRole("status").textContent).toBe(en.host.off);
  expect(within(commands).queryByRole("button", { name: /Turn off/ })).toBeNull();
  const keep = within(commands).getByRole("button", {
    name: en.host.keepOffNamed.replace("{{setting}}", en.host.commands),
  });
  // The button says it acts from the dashboard, and a one-line hint says what it adds.
  expect(keep.textContent).toBe("Keep off from the dashboard");
  const hint = document.getElementById(keep.getAttribute("aria-describedby") ?? "");
  expect(hint?.textContent).toBe(en.host.keepOffHint);
  await user.click(keep);
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByText(en.host.keepTitle)).toBeTruthy();
  await user.click(within(dialog).getByRole("button", { name: en.host.keepOff }));
  await waitFor(() => expect(fake.lowerCommands).toHaveBeenCalledWith({ id: "h1" }));
  // How to turn it on at the host is a copyable command inside the closed
  // "Configure host access on the machine" disclosure, shown only while it is off.
  const cli = document.querySelector<HTMLDetailsElement>("[data-host-access-cli]")!;
  expect(cli.open).toBe(false);
  expect(cli.querySelector("summary")?.textContent).toContain(en.host.configureSummary);
  expect(within(commands).queryByText("wssp host config set-agent-host-commands on")).toBeNull();
  expect(within(cli).getByText("wssp host config set-agent-host-commands on")).toBeTruthy();
  expect(within(cli).getByText("wssp host config set-host-terminal on")).toBeTruthy();
  expect(within(cli).getByText(en.host.rootsCommand)).toBeTruthy();
  // Every command has its own copy button, each with its own name; nothing
  // in the disclosure raises a setting.
  expect(distinctCopyButtonNames(cli, "Copy")).toEqual([
    en.host.copyCommands.commands,
    en.host.copyCommands.terminal,
    en.host.copyCommands.roots,
    en.host.copyCommands.maxTime,
  ]);
  expect(within(cli).queryByRole("switch")).toBeNull();
});

it("names every host-access copy button apart in Spanish too", async () => {
  await mount(
    <HostAgentAccess
      host={{
        ...host,
        agentPolicy: { ...host.agentPolicy, hostCommands: false },
        terminalPolicy: { ...policy, hostTerminal: false },
      }}
      lang="es-MX"
    />,
    "es-MX",
  );
  const cli = document.querySelector<HTMLElement>("[data-host-access-cli]")!;
  expect(distinctCopyButtonNames(cli, "Copiar")).toHaveLength(4);
  expect(cli.querySelectorAll("button")).toHaveLength(4);
});

// The click on a queued command IS the decision: it records the approval at
// once (the request becomes "Handed off" and can no longer be dismissed), and
// only then opens the review. The label must say so; "Review" would promise a
// step before the commitment. Change the wiring or the label alone and this fails.
it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)(
  "the approve button records the decision at click, with no dialog first (%s)",
  async (lng, bundle) => {
    const dialogsAtCall: number[] = [];
    fake.run.mockImplementation(async () => {
      dialogsAtCall.push(document.querySelectorAll('[role="dialog"], [role="alertdialog"]').length);
      return { typedCommand: wrap("echo hello"), hostTerminalAvailable: true };
    });
    await mount(<QueuedHostCommands hostId="h1" lang={lng} policy={policy} />, lng);
    expect(bundle.queue.run).not.toMatch(/review|revis/i);
    // The hint above the list names the same button.
    expect(screen.getByText(bundle.queue.hint).textContent).toContain(bundle.queue.run);
    await userEvent.setup().click(await screen.findByRole("button", { name: bundle.queue.run }));
    await waitFor(() => expect(fake.run).toHaveBeenCalledTimes(1));
    expect(fake.run.mock.calls[0]?.[0]).toEqual({ id: "q1" });
    expect(dialogsAtCall).toEqual([0]);
  },
);

it.each([
  ["en-US", en],
  ["es-MX", es],
] as const)("names who requested each queued command (%s)", async (lng, bundle) => {
  const markup = '<img src=x onerror="alert(1)">Claude Code';
  const row = (id: string, credential: unknown) => ({
    id,
    command: "true",
    reason: id,
    credential,
    state: "DISMISSED",
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
  });
  fake.queueItems = [
    row("oauth", { kind: "OAUTH_GRANT", name: "Claude Code" }),
    row("unnamed", { kind: "OAUTH_GRANT", name: null }),
    row("token", { kind: "AGENT_TOKEN", name: "ci-bot" }),
    row("blank-token", { kind: "AGENT_TOKEN", name: null }),
    row("deleted", null),
    row("markup", { kind: "OAUTH_GRANT", name: markup }),
  ];
  const requested = (name: string) => bundle.queue.credential.replace("{{name}}", name);
  await mount(<QueuedHostCommands hostId="h1" lang={lng} policy={policy} />, lng);
  expect(await screen.findByText(requested("Claude Code"))).toBeTruthy();
  // The app fallback is for OAuth grants only; a blank token name is "unnamed".
  expect(screen.getAllByText(requested(bundle.queue.mcpApplication))).toHaveLength(1);
  expect(screen.getByText(requested(bundle.queue.unnamedCredential))).toBeTruthy();
  expect(screen.getByText(requested("ci-bot"))).toBeTruthy();
  expect(screen.getByText(requested(bundle.queue.deletedCredential))).toBeTruthy();
  // Client-registered text renders as text, never as markup.
  expect(screen.getByText(requested(markup))).toBeTruthy();
  expect(document.querySelector("img")).toBeNull();
});

it("shows a queued command's direction controls as visible tags and copies it exactly", async () => {
  const command = "rm -rf ./\u202etxt.exe";
  fake.queueItems = [
    {
      id: "bidi",
      command,
      reason: "spoof",
      credential: { kind: "AGENT_TOKEN", name: "agent" },
      state: "QUEUED",
      expiresAt: new Date(Date.now() + 3600000).toISOString(),
    },
  ];
  // userEvent.setup() installs its own clipboard: spy on that one, after it.
  const user = userEvent.setup();
  const writeText = vi.spyOn(navigator.clipboard, "writeText");
  await mount(<QueuedHostCommands hostId="h1" lang="en-US" policy={policy} />);
  const shown = await screen.findByRole("region", { name: en.queue.commandLabel });
  // The person approving sees the override as a tag, not as reordered text.
  expect(shown.textContent).toBe("rm -rf ./\u27e8U+202E\u27e9txt.exe");
  await user.click(screen.getByRole("button", { name: en.queue.copyCommand }));
  await waitFor(() => expect(writeText).toHaveBeenCalledWith(command));
});
