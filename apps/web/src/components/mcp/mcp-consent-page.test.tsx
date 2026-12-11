// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAgents from "@wssp/locales/src/en-US/agents.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const fake = vi.hoisted(() => ({
  consent: vi.fn(),
  publicClient: vi.fn(),
  toolSignIns: vi.fn(),
  signOut: vi.fn(),
  undo: vi.fn(),
  leave: vi.fn(),
  pools: [
    { id: "pool-1", label: "Build pool", slug: "build-pool" },
    { id: "pool-2", label: "Test pool", slug: "test-pool" },
  ],
  hosts: [
    { id: "host-1", label: "Build host", slug: "build-host", deletionRequestedAt: null },
    { id: "host-2", label: "Test host", slug: "test-host", deletionRequestedAt: null },
  ],
}));
vi.mock("@/lib/document-identity", () => ({
  retryQueryAfterFailure: () => false,
  markExplicitSignOut: () => fake.undo,
  leaveDocument: fake.leave,
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: {
    oauth2: { consent: fake.consent, publicClient: fake.publicClient },
    signOut: fake.signOut,
  },
}));
vi.mock("@tanstack/react-router", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tanstack/react-router")>()),
  Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("@/hooks/use-two-factor-redirect", () => ({
  useTwoFactorRedirect: () => () => false,
  useTwoFactorRedirectOnError: () => {},
}));
vi.mock("@/utils/orpc", () => {
  const picker = (name: string, items: readonly unknown[] = []) => ({
    infiniteOptions: (options: {
      initialPageParam: unknown;
      getNextPageParam: (page: { nextCursor: null }) => unknown;
    }) => ({
      queryKey: [name],
      ...options,
      queryFn: async () => ({ items, nextCursor: null }),
    }),
  });
  return {
    orpc: {
      sdkKeys: { list: { key: () => ["keys"] } },
      sandboxHosts: { listHosts: picker("hosts", fake.hosts) },
      sandboxTemplates: {
        listRevisionChoices: picker(
          "templates",
          ["Build", "Test"].map((label, index) => ({
            id: `revision-${index + 1}`,
            label: `${label} image`,
            slug: `${label.toLowerCase()}-image`,
            retiredAt: null,
            availability: fake.hosts.map(({ id }) => ({ hostId: id, status: "AVAILABLE" })),
          })),
        ),
      },
      sandboxPools: { listUsable: picker("pools", fake.pools) },
      logins: {
        listLogins: {
          infiniteOptions: (options: object) => ({
            queryKey: ["tool-sign-ins"],
            ...options,
            queryFn: fake.toolSignIns,
          }),
        },
      },
    },
  };
});

import { McpConsentPage } from "./mcp-consent-page";

beforeEach(() => {
  vi.clearAllMocks();
  fake.publicClient.mockResolvedValue({
    data: { client_name: "Helpful Agent", client_id: "client" },
  });
  fake.consent.mockResolvedValue({ data: { redirect: false } });
  fake.toolSignIns.mockReset().mockResolvedValue({
    items: [
      { id: "login-1", name: "Build sign-in" },
      { id: "login-2", name: "Test sign-in" },
    ],
    nextCursor: null,
  });
});
afterEach(() => {
  cleanup();
  window.history.replaceState(null, "", "/");
});
async function mount(
  scope = "sandboxes:read hosts:read hosts:execute offline_access",
  waitForReview = true,
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } }),
) {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: {
      "en-US": {
        agents: enAgents,
        common: enCommon,
        sdkKeys: enSdkKeys,
        credentials: enCredentials,
      },
    },
    interpolation: { escapeValue: false },
  });
  const page = (scope: string, sig: string) => (
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <McpConsentPage
          lang="en-US"
          search={{
            client_id: "client",
            sig,
            scope,
            redirect_uri: "https://agent.example/cb",
          }}
        />
      </I18nextProvider>
    </QueryClientProvider>
  );
  const view = render(page(scope, "signed"));
  if (waitForReview) await screen.findByText("Helpful Agent is requesting access to your account.");
  return (scope: string) => view.rerender(page(scope, "new-signature"));
}
const summary = () => document.querySelector<HTMLElement>("[data-consent-summary]");
const grantToolSignInsKey = ["tool-sign-ins", "grant-editor"];

it("frames client lookup and only offers decisions after the client loads", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.publicClient.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  await mount("sandboxes:read", false);
  const heading = screen.getByRole("heading", { name: enAgents.consent.title });
  expect(heading.closest("section")?.className).toContain("rounded-xl");
  expect(screen.getByRole("status").textContent).toBe(enAgents.consent.loadingClient);
  expect(screen.queryByRole("button")).toBeNull();
  await act(async () => settle({ data: { client_name: "Helpful Agent", client_id: "client" } }));
  expect(await screen.findByRole("button", { name: enAgents.consent.allow })).toBeTruthy();
  expect(screen.queryByText(enAgents.consent.loadingClient)).toBeNull();
  expect(fake.consent).not.toHaveBeenCalled();
});
it("submits only the selected requested scopes, with host scopes off and own-only on by default", async () => {
  await mount();
  expect(screen.getByRole("checkbox", { name: /hosts:read$/ }).getAttribute("aria-checked")).toBe(
    "false",
  );
  expect(
    screen.getByRole("checkbox", { name: /hosts:execute$/ }).getAttribute("aria-checked"),
  ).toBe("false");
  expect(
    screen
      .getByRole("checkbox", { name: enSdkKeys.form.ownSandboxesOnly })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect(screen.queryByRole("checkbox", { name: /sandboxes:destroy$/ })).toBeNull();
  const user = userEvent.setup();
  await user.click(screen.getByRole("checkbox", { name: /hosts:read$/ }));
  await user.click(screen.getByRole("checkbox", { name: enAgents.consent.offline }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({
        accept: true,
        scope: "hosts:read sandboxes:read",
        ownSandboxesOnly: true,
        resourceMode: "ALL_OWNED",
      }),
    ),
  );
});
it("allows an app whose registered name has a bidi or line-break character (the name rule covers typed names only)", async () => {
  fake.publicClient.mockResolvedValue({
    data: { client_name: "Helpful\u202e Agent\n", client_id: "client" },
  });
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { agents: enAgents, sdkKeys: enSdkKeys, credentials: enCredentials } },
    interpolation: { escapeValue: false },
  });
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <I18nextProvider i18n={i18n}>
        <McpConsentPage
          lang="en-US"
          search={{
            client_id: "client",
            sig: "signed",
            scope: "sandboxes:read",
            redirect_uri: "https://agent.example/cb",
          }}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({ accept: true, scope: "sandboxes:read" }),
    ),
  );
});
it("denies with only the decision, without minting a credential", async () => {
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.deny }));
  await waitFor(() => expect(fake.consent).toHaveBeenCalledWith({ accept: false }));
  // A framed terminal state: a heading, the reassurance, and a way onward.
  const status = await screen.findByRole("status");
  expect(status.textContent).toBe(enAgents.consent.denied);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(enAgents.consent.deniedTitle);
  expect(screen.getByRole("link", { name: enAgents.consent.backToApp }).getAttribute("href")).toBe(
    "/$lang/dashboard/sandboxes",
  );
});
it("frames an unusable request with a heading and a way back, and never shows the form", async () => {
  fake.publicClient.mockResolvedValue({ data: null, error: { status: 400 } });
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { agents: enAgents, sdkKeys: enSdkKeys, credentials: enCredentials } },
  });
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <I18nextProvider i18n={i18n}>
        <McpConsentPage lang="en-US" search={{ client_id: "client", sig: "s", scope: "x" }} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  expect((await screen.findByRole("alert")).textContent).toBe(enAgents.consent.invalid);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(enAgents.consent.invalidTitle);
  expect(screen.getByRole("link", { name: enAgents.consent.backToApp })).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(fake.consent).not.toHaveBeenCalled();
});
it("labels the client id and names the decision being sent while it is pending", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.consent.mockReturnValue(new Promise((resolve) => (settle = resolve)));
  await mount();
  const id = document.querySelector("[data-consent-client-id]");
  expect(id?.querySelector("dt")?.textContent).toBe(enAgents.consent.clientId);
  expect(id?.querySelector("dd")?.textContent).toBe("client");
  const pending = document.querySelector("[data-consent-pending]");
  expect(pending?.getAttribute("aria-live")).toBe("polite");
  expect(pending?.textContent).toBe("");
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() => expect(pending?.textContent).toBe(enAgents.consent.allowing));
  // The button itself names the decision too, never the mint forms' "Creating…".
  const submitButton = document.querySelector<HTMLButtonElement>('button[type="submit"]');
  expect(submitButton?.textContent).toBe(enAgents.consent.allowing);
  expect(submitButton?.closest("fieldset:disabled")?.hasAttribute("inert")).toBe(true);
  expect(pending?.closest('[aria-busy="true"]')).toBeNull();
  expect(document.activeElement).toBe(
    screen.getByRole("heading", { name: enAgents.consent.title }),
  );
  expect(document.body.textContent).not.toContain(enCredentials.form.minting);
  // Nothing but the decision the person made was sent.
  expect(fake.consent).toHaveBeenCalledTimes(1);
  expect(fake.consent.mock.calls[0]![0]).toMatchObject({ accept: true });
  settle({ data: { redirect: false } });
});
it("names a pending denial, and sends only the refusal", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.consent.mockReturnValue(new Promise((resolve) => (settle = resolve)));
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.deny }));
  await waitFor(() =>
    expect(document.querySelector("[data-consent-pending]")?.textContent).toBe(
      enAgents.consent.denying,
    ),
  );
  expect(fake.consent).toHaveBeenCalledWith({ accept: false });
  settle({ data: { redirect: false } });
});
const hostWarnings = () =>
  screen
    .queryAllByRole("note")
    .filter((note) => note.textContent === enSdkKeys.form.hostScopeWarning);
it("shows no host warning when no host command or file scope is requested", async () => {
  await mount("sandboxes:read hosts:read offline_access");
  expect(hostWarnings()).toHaveLength(0);
  expect(screen.queryAllByRole("note")).toHaveLength(0);
  // hosts:read alone is not host access: ticking it still warns about nothing.
  await userEvent.setup().click(screen.getByRole("checkbox", { name: /hosts:read$/ }));
  expect(hostWarnings()).toHaveLength(0);
});
it.each(["hosts:execute", "hosts:files"] as const)(
  "shows exactly one Layer 1 host warning exactly while %s is ticked",
  async (scope) => {
    await mount(`sandboxes:read hosts:read ${scope}`);
    const box = () => screen.getByRole("checkbox", { name: new RegExp(`${scope}$`) });
    // A requested host scope is never preselected, so the first paint grants no
    // host access and shows no warning.
    expect(box().getAttribute("aria-checked")).toBe("false");
    expect(hostWarnings()).toHaveLength(0);
    const user = userEvent.setup();
    await user.click(box());
    // No waiting: the warning is in the same render as the ticked box.
    expect(hostWarnings()).toHaveLength(1);
    const warning = hostWarnings()[0]!;
    expect(warning.closest("details")).toBeNull();
    expect(warning.closest("[hidden]")).toBeNull();
    // The box that controls it is Layer 1 as well.
    expect(box().closest("details")).toBeNull();
    // The page has no second copy of its own.
    expect(screen.queryAllByText(enAgents.consent.hostWarning)).toHaveLength(1);
    await user.click(box());
    expect(hostWarnings()).toHaveLength(0);
  },
);
it("keeps one host warning while either host scope stays ticked, through a pending Allow", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.consent.mockReturnValue(new Promise((resolve) => (settle = resolve)));
  await mount("sandboxes:read hosts:execute hosts:files");
  const user = userEvent.setup();
  await user.click(screen.getByRole("checkbox", { name: /hosts:execute$/ }));
  await user.click(screen.getByRole("checkbox", { name: /hosts:files$/ }));
  expect(hostWarnings()).toHaveLength(1);
  await user.click(screen.getByRole("checkbox", { name: /hosts:execute$/ }));
  expect(hostWarnings()).toHaveLength(1);
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(document.querySelector("[data-consent-pending]")?.textContent).not.toBe(""),
  );
  expect(hostWarnings()).toHaveLength(1);
  settle({ data: { redirect: false } });
});
it("explains offline_access under its checkbox without changing its default", async () => {
  await mount("sandboxes:read offline_access");
  const box = screen.getByRole("checkbox", { name: enAgents.consent.offline });
  // Requested, so it starts ticked, exactly as before the hint existed.
  expect(box.getAttribute("aria-checked")).toBe("true");
  const hint = screen.getByText(enAgents.consent.offlineHint);
  expect(box.getAttribute("aria-describedby")).toBe(hint.id);
  expect(hint.closest("details")).toBeNull();
  expect(summary()?.textContent).toContain(enAgents.consent.summary.renew);
  cleanup();
  await mount("sandboxes:read");
  expect(screen.queryByRole("checkbox", { name: enAgents.consent.offline })).toBeNull();
  expect(screen.queryByText(enAgents.consent.offlineHint)).toBeNull();
  expect(summary()?.textContent).toContain(enAgents.consent.summary.noRenew);
});
it("shows the setup group with its hint, leaves setup:write off even when requested, and grants it only when ticked", async () => {
  await mount("pools:read hosts:read setup:write");
  const group = document.querySelector<HTMLElement>('[data-scope-group="setup"]');
  expect(group).not.toBeNull();
  expect(group?.textContent).toContain(enSdkKeys.scopeGroup.setup);
  expect(group?.querySelector('[data-scope-group-hint="setup"]')?.textContent).toBe(
    enSdkKeys.scopeGroupHint.setup,
  );
  const setup = screen.getByRole("checkbox", { name: /setup:write$/ });
  expect(setup.getAttribute("aria-checked")).toBe("false");
  expect(screen.getByRole("checkbox", { name: /pools:read$/ }).getAttribute("aria-checked")).toBe(
    "true",
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(expect.objectContaining({ scope: "pools:read" })),
  );
  fake.consent.mockClear();
  cleanup();
  await mount("pools:read hosts:read setup:write");
  await user.click(screen.getByRole("checkbox", { name: /setup:write$/ }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({ scope: "pools:read setup:write" }),
    ),
  );
});

it.each([
  ["consent_stale", 403, false],
  ["grant_revoked", 403, true],
  ["session_expired", 401, true],
  ["account_not_ready", 403, false],
] as const)("a %s refusal says exactly what to do next", async (reason, status, signOut) => {
  fake.consent.mockResolvedValue({
    data: null,
    error: { status, error: "access_denied", reason },
  });
  fake.signOut.mockResolvedValue({ error: null });
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(await screen.findByText(enAgents.consent.refused[reason])).toBeTruthy();
  expect(screen.queryByText(enAgents.consent.invalid)).toBeNull();
  const button = screen.queryByRole("button", { name: enAgents.login.reauthenticate });
  expect(!!button).toBe(signOut);
  if (button) {
    await userEvent.setup().click(button);
    await waitFor(() =>
      expect(fake.leave).toHaveBeenCalledExactlyOnceWith(
        "/en-US/login?redirectTo=%2Fen-US%2Fmcp-login",
      ),
    );
  }
});
it.each(["selection_invalid", "consent_busy"] as const)(
  "a %s refusal returns to the review with the reason, so Allow can be chosen again",
  async (reason) => {
    fake.consent.mockResolvedValueOnce({
      data: null,
      error: { status: reason === "consent_busy" ? 409 : 400, error: "invalid_request", reason },
    });
    await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
    expect(await screen.findByText(enAgents.consent.refused[reason])).toBeTruthy();
    await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
    await waitFor(() => expect(fake.consent).toHaveBeenCalledTimes(2));
  },
);
it("an unexplained failure keeps the generic start-again message", async () => {
  fake.consent.mockResolvedValue({ data: null, error: { status: 500, error: "server_error" } });
  await mount();
  await userEvent.setup().click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(await screen.findByText(enAgents.consent.invalid)).toBeTruthy();
});
it("keeps a refused request framed and the focused sign-out action available for retry", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.consent.mockResolvedValueOnce({ error: { status: 401, reason: "session_expired" } });
  fake.signOut.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  await mount();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  const signInAgain = await screen.findByRole("button", { name: enAgents.login.reauthenticate });
  await user.click(signInAgain);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(
    enAgents.consent.refused.title,
  );
  expect(screen.getByRole("status").textContent).toBe(enAgents.login.signingOut);
  expect(document.activeElement).toBe(signInAgain);
  expect(signInAgain.getAttribute("aria-disabled")).toBe("true");
  await user.click(signInAgain);
  await waitFor(() => expect(fake.signOut).toHaveBeenCalledOnce());
  await act(async () => settle({ error: { status: 503 } }));
  expect(fake.undo).toHaveBeenCalledOnce();
  expect(fake.leave).not.toHaveBeenCalled();
  expect(screen.getByText(enAgents.login.reauthFailed)).toBeTruthy();
  expect(signInAgain.getAttribute("aria-disabled")).toBe("false");
  expect(document.activeElement).toBe(signInAgain);
});

it.each([
  ["current", true],
  ["route exit", true],
  ["transaction replacement", true],
  ["route exit", false],
  ["transaction replacement", false],
] as const)(
  "settles delayed consent reauthentication after %s (success=%s)",
  async (exit, success) => {
    const raw = "?client_id=client&ba_param=client_id&ba_param=scope&sig=signed";
    window.history.replaceState(null, "", `/en-US/mcp-consent${raw}`);
    let settle: (value: unknown) => void = () => {};
    fake.consent.mockResolvedValueOnce({ error: { status: 401, reason: "session_expired" } });
    fake.signOut.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
    const replace = await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
    await user.click(await screen.findByRole("button", { name: enAgents.login.reauthenticate }));
    await waitFor(() =>
      expect(fake.signOut).toHaveBeenCalledExactlyOnceWith({ disableRedirect: true }),
    );
    if (exit === "route exit") {
      // Model the router committing before React has cleaned up the old transaction.
      window.history.pushState(null, "", "/en-US/dashboard/sandboxes");
    }
    if (exit === "transaction replacement") {
      // Keep location fixed to exercise the submission fence independently.
      replace("pools:read");
      await screen.findByRole("button", { name: enAgents.consent.allow });
    }
    await act(async () => settle({ error: success ? null : { status: 503 } }));
    if (success) {
      const destination =
        exit === "current"
          ? `/en-US/login?redirectTo=${encodeURIComponent(`/en-US/mcp-login${raw}`)}`
          : "/en-US/login";
      expect(fake.leave).toHaveBeenCalledExactlyOnceWith(destination);
      expect(fake.undo).not.toHaveBeenCalled();
    } else {
      expect(fake.leave).not.toHaveBeenCalled();
      expect(fake.undo).toHaveBeenCalledOnce();
      expect(screen.queryByText(enAgents.login.reauthFailed)).toBeNull();
    }
  },
);

it("summarizes the exact narrowed choices before Allow and preserves them after a refusal", async () => {
  fake.consent.mockResolvedValue({
    data: null,
    error: { status: 400, error: "invalid_request", reason: "selection_invalid" },
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await mount("sandboxes:read pools:read offline_access", true, client);
  const user = userEvent.setup();
  const summaryNode = summary();
  expect(summaryNode?.getAttribute("aria-live")).toBe("polite");
  expect(summaryNode?.textContent).toContain("pools:read");
  expect(summaryNode?.textContent).toContain(enAgents.apps.ownOnly);
  expect(summaryNode?.textContent).toContain(enSdkKeys.poolMode.ALL_USABLE);
  expect(summaryNode?.textContent).toContain(enAgents.consent.summary.renew);
  const allow = screen.getByRole("button", { name: enAgents.consent.allow });
  expect(
    summaryNode!.compareDocumentPosition(allow) & Node.DOCUMENT_POSITION_FOLLOWING,
  ).toBeTruthy();
  await user.click(screen.getByRole("checkbox", { name: /pools:read$/ }));
  await user.click(screen.getByRole("checkbox", { name: enAgents.consent.offline }));
  const resources = document.querySelector<HTMLElement>('[data-section="resources"] summary')!;
  const pools = document.querySelector<HTMLElement>('[data-section="pools"] summary')!;
  await user.click(resources);
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALLOWLIST) }));
  const hosts = within(await screen.findByRole("group", { name: enSdkKeys.form.hosts }));
  await user.click(hosts.getByRole("checkbox", { name: /Build host/ }));
  await user.click(await screen.findByRole("checkbox", { name: /Build image/ }));
  await user.click(await screen.findByRole("checkbox", { name: /Build sign-in/ }));
  await user.click(resources);
  await user.click(pools);
  await user.click(screen.getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
  await user.click(await screen.findByRole("checkbox", { name: /Build pool/ }));
  await user.click(pools);
  const narrowedSummary = summaryNode?.textContent;
  expect(narrowedSummary).toContain("sandboxes:read");
  expect(narrowedSummary).not.toContain("pools:read");
  expect(narrowedSummary).toContain("1 selected pool");
  expect(narrowedSummary).not.toContain(enSdkKeys.poolMode.ALL_USABLE);
  expect(narrowedSummary).toContain(enAgents.consent.summary.noRenew);
  for (const label of ["Build host", "Build image", "Build sign-in", "Build pool"]) {
    expect(narrowedSummary).toContain(label);
  }
  for (const id of ["host-1", "revision-1", "login-1", "pool-1"]) {
    expect(narrowedSummary).toContain(id);
  }
  await user.click(allow);
  expect(await screen.findByText(enAgents.consent.refused.selection_invalid)).toBeTruthy();
  expect(screen.getByRole("checkbox", { name: /pools:read$/ }).getAttribute("aria-checked")).toBe(
    "false",
  );
  expect(summary()).toBe(summaryNode);
  expect(summary()?.textContent).toBe(narrowedSummary);

  act(() => {
    client.setQueryData(grantToolSignInsKey, {
      pages: [
        {
          items: [
            { id: "login-1", name: "Renamed build sign-in" },
            { id: "login-2", name: "Test sign-in" },
          ],
          nextCursor: null,
        },
      ],
      pageParams: [undefined],
    });
  });
  await waitFor(() => {
    expect(summary()?.textContent).toContain("Renamed build sign-in");
    expect(summary()?.textContent).toContain("login-1");
  });
  await user.click(resources);
  await user.click(hosts.getByRole("checkbox", { name: /Test host/ }));
  await user.click(hosts.getByRole("checkbox", { name: /Build host/ }));
  await user.click(screen.getByRole("checkbox", { name: /Test image/ }));
  await user.click(screen.getByRole("checkbox", { name: /Build image/ }));
  await user.click(screen.getByRole("checkbox", { name: /Test sign-in/ }));
  await user.click(screen.getByRole("checkbox", { name: /Renamed build sign-in/ }));
  await user.click(resources);
  await user.click(pools);
  await user.click(screen.getByRole("checkbox", { name: /Test pool/ }));
  await user.click(screen.getByRole("checkbox", { name: /Build pool/ }));
  await user.click(pools);
  const replacementSummary = summary()?.textContent;
  expect(replacementSummary).not.toContain("Build");
  for (const label of ["Test host", "Test image", "Test sign-in", "Test pool"]) {
    expect(replacementSummary).toContain(label);
  }
  for (const kind of ["host", "revision", "login", "pool"]) {
    expect(replacementSummary).toContain(`${kind}-2`);
    expect(replacementSummary).not.toContain(`${kind}-1`);
  }
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() => expect(fake.consent).toHaveBeenCalledTimes(2));
  for (const [index, [input]] of fake.consent.mock.calls.entries()) {
    expect(input).toMatchObject({
      accept: true,
      scope: "sandboxes:read",
      scopes: ["sandboxes:read"],
      resourceMode: "ALLOWLIST",
      hostIds: [`host-${index + 1}`],
      templateRevisionIds: [`revision-${index + 1}`],
      credentialIds: [`login-${index + 1}`],
      poolMode: "SELECTED",
      poolIds: [`pool-${index + 1}`],
      ownSandboxesOnly: true,
    });
  }
  await screen.findByText(enAgents.consent.refused.selection_invalid);
  expect(summary()?.textContent).toBe(replacementSummary);
  await user.click(resources);
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALL_OWNED) }));
  await user.click(pools);
  await user.click(screen.getByRole("radio", { name: enSdkKeys.poolMode.ALL_USABLE }));
  expect(summary()?.textContent).toContain(enAgents.consent.summary.allOwned);
  expect(summary()?.textContent).toContain(enSdkKeys.poolMode.ALL_USABLE);
  expect(summary()?.textContent).not.toContain("Test");
});

it("keeps loaded sign-in choices on transient failure and hides labels on access refusal", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  await mount("sandboxes:read", true, client);
  const user = userEvent.setup();
  await user.click(document.querySelector<HTMLElement>('[data-section="resources"] summary')!);
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALLOWLIST) }));
  await user.click(await screen.findByRole("checkbox", { name: /Build host/ }));
  await user.click(await screen.findByRole("checkbox", { name: /Build image/ }));
  const picker = within(await screen.findByRole("group", { name: enSdkKeys.form.logins }));
  await user.click(await picker.findByRole("checkbox", { name: "Build sign-in" }));

  fake.toolSignIns.mockRejectedValueOnce(new Error("temporarily unavailable"));
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["tool-sign-ins"] });
  });
  expect(await picker.findByText(enSdkKeys.form.loginsFailed)).toBeTruthy();
  expect(picker.getByRole("checkbox", { name: "Build sign-in" }).getAttribute("aria-checked")).toBe(
    "true",
  );
  expect(summary()?.textContent).toContain("Build sign-in");
  await user.click(picker.getByRole("button", { name: enCommon.actions.tryAgain }));
  await waitFor(() => expect(picker.queryByText(enSdkKeys.form.loginsFailed)).toBeNull());

  fake.toolSignIns.mockRejectedValueOnce({ code: "FORBIDDEN", status: 403 });
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["tool-sign-ins"] });
  });
  expect(await picker.findByText(enSdkKeys.form.loginsFailed)).toBeTruthy();
  expect(picker.queryByRole("checkbox", { name: "Build sign-in" })).toBeNull();
  expect(summary()?.textContent).not.toContain("Build sign-in");
  expect(summary()?.textContent).toContain("login-1");
  expect(client.getQueryData(grantToolSignInsKey)).toBeUndefined();
  fake.toolSignIns.mockRejectedValueOnce(new Error("retry temporarily unavailable"));
  await user.click(picker.getByRole("button", { name: enCommon.actions.tryAgain }));
  await waitFor(() => {
    expect(client.getQueryState(grantToolSignInsKey)?.error).toMatchObject({
      message: "retry temporarily unavailable",
    });
  });
  expect(picker.queryByRole("checkbox", { name: "Build sign-in" })).toBeNull();
  expect(summary()?.textContent).not.toContain("Build sign-in");
  expect(summary()?.textContent).toContain("login-1");
  await user.click(picker.getByRole("button", { name: enCommon.actions.tryAgain }));
  expect(
    (await picker.findByRole("checkbox", { name: "Build sign-in" })).getAttribute("aria-checked"),
  ).toBe("true");
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(fake.consent).toHaveBeenCalledWith(
      expect.objectContaining({ credentialIds: ["login-1"] }),
    ),
  );
});

it("never adopts refused sign-in pages cached by another picker", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const queryKey = ["tool-sign-ins"];
  client.setQueryData(queryKey, {
    pages: [{ items: [{ id: "login-1", name: "Stale sign-in" }], nextCursor: null }],
    pageParams: [undefined],
  });
  const refusal = { code: "FORBIDDEN", status: 403 };
  await expect(
    client.fetchQuery({
      queryKey,
      queryFn: async () => {
        throw refusal;
      },
    }),
  ).rejects.toBe(refusal);
  const transient = new Error("temporarily unavailable");
  await expect(
    client.fetchQuery({
      queryKey,
      queryFn: async () => {
        throw transient;
      },
    }),
  ).rejects.toBe(transient);
  expect(client.getQueryData(queryKey)).toBeDefined();
  fake.toolSignIns.mockRejectedValueOnce(transient);
  await mount("sandboxes:read", true, client);
  const user = userEvent.setup();
  await user.click(document.querySelector<HTMLElement>('[data-section="resources"] summary')!);
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALLOWLIST) }));
  const picker = within(await screen.findByRole("group", { name: enSdkKeys.form.logins }));
  expect(await picker.findByText(enSdkKeys.form.loginsFailed)).toBeTruthy();
  expect(picker.queryByRole("checkbox", { name: "Stale sign-in" })).toBeNull();
  await act(async () => {
    await client.invalidateQueries({ queryKey });
  });
  expect(await picker.findByRole("checkbox", { name: "Build sign-in" })).toBeTruthy();
  expect(picker.queryByRole("checkbox", { name: "Stale sign-in" })).toBeNull();
});

it("drops inactive resource filters from the summary and Allow payload", async () => {
  await mount("hosts:read");
  const user = userEvent.setup();
  await user.click(screen.getByRole("checkbox", { name: /hosts:read$/ }));
  await user.click(document.querySelector<HTMLElement>('[data-section="resources"] summary')!);
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALLOWLIST) }));
  await user.click(await screen.findByRole("checkbox", { name: /Build host/ }));
  expect(summary()?.textContent).toContain("1 host");
  expect(summary()?.textContent).toContain("Build host");
  await user.click(screen.getByRole("radio", { name: new RegExp(enSdkKeys.form.mode.ALL_OWNED) }));
  expect(summary()?.textContent).toContain(enAgents.consent.summary.allOwned);
  expect(summary()?.textContent).not.toContain("1 host");
  expect(summary()?.textContent).not.toContain("host-1");
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  expect(fake.consent).toHaveBeenCalledWith(
    expect.objectContaining({ scope: "hosts:read", resourceMode: "ALL_OWNED", hostIds: [] }),
  );
});

it("starts a replacement transaction with its own choices when an earlier denial is pending", async () => {
  let settle: (value: unknown) => void = () => {};
  fake.consent.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
  const replace = await mount();
  const user = userEvent.setup();
  await user.click(screen.getByRole("checkbox", { name: /hosts:read$/ }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.deny }));
  expect(fake.consent).toHaveBeenCalledExactlyOnceWith({ accept: false });
  replace("pools:read");
  await screen.findByRole("button", { name: enAgents.consent.allow });
  const replacement = summary()?.textContent;
  expect(replacement).toContain("pools:read");
  expect(replacement).not.toContain("hosts:read");
  expect(replacement).toContain(enAgents.consent.summary.noRenew);
  await act(async () => settle({ data: { redirect: false } }));
  expect(screen.queryByText(enAgents.consent.denied)).toBeNull();
  expect(summary()?.textContent).toBe(replacement);
  expect(fake.consent).toHaveBeenCalledOnce();
});
