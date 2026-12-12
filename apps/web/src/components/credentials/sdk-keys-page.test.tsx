import enValidation from "@wssp/locales/src/en-US/validation.json";
import { openSelect, selectOption } from "@/test/select-option";

vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  configure,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enDashboard from "@wssp/locales/src/en-US/dashboard.json";
import enSdkKeys from "@wssp/locales/src/en-US/sdkKeys.json";
import esAgents from "@wssp/locales/src/es-MX/agents.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esCredentials from "@wssp/locales/src/es-MX/credentials.json";
import esDashboard from "@wssp/locales/src/es-MX/dashboard.json";
import esSdkKeys from "@wssp/locales/src/es-MX/sdkKeys.json";
import { createInstance, type i18n as I18n } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * SDK keys page against a scripted fake server (real TanStack Query, i18n and
 * dialogs): scope dependency and allowlist rules block bad mints in the
 * browser, a minted key is revealed once and disposed, and revokes confirm.
 */

const server = vi.hoisted(() => ({
  keys: [] as Record<string, unknown>[],
  hosts: [] as Record<string, unknown>[],
  templates: [] as Record<string, unknown>[],
  pools: [] as Record<string, unknown>[],
  calls: [] as { procedure: string; input: unknown }[],
  listError: null as unknown,
  listProbeError: null as unknown,
  listProbeGate: null as Promise<void> | null,
  pickerError: null as unknown,
  pickerPageSize: 100,
  mintError: null as unknown,
  mintGate: null as Promise<void> | null,
  /** The next N revokes fail with a transport error. */
  revokeFailures: 0,
  secrets: [] as string[],
  seq: 0,
  allowNoExpiry: true,
  maxLifetimeDays: 90,
  policyError: null as unknown,
}));

const navigate = vi.hoisted(() => vi.fn());
/** The leave guard's last blocker options, and whether it reports a held navigation. */
const blocker = vi.hoisted(() => ({
  opts: null as null | {
    shouldBlockFn: () => boolean;
    enableBeforeUnload: () => boolean;
  },
  blocked: false,
  proceed: vi.fn(),
  reset: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));
vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => navigate,
  useBlocker: (opts: { shouldBlockFn: () => boolean; enableBeforeUnload: () => boolean }) => {
    blocker.opts = opts;
    return blocker.blocked
      ? { status: "blocked", proceed: blocker.proceed, reset: blocker.reset }
      : { status: "idle" };
  },
  Link: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a className={className}>{children}</a>
  ),
}));

const auth = vi.hoisted(() => ({ ownerId: "owner-1" as string | null }));
vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state:
      auth.ownerId === null
        ? { status: "anonymous" }
        : { status: "authenticated", session: { user: { id: auth.ownerId } } },
  }),
}));
vi.mock("@/utils/orpc", () => {
  const record = (procedure: string, input: unknown) => server.calls.push({ procedure, input });
  // Cursor-paged pickers: the cursor is the next row index; the page size is
  // `server.pickerPageSize` (the real procedure takes `limit`, at most 100).
  const picker = (procedure: string, rows: () => Record<string, unknown>[]) => ({
    key: () => [procedure],
    infiniteOptions: (options: {
      input: (cursor: string | undefined) => { limit: number; cursor?: string };
      initialPageParam: unknown;
      getNextPageParam: (page: { nextCursor: string | null }) => unknown;
    }) => ({
      queryKey: [procedure, "infinite"],
      initialPageParam: options.initialPageParam,
      getNextPageParam: options.getNextPageParam,
      queryFn: async ({ pageParam }: { pageParam: string | undefined }) => {
        const input = options.input(pageParam);
        record(procedure, input);
        if (server.pickerError && procedure !== "listPools") throw server.pickerError;
        const start = Number(input.cursor ?? 0);
        const size = Math.min(input.limit, server.pickerPageSize);
        const all = rows();
        return {
          items: structuredClone(all.slice(start, start + size)),
          nextCursor: start + size < all.length ? String(start + size) : null,
        };
      },
    }),
  });
  const mocked = {
    orpc: {
      settings: { getAll: { key: () => ["settings", "getAll"] } },
      sandboxPools: { listUsable: picker("listPools", () => server.pools) },
      logins: {
        listLogins: {
          infiniteOptions: (options: {
            initialPageParam: unknown;
            getNextPageParam: (page: { nextCursor: string | null }) => unknown;
          }) => ({
            queryKey: ["listLogins", "infinite"],
            initialPageParam: options.initialPageParam,
            getNextPageParam: options.getNextPageParam,
            queryFn: async () => ({
              items: [{ id: "cred_1", name: "work" }],
              nextCursor: null,
            }),
          }),
        },
      },
      sandboxHosts: { listHosts: picker("listHosts", () => server.hosts) },
      sandboxTemplates: {
        listRevisionChoices: picker("listRevisionChoices", () =>
          server.templates.map((row) => ({
            ...row,
            availability: row.availability ?? [{ hostId: row.sandboxHostId, status: "AVAILABLE" }],
          })),
        ),
      },
      sdkKeys: {
        list: {
          key: () => ["sdkKeys", "list"],
          infiniteOptions: (options: {
            input: (cursor: string | undefined) => unknown;
            initialPageParam: unknown;
            getNextPageParam: (page: { nextCursor: string | null }) => unknown;
          }) => ({
            queryKey: ["sdkKeys", "list", "infinite", options.input(undefined)],
            initialPageParam: options.initialPageParam,
            getNextPageParam: options.getNextPageParam,
            queryFn: async ({ pageParam }: { pageParam: string | undefined }) => {
              const input = options.input(pageParam) as { includeRevoked?: boolean };
              record("list", input);
              if (server.listError) throw server.listError;
              return {
                items: structuredClone(
                  server.keys.filter((key) => input.includeRevoked || key.revokedAt == null),
                ),
                nextCursor: null,
              };
            },
          }),
          queryOptions: ({ input }: { input: { limit: number; includeRevoked?: boolean } }) => ({
            queryKey: ["sdkKeys", "list", "probe", input],
            queryFn: async () => {
              record("listProbe", input);
              if (server.listProbeGate) await server.listProbeGate;
              if (server.listProbeError) throw server.listProbeError;
              return {
                items: structuredClone(
                  server.keys
                    .filter((key) => input.includeRevoked || key.revokedAt == null)
                    .slice(0, input.limit),
                ),
                nextCursor: null,
              };
            },
          }),
        },
        create: {
          call: async (input: Record<string, unknown>) => {
            record("create", input);
            if (server.mintGate) await server.mintGate;
            const error = server.mintError;
            server.mintError = null;
            if (error) throw error;
            server.seq += 1;
            const secret = `wssp_sdk_SECRET${server.seq}${"y".repeat(30)}`;
            server.secrets.push(secret);
            const key = {
              id: `key-${server.seq}`,
              name: input.name,
              resourceMode: input.resourceMode,
              scopes: input.scopes,
              lookupPrefix: `wssp_sdk_lookup${server.seq}`,
              lastUsedAt: null,
              revokedAt: null,
              expiresAt: input.expiresAt,
              maxLiveSandboxes: input.maxLiveSandboxes,
              requestsPerMinute: input.requestsPerMinute,
              createdAt: new Date(),
              hostAllowlist: (input.hostIds as string[]).map((id) => ({ id, slug: id, label: id })),
              revisionAllowlist: (input.templateRevisionIds as string[]).map((id) => ({
                id,
                label: id,
              })),
            };
            server.keys.unshift(key);
            return { key, secret };
          },
        },
        revoke: {
          call: async (input: { id: string }) => {
            record("revoke", input);
            if (server.revokeFailures > 0) {
              server.revokeFailures -= 1;
              throw Object.assign(new Error("network"), { code: "INTERNAL_SERVER_ERROR" });
            }
            const key = server.keys.find((row) => row.id === input.id && row.revokedAt == null);
            if (!key) throw Object.assign(new Error("SDK key not found."), { code: "NOT_FOUND" });
            key.revokedAt = new Date();
            return { ok: true };
          },
        },
      },
    },
  };
  return {
    orpc: {
      ...mocked.orpc,
      agentTokens: {
        ...mocked.orpc.sdkKeys,
        expiryPolicy: {
          queryOptions: () => ({
            queryKey: ["agentTokens", "expiryPolicy"],
            queryFn: async () => {
              if (server.policyError) throw server.policyError;
              return {
                allowNoExpiry: server.allowNoExpiry,
                maxLifetimeDays: server.maxLifetimeDays,
              };
            },
          }),
        },
      },
    },
  };
});

import enAgents from "@wssp/locales/src/en-US/agents.json";
import { ORPHAN_REVOKE_RETRY_MS } from "@/hooks/use-one-time-secret";
import { useOrphanCredentials } from "@/stores/orphan-credentials";
import { CredentialGrantEditor, ScopePicker, SdkKeysPage } from "./sdk-keys-page";

// Real dialogs and queries: under a loaded parallel run the default 1 s wait
// for async UI is too tight (a timing flake, not a behavior difference).
configure({ asyncUtilTimeout: 4_000 });
vi.setConfig({ testTimeout: 20_000 });

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["common", "dashboard", "sdkKeys", "credentials"],
    defaultNS: "common",
    resources: {
      "es-MX": {
        common: esCommon,
        dashboard: esDashboard,
        sdkKeys: esSdkKeys,
        agents: esAgents,
        credentials: esCredentials,
      },
      "en-US": {
        common: enCommon,
        validation: enValidation,
        dashboard: enDashboard,
        sdkKeys: enSdkKeys,
        agents: enAgents,
        credentials: enCredentials,
      },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

let client: QueryClient;
function mount(agent = false, agentDetails?: (showSetup: boolean) => ReactNode) {
  client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <SdkKeysPage lang="en-US" agent={agent} agentDetails={agentDetails} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

const calls = (procedure: string) => server.calls.filter((call) => call.procedure === procedure);
const dialog = () => screen.getByRole("dialog");
const row = (id: string) => document.querySelector<HTMLElement>(`li[data-credential-id="${id}"]`)!;
/** A scope checkbox: its accessible name is the human title, then the raw id. */
const scopeName = (scope: string) => new RegExp(`${scope}$`);
const scopeBox = (scope: string) =>
  within(dialog()).getByRole("checkbox", { name: scopeName(scope) });

/** Expands every collapsed Advanced section of the open create sheet. */
function expandSections() {
  for (const section of dialog().querySelectorAll("details")) section.open = true;
}

/** Picks Custom access and clears the preset's scopes, so a test picks its own. */
async function chooseCustom(user: ReturnType<typeof userEvent.setup>) {
  await user.click(within(dialog()).getByRole("radio", { name: /^Custom/ }));
  for (const box of within(dialog()).queryAllByRole("checkbox", { name: /:[a-z]+$/ }))
    if (box.getAttribute("aria-checked") === "true") await user.click(box);
  expandSections();
}

beforeEach(() => {
  server.allowNoExpiry = true;
  server.maxLifetimeDays = 90;
  server.policyError = null;
  server.pools = [];
  server.keys = [];
  server.hosts = [
    { id: "host-a", slug: "alpha", label: "Alpha", deletionRequestedAt: null },
    { id: "host-b", slug: "beta", label: "Beta", deletionRequestedAt: null },
    { id: "host-x", slug: "gone", label: "Gone", deletionRequestedAt: new Date() },
  ];
  server.templates = [
    { id: "tpl-a", slug: "ubuntu", label: "Ubuntu", sandboxHostId: "host-a", retiredAt: null },
    { id: "tpl-b", slug: "debian", label: "Debian", sandboxHostId: "host-b", retiredAt: null },
    { id: "tpl-old", slug: "old", label: "Old", sandboxHostId: "host-a", retiredAt: new Date() },
  ];
  server.calls = [];
  server.listError = null;
  server.listProbeError = null;
  server.listProbeGate = null;
  server.pickerError = null;
  server.pickerPageSize = 100;
  server.mintError = null;
  server.mintGate = null;
  auth.ownerId = "owner-1";
  useOrphanCredentials.getState().clear();
  server.revokeFailures = 0;
  server.secrets = [];
  server.seq = 0;
  navigate.mockReset();
  toast.success.mockReset();
  blocker.opts = null;
  blocker.blocked = false;
  blocker.proceed.mockReset();
  blocker.reset.mockReset();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/**
 * Releases a gated mint on fake time, so the orphan revoke retry waits
 * (`ORPHAN_REVOKE_RETRY_MS`) are skipped instead of slept through.
 */
async function releaseOnFakeTime(release: () => void) {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  await act(async () => {
    release();
  });
}

/** Elapses every orphan revoke retry wait. */
async function elapseRevokeRetries() {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ORPHAN_REVOKE_RETRY_MS.reduce((sum, ms) => sum + ms, 0));
  });
}

async function openMint(user: ReturnType<typeof userEvent.setup>, name = "ci", custom = true) {
  await user.click(await screen.findByRole("button", { name: enSdkKeys.mint.action }));
  await user.type(within(dialog()).getByLabelText(enCredentials.form.name), name);
  if (custom) await chooseCustom(user);
}

const submit = (user: ReturnType<typeof userEvent.setup>) =>
  user.click(within(dialog()).getByRole("button", { name: enSdkKeys.mint.submit }));

describe("SDK key mint limits", () => {
  const labels = enSdkKeys.form.keyLimits;

  it("omits both limits on a default mint", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user, "default", false);
    expect(within(dialog()).getByLabelText(labels.maxLiveSandboxes.label)).toHaveProperty(
      "value",
      "",
    );
    expect(within(dialog()).getByLabelText(labels.requestsPerMinute.label)).toHaveProperty(
      "value",
      "",
    );
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")[0]?.input).not.toHaveProperty("maxLiveSandboxes");
    expect(calls("create")[0]?.input).not.toHaveProperty("requestsPerMinute");
  });

  it("validates both limits inline, maps the server cap to the rate field, and shows saved values", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user, "service", false);
    const live = within(dialog()).getByLabelText(labels.maxLiveSandboxes.label);
    const rate = within(dialog()).getByLabelText(labels.requestsPerMinute.label);
    await user.type(live, "1001");
    await user.type(rate, "1.5");
    await submit(user);
    expect(within(dialog()).getByText(labels.maxLiveSandboxes.invalid)).toBeTruthy();
    expect(within(dialog()).getByText(labels.requestsPerMinute.invalid)).toBeTruthy();
    expect(calls("create")).toHaveLength(0);
    await waitFor(() => expect(document.activeElement).toBe(live));

    await user.clear(live);
    await user.type(live, "50");
    await user.clear(rate);
    await user.type(rate, "3001");
    server.mintError = { status: 400, data: { code: "sdk_key.rate_limit_above_max" } };
    await submit(user);
    expect(await within(dialog()).findByText(labels.requestsPerMinute.aboveMax)).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(rate));

    await user.clear(rate);
    await user.type(rate, "3002");
    expect(within(dialog()).queryByText(labels.requestsPerMinute.aboveMax)).toBeNull();
    server.mintError = {
      status: 400,
      data: { code: "sdk_key.rate_limit_above_max", maxRequestsPerMinute: 750 },
    };
    await submit(user);
    const capMessage = labels.requestsPerMinute.aboveMaxWithLimit.replace("{{maximum}}", "750");
    expect(await within(dialog()).findByText(capMessage)).toBeTruthy();

    await user.clear(rate);
    await user.type(rate, "750");
    expect(within(dialog()).queryByText(capMessage)).toBeNull();
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create").at(-1)?.input).toMatchObject({
      maxLiveSandboxes: 50,
      requestsPerMinute: 750,
    });
    expect(await screen.findByText("Up to 50 live sandboxes")).toBeTruthy();
    expect(screen.getByText("750 requests per minute")).toBeTruthy();
  });

  it("does not expose either input on the agent mint form", async () => {
    const user = userEvent.setup();
    mount(true);
    await user.click(await screen.findByRole("button", { name: enAgents.mint.action }));
    await within(dialog()).findByLabelText(enCredentials.form.name);
    expect(within(dialog()).queryByLabelText(labels.maxLiveSandboxes.label)).toBeNull();
    expect(within(dialog()).queryByLabelText(labels.requestsPerMinute.label)).toBeNull();
  });
});

describe("sdk key list", () => {
  it("a failed first load shows a retry that recovers", async () => {
    server.listError = new Error("network");
    const user = userEvent.setup();
    mount();
    const retry = await screen.findByRole("button", { name: enCommon.actions.tryAgain });
    expect(screen.getByText(enDashboard.list.loadFailed)).toBeTruthy();
    server.listError = null;
    await user.click(retry);
    expect(await screen.findByText(enSdkKeys.empty.title)).toBeTruthy();
  });

  it("shows scopes, restriction, last use and expiry, and no digest", async () => {
    const now = Date.now();
    server.keys = [
      {
        id: "key-z",
        name: "ci key",
        resourceMode: "ALLOWLIST",
        poolMode: "ALL_USABLE",
        poolIds: [],
        scopes: ["sandboxes:read", "sandboxes:create", "sandboxes:manage", "sandboxes:destroy"],
        lookupPrefix: "wssp_sdk_abcdefghijkl",
        lastUsedAt: new Date(now - 2 * 3_600_000),
        revokedAt: null,
        expiresAt: new Date(now - 60_000),
        createdAt: new Date(now - 86_400_000),
        hostAllowlist: [{ id: "host-a", slug: "desk-01", label: "Desk" }],
        revisionAllowlist: [
          { id: "tpl-a", label: "ubuntu-24.04" },
          { id: "tpl-b", label: "debian-13" },
        ],
        secretDigest: "DIGEST-NOT-SHOWN",
      },
    ];
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    const key = row("key-z");
    expect(within(key).getByText("wssp_sdk_abcdefghijkl…")).toBeTruthy();
    expect(
      [...key.querySelectorAll("[data-scope]")].map((node) => node.getAttribute("data-scope")),
    ).toEqual(["sandboxes:read", "sandboxes:create", "sandboxes:manage", "sandboxes:destroy"]);
    // Human titles first; the raw id stays on hover.
    expect([...key.querySelectorAll("[data-scope]")].map((node) => node.textContent)).toEqual([
      enSdkKeys.scopeTitle.sandboxes.read,
      enSdkKeys.scopeTitle.sandboxes.create,
      enSdkKeys.scopeTitle.sandboxes.manage,
      enSdkKeys.scopeTitle.sandboxes.destroy,
    ]);
    // M7-S11: the allowlist names each host and template, not just counts.
    expect(key.querySelector("[data-allowlist=hosts]")?.textContent).toBe("Hosts: Desk (desk-01)");
    expect(key.querySelector("[data-allowlist=templates]")?.textContent).toBe(
      "Template revisions: ubuntu-24.04 · tpl-a and debian-13 · tpl-b",
    );
    expect(key.querySelector("[data-last-used]")?.textContent).toBe("2 hours ago");
    expect(key.querySelector("[data-expiry]")?.textContent).toBe(enCredentials.dates.expired);
    expect(key.getAttribute("data-expired")).toBe("true");
    expect(document.body.innerHTML).not.toContain("DIGEST-NOT-SHOWN");
  });

  it("a preset key leads with its preset and count and folds its chips; a Custom key shows every permission", async () => {
    const { presetScopes } = await import("@/lib/credential-rules");
    const now = Date.now();
    const base = {
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      lookupPrefix: "wssp_sdk_abcdefghijkl",
      lastUsedAt: null,
      revokedAt: null,
      expiresAt: null,
      createdAt: new Date(now - 86_400_000),
      hostAllowlist: [],
      revisionAllowlist: [],
    };
    const run = presetScopes("runSandboxes");
    server.keys = [
      { ...base, id: "key-run", name: "run key", scopes: [...run] },
      {
        ...base,
        id: "key-custom",
        name: "custom key",
        scopes: [...run, "hosts:read", "hosts:execute", "sandboxes:connect"],
      },
    ];
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    const preset = row("key-run");
    const summary = preset.querySelector<HTMLElement>("[data-scope-summary]")!;
    expect(summary.dataset.scopeSummary).toBe("runSandboxes");
    expect(summary.textContent).toContain(
      `${enSdkKeys.form.preset.runSandboxes.title} · ${run.length} permissions`,
    );
    expect(summary.textContent).toContain(enSdkKeys.form.preset.runSandboxes.description);
    // Every chip is still there, behind a closed disclosure that names the count.
    const details = preset.querySelector<HTMLDetailsElement>("[data-scope-details]")!;
    expect(details.open).toBe(false);
    expect(details.querySelector("summary")?.textContent).toBe(
      `Show all ${run.length} permissions`,
    );
    expect(
      [...details.querySelectorAll("[data-scope]")].map((node) => node.getAttribute("data-scope")),
    ).toEqual(run);
    // Custom (here: host access and CLI shells) keeps every permission in view.
    const custom = row("key-custom");
    expect(custom.querySelector<HTMLElement>("[data-scope-summary]")?.dataset.scopeSummary).toBe(
      "custom",
    );
    expect(custom.querySelector("[data-scope-summary]")?.textContent).toContain(
      `${enSdkKeys.form.preset.custom.title} · ${run.length + 3} permissions`,
    );
    expect(custom.querySelector("[data-scope-details]")).toBeNull();
    for (const scope of ["hosts:execute", "sandboxes:connect"]) {
      const chip = custom.querySelector(`[data-scope="${scope}"]`);
      expect(chip?.closest("details")).toBeNull();
    }
    expect(within(custom).getByText(enSdkKeys.scopeTitle.hosts.execute)).toBeTruthy();
    expect(within(custom).getByText(enSdkKeys.scopeTitle.sandboxes.connect)).toBeTruthy();
    // Reach is labelled: resources, pools and other sandboxes.
    expect(within(preset).getByText(enSdkKeys.list.allOwned)).toBeTruthy();
    expect(within(preset).getByText(enSdkKeys.poolMode.ALL_USABLE)).toBeTruthy();
    expect(within(preset).getByText(enSdkKeys.list.otherSandboxes)).toBeTruthy();
  });

  it("marks a CLI-login key and shows its live-sandbox limit; a dashboard key shows neither", async () => {
    const now = Date.now();
    const base = {
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      scopes: ["sandboxes:read"],
      lastUsedAt: null,
      revokedAt: null,
      expiresAt: new Date(now + 86_400_000),
      createdAt: new Date(now - 86_400_000),
      hostAllowlist: [],
      revisionAllowlist: [],
    };
    server.keys = [
      {
        ...base,
        id: "key-cli",
        name: "wssp login",
        lookupPrefix: "wssp_sdk_cliloginkey1",
        origin: "CLI_LOGIN",
        maxLiveSandboxes: 3,
      },
      {
        ...base,
        id: "key-dash",
        name: "dashboard key",
        lookupPrefix: "wssp_sdk_dashboardk1",
        origin: "DASHBOARD",
        maxLiveSandboxes: null,
      },
    ];
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    const cli = row("key-cli");
    expect(within(cli).getByText(enSdkKeys.list.cliLogin)).toBeTruthy();
    expect(cli.querySelector("[data-max-live-sandboxes]")?.textContent).toBe(
      "Up to 3 live sandboxes",
    );
    const dashboard = row("key-dash");
    expect(within(dashboard).queryByText(enSdkKeys.list.cliLogin)).toBeNull();
    expect(dashboard.querySelector("[data-max-live-sandboxes]")).toBeNull();
  });
});

describe("scope dependency validation", () => {
  it("a scope that grants nothing alone is flagged and cannot be submitted", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("operations:cancel"));
    expect(dialog().querySelector('[data-scope-needs="operations:cancel"]')).not.toBeNull();
    await submit(user);
    expect((await within(dialog()).findByRole("alert")).textContent).toContain(
      enCredentials.draft.unusableScopes,
    );
    expect(calls("create")).toHaveLength(0);
    // A discovery scope now supplies LIST_PROCESSES cancellation authority.
    await user.click(scopeBox("commands:read"));
    expect(dialog().querySelector('[data-scope-needs="commands:read"]')).toBeNull();
    expect(dialog().querySelector('[data-scope-needs="operations:cancel"]')).toBeNull();
    await user.click(scopeBox("operations:read"));
    await user.click(scopeBox("commands:execute"));
    expect(dialog().querySelector("[data-scope-needs]")).toBeNull();
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")).toHaveLength(1);
    // Sent in canonical order, with no allowlists for an all-owned key.
    expect(calls("create")[0]?.input).toMatchObject({
      name: "ci",
      scopes: ["commands:read", "commands:execute", "operations:read", "operations:cancel"],
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      hostIds: [],
      templateRevisionIds: [],
    });
  });

  it("no scopes cannot be submitted", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await submit(user);
    expect((await within(dialog()).findByRole("alert")).textContent).toContain(
      enCredentials.draft.noScopes,
    );
    expect(calls("create")).toHaveLength(0);
  });
});

describe("resource allowlists", () => {
  it("pages hosts and active templates with Load more instead of stopping at one page", async () => {
    server.pickerPageSize = 1;
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("sandboxes:create"));
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" });
    expect(within(dialog()).queryByRole("checkbox", { name: "Beta (beta)" })).toBeNull();
    // Templates are requested as active only (the server refuses retired ones).
    expect(calls("listRevisionChoices")[0]?.input).toMatchObject({ limit: 100, hostIds: [] });
    await user.click(within(dialog()).getByRole("button", { name: enSdkKeys.form.moreHosts }));
    await user.click(await within(dialog()).findByRole("checkbox", { name: "Beta (beta)" }));
    expect(calls("listHosts").map((call) => call.input)).toEqual([
      { limit: 100, cursor: undefined },
      { limit: 100, cursor: "1" },
    ]);
    // Beta's template is on the second template page.
    expect(within(dialog()).queryByRole("checkbox", { name: /Debian \(debian\)/ })).toBeNull();
    await user.click(within(dialog()).getByRole("button", { name: enSdkKeys.form.moreTemplates }));
    await user.click(await within(dialog()).findByRole("checkbox", { name: /Debian \(debian\)/ }));
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")[0]?.input).toMatchObject({
      hostIds: ["host-b"],
      templateRevisionIds: ["tpl-b"],
    });
  });

  it("a server refusal of the template/host pairing is explained and reloads the pickers", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("sandboxes:create"));
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    await user.click(await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" }));
    await user.click(within(dialog()).getByRole("checkbox", { name: /Ubuntu \(ubuntu\)/ }));
    const before = calls("listRevisionChoices").length;
    server.mintError = Object.assign(new Error("off host"), {
      code: "BAD_REQUEST",
      data: { code: "sdk_key.template_not_on_selected_host" },
    });
    await submit(user);
    expect((await within(dialog()).findByRole("alert")).textContent).toBe(
      enCredentials.problem.templateOffHost,
    );
    await waitFor(() => expect(calls("listRevisionChoices").length).toBeGreaterThan(before));
    expect(screen.queryByText(enCredentials.reveal.onceWarning)).toBeNull();
  });

  it("offers only selectable hosts and their active templates, and needs both", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("sandboxes:create"));
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    await user.click(within(dialog()).getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
    await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" });
    expect(within(dialog()).queryByRole("checkbox", { name: "Gone (gone)" })).toBeNull();
    expect(within(dialog()).getByText(enSdkKeys.form.pickHostFirst)).toBeTruthy();
    await submit(user);
    const alert = await within(dialog()).findByRole("alert");
    expect(alert.textContent).toContain(enCredentials.draft.noHosts);
    expect(alert.textContent).toContain(enCredentials.draft.noTemplates);
    await user.click(within(dialog()).getByRole("checkbox", { name: "Alpha (alpha)" }));
    // Only Alpha's active template; never Beta's or a retired one.
    expect(within(dialog()).getByRole("checkbox", { name: /Ubuntu \(ubuntu\)/ })).toBeTruthy();
    expect(within(dialog()).queryByRole("checkbox", { name: /Debian \(debian\)/ })).toBeNull();
    expect(within(dialog()).queryByRole("checkbox", { name: "Old (old)" })).toBeNull();
    await user.click(within(dialog()).getByRole("checkbox", { name: /Ubuntu \(ubuntu\)/ }));
    // Deselecting the host drops its template: the pair must stay consistent.
    await user.click(within(dialog()).getByRole("checkbox", { name: "Alpha (alpha)" }));
    await user.click(within(dialog()).getByRole("checkbox", { name: "Beta (beta)" }));
    await submit(user);
    expect((await within(dialog()).findByRole("alert")).textContent).toContain(
      enCredentials.draft.noTemplates,
    );
    expect(calls("create")).toHaveLength(0);
    await user.click(within(dialog()).getByRole("checkbox", { name: /Debian \(debian\)/ }));
    await selectOption(
      user,
      within(dialog()).getByLabelText(enCredentials.form.expiry),
      enCredentials.expiry.never,
    );
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")[0]?.input).toEqual({
      name: "ci",
      scopes: ["sandboxes:create"],
      ownSandboxesOnly: false,
      resourceMode: "ALLOWLIST",
      poolMode: "SELECTED",
      poolIds: [],
      hostIds: ["host-b"],
      templateRevisionIds: ["tpl-b"],
      expiresAt: null,
    });
  });

  it("a failed resource load shows a retry and blocks an allowlist mint", async () => {
    server.pickerError = new Error("network");
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("sandboxes:read"));
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    expect((await within(dialog()).findAllByText(enSdkKeys.form.resourcesFailed))[0]).toBeTruthy();
    await submit(user);
    await within(dialog()).findByRole("alert");
    expect(calls("create")).toHaveLength(0);
    server.pickerError = null;
    await user.click(within(dialog()).getByRole("button", { name: enCommon.actions.tryAgain }));
    expect(await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" })).toBeTruthy();
  });
});

describe("one-time reveal", () => {
  it("mint → inline reveal → copy → done disposes the key; Escape cannot lose it; a remount cannot show it", async () => {
    const user = userEvent.setup();
    const view = mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    const before = Date.now();
    await submit(user);
    // M7-S4: the dialog closes; the key is shown inline on the page.
    await screen.findByText(enCredentials.reveal.onceWarning);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const panel = document.querySelector<HTMLElement>("[data-one-time-secret]")!;
    expect(panel.closest("[role=dialog]")).toBeNull();
    const sent = calls("create")[0]?.input as { expiresAt: Date };
    // Default expiry: 90 days from submit.
    expect(sent.expiresAt.getTime()).toBeGreaterThanOrEqual(before + 90 * 86_400_000);
    const secret = server.secrets[0]!;
    expect(document.body.innerHTML).not.toContain(secret);
    await user.click(within(panel).getByRole("button", { name: enCredentials.reveal.show }));
    expect(within(panel).getByText(secret)).toBeTruthy();
    await user.click(within(panel).getByRole("button", { name: enCredentials.reveal.copy }));
    expect(await navigator.clipboard.readText()).toBe(secret);
    const caches = () =>
      JSON.stringify([
        client
          .getQueryCache()
          .getAll()
          .map((query) => query.state),
        client
          .getMutationCache()
          .getAll()
          .map((mutation) => mutation.state),
      ]);
    expect(caches()).not.toContain(secret);
    // A stray Escape does not dismiss it; no second mint while it is shown.
    await user.keyboard("{Escape}");
    expect(within(panel).getByText(secret)).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: enSdkKeys.mint.action }) as HTMLButtonElement).disabled,
    ).toBe(true);
    await user.click(within(panel).getByRole("button", { name: enCredentials.reveal.done }));
    expect(document.querySelector("[data-one-time-secret]")).toBeNull();
    expect(document.body.innerHTML).not.toContain(secret);
    await waitFor(() => expect(row("key-1")).toBeTruthy());
    view.unmount();
    mount();
    await waitFor(() => expect(row("key-1")).toBeTruthy());
    expect(document.body.innerHTML).not.toContain(secret);
    expect(caches()).not.toContain(secret);
  });

  it("pagehide while the mint is in flight discards it and revokes the key", async () => {
    let release!: () => void;
    server.mintGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    await submit(user);
    await waitFor(() => expect(calls("create")).toHaveLength(1));
    act(() => {
      window.dispatchEvent(new Event("pagehide"));
    });
    await act(async () => {
      release();
    });
    await waitFor(() => expect(calls("revoke")).toHaveLength(1));
    expect(calls("revoke")[0]?.input).toEqual({ id: "key-1" });
    expect(document.querySelector("[data-one-time-secret]")).toBeNull();
    expect(document.body.innerHTML).not.toContain(server.secrets[0]!);
  });

  it("a failed orphan revoke is retried, then reported with a manual revoke", async () => {
    let release!: () => void;
    server.mintGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.revokeFailures = 3;
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    await submit(user);
    await user.click(within(dialog()).getByRole("button", { name: enCommon.actions.cancel }));
    await releaseOnFakeTime(release);
    await elapseRevokeRetries();
    const alert = await waitFor(() => {
      const found = document.querySelector<HTMLElement>('[data-orphan-id="key-1"]');
      if (!found) throw new Error("no orphan alert");
      return found;
    });
    expect(calls("revoke")).toHaveLength(3);
    await user.click(within(alert).getByRole("button", { name: enCredentials.orphan.retry }));
    await waitFor(() => expect(document.querySelector("[data-orphan-id]")).toBeNull());
    expect(server.keys[0]?.revokedAt).not.toBeNull();
  });

  it("a failed orphan revoke after leaving the page is shown again on return, holding no secret", async () => {
    let release!: () => void;
    server.mintGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.revokeFailures = 3;
    const user = userEvent.setup();
    const view = mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    await submit(user);
    await user.click(within(dialog()).getByRole("button", { name: enCommon.actions.cancel }));
    view.unmount();
    await releaseOnFakeTime(release);
    await elapseRevokeRetries();
    await waitFor(() => expect(useOrphanCredentials.getState().entries).toHaveLength(1));
    const { entries } = useOrphanCredentials.getState();
    expect(entries).toEqual([
      { ownerId: "owner-1", scope: "sdkKey", id: "key-1", label: expect.any(String) },
    ]);
    for (const entry of entries)
      for (const value of Object.values(entry)) expect(typeof value).toBe("string");
    expect(JSON.stringify(entries)).not.toContain(server.secrets[0]!);
    mount();
    const alert = await waitFor(() => {
      const found = document.querySelector<HTMLElement>('[data-orphan-id="key-1"]');
      if (!found) throw new Error("no orphan alert");
      return found;
    });
    await user.click(within(alert).getByRole("button", { name: enCredentials.orphan.retry }));
    await waitFor(() => expect(document.querySelector("[data-orphan-id]")).toBeNull());
    expect(server.keys[0]?.revokedAt).not.toBeNull();
    expect(useOrphanCredentials.getState().entries).toEqual([]);
  });

  it("a refused mint is explained and retrying works", async () => {
    server.mintError = Object.assign(new Error("One or more hosts are not owned"), {
      code: "FORBIDDEN",
    });
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    await submit(user);
    expect((await within(dialog()).findByRole("alert")).textContent).toBe(
      enCredentials.problem.forbidden,
    );
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")).toHaveLength(2);
    expect(navigate).not.toHaveBeenCalled();
  });

  it("a forced-2FA refusal on mint redirects to Security settings", async () => {
    server.mintError = Object.assign(new Error("Two-factor authentication setup is required."), {
      code: "FORBIDDEN",
      data: { code: "auth.two_factor_required" },
    });
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("hosts:read"));
    await submit(user);
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith({
        to: "/$lang/settings/security",
        params: { lang: "en-US" },
      }),
    );
  });
});

describe("revoking an SDK key", () => {
  it("needs confirmation, then revokes and refetches", async () => {
    server.keys = [
      {
        id: "key-z",
        name: "ci key",
        resourceMode: "ALL_OWNED",
        poolMode: "ALL_USABLE",
        poolIds: [],
        scopes: ["hosts:read"],
        lookupPrefix: "wssp_sdk_abcdefghijkl",
        lastUsedAt: null,
        revokedAt: null,
        expiresAt: null,
        createdAt: new Date(),
        hostAllowlist: [],
        revisionAllowlist: [],
      },
    ];
    const user = userEvent.setup();
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    const trigger = within(row("key-z")).getByRole("button", { name: "Revoke key: ci key" });
    expect(trigger.textContent).toBe("Revoke key");
    await user.click(trigger);
    const confirm = await screen.findByRole("alertdialog");
    // The name to type is shown above the field, never as a placeholder.
    expect(
      within(confirm).getByLabelText(enSdkKeys.revoke.typePrompt).getAttribute("placeholder"),
    ).toBeNull();
    expect(confirm.querySelector("[data-confirm-token]")?.textContent).toContain("ci key");
    expect(within(confirm).getByText("Revoke ci key?")).toBeTruthy();
    expect(calls("revoke")).toHaveLength(0);
    // Object-qualified in the dialog as on the row: "Revoke key".
    const action = within(confirm).getByRole("button", { name: "Revoke key" });
    expect((action as HTMLButtonElement).disabled).toBe(true);
    await user.type(within(confirm).getByLabelText(enSdkKeys.revoke.typePrompt), "wrong");
    expect((action as HTMLButtonElement).disabled).toBe(true);
    await user.clear(within(confirm).getByLabelText(enSdkKeys.revoke.typePrompt));
    await user.type(within(confirm).getByLabelText(enSdkKeys.revoke.typePrompt), "ci key");
    await user.click(action);
    await waitFor(() =>
      expect(calls("revoke")).toEqual([{ procedure: "revoke", input: { id: "key-z" } }]),
    );
    // The key is gone from the active list, and the empty state says why.
    expect(await screen.findByText(enSdkKeys.emptyActive.title)).toBeTruthy();
    expect(screen.queryByText(enSdkKeys.empty.title)).toBeNull();
    expect(toast.success).toHaveBeenCalledWith(enSdkKeys.revoke.done);
    // The filtered empty state resets the filter itself.
    await user.click(screen.getByRole("button", { name: "Show revoked" }));
    const revoked = await waitFor(() => {
      const found = row("key-z");
      if (!found) throw new Error("no revoked row");
      return found;
    });
    expect(revoked.getAttribute("data-revoked")).toBe("true");
    expect(within(revoked).getByText(enSdkKeys.list.revoked)).toBeTruthy();
    expect(within(revoked).queryByRole("button", { name: /Revoke/ })).toBeNull();
  });

  it("a list refused by forced 2FA redirects to Security settings", async () => {
    server.listError = Object.assign(new Error("2FA"), {
      code: "FORBIDDEN",
      data: { code: "auth.two_factor_required" },
    });
    mount();
    await act(async () => undefined);
    await waitFor(() => expect(navigate).toHaveBeenCalledTimes(1));
  });
});

it("mints selected pool grants alongside independent host/revision grants with a paged picker", async () => {
  server.pools = [
    { id: "pool-a", slug: "a", label: "Pool A" },
    { id: "pool-b", slug: "b", label: "Pool B" },
  ];
  server.pickerPageSize = 1;
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(scopeBox("sandboxes:create"));
  await user.click(scopeBox("pools:read"));
  await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
  await user.click(within(dialog()).getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
  await within(dialog()).findByRole("checkbox", { name: /Pool A \(a\)/ });
  expect(within(dialog()).queryByRole("checkbox", { name: /Pool B \(b\)/ })).toBeNull();
  await user.click(within(dialog()).getByRole("button", { name: "Load more pools" }));
  await user.click(await within(dialog()).findByRole("checkbox", { name: /Pool B \(b\)/ }));
  await user.click(within(dialog()).getByRole("checkbox", { name: "Alpha (alpha)" }));
  await user.click(within(dialog()).getByRole("checkbox", { name: /Ubuntu \(ubuntu\)/ }));
  await submit(user);
  await screen.findByText(enCredentials.reveal.onceWarning);
  expect(calls("create")[0]?.input).toMatchObject({
    poolIds: ["pool-b"],
    hostIds: ["host-a"],
    templateRevisionIds: ["tpl-a"],
  });
});

it("distinguishes same-label exact revisions and verified/pending selected-host associations", async () => {
  server.templates = [
    {
      id: "rev-exact-1",
      slug: "ubuntu",
      label: "Ubuntu",
      retiredAt: null,
      availability: [{ hostId: "host-a", status: "AVAILABLE" }],
    },
    {
      id: "rev-exact-2",
      slug: "ubuntu",
      label: "Ubuntu",
      retiredAt: null,
      availability: [{ hostId: "host-a", status: "PENDING" }],
    },
  ];
  server.pools = [{ id: "pool-exact", slug: "lab", label: "Lab" }];
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(scopeBox("sandboxes:create"));
  await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
  await user.click(await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" }));
  const verified = within(dialog()).getByRole("checkbox", {
    name: /Ubuntu.*rev-exact-1.*Alpha.*Verified image/,
  });
  const pending = within(dialog()).getByRole("checkbox", {
    name: /Ubuntu.*rev-exact-2.*Alpha.*Verification pending/,
  });
  expect(verified.closest("label")?.className).toContain("min-h-11");
  await user.click(pending);
  await user.click(within(dialog()).getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
  await user.click(within(dialog()).getByRole("checkbox", { name: /Lab.*pool-exact/ }));
  await submit(user);
  await waitFor(() => expect(calls("create")).toHaveLength(1));
  expect(calls("create")[0]?.input).toMatchObject({
    hostIds: ["host-a"],
    templateRevisionIds: ["rev-exact-2"],
    poolIds: ["pool-exact"],
  });
  expect(await screen.findByText(enCredentials.reveal.onceWarning)).toBeTruthy();
  expect(row("key-1").querySelector("[data-allowlist=templates]")?.textContent).toContain(
    "rev-exact-2",
  );
});

it("does not mint with a selected pool removed from the loaded choices", async () => {
  server.pools = [{ id: "pool-a", slug: "a", label: "Pool A" }];
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(scopeBox("sandboxes:create"));
  const form = within(dialog());
  await user.click(form.getByRole("radio", { name: /Only selected hosts/ }));
  await user.click(await form.findByRole("checkbox", { name: "Alpha (alpha)" }));
  await user.click(form.getByRole("checkbox", { name: /Ubuntu.*tpl-a/ }));
  await user.click(form.getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
  await user.click(await form.findByRole("checkbox", { name: /Pool A/ }));
  server.pools = [];
  await act(() => client.invalidateQueries({ queryKey: ["listPools"] }));
  await submit(user);
  expect(await form.findByText(enCredentials.draft.unknownPool)).toBeTruthy();
  expect(calls("create")).toHaveLength(0);
});

it("mints the selected seven-day expiry instead of the default ninety days", async () => {
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(scopeBox("hosts:read"));
  await selectOption(
    user,
    within(dialog()).getByLabelText(enCredentials.form.expiry),
    enCredentials.expiry["7d"],
  );
  expect(within(dialog()).getByLabelText(enCredentials.form.expiry).textContent).toContain(
    enCredentials.expiry["7d"],
  );
  const before = Date.now();
  await submit(user);
  await screen.findByText(enCredentials.reveal.onceWarning);
  const sent = calls("create")[0]?.input as { expiresAt: Date };
  expect(sent.expiresAt.getTime()).toBeGreaterThanOrEqual(before + 7 * 86400000);
  expect(sent.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 7 * 86400000);
});

it("identifies owned pools in both selected grants and revision discovery", async () => {
  server.pools = [{ id: "pool-owned", slug: "owned", label: "My pool" }];
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(within(dialog()).getByRole("radio", { name: enSdkKeys.poolMode.SELECTED }));
  await within(dialog()).findByText(enSdkKeys.form.ownedPool);
  await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
  const picker = within(dialog()).getByRole("combobox", {
    name: enSdkKeys.poolMode.revisionContext,
  });
  expect(picker.textContent).toContain("Choose a pool (optional)");
  const popup = await openSelect(user, picker);
  const ownedPool = await popup.findByRole("option", { name: /My pool/ });
  expect(ownedPool.textContent).toContain(enSdkKeys.form.ownedPool);
  await user.click(ownedPool);
  expect(picker.textContent).toContain("My pool");
  await selectOption(user, picker, enSdkKeys.poolMode.choosePool);
  expect(picker.textContent).toContain(enSdkKeys.poolMode.choosePool);
});

it("mints own-sandboxes-only when the checkbox is selected", async () => {
  const user = userEvent.setup();
  mount();
  await openMint(user);
  await user.click(scopeBox("sandboxes:read"));
  const ownOnly = within(dialog()).getByRole("checkbox", { name: enSdkKeys.form.ownSandboxesOnly });
  expect(ownOnly.getAttribute("aria-checked")).toBe("false");
  await user.click(ownOnly);
  await submit(user);
  await screen.findByText(enCredentials.reveal.onceWarning);
  expect(calls("create")[0]?.input).toMatchObject({ ownSandboxesOnly: true });
});

it("uses the deployment expiry policy for agent tokens and submits own-only by default", async () => {
  const user = userEvent.setup();
  mount(true, (open) => <details data-agent-setup="" open={open} />);
  await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
  await user.type(await within(dialog()).findByLabelText(enCredentials.form.name), "helper");
  await chooseCustom(user);
  expect(
    within(dialog())
      .getByRole("checkbox", { name: enSdkKeys.form.ownSandboxesOnly })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect(within(dialog()).getByLabelText(enCredentials.form.expiry).textContent).toContain(
    enCredentials.expiry["90d"],
  );
  await user.click(scopeBox("hosts:read"));
  await user.click(within(dialog()).getByLabelText(enCredentials.form.expiry));
  // The select's popup renders asynchronously: wait for it before asserting its options.
  expect(await screen.findByRole("option", { name: enAgents.expiry.never })).toBeTruthy();
  expect(screen.queryByRole("option", { name: enCredentials.expiry["365d"] })).toBeNull();
  await user.click(screen.getByRole("option", { name: enCredentials.expiry["30d"] }));
  await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
  await screen.findByText(enCredentials.reveal.onceWarning);
  expect(document.querySelector<HTMLDetailsElement>("[data-agent-setup]")?.open).toBe(true);
  expect(calls("create")[0]?.input).toMatchObject({
    ownSandboxesOnly: true,
    expiresAt: expect.any(Date),
  });
  const input = calls("create")[0]?.input as { expiresAt: Date };
  expect(input.expiresAt.getTime() - Date.now()).toBeGreaterThan(29 * 86400000);
});

it("shows the active agent-token cap refusal", async () => {
  server.mintError = { code: "CONFLICT", data: { code: "agent_token.limit" } };
  const user = userEvent.setup();
  mount(true);
  await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
  await user.type(await within(dialog()).findByLabelText(enCredentials.form.name), "helper");
  await chooseCustom(user);
  await user.click(scopeBox("hosts:read"));
  await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
  expect(await screen.findByText(enCredentials.problem.agentLimit)).toBeTruthy();
});

it("offers only requested scopes in the shared scope picker", async () => {
  const change = vi.fn();
  render(
    <I18nextProvider i18n={i18n}>
      <ScopePicker offered={["hosts:read", "hosts:execute"]} value={[]} onChange={change} />
    </I18nextProvider>,
  );
  expect(screen.getAllByRole("checkbox")).toHaveLength(2);
  expect(screen.queryByRole("checkbox", { name: scopeName("sandboxes:destroy") })).toBeNull();
  await userEvent.setup().click(screen.getByRole("checkbox", { name: scopeName("hosts:execute") }));
  expect(change).toHaveBeenCalledWith(["hosts:execute"]);
});

it("consent defaults host scopes off and own-only on, submits a subset, and can deny without a valid form", async () => {
  const onConsent = vi.fn();
  const deny = vi.fn();
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <CredentialGrantEditor
          lang="en-US"
          mode="consent"
          consentName="client"
          requestedScopes={["hosts:read", "hosts:execute", "sandboxes:read"]}
          onConsent={onConsent}
          onClose={deny}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  expect(
    screen.getByRole("checkbox", { name: scopeName("hosts:execute") }).getAttribute("aria-checked"),
  ).toBe("false");
  expect(
    screen.getByRole("checkbox", { name: scopeName("hosts:read") }).getAttribute("aria-checked"),
  ).toBe("false");
  expect(
    screen
      .getByRole("checkbox", { name: enSdkKeys.form.ownSandboxesOnly })
      .getAttribute("aria-checked"),
  ).toBe("true");
  await user.click(screen.getByRole("checkbox", { name: scopeName("hosts:read") }));
  await user.click(screen.getByRole("checkbox", { name: scopeName("sandboxes:read") }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.allow }));
  await waitFor(() =>
    expect(onConsent).toHaveBeenCalledWith(
      expect.objectContaining({ scopes: ["hosts:read"], ownSandboxesOnly: true }),
      false,
    ),
  );
  await user.click(screen.getByRole("checkbox", { name: scopeName("hosts:read") }));
  await user.click(screen.getByRole("button", { name: enAgents.consent.deny }));
  expect(deny).toHaveBeenCalledOnce();
});

it("only offers no expiry when allowed, warns, and lists Never expires after mint", async () => {
  const user = userEvent.setup();
  mount(true);
  await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
  await user.type(await within(dialog()).findByLabelText(enCredentials.form.name), "helper");
  await chooseCustom(user);
  await user.click(scopeBox("hosts:read"));
  await selectOption(
    user,
    within(dialog()).getByLabelText(enCredentials.form.expiry),
    enAgents.expiry.never,
  );
  expect(within(dialog()).getByText(enAgents.expiry.warning)).toBeTruthy();
  await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
  await screen.findByText(enCredentials.reveal.onceWarning);
  expect(calls("create")[0]?.input).toMatchObject({ expiresAt: null });
  await screen.findByText(enCredentials.dates.noExpiry);
});

it("filters presets, hides no expiry when disabled, and submits a bounded custom date", async () => {
  server.allowNoExpiry = false;
  server.maxLifetimeDays = 7;
  const user = userEvent.setup();
  mount(true);
  await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
  await user.type(await within(dialog()).findByLabelText(enCredentials.form.name), "helper");
  await chooseCustom(user);
  await user.click(scopeBox("hosts:read"));
  await user.click(within(dialog()).getByLabelText(enCredentials.form.expiry));
  // Wait for the asynchronously rendered popup, so the absent options are checked on an open list.
  const custom = await screen.findByRole("option", { name: enAgents.expiry.custom });
  expect(screen.queryByRole("option", { name: enAgents.expiry.never })).toBeNull();
  expect(screen.queryByRole("option", { name: enCredentials.expiry["30d"] })).toBeNull();
  expect(screen.queryByRole("option", { name: enCredentials.expiry["90d"] })).toBeNull();
  await user.click(custom);
  const input = within(dialog()).getByLabelText(enAgents.expiry.customDate) as HTMLInputElement;
  expect(input.type).toBe("date");
  const { localDateInputValue, latestAgentTokenCustomDate } = await import(
    "@/lib/agent-token-expiry"
  );
  expect(input.min).toBe(localDateInputValue(new Date()));
  expect(input.max).toBe(localDateInputValue(latestAgentTokenCustomDate(new Date(), 7)));
  await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
  expect(calls("create")).toHaveLength(0);
  expect(await within(dialog()).findByText(enAgents.expiry.invalid)).toBeTruthy();
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.change(input, { target: { value: input.max } });
  await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
  await screen.findByText(enCredentials.reveal.onceWarning);
  const sent = calls("create")[0]?.input as { expiresAt: Date };
  expect(sent.expiresAt.getTime()).toBeGreaterThan(Date.now());
  expect(sent.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 7 * 86_400_000);
  expect(sent.expiresAt.getHours()).toBe(23);
});

it("marks an existing no-expiry agent token as blocked by policy, without hiding or revoking it", async () => {
  const now = Date.now();
  const base = {
    resourceMode: "ALL_OWNED",
    poolMode: "ALL_USABLE",
    poolIds: [],
    scopes: ["hosts:read"],
    lastUsedAt: null,
    revokedAt: null,
    createdAt: new Date(now - 86_400_000),
    hostAllowlist: [],
    revisionAllowlist: [],
    ownSandboxesOnly: true,
  };
  server.keys = [
    {
      ...base,
      id: "agent-never",
      name: "never",
      lookupPrefix: "wssp_agent_neverneverne",
      expiresAt: null,
      blockedByPolicy: true,
    },
    {
      ...base,
      id: "agent-dated",
      name: "dated",
      lookupPrefix: "wssp_agent_datedatedate",
      expiresAt: new Date(now + 7 * 86_400_000),
      blockedByPolicy: false,
    },
  ];
  mount(true);
  await screen.findByText("wssp_agent_neverneverne…");
  const blocked = row("agent-never");
  expect(blocked.getAttribute("data-blocked-by-policy")).toBe("true");
  expect(within(blocked).getByText(enAgents.expiry.blockedByPolicy)).toBeTruthy();
  expect(within(blocked).getByRole("button", { name: "Revoke token: never" })).toBeTruthy();
  const dated = row("agent-dated");
  expect(dated.getAttribute("data-blocked-by-policy")).toBeNull();
  expect(within(dated).queryByText(enAgents.expiry.blockedByPolicy)).toBeNull();
});

it("revoking an agent token says the agent token was revoked", async () => {
  server.keys = [
    {
      id: "agent-z",
      name: "ci agent",
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      scopes: ["hosts:read"],
      lookupPrefix: "wssp_agent_abcdefghijkl",
      lastUsedAt: null,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 7 * 86_400_000),
      createdAt: new Date(),
      hostAllowlist: [],
      revisionAllowlist: [],
      ownSandboxesOnly: true,
      blockedByPolicy: false,
    },
  ];
  const user = userEvent.setup();
  mount(true);
  await screen.findByText("wssp_agent_abcdefghijkl…");
  await user.click(within(row("agent-z")).getByRole("button", { name: "Revoke token: ci agent" }));
  const confirm = await screen.findByRole("alertdialog");
  // The dialog speaks of a token, not a key.
  expect(within(confirm).getByText(enAgents.revoke.description)).toBeTruthy();
  await user.type(within(confirm).getByLabelText(enAgents.revoke.typePrompt), "ci agent");
  await user.click(within(confirm).getByRole("button", { name: "Revoke token" }));
  await waitFor(() => expect(toast.success).toHaveBeenCalledWith(enAgents.revoke.done));
  expect(toast.success).not.toHaveBeenCalledWith(enSdkKeys.revoke.done);
  await user.click(screen.getByRole("button", { name: enCredentials.filter.all }));
  const revoked = await waitFor(() => {
    const found = row("agent-z");
    if (!found) throw new Error("no revoked row");
    return found;
  });
  expect(within(revoked).getByText(enAgents.revoke.badge)).toBeTruthy();
});

it("the agent form uses credential wording in both locales", async () => {
  for (const [lang, agents, sdk, credentials] of [
    ["en-US", enAgents, enSdkKeys, enCredentials],
    ["es-MX", esAgents, esSdkKeys, esCredentials],
  ] as const) {
    await i18n.changeLanguage(lang);
    mount(true);
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: agents.mint.action }));
    expect(within(dialog()).getByText(lang === "en-US" ? "Credential" : "Credencial")).toBeTruthy();
    expect(
      within(dialog()).getByText(
        lang === "en-US" ? "What every credential needs." : "Lo que toda credencial necesita.",
      ),
    ).toBeTruthy();
    expect(within(dialog()).getByText(sdk.form.sections.limitsHint)).toBeTruthy();
    expandSections();
    expect(within(dialog()).getByText(sdk.poolMode.immutable)).toBeTruthy();
    expect(within(dialog()).getByText(sdk.form.ownSandboxesOnlyHint)).toBeTruthy();
    for (const text of [
      sdk.form.sections.limitsHint,
      sdk.poolMode.immutable,
      sdk.form.ownSandboxesOnlyHint,
    ]) {
      expect(text).toMatch(lang === "en-US" ? /credential/i : /credencial/i);
      expect(text).not.toMatch(lang === "en-US" ? /\bkeys?\b/i : /\bclaves?\b/i);
    }
    const checkWording = (text: string) => {
      expect(text).toMatch(lang === "en-US" ? /credential|token/i : /credencial|token/i);
      expect(text).not.toMatch(lang === "en-US" ? /\bkeys?\b/i : /\bclaves?\b/i);
      expect(within(dialog()).getByText(text)).toBeTruthy();
    };
    await user.click(
      within(dialog()).getByRole("radio", { name: new RegExp(`^${sdk.form.preset.custom.title}`) }),
    );
    checkWording(sdk.scope.webhooks.write);
    checkWording(sdk.scope.credentials.use);
    await user.click(scopeBox("credentials:use"));
    await user.click(scopeBox("commands:execute"));
    checkWording(sdk.form.credentialsUseDisclosure);
    await user.click(
      within(dialog()).getByRole("radio", { name: new RegExp(`^${sdk.form.mode.ALLOWLIST}`) }),
    );
    checkWording(sdk.form.loginsRequired);
    await user.type(within(dialog()).getByLabelText(credentials.form.name), "helper");
    await user.click(within(dialog()).getByRole("button", { name: agents.mint.submit }));
    checkWording(credentials.draft.credentialsUseNeedsLogins);
    await user.click(scopeBox("credentials:use"));
    checkWording(sdk.form.loginsHint);
    cleanup();
  }
  await i18n.changeLanguage("en-US");
});

it("agent mint refusals use credential wording in both locales", async () => {
  for (const [lang, agents, credentials] of [
    ["en-US", enAgents, enCredentials],
    ["es-MX", esAgents, esCredentials],
  ] as const) {
    await i18n.changeLanguage(lang);
    for (const [code, message] of [
      ["sdk_key.credentials_use_needs_logins", credentials.problem.credentialsUseNeedsLogins],
      ["sdk_key.webhooks_requires_all_owned", credentials.problem.webhooksRequireAllOwned],
    ] as const) {
      server.mintError = { code: "BAD_REQUEST", data: { code } };
      mount(true);
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: agents.mint.action }));
      await user.type(await within(dialog()).findByLabelText(credentials.form.name), "helper");
      await user.click(within(dialog()).getByRole("button", { name: agents.mint.submit }));
      expect(await within(dialog()).findByText(message)).toBeTruthy();
      expect(message).toMatch(lang === "en-US" ? /credential|token/i : /credencial|token/i);
      expect(message).not.toMatch(lang === "en-US" ? /\bkeys?\b/i : /\bclaves?\b/i);
      cleanup();
    }
  }
  await i18n.changeLanguage("en-US");
});

it("uses the masculine revoked badge for an agent token in Spanish", async () => {
  await i18n.changeLanguage("es-MX");
  server.keys = [
    {
      id: "agent-es",
      name: "agent",
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      scopes: ["hosts:read"],
      lookupPrefix: "wssp_agent_spanish",
      lastUsedAt: null,
      revokedAt: new Date(),
      expiresAt: null,
      createdAt: new Date(),
      hostAllowlist: [],
      revisionAllowlist: [],
      ownSandboxesOnly: true,
      blockedByPolicy: false,
    },
  ];
  mount(true);
  await userEvent
    .setup()
    .click(await screen.findByRole("button", { name: esCredentials.filter.all }));
  await screen.findByText("wssp_agent_spanish…");
  expect(within(row("agent-es")).getByText(esAgents.revoke.badge)).toBeTruthy();
  expect(within(row("agent-es")).queryByText(esSdkKeys.list.revoked)).toBeNull();
  await i18n.changeLanguage("en-US");
});

describe("setup:write scope", () => {
  it("the SDK key form never offers it", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    expect(within(dialog()).queryByRole("checkbox", { name: scopeName("setup:write") })).toBeNull();
    expect(dialog().querySelector('[data-scope-group="setup"]')).toBeNull();
  });

  it("the agent-token form offers it after templates with its hint, never preselected, and mints it only when ticked", async () => {
    const user = userEvent.setup();
    mount(true);
    await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
    await user.type(await within(dialog()).findByLabelText(enCredentials.form.name), "setup");
    // Full access, carried into Custom, still leaves it off.
    await user.click(within(dialog()).getByRole("radio", { name: /^Full access/ }));
    await user.click(within(dialog()).getByRole("radio", { name: /^Custom/ }));
    expect(scopeBox("templates:write").getAttribute("aria-checked")).toBe("true");
    expect(scopeBox("setup:write").getAttribute("aria-checked")).toBe("false");
    await chooseCustom(user);
    const box = scopeBox("setup:write");
    const group = dialog().querySelector<HTMLElement>('[data-scope-group="setup"]')!;
    expect([...group.querySelectorAll("[role=checkbox]")]).toEqual([box]);
    expect(group.previousElementSibling?.getAttribute("data-scope-group")).toBe("templates");
    expect(group.querySelector('[data-scope-group-hint="setup"]')?.textContent).toBe(
      enSdkKeys.scopeGroupHint.setup,
    );
    await user.click(box);
    expect(dialog().querySelector('[data-scope-needs="setup:write"]')?.textContent).toBe(
      enSdkKeys.scopeNeeds.setup.write,
    );
    await user.click(scopeBox("pools:read"));
    expect(dialog().querySelector('[data-scope-needs="setup:write"]')).toBeNull();
    await user.click(within(dialog()).getByRole("button", { name: enAgents.mint.submit }));
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect((calls("create")[0]?.input as { scopes: string[] } | undefined)?.scopes).toEqual([
      "pools:read",
      "setup:write",
    ]);
  });
});

describe("sandboxes:connect scope", () => {
  it("the SDK key form offers it alone in its own described group, never preselected, and mints it only when ticked", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    const box = scopeBox("sandboxes:connect");
    expect(box.getAttribute("aria-checked")).toBe("false");
    const group = dialog().querySelector<HTMLElement>('[data-scope-group="connect"]')!;
    expect([...group.querySelectorAll("[role=checkbox]")]).toEqual([box]);
    expect(within(group).getByText(enSdkKeys.scopeGroup.connect)).toBeTruthy();
    expect(group.querySelector('[data-scope-group-hint="connect"]')?.textContent).toBe(
      enSdkKeys.scopeGroupHint.connect,
    );
    // Selecting every sandbox scope in its group still leaves connect off.
    const sandboxes = dialog().querySelector<HTMLElement>('[data-scope-group="sandboxes"]')!;
    expect(
      within(sandboxes).queryByRole("checkbox", { name: scopeName("sandboxes:connect") }),
    ).toBeNull();
    await user.click(scopeBox("sandboxes:read"));
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect((calls("create")[0]?.input as { scopes: string[] } | undefined)?.scopes).not.toContain(
      "sandboxes:connect",
    );
  });

  it("ticking it mints it", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user);
    await user.click(scopeBox("sandboxes:connect"));
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect((calls("create")[0]?.input as { scopes: string[] } | undefined)?.scopes).toContain(
      "sandboxes:connect",
    );
  });

  it("the agent-token form and the shared picker's default never offer it", async () => {
    const user = userEvent.setup();
    mount(true);
    await user.click(screen.getByRole("button", { name: enAgents.mint.action }));
    await within(dialog()).findByLabelText(enCredentials.form.name);
    await chooseCustom(user);
    expect(within(dialog()).getAllByRole("checkbox", { name: /:[a-z]+$/ }).length).toBeGreaterThan(
      0,
    );
    expect(
      within(dialog()).queryByRole("checkbox", { name: scopeName("sandboxes:connect") }),
    ).toBeNull();
    expect(dialog().querySelector('[data-scope-group="connect"]')).toBeNull();
    cleanup();
    render(
      <I18nextProvider i18n={i18n}>
        <ScopePicker
          offered={["sandboxes:read", "sandboxes:connect"]}
          value={[]}
          onChange={vi.fn()}
        />
      </I18nextProvider>,
    );
    expect(screen.getAllByRole("checkbox")).toHaveLength(1);
    expect(screen.queryByRole("checkbox", { name: scopeName("sandboxes:connect") })).toBeNull();
  });

  it("a key that can connect shows its last connect; agent tokens and keys without the scope do not", async () => {
    const now = Date.now();
    const base = {
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      poolIds: [],
      lastUsedAt: null,
      revokedAt: null,
      expiresAt: null,
      createdAt: new Date(now - 86_400_000),
      hostAllowlist: [],
      revisionAllowlist: [],
      origin: "DASHBOARD",
    };
    server.keys = [
      {
        ...base,
        id: "key-connected",
        name: "ci",
        lookupPrefix: "wssp_sdk_connected01",
        scopes: ["sandboxes:connect"],
        lastConnectAt: new Date(now - 3 * 3_600_000),
      },
      {
        ...base,
        id: "key-never",
        name: "ci 2",
        lookupPrefix: "wssp_sdk_neverconn01",
        scopes: ["sandboxes:connect"],
        lastConnectAt: null,
      },
      {
        ...base,
        id: "key-plain",
        name: "reader",
        lookupPrefix: "wssp_sdk_plainreader",
        scopes: ["sandboxes:read"],
        lastConnectAt: null,
      },
    ];
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    expect(row("key-connected").querySelector("[data-last-connect]")?.textContent).toBe(
      "3 hours ago",
    );
    expect(row("key-never").querySelector("[data-last-connect]")?.textContent).toBe(
      enCredentials.dates.noRecentConnect,
    );
    expect(row("key-plain").querySelector("[data-last-connect]")).toBeNull();
  });
});

describe("create form (design-review2 #1, #21)", () => {
  it("an empty submit shows inline errors and focuses Name; once corrected, Create sends the request and the key is shown", async () => {
    const user = userEvent.setup();
    mount();
    await user.click(await screen.findByRole("button", { name: enSdkKeys.mint.action }));
    await chooseCustom(user);
    await submit(user);
    const name = within(dialog()).getByLabelText(enCredentials.form.name);
    expect(name.getAttribute("aria-invalid")).toBe("true");
    // focusFirstInvalidField moves focus one animation frame after the submit.
    await waitFor(() => expect(document.activeElement).toBe(name));
    // Each error sits under its own field, not in a list at the bottom.
    expect(
      document.getElementById(name.getAttribute("aria-describedby")!.split(" ").at(-1)!)
        ?.textContent,
    ).toContain(enCredentials.draft.nameRequired);
    const firstScope = within(dialog()).getAllByRole("checkbox", { name: /:[a-z]+$/ })[0]!;
    expect(firstScope.getAttribute("aria-invalid")).toBe("true");
    expect(
      document.getElementById(firstScope.getAttribute("aria-describedby")!.split(" ").at(-1)!)
        ?.textContent,
    ).toBe(enCredentials.draft.noScopes);
    expect(calls("create")).toHaveLength(0);
    // Correct both, press Create again: the request goes out.
    await user.type(name, "ci");
    await user.click(scopeBox("sandboxes:read"));
    expect(name.getAttribute("aria-invalid")).toBeNull();
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")).toHaveLength(1);
    expect(calls("create")[0]?.input).toMatchObject({ name: "ci", scopes: ["sandboxes:read"] });
  });

  it("starts from the Run sandboxes preset; Read-only sends exactly its scopes", async () => {
    const { presetScopes } = await import("@/lib/credential-rules");
    const user = userEvent.setup();
    mount();
    await openMint(user, "reader", false);
    const run = within(dialog()).getByRole("radio", { name: /^Run sandboxes/ });
    expect(run.getAttribute("aria-checked")).toBe("true");
    // Presets hide the per-scope list; Custom shows it.
    expect(dialog().querySelector("[data-scope-picker]")).toBeNull();
    await user.click(within(dialog()).getByRole("radio", { name: /^Read-only/ }));
    expect(dialog().querySelector("[data-sheet-status]")?.textContent).toBe(
      `${enSdkKeys.form.preset.readOnly.title} · 7 permissions`,
    );
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(calls("create")[0]?.input).toMatchObject({
      name: "reader",
      scopes: presetScopes("readOnly"),
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
    });
  });

  it("a problem inside a collapsed section opens it and focuses the field", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user, "ci", false);
    expandSections();
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    const resources = dialog().querySelector<HTMLDetailsElement>('[data-section="resources"]')!;
    resources.open = false;
    await submit(user);
    // focusFirstInvalidField opens the section and focuses one frame later.
    await waitFor(() => expect(resources.open).toBe(true));
    const focused = document.activeElement as HTMLElement;
    expect(focused.getAttribute("aria-invalid")).toBe("true");
    expect(resources.contains(focused)).toBe(true);
    expect(within(resources).getByRole("alert").textContent).toContain(
      enCredentials.draft.noTemplates,
    );
    expect(calls("create")).toHaveLength(0);
  });

  it("says the name limit instead of cutting the name off", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user, "x".repeat(121), false);
    const name = within(dialog()).getByLabelText(enCredentials.form.name) as HTMLInputElement;
    expect(name.value).toHaveLength(121);
    expect(within(dialog()).getByText("Up to 120 characters (121/120).")).toBeTruthy();
    await submit(user);
    expect(name.getAttribute("aria-invalid")).toBe("true");
    expect(within(dialog()).getByText(enCredentials.draft.nameTooLong)).toBeTruthy();
    expect(calls("create")).toHaveLength(0);
  });

  it("asks before leaving while a new key is shown, and not after it is saved", async () => {
    const user = userEvent.setup();
    mount();
    await openMint(user, "ci", false);
    expect(blocker.opts?.shouldBlockFn()).toBe(false);
    await submit(user);
    await screen.findByText(enCredentials.reveal.onceWarning);
    expect(blocker.opts?.shouldBlockFn()).toBe(true);
    expect(blocker.opts?.enableBeforeUnload()).toBe(true);
    await user.click(screen.getByRole("button", { name: enCredentials.reveal.done }));
    expect(blocker.opts?.shouldBlockFn()).toBe(false);
    expect(blocker.opts?.enableBeforeUnload()).toBe(false);
  });

  it("a held navigation shows the leave confirmation; Stay keeps the page", async () => {
    const { SecretLeaveGuard } = await import("./credential-parts");
    blocker.blocked = true;
    render(
      <I18nextProvider i18n={i18n}>
        <SecretLeaveGuard active />
      </I18nextProvider>,
    );
    const confirm = await screen.findByRole("alertdialog");
    expect(within(confirm).getByText(enCredentials.leave.title)).toBeTruthy();
    await userEvent
      .setup()
      .click(within(confirm).getByRole("button", { name: enCredentials.leave.stay }));
    expect(blocker.reset).toHaveBeenCalled();
    expect(blocker.proceed).not.toHaveBeenCalled();
  });
});

describe("use this key (design-review2 #5)", () => {
  it("the page shows the API base URL, SDK and CLI snippets and guide paths, never a key", async () => {
    mount();
    const block = await waitFor(() => {
      const found = document.querySelector<HTMLDetailsElement>("[data-use-sdk-key]");
      if (!found) throw new Error("no block");
      return found;
    });
    // Reference material: titled, and open while the account has no key yet.
    expect(within(block).getByText("How to use an SDK key")).toBeTruthy();
    await waitFor(() => expect(block.open).toBe(true));
    const origin = window.location.origin;
    expect(within(block).getByText(`${origin}/v1`)).toBeTruthy();
    expect(block.textContent).toContain(
      `curl -fsS -H "Authorization: Bearer $WSSP_SDK_KEY" ${origin}/v1/key`,
    );
    expect(block.textContent).toContain(`createWsspClient({ baseUrl: "${origin}"`);
    expect(block.textContent).toContain("/install.sh | sh");
    expect(block.textContent).toContain(`wssp login --server ${origin}`);
    // No docs base in tests: the guide links to the repository's docs.
    expect(block.querySelector('[data-docs-link="sdkKeys"]')?.getAttribute("href")).toBe(
      "https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/guide/auth-planes.md#sdk-plane",
    );
    expect(block.textContent).not.toContain("wssp_sdk_");
  });

  it("follows a newly shown key, and the agent-token page does not show it", async () => {
    const user = userEvent.setup();
    const view = mount();
    await openMint(user, "ci", false);
    await submit(user);
    const panel = await waitFor(() => {
      const found = document.querySelector<HTMLElement>("[data-one-time-secret]");
      if (!found) throw new Error("no panel");
      return found;
    });
    const block = document.querySelector<HTMLDetailsElement>("[data-use-sdk-key]")!;
    expect(block.open).toBe(true);
    expect(panel.compareDocumentPosition(block) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(document.querySelectorAll("[data-use-sdk-key]")).toHaveLength(1);
    expect(block.textContent).not.toContain(server.secrets[0]!);
    view.unmount();
    mount(true);
    await waitFor(() => expect(row("key-1")).toBeTruthy());
    expect(document.querySelector("[data-use-sdk-key]")).toBeNull();
  });
});

describe("cycle 5: settings copy and disclosure", () => {
  it.each([
    { agent: false, labels: enSdkKeys },
    { agent: true, labels: enAgents },
  ])(
    "waits for and retries the revoked-credential probe ($labels.title)",
    async ({ agent, labels }) => {
      const probe = Promise.withResolvers<void>();
      server.listProbeGate = probe.promise;
      server.listProbeError = new Error("Request failed");
      const user = userEvent.setup();
      mount(agent);
      await waitFor(() => expect(calls("listProbe")).toHaveLength(1));
      expect(screen.queryByText(labels.empty.title)).toBeNull();
      expect(screen.queryByText(labels.emptyActive.title)).toBeNull();
      probe.resolve();
      const retry = await screen.findByRole("button", { name: enCommon.actions.tryAgain });
      expect(screen.queryByText(labels.empty.title)).toBeNull();
      server.listProbeError = null;
      await user.click(retry);
      expect(await screen.findByText(labels.empty.title)).toBeTruthy();
      expect(calls("listProbe")).toHaveLength(2);
    },
  );

  it("an empty allowlist reads None, never a dangling colon", async () => {
    server.keys = [
      {
        id: "key-n",
        name: "narrow",
        resourceMode: "ALLOWLIST",
        poolMode: "SELECTED",
        poolAllowlist: [],
        scopes: ["sandboxes:read"],
        lookupPrefix: "wssp_sdk_abcdefghijkl",
        lastUsedAt: null,
        revokedAt: null,
        expiresAt: null,
        createdAt: new Date(),
        hostAllowlist: [],
        revisionAllowlist: [],
      },
    ];
    mount();
    await screen.findByRole("list", { name: enSdkKeys.title });
    const key = row("key-n");
    expect(key.querySelector("[data-allowlist=hosts]")?.textContent).toBe("Hosts: None");
    expect(key.querySelector("[data-allowlist=templates]")?.textContent).toBe(
      "Template revisions: None",
    );
    expect(key.querySelector("[data-allowlist=pools]")?.textContent).toBe("Pools: None");
  });

  it("the CLI hint sits below the page heading on SDK keys only", async () => {
    const view = mount();
    const heading = await screen.findByRole("heading", { level: 1, name: enSdkKeys.title });
    const hint = document.querySelector<HTMLElement>("[data-cli-hint]")!;
    expect(hint.textContent).toContain(enSdkKeys.cliHint);
    expect(heading.compareDocumentPosition(hint) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    view.unmount();
    mount(true);
    await screen.findByRole("heading", { level: 1, name: enAgents.title });
    expect(document.querySelector("[data-cli-hint]")).toBeNull();
  });

  it("the first-use empty state creates a key itself", async () => {
    const user = userEvent.setup();
    mount();
    await screen.findByText(enSdkKeys.empty.title);
    const create = screen.getAllByRole("button", { name: enSdkKeys.mint.action });
    expect(create).toHaveLength(2);
    await user.click(create[1]!);
    expect(within(dialog()).getByRole("button", { name: "Create SDK key" })).toBeTruthy();
  });

  it("the closed Resources section names what is selected by type", async () => {
    server.hosts = [{ id: "host-a", slug: "alpha", label: "Alpha" }];
    const user = userEvent.setup();
    mount();
    await openMint(user);
    const summary = () =>
      dialog().querySelector('[data-section="resources"] [data-slot="advanced-section-summary"]')
        ?.textContent;
    expect(summary()).toBe(enSdkKeys.form.mode.ALL_OWNED);
    await user.click(within(dialog()).getByRole("radio", { name: /Only selected hosts/ }));
    expect(summary()).toBe("Only selected resources (none chosen)");
    await user.click(await within(dialog()).findByRole("checkbox", { name: "Alpha (alpha)" }));
    expect(summary()).toBe("1 host");
    await user.click(await within(dialog()).findByRole("checkbox", { name: "work" }));
    expect(summary()).toBe("1 host · 1 tool sign-in");
  });

  it("warns about host access whenever a host scope is selected, in the consent form too", async () => {
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nextProvider i18n={i18n}>
          <CredentialGrantEditor
            lang="en-US"
            mode="consent"
            consentName="client"
            requestedScopes={["hosts:read", "hosts:execute", "hosts:files"]}
            onConsent={vi.fn()}
            onClose={vi.fn()}
          />
        </I18nextProvider>
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    const warning = () => document.querySelector("[data-host-scope-warning]");
    expect(warning()).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: scopeName("hosts:files") }));
    expect(warning()?.textContent).toBe(enSdkKeys.form.hostScopeWarning);
    expect(warning()?.textContent).not.toMatch(/\bnode\b/);
    // Layer 1: never inside a collapsed section.
    expect(warning()?.closest("details")).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: scopeName("hosts:files") }));
    expect(warning()).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: scopeName("hosts:execute") }));
    expect(warning()).toBeTruthy();
  });

  it("a failed agent expiry policy load keeps the sheet closable by name", async () => {
    server.policyError = new Error("network");
    const user = userEvent.setup();
    mount(true);
    await screen.findByRole("heading", { level: 1, name: enAgents.title });
    await user.click(screen.getAllByRole("button", { name: enAgents.mint.action })[0]!);
    const sheet = await screen.findByRole("dialog");
    expect(within(sheet).getByText(enAgents.mint.title)).toBeTruthy();
    await user.click(within(sheet).getByRole("button", { name: enCommon.actions.close }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    server.policyError = null;
  });
});

it("refuses a key name containing a direction control", async () => {
  const user = userEvent.setup();
  mount();
  await openMint(user, "ci", false);
  fireEvent.change(within(dialog()).getByLabelText(enCredentials.form.name), {
    target: { value: "a\u202eb" },
  });
  await submit(user);
  expect(await within(dialog()).findByText(/U\+202E/)).toBeTruthy();
  expect(calls("create")).toHaveLength(0);
});
