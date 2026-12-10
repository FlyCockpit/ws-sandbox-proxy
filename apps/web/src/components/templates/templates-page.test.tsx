import { selectChoices, selectOption } from "@/test/select-option";

vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

// @vitest-environment jsdom

import { onlineManager, QueryClient, QueryClientProvider } from "@tanstack/react-query";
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
import enDashboard from "@wssp/locales/src/en-US/dashboard.json";
import enErrors from "@wssp/locales/src/en-US/errors.json";
import enHosts from "@wssp/locales/src/en-US/hosts.json";
import enTemplates from "@wssp/locales/src/en-US/templates.json";
import esCommon from "@wssp/locales/src/es-MX/common.json";
import esDashboard from "@wssp/locales/src/es-MX/dashboard.json";
import esErrors from "@wssp/locales/src/es-MX/errors.json";
import esHosts from "@wssp/locales/src/es-MX/hosts.json";
import esTemplates from "@wssp/locales/src/es-MX/templates.json";
import { createInstance, type i18n as I18n } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Templates page against a scripted fake server (real TanStack Query, i18n and
 * dialogs): the register form refuses bad drafts in the browser, an image
 * check is visibly pending until the host answers, a refused image registers
 * nothing, a template on an unreachable host never reads as available, and
 * archive needs confirmation and explains an in-use refusal.
 */

const FP = `sha256:${"ab".repeat(32)}`;

const server = vi.hoisted(() => ({
  templates: [] as Record<string, unknown>[],
  revisions: null as Record<string, unknown>[] | null,
  availability: [] as Record<string, unknown>[],
  pageSize: 100,
  availabilityError: null as unknown,
  availabilityGate: null as Promise<void> | null,
  hosts: [] as Record<string, unknown>[],
  calls: [] as { procedure: string; input: unknown }[],
  listError: null as unknown,
  hostsError: null as unknown,
  createError: null as unknown,
  retireError: null as unknown,
  retireRevisionError: null as unknown,
  pruneError: null as unknown,
  deleteError: null as unknown,
  /** When set, createTemplate waits for this promise before answering. */
  createGate: null as Promise<void> | null,
  /** When set, listHosts waits for this promise before answering. */
  hostsGate: null as Promise<void> | null,
  imageMode: "off" as "off" | "s3",
  /** The latest build each template's empty-state note reads. */
  latestBuild: null as Record<string, unknown> | null,
  seq: 0,
}));

const webEnv = vi.hoisted(() => ({ VITE_DOCS_URL: undefined as string | undefined }));
vi.mock("@wssp/env/web", () => ({ env: webEnv }));

const navigate = vi.hoisted(() => vi.fn());
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));
vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => navigate,
  Link: ({
    children,
    className,
    to,
    search,
    onClick,
    "data-new-template": option,
  }: {
    children: ReactNode;
    className?: string;
    to?: string;
    search?: unknown;
    onClick?: () => void;
    "data-new-template"?: string;
  }) => (
    <a
      className={className}
      href="#link"
      data-to={to}
      data-search={search ? JSON.stringify(search) : undefined}
      data-new-template={option}
      onClick={onClick}
    >
      {children}
    </a>
  ),
}));

vi.mock("@/utils/orpc", () => {
  const record = (procedure: string, input: unknown) => server.calls.push({ procedure, input });
  type InfiniteOptions = {
    input: (cursor: string | undefined) => Record<string, unknown>;
    initialPageParam: unknown;
    getNextPageParam: (page: { nextCursor: string | null }) => unknown;
  };
  const infinite =
    (
      procedure: string,
      rows: (input: Record<string, unknown>) => unknown[],
      error: () => unknown,
    ) =>
    (options: InfiniteOptions) => ({
      queryKey: [procedure, "infinite", options.input(undefined)],
      initialPageParam: options.initialPageParam,
      getNextPageParam: options.getNextPageParam,
      queryFn: async ({ pageParam }: { pageParam: string | undefined }) => {
        const input = options.input(pageParam);
        record(procedure, input);
        if (procedure === "listHosts" && server.hostsGate) await server.hostsGate;
        if (procedure === "listAvailability" && server.availabilityGate)
          await server.availabilityGate;
        if (error()) throw error();
        const all = rows(input);
        const start = Number(pageParam ?? 0);
        const size = Math.min(Number(input.limit), server.pageSize);
        return {
          items: structuredClone(all.slice(start, start + size)),
          nextCursor: start + size < all.length ? String(start + size) : null,
        };
      },
    });
  const createTemplateCall = async (input: Record<string, unknown>) => {
    record("createTemplate", input);
    if (server.createGate) await server.createGate;
    const error = server.createError;
    server.createError = null;
    if (error) throw error;
    server.seq += 1;
    const host = server.hosts.find((row) => row.id === input.hostId) ?? null;
    const template = {
      id: `tpl-new-${server.seq}`,
      sandboxHostId: input.hostId,
      archivedAt: null,
      retiredAt: null,
      slug: input.slug,
      label: input.label,
      imageRef: input.imageRef,
      incusFingerprint: FP,
      architecture: input.architecture,
      guestUid: input.guestUid,
      guestGid: input.guestGid,
      guestHome: input.guestHome,
      guestShell: input.guestShell,
      guestVersion: input.guestVersion ?? null,
      createdAt: new Date(),
      updatedAt: new Date(),
      host,
      sandboxCount: 0,
    };
    server.templates.unshift(template);
    return { ...structuredClone(template), firstRevisionId: `${String(template.id)}-revision` };
  };
  const retireTemplateCall = async (input: { id: string }) => {
    record("retireTemplate", input);
    const error = server.retireError;
    server.retireError = null;
    if (error) throw error;
    const row = server.templates.find((template) => template.id === input.id);
    if (row) Object.assign(row, { archivedAt: new Date() });
    return { ok: true };
  };
  const deleteTemplateCall = async (input: { id: string }) => {
    record("deleteTemplate", input);
    const error = server.deleteError;
    server.deleteError = null;
    if (error) throw error;
    server.templates = server.templates.filter((template) => template.id !== input.id);
    return { id: input.id, deleted: true as const };
  };
  return {
    orpc: {
      communityTemplates: {
        images: {
          queryOptions: () => ({
            queryKey: ["communityImages"],
            queryFn: async () => ({ images: [], disabledReason: null }),
          }),
        },
        create: { mutationOptions: () => ({ mutationFn: async () => ({}) }) },
        setRefresh: { mutationOptions: () => ({ mutationFn: async () => ({ ok: true }) }) },
        refresh: { mutationOptions: () => ({ mutationFn: async () => ({}) }) },
        retry: { mutationOptions: () => ({ mutationFn: async () => ({}) }) },
      },
      templateBuilds: {
        key: () => ["templateBuilds"],
        list: {
          queryOptions: () => ({
            queryKey: ["latestTemplateBuild"],
            queryFn: async () => ({
              items: server.latestBuild ? [server.latestBuild] : [],
              nextCursor: null,
            }),
          }),
          infiniteOptions: infinite(
            "listTemplateBuilds",
            () => [],
            () => null,
          ),
        },
      },
      settings: {
        getAll: { key: () => ["settings", "getAll"] },
        imagePolicy: {
          key: () => ["settings", "imagePolicy"],
          queryOptions: () => ({
            queryKey: ["settings", "imagePolicy"],
            queryFn: async () => ({
              mode: server.imageMode,
              imagePlacement: "ANY_NODE" as const,
              quotas: { maxStoredGiB: null, downloadsPerHour: null },
              usage: { storedBytes: "0", downloadsLastHour: 0 },
            }),
          }),
        },
      },
      sandboxPools: {
        listUsable: {
          queryOptions: () => ({
            queryKey: ["listUsablePools"],
            queryFn: async () => ({ items: [], nextCursor: null }),
          }),
          infiniteOptions: infinite(
            "listUsablePools",
            () => [{ id: "pool-a", slug: "shared", label: "Shared pool" }],
            () => null,
          ),
        },
        getUsable: {
          queryOptions: () => ({
            queryKey: ["getUsablePool"],
            queryFn: async () => ({ id: "pool-a", label: "Shared pool", memberCount: 1 }),
          }),
        },
        hostPolicy: {
          queryOptions: () => ({
            queryKey: ["poolHostPolicy"],
            queryFn: async () => ({
              viewer: "owner",
              hosts: 1,
              ownHosts: 1,
              images: "all",
              builds: "all",
              openEgress: "all",
              guestSudo: "all",
              allowForeignBuilds: null,
            }),
          }),
        },
        listUsableMembers: {
          queryOptions: () => ({
            queryKey: ["listUsableMembersFlat"],
            queryFn: async () => ({ items: [], nextCursor: null }),
          }),
          infiniteOptions: infinite(
            "listUsableMembers",
            () => [{ id: "member-a", poolId: "pool-a" }],
            () => null,
          ),
        },
      },
      sandboxHosts: {
        listHosts: {
          key: () => ["listHosts"],
          queryOptions: () => ({
            queryKey: ["listHostsFlat"],
            queryFn: async () => ({ items: server.hosts, nextCursor: null }),
          }),
          infiniteOptions: infinite(
            "listHosts",
            () => server.hosts,
            () => server.hostsError,
          ),
        },
      },
      sandboxTemplates: {
        listRevisions: {
          key: () => ["listRevisions"],
          infiniteOptions: infinite(
            "listRevisions",
            (input) =>
              server.revisions
                ?.filter((row) => row.templateId === input.templateId)
                .map((row) => ({ tags: [], ...row })) ??
              server.templates
                .filter((row) => row.id === input.templateId)
                .map((row) => ({
                  ...row,
                  id: `${row.id}-revision`,
                  templateId: row.id,
                  revision: 1,
                  tags: [],
                })),
            () => null,
          ),
        },
        listAvailability: {
          key: () => ["listAvailability"],
          infiniteOptions: infinite(
            "listAvailability",
            (input) => server.availability.filter((row) => row.revisionId === input.revisionId),
            () => server.availabilityError,
          ),
        },
        listRevisionChoices: { key: () => ["listRevisionChoices"] },
        getImageSettings: {
          key: () => ["getImageSettings"],
          queryOptions: () => ({
            queryKey: ["getImageSettings"],
            queryFn: async () => ({
              imagePlacement: "INHERIT" as const,
              captureKeep: 5,
              pruneAfterDays: null,
              captureScrubPaths: [],
            }),
          }),
        },
        updateImageSettings: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("updateImageSettings", input);
              return { ok: true };
            },
          }),
        },
        pruneNow: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("pruneNow", input);
              const error = server.pruneError;
              server.pruneError = null;
              if (error) throw error;
              return { retired: 0 };
            },
          }),
        },
        publishRevision: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("publishRevision", input);
              return { status: "queued" as const };
            },
          }),
        },
        setTag: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("setTag", input);
              return { ok: true };
            },
          }),
        },
        associateAvailability: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("associateAvailability", input);
              return { id: "availability" };
            },
          }),
        },
        retireRevision: {
          mutationOptions: () => ({
            mutationFn: async (input: Record<string, unknown>) => {
              record("retireRevision", input);
              if (server.retireError) throw server.retireError;
              const error = server.retireRevisionError;
              server.retireRevisionError = null;
              if (error) throw error;
              return { ok: true };
            },
          }),
        },
        appendRevision: {
          call: async (input: Record<string, unknown>) => {
            record("appendRevision", input);
            return { id: "appended", ...input, revision: 2 };
          },
        },

        listTemplates: {
          key: () => ["listTemplates"],
          infiniteOptions: infinite(
            "listTemplates",
            (input) =>
              server.templates
                .filter((row) =>
                  input.status === "active"
                    ? row.archivedAt == null
                    : input.status === "retired"
                      ? row.archivedAt != null
                      : true,
                )
                .map((row) => ({ versions: { count: 1, latest: 1 }, ...row })),
            () => server.listError,
          ),
        },
        createTemplate: {
          call: createTemplateCall,
          mutationOptions: () => ({ mutationFn: createTemplateCall }),
        },
        retireTemplate: {
          mutationOptions: () => ({ mutationFn: retireTemplateCall }),
        },
        deleteTemplate: {
          mutationOptions: () => ({ mutationFn: deleteTemplateCall }),
        },
      },
    },
  };
});

import { TemplatesPage } from "./templates-page";

configure({ asyncUtilTimeout: 4_000 });
vi.setConfig({ testTimeout: 20_000 });

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["common", "dashboard", "templates", "hosts"],
    defaultNS: "common",
    resources: {
      "en-US": {
        common: enCommon,
        dashboard: enDashboard,
        templates: enTemplates,
        hosts: enHosts,
        errors: enErrors,
      },
      "es-MX": {
        common: esCommon,
        dashboard: esDashboard,
        templates: esTemplates,
        hosts: esHosts,
        errors: esErrors,
      },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

function freshHost(overrides: Record<string, unknown> = {}) {
  return {
    id: "host-a",
    slug: "alpha",
    label: "Alpha",
    status: "CONNECTED",
    lastConnectedAt: new Date(Date.now() - 60_000),
    lastHeartbeatAt: new Date(),
    deletionRequestedAt: null,
    draining: false,
    ...overrides,
  };
}

function templateRow(overrides: Record<string, unknown> = {}) {
  return {
    id: "tpl-a",
    sandboxHostId: "host-a",
    archivedAt: null,
    retiredAt: null,
    slug: "ubuntu",
    label: "Ubuntu",
    imageRef: "local:ubuntu",
    incusFingerprint: FP,
    architecture: "x86_64",
    guestUid: 1000,
    guestGid: 1000,
    guestHome: "/home/user",
    guestShell: "/bin/bash",
    guestVersion: null,
    createdAt: new Date(Date.now() - 86_400_000),
    updatedAt: new Date(),
    host: freshHost(),
    sandboxCount: 0,
    cpuCount: 1,
    memoryMiB: 1024,
    defaultDiskGiB: 32,
    minDiskGiB: 32,
    ...overrides,
  };
}

let client: QueryClient;
async function mount(lang = "en-US", initialChoosing = false) {
  await i18n.changeLanguage(lang);
  client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <TemplatesPage lang={lang} initialChoosing={initialChoosing} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

const calls = (procedure: string) => server.calls.filter((call) => call.procedure === procedure);
const dialog = () => screen.getByRole("dialog");
const card = (id: string) => document.querySelector<HTMLElement>(`li[data-template-id="${id}"]`);
const findCard = (id: string) =>
  waitFor(() => {
    const node = card(id);
    if (!node) throw new Error(`template ${id} not rendered`);
    return node;
  });

beforeEach(() => {
  server.imageMode = "off";
  server.latestBuild = null;
  server.revisions = null;
  server.availability = [];
  server.pageSize = 100;
  server.availabilityError = null;
  server.availabilityGate = null;
  webEnv.VITE_DOCS_URL = undefined;
  server.templates = [];
  server.hosts = [
    freshHost(),
    freshHost({ id: "host-b", slug: "beta", label: "Beta", status: "DISCONNECTED" }),
    freshHost({ id: "host-x", slug: "gone", label: "Gone", deletionRequestedAt: new Date() }),
  ];
  server.calls = [];
  server.listError = null;
  server.hostsError = null;
  server.createError = null;
  server.retireError = null;
  server.retireRevisionError = null;
  server.pruneError = null;
  server.createGate = null;
  server.hostsGate = null;
  server.seq = 0;
  navigate.mockReset();
  toast.success.mockReset();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

/** Opens a card's versions and builds (collapsed by default). */
async function expand(id: string) {
  const row = await findCard(id);
  fireEvent.click(within(row).getByRole("button", { name: enTemplates.card.showDetails }));
  return row;
}

/** Opens a card's More actions menu and picks one entry. */
async function overflow(user: ReturnType<typeof userEvent.setup>, label: string, item: string) {
  await user.click(
    within(card("tpl-a")!).getByRole("button", {
      name: enTemplates.card.more.replace("{{label}}", label),
    }),
  );
  await user.click(await screen.findByRole("menuitem", { name: item }));
}

describe("templates list", () => {
  it("loading shows a skeleton, then the translated empty state for active templates", async () => {
    const view = await mount();
    expect(view.container.querySelector('[data-slot="skeleton"]')).not.toBeNull();
    expect(await screen.findByText(enTemplates.empty.title)).toBeTruthy();
    expect(screen.getByText(enTemplates.requirements.image)).toBeTruthy();
    expect(calls("listTemplates")[0]?.input).toMatchObject({ status: "active", limit: 50 });
    // No docs base configured: the link goes to the repository's docs.
    expect(
      screen.getByRole("link", { name: enTemplates.requirements.docsLink }).getAttribute("href"),
    ).toBe("https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/operations/templates.md");
  });

  it("links the image docs below the configured docs base", async () => {
    webEnv.VITE_DOCS_URL = "https://docs.example.test/wssp/";
    await mount();
    const docs = await screen.findByRole("link", { name: enTemplates.requirements.docsLink });
    expect(docs.getAttribute("href")).toBe(
      "https://docs.example.test/wssp/operations/templates.md",
    );
    expect(docs.getAttribute("rel")).toBe("noreferrer");
  });

  it("a failed first load shows a retry that recovers", async () => {
    server.listError = new Error("network");
    const user = userEvent.setup();
    await mount();
    const retry = await screen.findByRole("button", { name: enCommon.actions.tryAgain });
    expect(screen.getByText(enDashboard.list.loadFailed)).toBeTruthy();
    expect(screen.queryByText(enTemplates.empty.title)).toBeNull();
    server.listError = null;
    server.templates = [templateRow()];
    await user.click(retry);
    expect(await screen.findByText("Ubuntu")).toBeTruthy();
  });

  it("es-MX: empty, error and requirements copy are localized", async () => {
    await mount("es-MX");
    expect(await screen.findByText(esTemplates.empty.title)).toBeTruthy();
    expect(screen.getByText(esTemplates.requirements.title)).toBeTruthy();
    expect(screen.getByText(esTemplates.requirements.image)).toBeTruthy();
    expect(
      screen.getByRole("link", { name: esTemplates.requirements.docsLink }).getAttribute("href"),
    ).toBe("https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/operations/templates.md");
    cleanup();
    server.listError = new Error("network");
    await mount("es-MX");
    expect(await screen.findByText(esDashboard.list.loadFailed)).toBeTruthy();
    expect(screen.getByRole("button", { name: esCommon.actions.tryAgain })).toBeTruthy();
  });

  it("shows logical identity and the separately pinned revision without nested Layer 3 details", async () => {
    server.templates = [templateRow({ guestVersion: "2026-09" })];
    await mount();
    const row = await expand("tpl-a");
    // `slug vN` leads; the revision cuid and fingerprint sit directly in a compact metadata row.
    await waitFor(() =>
      expect(row.querySelector("[data-revision-label]")?.textContent).toMatch(/^ubuntu v1/),
    );
    expect(row.querySelector("[data-advanced-details]")).toBeNull();
    const fingerprint = row.querySelector<HTMLElement>("[data-fingerprint]")!;
    expect(within(fingerprint).getByText("sha256:abababababab…")).toBeTruthy();
    expect(row.textContent).not.toContain(FP);
    expect(row.getAttribute("data-usability")).toBe("active");
    expect(
      within(row).getByText(enTemplates.builds.action).closest("a")?.getAttribute("data-search"),
    ).toBe(JSON.stringify({ template: "tpl-a" }));
    expect(calls("listRevisions")[0]?.input).toMatchObject({ templateId: "tpl-a", limit: 50 });
  });

  it("logical activity is separate from host availability", async () => {
    server.templates = [templateRow({ host: freshHost({ status: "DISCONNECTED" }) })];
    await mount();
    expect((await findCard("tpl-a")).getAttribute("data-usability")).toBe("active");
    expect(screen.queryByText(enTemplates.usability.usable)).toBeNull();
  });

  it("an uncached filter opened offline explains it, not an endless skeleton (T Codex r1)", async () => {
    const user = userEvent.setup();
    server.templates = [
      templateRow(),
      templateRow({
        id: "tpl-old",
        label: "Old",
        archivedAt: new Date(),
        sandboxHostId: null,
        host: null,
      }),
    ];
    await mount();
    await screen.findByText("Ubuntu");
    const onLine = vi.spyOn(window.navigator, "onLine", "get").mockReturnValue(false);
    try {
      act(() => onlineManager.setOnline(false));
      await user.click(screen.getByRole("button", { name: enTemplates.filter.retired }));
      // The query is paused waiting for the network: say so, with a retry.
      expect(await screen.findByText(enErrors.offlineContent)).toBeTruthy();
      expect(screen.queryByText("Old")).toBeNull();
      onLine.mockReturnValue(true);
      act(() => onlineManager.setOnline(true));
      expect(await screen.findByText("Old")).toBeTruthy();
    } finally {
      onLine.mockRestore();
      act(() => onlineManager.setOnline(true));
    }
  });

  it("the Archived filter asks the server for retired templates and shows them archived", async () => {
    const user = userEvent.setup();
    server.imageMode = "s3";
    server.templates = [
      templateRow(),
      templateRow({
        id: "tpl-old",
        label: "Old",
        archivedAt: new Date(),
        sandboxHostId: null,
        host: null,
      }),
    ];
    await mount();
    await screen.findByText("Ubuntu");
    await expand("tpl-a");
    expect(screen.queryByText("Old")).toBeNull();
    // A live template's revision offers Publish; an archived one's never does.
    const publish = { name: enTemplates.images.publish.action };
    await waitFor(() => expect(within(card("tpl-a")!).getByRole("button", publish)).toBeTruthy());
    await user.click(screen.getByRole("button", { name: enTemplates.filter.retired }));
    expect(await screen.findByText("Old")).toBeTruthy();
    expect(calls("listTemplates").at(-1)?.input).toMatchObject({ status: "retired" });
    const old = await expand("tpl-old");
    expect(old.getAttribute("data-usability")).toBe("archived");
    expect(old.querySelector("[data-template-status]")?.textContent).toBe(
      enTemplates.status.archived,
    );
    expect(old.querySelector("[data-template-host]")).toBeNull();
    // Still shows what it pinned; no archive control on an archived revision.
    await waitFor(() => expect(within(old).getByText("sha256:abababababab…")).toBeTruthy());
    expect(
      within(old).queryByRole("button", {
        name: enTemplates.card.more.replace("{{label}}", "Old"),
      }),
    ).toBeNull();
    expect(within(old).queryByRole("button", publish)).toBeNull();
  });
});

describe("archive a template", () => {
  it("can archive a logical template while pinned sandboxes retain their revision", async () => {
    server.templates = [templateRow({ sandboxCount: 2 })];
    const user = userEvent.setup();
    await mount();
    await findCard("tpl-a");
    await user.click(
      within(card("tpl-a")!).getByRole("button", {
        name: enTemplates.card.more.replace("{{label}}", "Ubuntu"),
      }),
    );
    const item = await screen.findByRole("menuitem", { name: enTemplates.archive.action });
    expect(item.getAttribute("aria-disabled")).not.toBe("true");
    // Archive sits apart from the other entries, in the destructive section.
    expect(item.getAttribute("data-variant")).toBe("destructive");
  });

  it("requires confirmation; cancel sends nothing; confirm archives and refetches", async () => {
    const user = userEvent.setup();
    server.templates = [templateRow()];
    await mount();
    await findCard("tpl-a");
    await overflow(user, "Ubuntu", enTemplates.archive.action);
    const confirm = await screen.findByRole("alertdialog");
    // Plain words, and the confirm looks as destructive as the action is.
    expect(confirm.textContent).toContain(
      enTemplates.archive.description.replace("{{label}}", "Ubuntu"),
    );
    expect(confirm.textContent).not.toContain("logical");
    const archiveButton = within(confirm).getByRole("button", {
      name: enTemplates.archive.confirm,
    });
    expect(archiveButton.className).toContain("destructive");
    await user.click(within(confirm).getByRole("button", { name: enCommon.actions.cancel }));
    expect(calls("retireTemplate")).toHaveLength(0);
    await overflow(user, "Ubuntu", enTemplates.archive.action);
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: enTemplates.archive.confirm,
      }),
    );
    await waitFor(() =>
      expect(calls("retireTemplate")).toEqual([
        { procedure: "retireTemplate", input: { id: "tpl-a" } },
      ]),
    );
    // Refetched under the Active filter: the archived revision leaves this view.
    await waitFor(() => expect(card("tpl-a")).toBeNull());
    expect(toast.success).toHaveBeenCalledWith("Ubuntu archived");
  });

  it("an in-use refusal from the server is explained and the list refetched", async () => {
    const user = userEvent.setup();
    server.templates = [templateRow()];
    await mount();
    await findCard("tpl-a");
    const before = calls("listTemplates").length;
    server.retireError = Object.assign(new Error("in use"), {
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
    await overflow(user, "Ubuntu", enTemplates.archive.action);
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: enTemplates.archive.confirm,
      }),
    );
    expect((await within(card("tpl-a")!).findByRole("alert")).textContent).toBe(
      enTemplates.problem.inUse,
    );
    await waitFor(() => expect(calls("listTemplates").length).toBeGreaterThan(before));
    expect(card("tpl-a")?.getAttribute("data-usability")).toBe("active");
  });

  it("deletes an archived template only after typing its slug and surfaces in-use refusals", async () => {
    const user = userEvent.setup();
    server.templates = [
      templateRow({ id: "tpl-active", slug: "ubuntu-live", label: "Ubuntu Live" }),
      templateRow({
        id: "tpl-old",
        slug: "ubuntu-old",
        label: "Ubuntu Old",
        archivedAt: new Date("2026-10-02T00:00:00Z"),
      }),
    ];
    await mount();
    const activeCard = await findCard("tpl-active");
    expect(
      within(activeCard).queryByRole("button", { name: enTemplates.delete.action }),
    ).toBeNull();
    await user.click(screen.getByRole("button", { name: enTemplates.filter.retired }));
    const archivedCard = await findCard("tpl-old");
    await user.click(within(archivedCard).getByRole("button", { name: enTemplates.delete.action }));
    const confirm = await screen.findByRole("alertdialog");
    const confirmButton = within(confirm).getByRole("button", {
      name: enTemplates.delete.confirm,
    }) as HTMLButtonElement;
    expect(confirmButton.disabled).toBe(true);
    const input = within(confirm).getByLabelText(
      enTemplates.delete.typePrompt.replace("{{slug}}", "ubuntu-old"),
    );
    await user.type(input, "wrong-slug");
    expect(confirmButton.disabled).toBe(true);
    await user.clear(input);
    await user.type(input, "ubuntu-old");
    expect(confirmButton.disabled).toBe(false);
    // First attempt: server refuses with sandbox.template_in_use.
    server.deleteError = Object.assign(new Error("in use"), {
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
    await user.click(confirmButton);
    // E2/E3: the refusal shows inside the still-open dialog; the typed slug is
    // gone, so confirm is disabled until it is typed again.
    expect((await within(confirm).findByRole("alert")).textContent).toBe(enTemplates.problem.inUse);
    expect(screen.getByRole("alertdialog")).toBe(confirm);
    expect((input as HTMLInputElement).value).toBe("");
    expect(confirmButton.disabled).toBe(true);
    expect(within(card("tpl-old")!).queryByRole("alert")).toBeNull();
    // Closing and reopening starts empty, without the old refusal.
    await user.click(within(confirm).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    await user.click(
      within(card("tpl-old")!).getByRole("button", { name: enTemplates.delete.action }),
    );
    const retry = await screen.findByRole("alertdialog");
    expect(within(retry).queryByRole("alert")).toBeNull();
    const retryButton = within(retry).getByRole("button", {
      name: enTemplates.delete.confirm,
    }) as HTMLButtonElement;
    expect(retryButton.disabled).toBe(true);
    const retryInput = within(retry).getByLabelText(
      enTemplates.delete.typePrompt.replace("{{slug}}", "ubuntu-old"),
    ) as HTMLInputElement;
    expect(retryInput.value).toBe("");
    // Second attempt: succeeds and removes the card.
    await user.type(retryInput, "ubuntu-old");
    await user.click(retryButton);
    await waitFor(() =>
      expect(calls("deleteTemplate")).toEqual([
        { procedure: "deleteTemplate", input: { id: "tpl-old" } },
        { procedure: "deleteTemplate", input: { id: "tpl-old" } },
      ]),
    );
    await waitFor(() => expect(card("tpl-old")).toBeNull());
    expect(toast.success).toHaveBeenCalledWith("Ubuntu Old deleted");
  });
});

it("manages an exact revision tag and verifies it on a selected host", async () => {
  server.templates = [templateRow()];
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  await user.clear(within(dialog()).getByLabelText(enTemplates.tagLabel));
  await user.type(within(dialog()).getByLabelText(enTemplates.tagLabel), "stable");
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.setTag }));
  await waitFor(() =>
    expect(calls("setTag")[0]?.input).toEqual({
      templateId: "tpl-a",
      revisionId: "tpl-a-revision",
      tag: "stable",
    }),
  );
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  await selectOption(
    user,
    within(dialog()).getByLabelText(enTemplates.form.host),
    /^Alpha \(alpha\)/,
  );
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.verifyAvailability }));
  await waitFor(() =>
    expect(calls("associateAvailability")[0]?.input).toEqual({
      templateId: "tpl-a",
      revisionId: "tpl-a-revision",
      hostId: "host-a",
    }),
  );
});

it("marks a revision captured with guest root, and one built by wssp's base recipe", async () => {
  server.templates = [templateRow()];
  server.revisions = [
    {
      ...templateRow(),
      id: "revision-1",
      templateId: "tpl-a",
      revision: 1,
      capturedWithGuestRoot: true,
      builtWithWsspRecipe: false,
    },
    {
      ...templateRow(),
      id: "revision-2",
      templateId: "tpl-a",
      revision: 2,
      sourceKind: "BUILD",
      builtWithRoot: true,
      capturedWithGuestRoot: false,
      builtWithWsspRecipe: true,
    },
  ];
  await mount();
  await expand("tpl-a");
  await screen.findByText("ubuntu v1");
  const tainted = document.querySelector("[data-revision-guest-root]");
  expect(tainted?.textContent).toBe(enTemplates.builds.revisionBadge.guestRoot);
  expect(tainted?.getAttribute("title")).toBe(enTemplates.builds.revisionBadge.guestRootHint);
  expect(document.querySelectorAll("[data-revision-guest-root]")).toHaveLength(1);
  expect(document.querySelector("[data-revision-wssp-recipe]")?.textContent).toBe(
    enTemplates.builds.revisionBadge.wsspRecipe,
  );
});

it("a community template is wssp-managed: badges, no writes, no launch actions on its pins", async () => {
  server.templates = [templateRow({ communitySource: "ubuntu-26.04", communityRefresh: true })];
  server.revisions = [
    {
      ...templateRow(),
      id: "revision-1",
      templateId: "tpl-a",
      revision: 1,
      sourceKind: "UPSTREAM",
    },
    {
      ...templateRow(),
      id: "revision-2",
      templateId: "tpl-a",
      revision: 2,
      sourceKind: "BUILD",
      pendingVerifyBuildId: "build-1",
    },
  ];
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await screen.findByText("ubuntu v1");
  const row = card("tpl-a")!;
  expect(row.querySelector("[data-community-badge]")?.textContent).toBe(
    enTemplates.community.badge,
  );
  expect(row.querySelector("[data-community-controls]")).toBeTruthy();
  expect(row.querySelector('[data-revision-source="UPSTREAM"]')?.textContent).toBe(
    enTemplates.builds.revisionBadge.upstream,
  );
  expect(row.querySelector("[data-revision-verifying]")?.textContent).toBe(
    enTemplates.builds.revisionBadge.verifying,
  );
  // wssp-managed: no build or register of new versions, no "with these defaults".
  expect(within(row).queryByText(enTemplates.builds.action)).toBeNull();
  expect(within(row).queryByText(enTemplates.appendWithSize)).toBeNull();
  const manage = within(row).getAllByRole("button", { name: enTemplates.manageRevision });
  await user.click(manage[0]!);
  expect(within(dialog()).queryByLabelText(enTemplates.tagLabel)).toBeNull();
  expect(
    within(dialog()).queryByRole("button", { name: enTemplates.verifyAvailability }),
  ).toBeNull();
  expect(within(dialog()).getByRole("button", { name: enTemplates.retireRevision })).toBeTruthy();
});

it("an upstream pin held on a host never reads as a verified image", async () => {
  server.templates = [templateRow({ communitySource: "ubuntu-26.04", communityRefresh: true })];
  server.revisions = [
    {
      ...templateRow(),
      id: "revision-1",
      templateId: "tpl-a",
      revision: 1,
      sourceKind: "UPSTREAM",
      image: null,
      builtWithWsspRecipe: false,
    },
    {
      ...templateRow(),
      id: "revision-2",
      templateId: "tpl-a",
      revision: 2,
      sourceKind: "BUILD",
      builtWithWsspRecipe: true,
    },
    {
      ...templateRow(),
      id: "revision-3",
      templateId: "tpl-a",
      revision: 3,
      sourceKind: "UPSTREAM",
    },
  ];
  const evidence = (id: string, revisionId: string) => ({
    id,
    revisionId,
    hostId: "host-a",
    Host: { id: "host-a", label: "Alpha", slug: "alpha" },
    status: "AVAILABLE",
  });
  server.availability = [
    evidence("evidence-1", "revision-1"),
    evidence("evidence-2", "revision-2"),
  ];
  await mount();
  await expand("tpl-a");
  await screen.findByText("ubuntu v1");
  const revision = (id: string) => document.querySelector<HTMLElement>(`[data-revision="${id}"]`)!;
  const upstream = await waitFor(() => {
    const row = revision("revision-1").querySelector<HTMLElement>("[data-availability]");
    expect(row).toBeTruthy();
    return row!;
  });
  expect(upstream.textContent).toContain(enTemplates.upstreamAvailability.AVAILABLE);
  expect(upstream.textContent).not.toContain(enTemplates.availability.AVAILABLE);
  expect(upstream.querySelector("[data-upstream-availability]")?.getAttribute("title")).toBe(
    enTemplates.upstreamAvailability.hint,
  );
  const built = await waitFor(() => {
    const row = revision("revision-2").querySelector<HTMLElement>("[data-availability]");
    expect(row).toBeTruthy();
    return row!;
  });
  expect(built.textContent).toContain(enTemplates.availability.AVAILABLE);
  expect(built.querySelector("[data-upstream-availability]")).toBeNull();
  await waitFor(() =>
    expect(revision("revision-3").textContent).toContain(enTemplates.upstreamAvailability.none),
  );
  expect(revision("revision-3").textContent).not.toContain(enTemplates.noAvailability);
});

it("pages exact revisions and host verification evidence independently", async () => {
  server.pageSize = 1;
  server.templates = [templateRow()];
  server.revisions = [
    { ...templateRow(), id: "revision-1", templateId: "tpl-a", revision: 1 },
    { ...templateRow(), id: "revision-2", templateId: "tpl-a", revision: 2 },
  ];
  server.availability = [
    {
      id: "evidence-1",
      revisionId: "revision-1",
      hostId: "host-a",
      Host: { id: "host-a", label: "Alpha", slug: "alpha" },
      status: "AVAILABLE",
    },
    {
      id: "evidence-2",
      revisionId: "revision-1",
      hostId: "host-b",
      Host: { id: "host-b", label: "Beta", slug: "beta" },
      status: "PENDING",
    },
  ];
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await screen.findByText("ubuntu v1");
  expect(screen.queryByText("ubuntu v2")).toBeNull();
  const evidence = (await screen.findByText("Alpha")).closest<HTMLElement>("[data-availability]")!;
  expect(within(evidence).getByText("Verified image")).toBeTruthy();
  expect(evidence.textContent).toContain("Alpha (alpha)");
  expect(screen.queryByText("Verification pending")).toBeNull();
  await user.click(within(card("tpl-a")!).getByRole("button", { name: enTemplates.moreHosts }));
  expect(await screen.findByText("Verification pending")).toBeTruthy();
  await user.click(within(card("tpl-a")!).getByRole("button", { name: enTemplates.moreRevisions }));
  expect(await screen.findByText("ubuntu v2")).toBeTruthy();
  expect(calls("listRevisions").at(-1)?.input).toMatchObject({
    templateId: "tpl-a",
    cursor: "1",
    limit: 50,
  });
  expect(
    calls("listAvailability").find((call) => (call.input as { cursor?: string }).cursor)?.input,
  ).toMatchObject({ revisionId: "revision-1", cursor: "1", limit: 50 });
});

it("availability shows a skeleton, safe retry, and a translated empty association state", async () => {
  let release!: () => void;
  server.templates = [templateRow()];
  server.availabilityGate = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.availabilityError = new Error("private-availability-detail");
  await mount();
  const row = await expand("tpl-a");
  await waitFor(() => expect(row.querySelector('[data-slot="skeleton"]')).toBeTruthy());
  await act(async () => release());
  const user = userEvent.setup();
  const retry = await within(row).findByRole("button", { name: enCommon.actions.tryAgain });
  expect(row.textContent).not.toContain("private-availability-detail");
  server.availabilityError = null;
  await user.click(retry);
  expect(await within(row).findByText(enTemplates.noAvailability)).toBeTruthy();
});

it("revision edits use a Sheet with paged hosts, safe selection and typed retirement", async () => {
  server.pageSize = 1;
  server.templates = [templateRow()];
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  const sheet = within(dialog());
  expect(dialog().getAttribute("data-slot")).toBe("sheet-content");
  for (const button of sheet.getAllByRole("button"))
    expect(button.className).toMatch(/h-11|min-h-\[44px\]/);
  const firstChoices = await selectChoices(user, sheet.getByLabelText(enTemplates.form.host));
  expect(firstChoices.some((option) => option.textContent?.includes("Alpha (alpha)"))).toBe(true);
  expect(firstChoices.some((option) => option.textContent?.includes("Beta (beta)"))).toBe(false);
  await user.click(sheet.getByRole("button", { name: enCommon.actions.loadMore }));
  await selectOption(user, sheet.getByLabelText(enTemplates.form.host), /^Beta \(beta\)/);
  const select = sheet.getByLabelText(enTemplates.form.host);
  server.hosts = [];
  await act(() => client.invalidateQueries());
  expect(
    (await selectChoices(user, select)).some((option) =>
      option.textContent?.includes("Beta (beta)"),
    ),
  ).toBe(false);
  expect(
    sheet.getByRole("button", { name: enTemplates.verifyAvailability }).hasAttribute("disabled"),
  ).toBe(true);
  await user.click(sheet.getByRole("button", { name: enTemplates.retireRevision }));
  const confirm = within(await screen.findByRole("alertdialog"));
  const action = confirm.getByRole("button", { name: enTemplates.retireRevision });
  expect(action.hasAttribute("disabled")).toBe(true);
  await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "tpl-a-revision");
  await user.click(action);
  await waitFor(() => expect(calls("retireRevision")[0]?.input).toEqual({ id: "tpl-a-revision" }));
});

it.each([false, true])(
  "retiring tagged revisions sends the selected destination (remove: %s)",
  async (remove) => {
    server.templates = [templateRow()];
    server.revisions = [
      { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: ["latest"] },
      { ...templateRow(), id: "new", templateId: "tpl-a", revision: 3 },
      { ...templateRow(), id: "middle", templateId: "tpl-a", revision: 2 },
      {
        ...templateRow(),
        id: "retired",
        templateId: "tpl-a",
        revision: 4,
        retiredAt: new Date(),
        tags: ["legacy"],
      },
    ];
    const user = userEvent.setup();
    await mount();
    const card = await expand("tpl-a");
    const old = await waitFor(() => {
      const node = card.querySelector('[data-revision="old"]');
      expect(node).toBeTruthy();
      return node as HTMLElement;
    });
    expect(old.querySelector("[data-revision-tags]")?.textContent).toContain("latest");
    expect(card.querySelector('[data-revision="retired"] [data-dangling-tag]')?.textContent).toBe(
      enTemplates.danglingTags,
    );
    await user.click(within(old).getByRole("button", { name: enTemplates.manageRevision }));
    const sheet = within(dialog());
    const select = sheet.getByLabelText("Move tag latest to");
    expect(select.textContent).toContain("ubuntu v3");
    if (remove) await selectOption(user, select, "Remove tag latest");
    await user.click(sheet.getByRole("button", { name: enTemplates.retireRevision }));
    const confirm = within(await screen.findByRole("alertdialog"));
    expect(
      confirm.getByText(
        remove ? /Tag latest will be removed/ : /Tag latest will move to ubuntu v3/,
      ),
    ).toBeTruthy();
    await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
    await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
    await waitFor(() =>
      expect(calls("retireRevision")[0]?.input).toEqual({
        id: "old",
        tagMoves: [{ tag: "latest", revisionId: remove ? null : "new" }],
      }),
    );
  },
);

it.each(
  ["latest", "constructor", "toString", "__proto__"].flatMap((tag) =>
    [0, 2].map((count) => [tag, count] as const),
  ),
)("reviews and submits tag %s with %i candidates", async (tag, count) => {
  server.templates = [templateRow()];
  server.revisions = [
    { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: [tag] },
    ...Array.from({ length: count }, (_, index) => ({
      ...templateRow(),
      id: `new${index}`,
      templateId: "tpl-a",
      revision: index + 2,
    })),
  ];
  const user = userEvent.setup();
  await mount();
  const card = await expand("tpl-a");
  const old = await waitFor(() => {
    const node = card.querySelector('[data-revision="old"]');
    expect(node).toBeTruthy();
    return node as HTMLElement;
  });
  await user.click(within(old).getByRole("button", { name: enTemplates.manageRevision }));
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
  const confirm = within(await screen.findByRole("alertdialog"));
  expect(
    confirm.getByText(
      count ? `Tag ${tag} will move to ubuntu v3.` : `Tag ${tag} will be removed.`,
      { exact: false },
    ),
  ).toBeTruthy();
  await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
  await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
  await waitFor(() =>
    expect(calls("retireRevision")[0]?.input).toEqual({
      id: "old",
      tagMoves: [{ tag, revisionId: count ? "new1" : null }],
    }),
  );
});

it("shows overflow and disables retirement until tags are removed", async () => {
  server.templates = [templateRow()];
  server.revisions = [
    {
      ...templateRow(),
      id: "old",
      templateId: "tpl-a",
      revision: 1,
      tags: ["latest"],
      tagsTruncated: true,
    },
  ];
  const user = userEvent.setup();
  await mount();
  const card = await expand("tpl-a");
  expect(await within(card).findByText(enTemplates.moreTags)).toBeTruthy();
  await user.click(within(card).getByRole("button", { name: enTemplates.manageRevision }));
  const sheet = within(dialog());
  expect(sheet.getByText(enTemplates.tagsOverflow)).toBeTruthy();
  expect(sheet.queryByLabelText("Move tag latest to")).toBeNull();
  expect(
    sheet.getByRole("button", { name: enTemplates.retireRevision }).hasAttribute("disabled"),
  ).toBe(true);
});

it("defaults tags only into remaining destination capacity", async () => {
  server.templates = [templateRow()];
  server.revisions = [
    { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: ["first", "second"] },
    {
      ...templateRow(),
      id: "full",
      templateId: "tpl-a",
      revision: 3,
      tags: Array.from({ length: 32 }, (_, i) => `full${i}`),
    },
    {
      ...templateRow(),
      id: "space",
      templateId: "tpl-a",
      revision: 2,
      tags: Array.from({ length: 31 }, (_, i) => `tag${i}`),
    },
  ];
  const user = userEvent.setup();
  await mount();
  const card = await expand("tpl-a");
  const old = await waitFor(() => {
    const node = card.querySelector('[data-revision="old"]');
    expect(node).toBeTruthy();
    return node as HTMLElement;
  });
  await user.click(within(old).getByRole("button", { name: enTemplates.manageRevision }));
  const sheet = within(dialog());
  expect(sheet.getByLabelText("Move tag first to").textContent).toContain("ubuntu v2");
  expect(sheet.getByLabelText("Move tag second to").textContent).toContain("Remove tag second");
  await user.click(sheet.getByRole("button", { name: enTemplates.retireRevision }));
  const confirm = within(await screen.findByRole("alertdialog"));
  await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
  await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
  await waitFor(() =>
    expect(calls("retireRevision")[0]?.input).toEqual({
      id: "old",
      tagMoves: [
        { tag: "first", revisionId: "space" },
        { tag: "second", revisionId: null },
      ],
    }),
  );
});

it.each([false, true])(
  "invalidates confirmation when a selected destination disappears (no alternatives: %s)",
  async (none) => {
    server.templates = [templateRow()];
    server.revisions = [
      { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: ["latest"] },
      { ...templateRow(), id: "a", templateId: "tpl-a", revision: 2 },
      { ...templateRow(), id: "b", templateId: "tpl-a", revision: 3 },
    ];
    const user = userEvent.setup();
    await mount();
    const card = await expand("tpl-a");
    const old = await waitFor(() => {
      const node = card.querySelector('[data-revision="old"]');
      expect(node).toBeTruthy();
      return node as HTMLElement;
    });
    await user.click(within(old).getByRole("button", { name: enTemplates.manageRevision }));
    await selectOption(user, within(dialog()).getByLabelText("Move tag latest to"), "ubuntu v2");
    await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
    await user.type(
      within(await screen.findByRole("alertdialog")).getByLabelText(enTemplates.retirePrompt),
      "old",
    );
    server.revisions[1]!.retiredAt = new Date();
    if (none) server.revisions[2]!.retiredAt = new Date();
    await act(async () => {
      await client.invalidateQueries({ queryKey: ["listRevisions"] });
    });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(screen.getByText(enTemplates.reviewTagMovesAgain)).toBeTruthy();
    expect(within(dialog()).getByLabelText("Move tag latest to").textContent).toContain(
      "ubuntu v2 (no longer available)",
    );
    expect(calls("retireRevision")).toHaveLength(0);
    await selectOption(
      user,
      within(dialog()).getByLabelText("Move tag latest to"),
      none ? "Remove tag latest" : "ubuntu v3",
    );
    await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
    const confirm = within(await screen.findByRole("alertdialog"));
    await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
    await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
    await waitFor(() =>
      expect(calls("retireRevision")[0]?.input).toEqual({
        id: "old",
        tagMoves: [{ tag: "latest", revisionId: none ? null : "b" }],
      }),
    );
  },
);

it("closes retirement confirmation when another tag appears", async () => {
  server.templates = [templateRow()];
  server.revisions = [
    { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: ["latest"] },
  ];
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
  await screen.findByRole("alertdialog");
  server.revisions[0]!.tags = ["latest", "new"];
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["listRevisions"] });
  });
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  expect(screen.getByText(enTemplates.reviewTagMovesAgain)).toBeTruthy();
  expect(calls("retireRevision")).toHaveLength(0);
});

it.each(["archived", "community"])(
  "offers only eligible destinations for %s templates",
  async (kind) => {
    server.templates = [
      templateRow(
        kind === "archived" ? { archivedAt: new Date() } : { communitySource: { id: "community" } },
      ),
    ];
    server.revisions = [
      { ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: ["latest"] },
      { ...templateRow(), id: "build", templateId: "tpl-a", revision: 2, sourceKind: "BUILD" },
      { ...templateRow(), id: "capture", templateId: "tpl-a", revision: 3, sourceKind: "CAPTURE" },
    ];
    const user = userEvent.setup();
    await mount();
    if (kind === "archived")
      await user.click(screen.getByRole("button", { name: enTemplates.filter.retired }));
    const card = await expand("tpl-a");
    const old = await waitFor(() => {
      const node = card.querySelector('[data-revision="old"]');
      expect(node).toBeTruthy();
      return node as HTMLElement;
    });
    await user.click(within(old).getByRole("button", { name: enTemplates.manageRevision }));
    const select = within(dialog()).getByLabelText("Move tag latest to");
    const options = (await selectChoices(user, select)).map((option) => option.textContent ?? "");
    expect(options.join(" ")).not.toContain("ubuntu v3");
    expect(options.join(" ")).toContain("Remove tag latest");
    expect(options.join(" ").includes("ubuntu v2")).toBe(kind === "community");
  },
);

it("refreshes revisions after any retire error", async () => {
  server.templates = [templateRow()];
  server.revisions = [{ ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: [] }];
  server.retireError = { code: "CONFLICT" };
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
  const confirm = within(await screen.findByRole("alertdialog"));
  await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
  await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
  await waitFor(() => expect(calls("listRevisions").length).toBeGreaterThan(1));
  expect(confirm.getByRole("alert")).toBeTruthy();
});

it("refreshes revision tags after a tagged conflict", async () => {
  server.templates = [templateRow()];
  server.revisions = [{ ...templateRow(), id: "old", templateId: "tpl-a", revision: 1, tags: [] }];
  server.retireError = { code: "CONFLICT", data: { code: "sandbox.template_revision_tagged" } };
  const user = userEvent.setup();
  await mount();
  await expand("tpl-a");
  await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
  await user.click(within(dialog()).getByRole("button", { name: enTemplates.retireRevision }));
  const confirm = within(await screen.findByRole("alertdialog"));
  await user.type(confirm.getByLabelText(enTemplates.retirePrompt), "old");
  server.revisions[0]!.tags = ["latest"];
  await user.click(confirm.getByRole("button", { name: enTemplates.retireRevision }));
  expect(await screen.findByText(enTemplates.problem.revisionTagged)).toBeTruthy();
  expect(await screen.findByLabelText("Move tag latest to")).toBeTruthy();
  expect(calls("listRevisions").length).toBeGreaterThan(1);
});

it("links a version's defaults to a new version on the register page", async () => {
  server.templates = [
    templateRow({ cpuCount: 2, memoryMiB: 2048, defaultDiskGiB: 48, minDiskGiB: 12 }),
  ];
  await mount();
  await expand("tpl-a");
  expect(await screen.findByText("Defaults: 2 vCPU · 2 GiB · 48 GiB disk")).toBeTruthy();
  const link = screen.getByText(enTemplates.appendWithSize).closest("a")!;
  expect(link.getAttribute("data-to")).toBe("/$lang/dashboard/templates/new/register");
  expect(link.getAttribute("data-search")).toBe(
    JSON.stringify({ template: "tpl-a", from: "tpl-a-revision" }),
  );
});

describe("templates header and cards", () => {
  it("has one primary New template action and All builds as the secondary", async () => {
    await mount();
    await screen.findByText(enTemplates.empty.title);
    const header = document.querySelector<HTMLElement>("[data-page-actions]")!;
    expect(within(header).getAllByRole("button")).toHaveLength(1);
    expect(within(header).getByRole("button", { name: enTemplates.chooser.action })).toBeTruthy();
    const allBuilds = within(header).getByText(enTemplates.builds.viewAll);
    expect(allBuilds.getAttribute("data-to")).toBe("/$lang/dashboard/templates/builds");
    expect(allBuilds.className).toContain("border-input");
    expect(allBuilds.className).not.toContain("border-transparent");
    expect(screen.getByText(enTemplates.subtitle)).toBeTruthy();
    // The old jargon sits behind the About disclosure, collapsed with a summary.
    const about = document.querySelector<HTMLDetailsElement>("[data-templates-about]")!;
    expect(about.open).toBe(false);
    expect(within(about).getByText(enTemplates.requirements.summary)).toBeTruthy();
    expect(within(about).getByText(enTemplates.description)).toBeTruthy();
  });

  it("?new=true (the Create sandbox link) opens the New template chooser", async () => {
    await mount("en-US", true);
    const chooser = await screen.findByRole("dialog");
    expect(chooser.querySelectorAll("[data-new-template]")).toHaveLength(3);
  });

  it("New template offers the three ways, community first and recommended", async () => {
    const user = userEvent.setup();
    await mount();
    await screen.findByText(enTemplates.empty.title);
    // The empty list offers the same action next to its explanation.
    expect(document.querySelector("[data-empty-new-template]")).toBeTruthy();
    const header = document.querySelector<HTMLElement>("[data-page-actions]")!;
    await user.click(within(header).getByRole("button", { name: enTemplates.chooser.action }));
    const chooser = await screen.findByRole("dialog");
    const options = [...chooser.querySelectorAll<HTMLElement>("[data-new-template]")];
    expect(options.map((node) => node.getAttribute("data-new-template"))).toEqual([
      "community",
      "build",
      "register",
    ]);
    expect(options[0]?.textContent).toContain(enTemplates.chooser.recommended);
    expect(options[1]?.getAttribute("data-to")).toBe("/$lang/dashboard/templates/new/build");
    expect(options[2]?.getAttribute("data-to")).toBe("/$lang/dashboard/templates/new/register");
    expect(options[2]?.textContent).toContain(enTemplates.chooser.registerDetail);
    await user.click(options[0]!);
    expect(
      await screen.findByRole("heading", { name: enTemplates.community.dialog.title }),
    ).toBeTruthy();
    expect(document.querySelector("[data-new-template]")).toBeNull();
  });

  it("badges a template Ready only when it has a usable version", async () => {
    server.templates = [
      templateRow({ versions: { count: 2, latest: 3 } }),
      templateRow({
        id: "tpl-empty",
        slug: "empty",
        label: "Empty",
        versions: { count: 0, latest: null },
      }),
    ];
    await mount();
    const ready = await findCard("tpl-a");
    expect(ready.querySelector("[data-template-status]")?.textContent).toBe(
      enTemplates.status.ready,
    );
    expect(ready.querySelector("[data-template-summary]")?.textContent).toContain(
      "2 revisions · latest #3",
    );
    const empty = await findCard("tpl-empty");
    expect(empty.querySelector("[data-template-status]")?.textContent).toBe(
      enTemplates.status.noVersions,
    );
    expect(empty.querySelector("[data-template-summary]")?.textContent).toContain(
      enTemplates.card.noVersions,
    );
    // Compact: versions and builds load only when opened.
    expect(calls("listRevisions")).toHaveLength(0);
    // With no build yet, it says how to make it usable and offers the build.
    await waitFor(() =>
      expect(empty.querySelector("[data-empty-template='none']")?.textContent).toContain(
        enTemplates.card.noVersionsHint,
      ),
    );
    expect(ready.querySelector("[data-empty-template]")).toBeNull();
  });

  it("a template whose build failed links that build, says why and offers Build again", async () => {
    server.templates = [
      templateRow({
        id: "tpl-empty",
        slug: "empty",
        label: "Empty",
        versions: { count: 0, latest: null },
      }),
    ];
    server.latestBuild = {
      id: "build-1",
      templateId: "tpl-empty",
      state: "FAILED",
      errorCode: "build_placement_failed",
    };
    await mount();
    const card = await findCard("tpl-empty");
    await waitFor(() => expect(card.querySelector("[data-empty-template='FAILED']")).toBeTruthy());
    const note = card.querySelector<HTMLElement>("[data-empty-template]")!;
    expect(note.textContent).toContain(enTemplates.card.noVersionsLastBuild);
    expect(note.textContent).toContain(enTemplates.builds.error.build_placement_failed);
    expect(within(note).getByRole("link", { name: enTemplates.card.viewBuild })).toBeTruthy();
    expect(within(note).getByRole("link", { name: enTemplates.card.buildAgain })).toBeTruthy();
    // Nothing is removed: the template stays listed.
    expect(card.querySelector("[data-template-status]")?.textContent).toBe(
      enTemplates.status.noVersions,
    );
  });

  it("keeps Prune now and Archive in the card's More actions menu", async () => {
    server.imageMode = "s3";
    server.templates = [templateRow()];
    const user = userEvent.setup();
    await mount();
    const row = await findCard("tpl-a");
    expect(within(row).queryByRole("button", { name: enTemplates.images.prune.action })).toBeNull();
    expect(within(row).queryByRole("button", { name: enTemplates.archive.action })).toBeNull();
    await waitFor(() =>
      expect(
        within(row).getByRole("button", {
          name: enTemplates.card.more.replace("{{label}}", "Ubuntu"),
        }),
      ).toBeTruthy(),
    );
    await user.click(
      within(row).getByRole("button", {
        name: enTemplates.card.more.replace("{{label}}", "Ubuntu"),
      }),
    );
    const items = await screen.findAllByRole("menuitem");
    expect(items.map((item) => item.textContent)).toEqual([
      enTemplates.card.registerVersion,
      enTemplates.images.settings.action,
      enTemplates.images.prune.action,
      enTemplates.archive.action,
    ]);
    expect(items[2]?.getAttribute("data-variant")).toBe("destructive");
    expect(items[3]?.getAttribute("data-variant")).toBe("destructive");
  });

  it("empty archived templates view offers Show active templates to reset the filter", async () => {
    const user = userEvent.setup();
    server.templates = [templateRow()];
    await mount();
    await findCard("tpl-a");
    await user.click(screen.getByRole("button", { name: enTemplates.filter.retired }));
    expect(await screen.findByText(enTemplates.empty.retiredTitle)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: enTemplates.empty.showActive }));
    expect(await findCard("tpl-a")).toBeTruthy();
  });

  it("renders touch-safe inline warning helper text below revision badges and Host-local only", async () => {
    server.templates = [templateRow()];
    server.revisions = [
      {
        ...templateRow(),
        id: "revision-warn",
        templateId: "tpl-a",
        revision: 1,
        capturedWithGuestRoot: true,
        requiredCapabilities: ["image.bootIdentity"],
        pendingVerifyBuildId: "build-v",
        sourceKind: "UPSTREAM",
        image: null,
      },
    ];
    await mount();
    await expand("tpl-a");
    await screen.findByText("ubuntu v1");
    expect(document.querySelector('[data-image-state="NONE"]')?.textContent).toBe(
      enTemplates.images.state.NONE,
    );
    expect(document.querySelector('[data-revision-hint="guestRoot"]')?.textContent).toBe(
      enTemplates.builds.revisionBadge.guestRootHint,
    );
    expect(document.querySelector('[data-revision-hint="bootIdentity"]')?.textContent).toBe(
      enTemplates.builds.revisionBadge.bootIdentityHint,
    );
    expect(document.querySelector('[data-revision-hint="verifying"]')?.textContent).toBe(
      enTemplates.builds.revisionBadge.verifyingHint,
    );
    expect(document.querySelector('[data-revision-hint="upstream"]')?.textContent).toBe(
      enTemplates.builds.revisionBadge.upstreamHint,
    );
  });

  it("Manage revision shows inline tag validation, success toasts, and keeps retire errors inside the confirm modal", async () => {
    const user = userEvent.setup();
    server.templates = [templateRow()];
    await mount();
    await expand("tpl-a");
    await user.click(await screen.findByRole("button", { name: enTemplates.manageRevision }));
    const sheet = within(dialog());
    // Close X + pinned SheetFooter exist.
    expect(dialog().querySelector('[data-slot="sheet-footer"]')).toBeTruthy();
    expect(dialog().querySelector('[data-slot="sheet-close"]')).toBeTruthy();
    // Invalid tag shows inline error, focuses the field, and resets when closed and reopened.
    const tagInput = sheet.getByLabelText(enTemplates.tagLabel);
    await user.clear(tagInput);
    await user.type(tagInput, "-bad");
    await user.click(sheet.getByRole("button", { name: enTemplates.setTag }));
    expect(await sheet.findByText(enTemplates.invalidTag)).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(tagInput));
    expect(calls("setTag")).toHaveLength(0);
    const footer = dialog().querySelector('[data-slot="sheet-footer"]') as HTMLElement;
    await user.click(within(footer).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await user.click(screen.getByRole("button", { name: enTemplates.manageRevision }));
    const reopened = within(dialog());
    expect((reopened.getByLabelText(enTemplates.tagLabel) as HTMLInputElement).value).toBe(
      "latest",
    );
    expect(reopened.queryByText(enTemplates.invalidTag)).toBeNull();
    // Retire refusal renders inside the open ConfirmDeleteDialog.
    server.retireRevisionError = Object.assign(new Error("in use"), {
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
    await user.click(reopened.getByRole("button", { name: enTemplates.retireRevision }));
    const confirm = await screen.findByRole("alertdialog");
    await user.type(within(confirm).getByLabelText(enTemplates.retirePrompt), "tpl-a-revision");
    await user.click(within(confirm).getByRole("button", { name: enTemplates.retireRevision }));
    expect((await within(confirm).findByRole("alert")).textContent).toBe(enTemplates.problem.inUse);
    expect(screen.getByRole("alertdialog")).toBe(confirm);
  });

  it("Prune now keeps confirm dialog open on error and Image settings uses pinned SheetFooter with Save changes", async () => {
    const user = userEvent.setup();
    server.imageMode = "s3";
    server.templates = [templateRow()];
    await mount();
    await findCard("tpl-a");
    // Image settings sheet has pinned footer with Cancel + Save changes.
    await overflow(user, "Ubuntu", enTemplates.images.settings.action);
    const settingsSheet = await screen.findByRole("dialog");
    const footer = settingsSheet.querySelector<HTMLElement>('[data-slot="sheet-footer"]')!;
    expect(footer).toBeTruthy();
    await waitFor(() =>
      expect(
        within(footer).getByRole("button", { name: enCommon.actions.saveChanges }),
      ).toBeTruthy(),
    );
    await user.click(within(footer).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // Prune now keeps dialog open with inline error on failure.
    server.pruneError = new Error("failed");
    await overflow(user, "Ubuntu", enTemplates.images.prune.action);
    const confirm = await screen.findByRole("alertdialog");
    await user.type(
      within(confirm).getByLabelText(
        enTemplates.images.prune.typePrompt.replace("{{slug}}", "ubuntu"),
      ),
      "ubuntu",
    );
    await user.click(
      within(confirm).getByRole("button", { name: enTemplates.images.prune.confirm }),
    );
    expect((await within(confirm).findByRole("alert")).textContent).toBe(
      enTemplates.images.prune.failed,
    );
    expect(screen.getByRole("alertdialog")).toBe(confirm);
  });
});
