// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory } from "@tanstack/react-router";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TWO_FACTOR_REQUIRED_ERROR_CODE } from "@wssp/auth/two-factor-policy";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enDashboard from "@wssp/locales/src/en-US/dashboard.json";
import enWebhooks from "@wssp/locales/src/en-US/webhooks.json";
import { createInstance } from "i18next";
import type { ReactNode, Ref } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Webhooks list page against a scripted fake server: the not-configured
 * state, the list, browser-side draft problems, and the show-once secret.
 */
const server = vi.hoisted(() => ({
  configured: true,
  statusError: null as unknown,
  endpoints: [] as Record<string, unknown>[],
  creates: [] as unknown[],
  createError: null as unknown,
  /** When set, create waits for it (a request still in flight). */
  createGate: null as Promise<void> | null,
}));
/** The leave guard's last blocker options, and the navigate spy. */
const router = vi.hoisted(() => ({
  history: null as ReturnType<typeof createMemoryHistory> | null,
  blocker: null as null | { shouldBlockFn: () => boolean; enableBeforeUnload: () => boolean },
  guardAtNavigation: [] as (boolean | undefined)[],
  navigate: vi.fn(),
}));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@tanstack/react-router", async (importOriginal) => ({
  createMemoryHistory: (await importOriginal<typeof import("@tanstack/react-router")>())
    .createMemoryHistory,
  useRouter: () => ({ history: router.history }),
  useNavigate: () => router.navigate,
  useBlocker: (opts: { shouldBlockFn: () => boolean; enableBeforeUnload: () => boolean }) => {
    router.blocker = opts;
    return { status: "idle" };
  },
  Link: ({
    children,
    disabled,
    ref,
    ...props
  }: {
    children: ReactNode;
    disabled?: boolean;
    ref?: Ref<HTMLAnchorElement>;
    "aria-label"?: string;
    "data-webhooks-back"?: string;
    "data-webhook-cancel"?: string;
    "data-webhook-add"?: string;
  }) => (
    // Like the router's Link: a disabled link has no href and says so.
    <a
      ref={ref}
      href={disabled ? undefined : "#endpoint"}
      aria-disabled={disabled ? true : undefined}
      aria-label={props["aria-label"]}
      data-webhooks-back={props["data-webhooks-back"]}
      data-webhook-cancel={props["data-webhook-cancel"]}
      data-webhook-add={props["data-webhook-add"]}
    >
      {children}
    </a>
  ),
}));
// The real takeover hook supplies navigation options to the spy.
vi.mock("@/utils/orpc", () => ({
  orpc: {
    settings: { getAll: { key: () => ["settings", "getAll"] } },
    webhooks: {
      key: () => ["webhooks"],
      status: {
        queryOptions: () => ({
          queryKey: ["webhooks", "status"],
          queryFn: async () => {
            if (server.statusError) throw server.statusError;
            return { configured: server.configured };
          },
        }),
      },
      list: {
        infiniteOptions: (options: {
          initialPageParam: unknown;
          getNextPageParam: (page: { nextCursor: string | null }) => unknown;
        }) => ({
          queryKey: ["webhooks", "list"],
          initialPageParam: options.initialPageParam,
          getNextPageParam: options.getNextPageParam,
          queryFn: async () => ({ items: structuredClone(server.endpoints), nextCursor: null }),
        }),
      },
      create: {
        call: async (input: unknown) => {
          server.creates.push(input);
          if (server.createGate) await server.createGate;
          if (server.createError) throw server.createError;
          return { endpoint: { id: "whe_2" }, secret: `whsec_${"A".repeat(43)}=` };
        },
      },
    },
  },
}));

const { WebhooksPage } = await import("./webhooks-page");
const { CreateWebhookPage } = await import("./create-webhook-page");
const { listFocusAfterDelete } = await import("./webhook-parts");

/** The server's "enroll in 2FA first" refusal. */
const twoFactorRequired = {
  code: "FORBIDDEN",
  status: 403,
  data: { code: TWO_FACTOR_REQUIRED_ERROR_CODE },
};
const securitySettings = { to: "/$lang/settings/security", params: { lang: "en-US" } };
const createPath = "/en-US/settings/webhooks/new";

/** Lets queued microtasks, timers and animation frames run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 60));

function renderPage(page: "list" | "create" = "list") {
  const i18n = createInstance();
  void i18n.init({
    lng: "en-US",
    resources: {
      "en-US": {
        webhooks: enWebhooks,
        common: enCommon,
        dashboard: enDashboard,
        credentials: enCredentials,
      },
    },
    interpolation: { escapeValue: false },
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        {page === "list" ? <WebhooksPage lang="en-US" /> : <CreateWebhookPage lang="en-US" />}
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

beforeEach(() => {
  router.history = createMemoryHistory({ initialEntries: [createPath] });
  server.configured = true;
  server.statusError = null;
  server.endpoints = [];
  server.creates = [];
  server.createError = null;
  server.createGate = null;
  // Disarm a handoff an earlier test armed and never delivered.
  listFocusAfterDelete.receive(document.createElement("button"));
  router.blocker = null;
  router.guardAtNavigation = [];
  router.navigate.mockReset().mockImplementation(() => {
    router.guardAtNavigation.push(router.blocker?.shouldBlockFn());
  });
});
afterEach(() => cleanup());

describe("WebhooksPage", () => {
  it("explains a server without DATA_ENCRYPTION_KEY and offers no create", async () => {
    server.configured = false;
    renderPage();
    expect(await screen.findByText(enWebhooks.notConfigured.title)).toBeTruthy();
    expect(screen.queryByRole("link", { name: enWebhooks.create.action })).toBeNull();
  });

  it("a failed status read on the create page offers a retry, not 'not configured'", async () => {
    const user = userEvent.setup();
    server.statusError = new Error("network down");
    renderPage("create");
    expect(await screen.findByText(enWebhooks.create.statusFailed)).toBeTruthy();
    expect(screen.queryByText(enWebhooks.notConfigured.title)).toBeNull();
    server.statusError = null;
    await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
    expect(await screen.findByRole("button", { name: enWebhooks.create.submit })).toBeTruthy();
  });

  it("the create page says 'not configured' only when the server says so", async () => {
    server.configured = false;
    renderPage("create");
    expect(await screen.findByText(enWebhooks.notConfigured.title)).toBeTruthy();
    expect(screen.queryByRole("button", { name: enWebhooks.create.submit })).toBeNull();
  });

  it("a failed status read on the list offers a retry, not 'not configured'", async () => {
    const user = userEvent.setup();
    server.statusError = new Error("network down");
    renderPage();
    expect(await screen.findByText(enWebhooks.create.statusFailed)).toBeTruthy();
    expect(screen.queryByText(enWebhooks.notConfigured.title)).toBeNull();
    expect(screen.queryByRole("link", { name: enWebhooks.create.action })).toBeNull();
    server.statusError = null;
    await user.click(screen.getByRole("button", { name: enCommon.actions.tryAgain }));
    expect(await screen.findByText(enWebhooks.empty.title)).toBeTruthy();
  });

  it("Add endpoint is a page of its own, not a dialog, and the empty list offers it too", async () => {
    renderPage();
    expect(await screen.findByText(enWebhooks.empty.title)).toBeTruthy();
    // The header's and the empty state's.
    expect(screen.getAllByRole("link", { name: enWebhooks.create.action })).toHaveLength(2);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("arriving from a deleted endpoint, Add endpoint takes the focus; otherwise nothing does", async () => {
    const first = renderPage();
    await screen.findByText(enWebhooks.empty.title);
    await settle();
    expect(document.activeElement).toBe(document.body);
    first.unmount();
    // What the endpoint page does when its delete succeeds.
    listFocusAfterDelete.arm();
    renderPage();
    await screen.findByText(enWebhooks.empty.title);
    await waitFor(() =>
      expect(document.activeElement).toBe(document.querySelector("[data-webhook-add]")),
    );
  });

  it("a disabled badge is red only for a sustained-failure disable, and one failure is singular", async () => {
    const endpoint = (id: string, disabledReason: string, consecutiveFailures: number) => ({
      id,
      url: `https://${id}.example.com/wssp`,
      description: null,
      events: ["sandbox.ready"],
      operationKinds: "all",
      enabled: false,
      disabledReason,
      health: { consecutiveFailures },
    });
    server.endpoints = [endpoint("mine", "owner", 1), endpoint("failed", "sustained_failures", 20)];
    renderPage();
    await screen.findByText("https://mine.example.com/wssp");
    const card = (id: string) =>
      within(document.querySelector<HTMLElement>(`[data-webhook-id="${id}"]`)!);
    const mine = card("mine").getByText(enWebhooks.status.disabled);
    expect(mine.className).toContain("text-state-warning");
    expect(mine.className).not.toContain("destructive");
    expect(card("failed").getByText(enWebhooks.status.disabled).className).toContain(
      "text-destructive",
    );
    expect(card("mine").getByText("1 consecutive failure")).toBeTruthy();
    expect(card("failed").getByText("20 consecutive failures")).toBeTruthy();
  });

  it("lists endpoints with their events and health", async () => {
    server.endpoints = [
      {
        id: "whe_1",
        url: "https://hooks.example.com/wssp",
        description: "ci",
        events: ["sandbox.ready"],
        operationKinds: "all",
        enabled: false,
        disabledReason: "sustained_failures",
        health: { consecutiveFailures: 21 },
      },
    ];
    renderPage();
    const url = await screen.findByText("https://hooks.example.com/wssp");
    // A long URL wraps at a word boundary where it can, never mid-word by rule.
    expect(url.closest("a")?.className ?? url.parentElement?.className).not.toContain("break-all");
    // One Add endpoint once there is a list: the header's.
    expect(screen.getAllByRole("link", { name: enWebhooks.create.action })).toHaveLength(1);
    expect(screen.getByText(enWebhooks.event["sandbox.ready"])).toBeTruthy();
    expect(screen.getByText("21 consecutive failures")).toBeTruthy();
    expect(screen.queryByText(enWebhooks.list.healthy)).toBeNull();
    expect(screen.getByText(enWebhooks.status.disabled)).toBeTruthy();
  });

  // Follow-up 09 #7c: a disabled endpoint never reads "Healthy", even with no
  // recorded failures; an enabled one with none still does.
  it("a disabled endpoint without failures shows no Healthy", async () => {
    const endpoint = (id: string, enabled: boolean) => ({
      id,
      url: `https://${id}.example.com/wssp`,
      description: null,
      events: ["sandbox.ready"],
      operationKinds: "all",
      enabled,
      disabledReason: null,
      health: { consecutiveFailures: 0 },
    });
    server.endpoints = [endpoint("off", false), endpoint("on", true)];
    renderPage();
    await screen.findByText("https://off.example.com/wssp");
    const card = (id: string) => document.querySelector<HTMLElement>(`[data-webhook-id="${id}"]`)!;
    expect(within(card("off")).queryByText(enWebhooks.list.healthy)).toBeNull();
    expect(within(card("on")).getByText(enWebhooks.list.healthy)).toBeTruthy();
  });

  it("an enabled endpoint that keeps failing shows a Failing warning, not a calm Enabled", async () => {
    const endpoint = (id: string, consecutiveFailures: number) => ({
      id,
      url: `https://${id}.example.com/wssp`,
      description: null,
      events: ["sandbox.ready"],
      operationKinds: "all",
      enabled: true,
      disabledReason: null,
      health: { consecutiveFailures },
    });
    server.endpoints = [endpoint("failing", 53), endpoint("healthy", 0)];
    renderPage();
    await screen.findByText("https://failing.example.com/wssp");
    const card = (id: string) => document.querySelector<HTMLElement>(`[data-webhook-id="${id}"]`)!;
    const failing = within(card("failing"));
    const badge = failing.getByText(enWebhooks.status.failing);
    expect(badge.getAttribute("data-webhook-status")).toBe("failing");
    expect(badge.className).toContain("text-state-warning");
    expect(failing.queryByText(enWebhooks.status.enabled)).toBeNull();
    expect(failing.getByText("53 consecutive failures").className).toContain("text-state-warning");
    const healthy = within(card("healthy"));
    expect(healthy.getByText(enWebhooks.status.enabled).getAttribute("data-webhook-status")).toBe(
      "enabled",
    );
    expect(healthy.getByText(enWebhooks.list.healthy).className).toContain("text-muted-foreground");
  });

  it("refuses an incomplete draft in the browser, then reveals the secret once", async () => {
    const user = userEvent.setup();
    renderPage("create");
    await user.click(await screen.findByRole("button", { name: enWebhooks.create.submit }));
    // The error sits next to the URL field, which gets focus.
    expect(await screen.findByText(enWebhooks.form.urlRequired)).toBeTruthy();
    const url = screen.getByLabelText(enWebhooks.form.url);
    expect(url.getAttribute("aria-invalid")).toBe("true");
    await waitFor(() => expect(document.activeElement).toBe(url));
    expect(server.creates).toEqual([]);
    await user.type(screen.getByLabelText(enWebhooks.form.url), "https://hooks.example.com/x");
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    await waitFor(() => expect(server.creates).toHaveLength(1));
    expect(server.creates[0]).toEqual({
      url: "https://hooks.example.com/x",
      events: ["sandbox.created", "sandbox.ready", "sandbox.create_failed", "sandbox.destroyed"],
    });
    const secretHeading = await screen.findByText(enWebhooks.create.secretLabel);
    expect(screen.getByText(enWebhooks.create.createdTitle)).toBeTruthy();
    // The form that held focus is gone: the secret has it, not <body>.
    await settle();
    expect(document.activeElement).toBe(secretHeading);
    expect(secretHeading.closest("[data-one-time-secret]")).toBeTruthy();
    // A lost signing secret is rotated, never "revoked".
    expect(screen.getByText(enWebhooks.secret.onceWarning)).toBeTruthy();
    expect(screen.queryByText(enCredentials.reveal.onceWarning)).toBeNull();
    // Masked by default: the secret is not in the document until revealed.
    expect(document.body.textContent).not.toContain("whsec_");
  });

  it("holds Cancel, Back and navigation while the create is pending and while the secret shows", async () => {
    let release = () => {};
    server.createGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    renderPage("create");
    await user.type(
      await screen.findByLabelText(enWebhooks.form.url),
      "https://hooks.example.com/x",
    );
    const cancel = () => document.querySelector("[data-webhook-cancel]")!;
    const back = () => document.querySelector("[data-webhooks-back]")!;
    expect(cancel().getAttribute("aria-disabled")).toBeNull();
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    await waitFor(() => expect(server.creates).toHaveLength(1));
    // In flight: the secret is on its way, so nothing may leave the page.
    await waitFor(() => expect(cancel().getAttribute("aria-disabled")).toBe("true"));
    expect(cancel().hasAttribute("href")).toBe(false);
    // Enter in the URL field while the request is out sends no second one
    // (the submit button is disabled, so the browser submits nothing).
    screen.getByLabelText(enWebhooks.form.url).focus();
    await user.keyboard("{Enter}");
    await settle();
    expect(server.creates).toHaveLength(1);
    expect(back().getAttribute("aria-disabled")).toBe("true");
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    expect(router.blocker?.enableBeforeUnload()).toBe(true);
    release();
    expect(await screen.findByText(enWebhooks.create.secretLabel)).toBeTruthy();
    // Shown once: leaving still asks first.
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    // Done confirms it is saved and opens the endpoint past the guard.
    // The button says where it goes.
    expect(screen.queryByRole("button", { name: enCredentials.reveal.done })).toBeNull();
    await user.click(screen.getByRole("button", { name: enWebhooks.create.secretDone }));
    expect(router.navigate).toHaveBeenCalledWith({
      to: "/$lang/settings/webhooks/$endpointId",
      params: { lang: "en-US", endpointId: "whe_2" },
    });
    expect(router.guardAtNavigation).toEqual([false]);
  });

  it("groups events by resource with a tri-state select-all per group", async () => {
    const user = userEvent.setup();
    renderPage("create");
    const sandboxes = (await screen.findByRole("group", {
      name: enWebhooks.eventGroup.sandbox,
    })) as HTMLElement;
    const all = screen.getByRole("checkbox", {
      name: enWebhooks.form.groupAll.replace("{{group}}", enWebhooks.eventGroup.sandbox),
    });
    // Description and operation kinds wait under Advanced.
    expect(
      [...document.querySelectorAll("details")].map(
        (node) => node.querySelector("summary")?.textContent,
      ),
    ).toEqual([`${enWebhooks.form.descriptionSection}${enWebhooks.form.noDescription}`]);
    // One visible "Events": the section's title; the fieldset keeps its legend
    // for screen readers.
    expect(document.querySelector("[data-webhook-events] > legend")?.className).toBe("sr-only");
    // The default (ready, create failed, destroyed) is some of the group: mixed.
    expect(all.getAttribute("aria-checked")).toBe("mixed");
    // Human label first, the raw event id as secondary text.
    expect(sandboxes.textContent).toContain(enWebhooks.event["sandbox.ready"]);
    expect(sandboxes.textContent).toContain("sandbox.ready");
    await user.click(all);
    expect(all.getAttribute("aria-checked")).toBe("true");
    await user.click(all);
    expect(all.getAttribute("aria-checked")).toBe("false");
    // Choosing nothing is refused next to the events.
    await user.type(screen.getByLabelText(enWebhooks.form.url), "https://hooks.example.com/x");
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    expect(await screen.findByText(enWebhooks.form.eventsRequired)).toBeTruthy();
    expect(server.creates).toEqual([]);
    const logins = screen.getByRole("checkbox", {
      name: enWebhooks.form.groupAll.replace("{{group}}", enWebhooks.eventGroup.credential),
    });
    await user.click(logins);
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    await waitFor(() => expect(server.creates).toHaveLength(1));
    expect(server.creates[0]).toMatchObject({
      events: [
        "credential.capture_failed",
        "credential.capture_lost",
        "credential.recovery_required",
        "credential.needs_login",
      ],
    });
  });

  it("a 2FA refusal of the create leaves for Security settings without the leave question", async () => {
    let release = () => {};
    server.createGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.createError = twoFactorRequired;
    const user = userEvent.setup();
    renderPage("create");
    await user.type(
      await screen.findByLabelText(enWebhooks.form.url),
      "https://hooks.example.com/x",
    );
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    // The pending request owns the guard until its refusal lands.
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(true));
    expect(router.navigate).not.toHaveBeenCalled();
    release();
    await waitFor(() => expect(router.navigate).toHaveBeenCalledTimes(1));
    // No secret came: the takeover passes the guard, with no error under the form.
    expect(router.guardAtNavigation).toEqual([false]);
    expect(router.navigate).toHaveBeenCalledWith(securitySettings);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(enWebhooks.create.createdTitle)).toBeNull();
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(false));
  });

  it.each(["success", "2FA refusal"])(
    "ignores a stale create %s after leaving and returning to the same URL",
    async (outcome) => {
      const old = Promise.withResolvers<void>();
      const next = Promise.withResolvers<void>();
      server.createGate = old.promise;
      const user = userEvent.setup();
      renderPage("create");
      const submit = () =>
        user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
      await user.type(
        await screen.findByLabelText(enWebhooks.form.url),
        "https://hooks.example.com/x",
      );
      await submit();
      await waitFor(() => expect(server.creates).toHaveLength(1));
      expect(router.blocker?.shouldBlockFn()).toBe(true);

      // Two accepted history changes while the React page instance stays mounted.
      act(() => {
        router.history?.push("/en-US/settings/webhooks");
        router.history?.push(createPath);
      });
      server.createGate = next.promise;
      await user.type(
        await screen.findByLabelText(enWebhooks.form.url),
        "https://hooks.example.com/y",
      );
      await submit();
      await waitFor(() => expect(server.creates).toHaveLength(2));
      expect(router.blocker?.shouldBlockFn()).toBe(true);

      server.createError = outcome === "2FA refusal" ? twoFactorRequired : null;
      await act(async () => old.resolve());
      expect(router.navigate).not.toHaveBeenCalled();
      expect(screen.queryByText(enWebhooks.create.secretLabel)).toBeNull();
      expect(router.blocker?.shouldBlockFn()).toBe(true);
      expect(screen.getByRole("button", { name: enWebhooks.create.submitting })).toHaveProperty(
        "disabled",
        true,
      );

      server.createError = null;
      await act(async () => next.resolve());
      const heading = await screen.findByText(enWebhooks.create.secretLabel);
      expect(document.activeElement).toBe(heading);
      expect(router.blocker?.shouldBlockFn()).toBe(true);
    },
  );

  it("after a server refusal, a URL the browser rules refuse is not sent", async () => {
    server.createError = { code: "BAD_REQUEST", data: { code: "webhook.destination_blocked" } };
    const user = userEvent.setup();
    renderPage("create");
    const url = await screen.findByLabelText(enWebhooks.form.url);
    await user.type(url, "https://10.0.0.1/x");
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    expect(await screen.findByText(enWebhooks.problem.destinationBlocked)).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(url));
    expect(server.creates).toHaveLength(1);
    // Emptied and sent with Enter (no blur): dropping the old refusal must not
    // let the submit through; the browser-side rule answers instead.
    await user.clear(url);
    await user.keyboard("{Enter}");
    expect(await screen.findByText(enWebhooks.form.urlRequired)).toBeTruthy();
    await settle();
    expect(server.creates).toHaveLength(1);
    expect(screen.queryByText(enWebhooks.problem.destinationBlocked)).toBeNull();
    expect(url.getAttribute("aria-invalid")).toBe("true");
    expect(document.activeElement).toBe(url);
  });

  it("marks and focuses the URL when its host cannot be resolved", async () => {
    server.createError = { code: "BAD_REQUEST", data: { code: "webhook.destination_invalid" } };
    const user = userEvent.setup();
    renderPage("create");
    const url = await screen.findByLabelText(enWebhooks.form.url);
    await user.type(url, "https://example.invalid/hook");
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    expect(await screen.findByText(enWebhooks.problem.destinationUnreachable)).toBeTruthy();
    expect(url.getAttribute("aria-invalid")).toBe("true");
    await waitFor(() => expect(document.activeElement).toBe(url));
  });

  it("maps a blocked destination to its explanation", async () => {
    server.createError = { code: "BAD_REQUEST", data: { code: "webhook.destination_blocked" } };
    const user = userEvent.setup();
    renderPage("create");
    const url = await screen.findByLabelText(enWebhooks.form.url);
    await user.type(url, "https://10.0.0.1/x");
    await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
    expect(await screen.findByText(enWebhooks.problem.destinationBlocked)).toBeTruthy();
    // Under the URL field, which gets focus; not repeated at the foot of the form.
    expect(url.getAttribute("aria-invalid")).toBe("true");
    await waitFor(() => expect(document.activeElement).toBe(url));
    expect(screen.getAllByText(enWebhooks.problem.destinationBlocked)).toHaveLength(1);
  });

  it.each([
    ["webhook.destination_invalid", enWebhooks.problem.destinationUnreachable],
    ["webhook.destination_blocked", enWebhooks.problem.destinationBlocked],
  ])(
    "a %s refusal on create does not stop the same URL being sent again",
    async (code, message) => {
      server.createError = { code: "BAD_REQUEST", data: { code } };
      const user = userEvent.setup();
      renderPage("create");
      const url = await screen.findByLabelText(enWebhooks.form.url);
      await user.type(url, "https://hooks.example.com/x");
      await user.click(screen.getByRole("button", { name: enWebhooks.create.submit }));
      expect(await screen.findByText(message)).toBeTruthy();
      await waitFor(() => expect(document.activeElement).toBe(url));
      expect(server.creates).toHaveLength(1);
      // Enter in the still-focused field: no blur, so only the next submit
      // itself can clear the refusal. Refused again, it shows again.
      await user.keyboard("{Enter}");
      await waitFor(() => expect(server.creates).toHaveLength(2));
      expect(await screen.findByText(message)).toBeTruthy();
      expect(url.getAttribute("aria-invalid")).toBe("true");
      await waitFor(() => expect(document.activeElement).toBe(url));
      // The host resolves now (or the operator allowlisted it): same URL, accepted.
      server.createError = null;
      await user.keyboard("{Enter}");
      await waitFor(() => expect(server.creates).toHaveLength(3));
      expect(server.creates[2]).toMatchObject({ url: "https://hooks.example.com/x" });
      expect(await screen.findByText(enWebhooks.create.createdTitle)).toBeTruthy();
      expect(screen.queryByText(message)).toBeNull();
    },
  );

  it("uses the glossary's words for tool sign-in events and operation kinds", async () => {
    const user = userEvent.setup();
    renderPage("create");
    const group = (await screen.findByRole("group", {
      name: enWebhooks.eventGroup.credential,
    })) as HTMLElement;
    const labels = [...group.querySelectorAll("li label > span > span:first-child")].map(
      (node) => node.textContent ?? "",
    );
    expect(labels).toHaveLength(4);
    for (const label of labels) expect(label).toMatch(/^Tool sign-in /);
    // The wire names under them are unchanged.
    expect(group.textContent).toContain("credential.needs_login");
    await user.click(
      screen.getByRole("checkbox", { name: new RegExp(enWebhooks.event["operation.completed"]) }),
    );
    const kinds = screen.getByText(enWebhooks.form.kindsDefault);
    expect(kinds.textContent).toContain("destroy");
    expect(kinds.textContent).toContain("lifetime renewal");
    expect(kinds.textContent).not.toMatch(/kill|lease/);
  });
});
