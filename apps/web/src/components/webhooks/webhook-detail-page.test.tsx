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
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/** Webhook detail page against a scripted fake server. */
const server = vi.hoisted(() => ({
  endpoint: {} as Record<string, unknown>,
  deliveries: [] as Record<string, unknown>[],
  calls: [] as { procedure: string; input: unknown }[],
  /** Thrown by the named procedure when set. */
  errors: {} as Record<string, unknown>,
  /** When set, update waits for it (a save still in flight). */
  updateGate: null as Promise<void> | null,
  /** When set, rotateSecret waits for it (a rotation still in flight). */
  rotateGate: null as Promise<void> | null,
  deleteGate: null as Promise<void> | null,
}));
/** The leave guard's last blocker options and scripted status, and the navigate spy. */
const router = vi.hoisted(() => ({
  history: null as ReturnType<typeof createMemoryHistory> | null,
  blocker: null as null | { shouldBlockFn: () => boolean; enableBeforeUnload: () => boolean },
  guardAtNavigation: [] as (boolean | undefined)[],
  status: "idle" as "idle" | "blocked",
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
    return { status: router.status, reset: vi.fn(), proceed: vi.fn() };
  },
  Link: ({ children, ...props }: { children: ReactNode; "data-webhooks-back"?: string }) => (
    <a href="#back" data-webhooks-back={props["data-webhooks-back"]}>
      {children}
    </a>
  ),
}));
// The real takeover hook supplies navigation options to the spy.
vi.mock("@/utils/orpc", () => {
  const mutation = (procedure: string, result: () => unknown) => ({
    mutationOptions: () => ({
      mutationFn: async (input: unknown) => {
        server.calls.push({ procedure, input });
        if (procedure === "update" && server.updateGate) await server.updateGate;
        if (procedure === "delete" && server.deleteGate) await server.deleteGate;
        if (server.errors[procedure]) throw server.errors[procedure];
        return result();
      },
    }),
    call: async (input: unknown) => {
      server.calls.push({ procedure, input });
      if (procedure === "rotateSecret" && server.rotateGate) await server.rotateGate;
      if (server.errors[procedure]) throw server.errors[procedure];
      return result();
    },
  });
  return {
    orpc: {
      settings: { getAll: { key: () => ["settings", "getAll"] } },
      webhooks: {
        key: () => ["webhooks"],
        get: {
          queryOptions: ({ input }: { input: { id: string } }) => ({
            queryKey: ["webhooks", "get", input.id],
            queryFn: async () => ({ ...structuredClone(server.endpoint), id: input.id }),
          }),
        },
        listDeliveries: {
          infiniteOptions: (options: {
            initialPageParam: unknown;
            getNextPageParam: (page: { nextCursor: string | null }) => unknown;
          }) => ({
            queryKey: ["webhooks", "deliveries"],
            initialPageParam: options.initialPageParam,
            getNextPageParam: options.getNextPageParam,
            queryFn: async () => {
              if (server.errors.listDeliveries) throw server.errors.listDeliveries;
              return { items: structuredClone(server.deliveries), nextCursor: null };
            },
          }),
        },
        getDelivery: {
          queryOptions: () => ({
            queryKey: ["webhooks", "delivery"],
            queryFn: async () => ({
              eventId: `evt_${"1".repeat(32)}`,
              attempts: [
                {
                  attempt: 1,
                  statusCode: 500,
                  errorClass: "http_status",
                  durationMs: 12,
                  resolvedAddress: null,
                  responseExcerpt: "boom",
                },
              ],
            }),
          }),
        },
        redeliver: mutation("redeliver", () => ({ deliveryId: "whd_9" })),
        update: mutation("update", () => server.endpoint),
        test: mutation("test", () => ({ deliveryId: "whd_1", eventId: `evt_${"0".repeat(32)}` })),
        delete: mutation("delete", () => ({ id: "whe_1", deleted: true })),
        rotateSecret: mutation("rotateSecret", () => ({
          endpoint: server.endpoint,
          secret: `whsec_${"B".repeat(43)}=`,
        })),
      },
    },
  };
});

const { WebhookDetailPage } = await import("./webhook-detail-page");
const { listFocusAfterDelete } = await import("./webhook-parts");

/** The server's "enroll in 2FA first" refusal. */
const twoFactorRequired = {
  code: "FORBIDDEN",
  status: 403,
  data: { code: TWO_FACTOR_REQUIRED_ERROR_CODE },
};
const securitySettings = { to: "/$lang/settings/security", params: { lang: "en-US" } };
const endpointPath = (id: string) => `/en-US/settings/webhooks/${id}`;
const { WEBHOOK_DEFAULT_OPERATION_KINDS } = await import("@/lib/webhook-rules");

/** Lets queued microtasks, timers and animation frames run (a late focus return would land here). */
const settle = () => new Promise((resolve) => setTimeout(resolve, 60));

function gate() {
  let release = () => {};
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release: () => release() };
}

function renderPage() {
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
  const page = (endpointId: string) => (
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <WebhookDetailPage lang="en-US" endpointId={endpointId} />
      </QueryClientProvider>
    </I18nextProvider>
  );
  const view = render(page("whe_1"));
  return { ...view, client, showEndpoint: (id: string) => view.rerender(page(id)) };
}

const delivery = (
  id: string,
  state: string,
  attemptCount: number,
  createdAt = "2026-11-01T00:00:00.000Z",
) => ({
  id,
  state,
  eventType: "sandbox.ready",
  kind: "event",
  createdAt,
  attemptCount,
  maxAttempts: 8,
  lastErrorClass: null,
  nextAttemptAt: null,
});

async function choose(
  user: ReturnType<typeof userEvent.setup>,
  trigger: HTMLElement,
  name: string,
) {
  await user.click(trigger);
  await user.click(await screen.findByRole("option", { name }));
}

beforeEach(() => {
  router.history = createMemoryHistory({ initialEntries: [endpointPath("whe_1")] });
  server.deliveries = [];
  server.errors = {};
  server.updateGate = null;
  server.rotateGate = null;
  server.deleteGate = null;
  // Disarm a handoff an earlier test armed and never delivered.
  listFocusAfterDelete.receive(document.createElement("button"));
  router.blocker = null;
  router.guardAtNavigation = [];
  router.status = "idle";
  router.navigate.mockReset().mockImplementation(() => {
    router.guardAtNavigation.push(router.blocker?.shouldBlockFn());
  });
  server.calls = [];
  server.endpoint = {
    id: "whe_1",
    url: "https://hooks.example.com/wssp",
    description: null,
    events: ["sandbox.ready"],
    operationKinds: "all",
    payloadVersion: 1,
    enabled: false,
    disabledAt: "2026-11-02T00:00:00.000Z",
    disabledReason: "sustained_failures",
    secretVersion: 1,
    previousSecretExpiresAt: null,
    health: {
      consecutiveFailures: 20,
      failingSince: "2026-10-30T00:00:00.000Z",
      lastSuccessAt: null,
      lastFailureAt: "2026-11-02T00:00:00.000Z",
      lastFailureClass: "timeout",
    },
    createdAt: "2026-10-01T00:00:00.000Z",
    updatedAt: "2026-11-02T00:00:00.000Z",
  };
});
afterEach(() => cleanup());

describe("WebhookDetailPage", () => {
  it("explains a sustained-failure disable and re-enables with the full replacement body", async () => {
    const user = userEvent.setup();
    renderPage();
    expect(await screen.findByText(enWebhooks.status.disabledForFailures)).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: enWebhooks.test.action }) as HTMLButtonElement).disabled,
    ).toBe(true);
    // The way back on sits with the reason; a disabled endpoint has no Disable.
    const enable = screen.getByRole("button", { name: enWebhooks.toggle.enable });
    expect(enable.closest("[data-disabled-reason]")?.getAttribute("data-disabled-reason")).toBe(
      "sustained_failures",
    );
    expect(screen.queryByRole("button", { name: enWebhooks.toggle.disable })).toBeNull();
    // Switched off by the server for failing: the banner and the badge are red.
    expect(enable.closest("[data-disabled-reason]")?.getAttribute("data-tone")).toBe("destructive");
    expect(screen.getByText(enWebhooks.status.disabled).className).toContain("text-destructive");
    // What the server answers from now on.
    server.endpoint = { ...server.endpoint, enabled: true, disabledReason: null };
    await user.click(enable);
    await waitFor(() => expect(server.calls).toHaveLength(1));
    // The banner (and its button, which had focus) goes: Disable takes the focus.
    await waitFor(() =>
      expect(document.activeElement).toBe(
        screen.getByRole("button", { name: enWebhooks.toggle.disable }),
      ),
    );
    expect(document.querySelector("[data-disabled-reason]")).toBeNull();
    expect(server.calls[0]).toEqual({
      procedure: "update",
      input: {
        id: "whe_1",
        url: "https://hooks.example.com/wssp",
        description: null,
        events: ["sandbox.ready"],
        operationKinds: "all",
        enabled: true,
      },
    });
  });

  it("a person's own disable reads as a caution, not an error, and hands focus to Enable", async () => {
    server.endpoint = { ...server.endpoint, enabled: true, disabledReason: null };
    const user = userEvent.setup();
    renderPage();
    const disable = await screen.findByRole("button", { name: enWebhooks.toggle.disable });
    server.endpoint = { ...server.endpoint, enabled: false, disabledReason: "owner" };
    await user.click(disable);
    const banner = (await screen.findByText(enWebhooks.status.disabledByOwner)).closest(
      "[data-disabled-reason]",
    ) as HTMLElement;
    expect(banner.getAttribute("data-disabled-reason")).toBe("owner");
    expect(banner.getAttribute("data-tone")).toBe("warning");
    expect(banner.className).toContain("text-state-warning");
    expect(banner.className).not.toContain("destructive");
    const badge = screen.getByText(enWebhooks.status.disabled);
    expect(badge.className).toContain("text-state-warning");
    expect(badge.className).not.toContain("destructive");
    // Disable went away with the header's enabled state: Enable takes the focus.
    await waitFor(() =>
      expect(document.activeElement).toBe(
        within(banner).getByRole("button", { name: enWebhooks.toggle.enable }),
      ),
    );
  });

  it("a failed toggle moves no focus", async () => {
    server.errors.update = { code: "TOO_MANY_REQUESTS", status: 429 };
    const user = userEvent.setup();
    renderPage();
    const enable = await screen.findByRole("button", { name: enWebhooks.toggle.enable });
    await user.click(enable);
    expect(await screen.findByText(enWebhooks.problem.rateLimited)).toBeTruthy();
    await settle();
    expect(document.activeElement).toBe(enable);
  });

  it("names every action with its object and keeps the high-impact ones in view", async () => {
    server.endpoint = { ...server.endpoint, enabled: true, disabledReason: null };
    renderPage();
    const actions = within(
      (await screen.findByRole("button", { name: enWebhooks.test.action })).closest(
        "[data-webhook-actions]",
      ) as HTMLElement,
    );
    expect(actions.getAllByRole("button").map((button) => button.textContent)).toEqual([
      enWebhooks.test.action,
      enWebhooks.edit.action,
      enWebhooks.toggle.disable,
      enWebhooks.delete.action,
    ]);
    expect(screen.queryByRole("button", { name: enWebhooks.toggle.enable })).toBeNull();
    // Rotation sits with the secret it replaces, not in an overflow menu.
    const facts = within(document.querySelector("[data-webhook-facts]") as HTMLElement);
    expect(facts.getByRole("button", { name: enWebhooks.rotate.action })).toBeTruthy();
    expect(facts.getByText(enWebhooks.detail.secret)).toBeTruthy();
    expect(facts.getByText("Version 1")).toBeTruthy();
    // The same back link as the other Webhooks pages.
    expect(document.querySelector("[data-webhooks-back]")?.textContent).toBe(enWebhooks.title);
  });

  it("summarises status and health without 'never' prose or empty brackets", async () => {
    server.endpoint = {
      ...server.endpoint,
      enabled: true,
      disabledReason: null,
      health: {
        consecutiveFailures: 3,
        failingSince: "2026-10-30T00:00:00.000Z",
        lastSuccessAt: null,
        lastFailureAt: "2026-11-02T00:00:00.000Z",
        lastFailureClass: null,
      },
    };
    renderPage();
    const badge = await screen.findByText(enWebhooks.status.failing);
    expect(badge.getAttribute("data-webhook-status")).toBe("failing");
    expect(document.querySelector("[data-last-success]")?.textContent).toBe(
      enWebhooks.detail.never,
    );
    const failure = document.querySelector("[data-last-failure]")?.textContent ?? "";
    expect(failure).not.toBe("");
    expect(failure).not.toMatch(/[()·]/);
    expect(screen.getByText("https://hooks.example.com/wssp").closest("p")?.className).toContain(
      "[overflow-wrap:anywhere]",
    );
  });

  it("rotates with the chosen overlap and shows the new secret once, masked, behind a leave guard", async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    const dialog = await screen.findByRole("alertdialog");
    // The default overlap needs no caution.
    expect(dialog.querySelector("[data-overlap-caution]")).toBeNull();
    // Its live region is already there, empty, so the caution is announced later.
    expect(dialog.querySelector('[role="status"]')?.textContent).toBe("");
    expect(
      within(dialog)
        .getByRole("combobox", { name: enWebhooks.rotate.overlap })
        .hasAttribute("aria-describedby"),
    ).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
    await waitFor(() =>
      expect(server.calls.map((call) => call.procedure)).toEqual(["rotateSecret"]),
    );
    expect(server.calls[0]?.input).toEqual({ id: "whe_1", overlapSeconds: 86_400 });
    expect(await screen.findByText(enWebhooks.rotate.secretLabel)).toBeTruthy();
    expect(document.body.textContent).not.toContain("whsec_");
    // A lost signing secret is rotated, never "revoked".
    expect(screen.getByText(enWebhooks.secret.onceWarning)).toBeTruthy();
    expect(screen.queryByText(enCredentials.reveal.onceWarning)).toBeNull();
    // Shown once: leaving asks first, until the person confirms it is saved.
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    expect(router.blocker?.enableBeforeUnload()).toBe(true);
    // The new secret takes focus (which scrolls it into view in a browser),
    // and the closing dialog does not send focus back to "Rotate secret".
    const heading = screen.getByText(enWebhooks.rotate.secretLabel);
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    await settle();
    expect(document.activeElement).toBe(heading);
    expect(heading.closest("[data-one-time-secret]")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: enCredentials.reveal.done }));
    expect(screen.queryByText(enWebhooks.rotate.secretLabel)).toBeNull();
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    // "I've saved it" goes with the panel: focus returns to where rotation started.
    await settle();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: enWebhooks.rotate.action }),
    );
  });

  it("a second rotation while the first secret is still up gives the new secret its own panel", async () => {
    const user = userEvent.setup();
    renderPage();
    const rotateOnce = async () => {
      await user.click(screen.getByRole("button", { name: enWebhooks.rotate.action }));
      await user.click(
        within(await screen.findByRole("alertdialog")).getByRole("button", {
          name: enWebhooks.rotate.confirm,
        }),
      );
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      await settle();
    };
    await screen.findByRole("button", { name: enWebhooks.rotate.action });
    await rotateOnce();
    const first = screen.getByText(enWebhooks.rotate.secretLabel);
    expect(document.activeElement).toBe(first);
    // The first secret is unmasked and left up ("I've saved it" not pressed).
    await user.click(screen.getByRole("button", { name: enCredentials.reveal.show }));
    expect(document.body.textContent).toContain("whsec_");
    await rotateOnce();
    expect(server.calls.map((call) => call.procedure)).toEqual(["rotateSecret", "rotateSecret"]);
    // The fake server hands out the same value twice, so only a per-rotation
    // identity (never the secret) can tell the two panels apart.
    const second = screen.getByText(enWebhooks.rotate.secretLabel);
    expect(second).not.toBe(first);
    expect(first.isConnected).toBe(false);
    // The new secret takes focus (not <body>, not "Rotate secret") and is masked again.
    expect(document.activeElement).toBe(second);
    expect(document.body.textContent).not.toContain("whsec_");
    expect(
      screen.getByRole("button", { name: enCredentials.reveal.show }).getAttribute("aria-pressed"),
    ).toBe("false");
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    // One "I've saved it" closes it; a third rotation after that still gets a panel.
    await user.click(screen.getByRole("button", { name: enCredentials.reveal.done }));
    expect(screen.queryByText(enWebhooks.rotate.secretLabel)).toBeNull();
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    await rotateOnce();
    expect(document.activeElement).toBe(screen.getByText(enWebhooks.rotate.secretLabel));
  });

  it("a 2FA refusal of a rotation leaves for Security settings without the leave question", async () => {
    const pending = gate();
    server.rotateGate = pending.promise;
    server.errors.rotateSecret = twoFactorRequired;
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
    // The pending request owns the guard until its refusal lands.
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(true));
    expect(router.navigate).not.toHaveBeenCalled();
    pending.release();
    await waitFor(() => expect(router.navigate).toHaveBeenCalledTimes(1));
    // No secret came and none is on screen: the takeover passes the guard.
    expect(router.guardAtNavigation).toEqual([false]);
    expect(router.navigate).toHaveBeenCalledWith(securitySettings);
    expect(within(dialog).queryByRole("alert")).toBeNull();
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(false));
  });

  it("a 2FA refusal while an earlier secret is still up keeps the leave question", async () => {
    const user = userEvent.setup();
    renderPage();
    const confirmRotation = async () => {
      await user.click(screen.getByRole("button", { name: enWebhooks.rotate.action }));
      await user.click(
        within(await screen.findByRole("alertdialog")).getByRole("button", {
          name: enWebhooks.rotate.confirm,
        }),
      );
    };
    await screen.findByRole("button", { name: enWebhooks.rotate.action });
    await confirmRotation();
    const first = await screen.findByText(enWebhooks.rotate.secretLabel);
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    // The policy turns on with the first secret not yet confirmed saved.
    server.errors.rotateSecret = twoFactorRequired;
    await confirmRotation();
    await waitFor(() => expect(router.navigate).toHaveBeenCalledTimes(1));
    // Exactly the plain navigation: the blocker gets to ask.
    expect(router.guardAtNavigation).toEqual([true]);
    expect(router.navigate).toHaveBeenCalledWith(securitySettings);
    expect(screen.getByText(enWebhooks.rotate.secretLabel)).toBe(first);
    expect(router.blocker?.shouldBlockFn()).toBe(true);
  });

  it.each(["success", "2FA refusal"])(
    "ignores a stale rotation %s after a same-route endpoint change",
    async (outcome) => {
      const old = gate();
      const next = gate();
      server.rotateGate = old.promise;
      const user = userEvent.setup();
      const view = renderPage();
      const rotate = async () => {
        await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
        const dialog = await screen.findByRole("alertdialog", { name: enWebhooks.rotate.title });
        await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
      };
      await rotate();
      expect(router.blocker?.shouldBlockFn()).toBe(true);
      act(() => router.history?.push(endpointPath("whe_2")));
      server.rotateGate = null;
      view.showEndpoint("whe_2");
      await rotate();
      const earlier = await screen.findByText(enWebhooks.rotate.secretLabel);
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());

      server.rotateGate = next.promise;
      await rotate();
      const held = await screen.findByRole("alertdialog", { name: enWebhooks.rotate.title });
      await settle();
      const focused = document.activeElement;
      server.errors.rotateSecret = outcome === "2FA refusal" ? twoFactorRequired : undefined;
      await act(async () => old.release());
      expect(router.navigate).not.toHaveBeenCalled();
      expect(screen.getByText(enWebhooks.rotate.secretLabel)).toBe(earlier);
      expect(within(held).getByRole("button", { name: enWebhooks.rotate.pending })).toHaveProperty(
        "disabled",
        true,
      );
      expect(router.blocker?.shouldBlockFn()).toBe(true);
      expect(document.activeElement).toBe(focused);

      delete server.errors.rotateSecret;
      await act(async () => next.release());
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      expect(screen.getByText(enWebhooks.rotate.secretLabel)).not.toBe(earlier);
      expect(
        server.calls.filter((call) => call.procedure === "rotateSecret").map(({ input }) => input),
      ).toEqual([
        { id: "whe_1", overlapSeconds: 86_400 },
        { id: "whe_2", overlapSeconds: 86_400 },
        { id: "whe_2", overlapSeconds: 86_400 },
      ]);
    },
  );

  it("a 2FA refusal of a delivery read respects the guard while a rotation is pending", async () => {
    const pending = gate();
    server.rotateGate = pending.promise;
    const user = userEvent.setup();
    const { client } = renderPage();
    await screen.findByText(enWebhooks.deliveries.empty);
    await user.click(screen.getByRole("button", { name: enWebhooks.rotate.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(true));

    server.errors.listDeliveries = twoFactorRequired;
    await act(async () => {
      await client.invalidateQueries({ queryKey: ["webhooks", "deliveries"] });
    });
    await waitFor(() => expect(router.navigate).toHaveBeenCalledTimes(1));
    expect(router.guardAtNavigation).toEqual([true]);
    expect(router.navigate).toHaveBeenCalledWith(securitySettings);
    expect(screen.queryByText(enWebhooks.rotate.secretLabel)).toBeNull();

    delete server.errors.listDeliveries;
    pending.release();
    expect(await screen.findByText(enWebhooks.rotate.secretLabel)).toBeTruthy();
    expect(router.blocker?.shouldBlockFn()).toBe(true);
  });

  it.each([
    ["no secret on screen", false],
    ["a secret on screen", true],
  ])(
    "a 2FA refusal of another action, with %s, never skips the leave guard",
    async (_name, secretUp) => {
      const user = userEvent.setup();
      renderPage();
      await screen.findByRole("button", { name: enWebhooks.rotate.action });
      if (secretUp) {
        await user.click(screen.getByRole("button", { name: enWebhooks.rotate.action }));
        await user.click(
          within(await screen.findByRole("alertdialog")).getByRole("button", {
            name: enWebhooks.rotate.confirm,
          }),
        );
        expect(await screen.findByText(enWebhooks.rotate.secretLabel)).toBeTruthy();
        await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      }
      // Enable is not a request for a secret: its takeover goes through the guard.
      server.errors.update = twoFactorRequired;
      await user.click(screen.getByRole("button", { name: enWebhooks.toggle.enable }));
      await waitFor(() => expect(router.navigate).toHaveBeenCalledTimes(1));
      expect(router.navigate).toHaveBeenCalledWith(securitySettings);
      expect(router.blocker?.shouldBlockFn()).toBe(secretUp);
    },
  );

  it("a cancelled rotation returns focus to Rotate secret", async () => {
    const user = userEvent.setup();
    renderPage();
    const trigger = await screen.findByRole("button", { name: enWebhooks.rotate.action });
    await user.click(trigger);
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    await settle();
    expect(document.activeElement).toBe(trigger);
  });

  it("asks before leaving from the moment a rotation is sent until the secret is confirmed saved", async () => {
    const pending = gate();
    server.rotateGate = pending.promise;
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    const dialog = await screen.findByRole("alertdialog");
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
    await waitFor(() => expect(server.calls).toHaveLength(1));
    // In flight: the secret is on its way and would be shown to nobody.
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(true));
    expect(router.blocker?.enableBeforeUnload()).toBe(true);
    expect(
      (within(dialog).getByRole("button", { name: enCommon.actions.cancel }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    pending.release();
    expect(await screen.findByText(enWebhooks.rotate.secretLabel)).toBeTruthy();
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    await user.click(screen.getByRole("button", { name: enCredentials.reveal.done }));
    expect(router.blocker?.shouldBlockFn()).toBe(false);
  });

  it("a failed rotation releases the leave guard", async () => {
    const pending = gate();
    server.rotateGate = pending.promise;
    server.errors.rotateSecret = { code: "TOO_MANY_REQUESTS", status: 429 };
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.rotate.confirm }));
    await waitFor(() => expect(router.blocker?.shouldBlockFn()).toBe(true));
    pending.release();
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      enWebhooks.problem.rateLimited,
    );
    // No secret arrived: nothing to guard, and the dialog can be left again.
    expect(router.blocker?.shouldBlockFn()).toBe(false);
    expect(screen.queryByText(enWebhooks.rotate.secretLabel)).toBeNull();
    expect(
      (within(dialog).getByRole("button", { name: enCommon.actions.cancel }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });

  it("deleting while a rotated secret is still up leaves without the leave question", async () => {
    const user = userEvent.setup();
    const view = renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: enWebhooks.rotate.confirm,
      }),
    );
    expect(await screen.findByText(enWebhooks.rotate.secretLabel)).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(router.blocker?.shouldBlockFn()).toBe(true);
    await user.click(screen.getByRole("button", { name: enWebhooks.delete.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByRole("textbox"), "hooks.example.com");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.delete.action }));
    // Past the guard: the secret of a deleted endpoint is not worth a question.
    await waitFor(() =>
      expect(router.navigate).toHaveBeenCalledWith({
        to: "/$lang/settings/webhooks",
        params: { lang: "en-US" },
      }),
    );
    expect(router.guardAtNavigation).toEqual([false]);
    // The page goes away; the list's "Add endpoint" is armed to take the focus.
    view.unmount();
    const add = document.body.appendChild(document.createElement("button"));
    listFocusAfterDelete.receive(add);
    expect(document.activeElement).toBe(add);
    add.remove();
  });

  it("asks in webhook words when someone leaves while the secret is up", async () => {
    router.status = "blocked";
    renderPage();
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(enWebhooks.leave.title)).toBeTruthy();
    expect(within(dialog).getByText(enWebhooks.leave.description)).toBeTruthy();
    expect(dialog.textContent).not.toContain("revoke");
  });

  it("ignores a stale delete success after accepted departure before unmount", async () => {
    const old = gate();
    server.deleteGate = old.promise;
    const user = userEvent.setup();
    const view = renderPage();
    const invalidated = vi.spyOn(view.client, "invalidateQueries");
    await user.click(await screen.findByRole("button", { name: enWebhooks.delete.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByRole("textbox"), "hooks.example.com");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.delete.action }));
    await waitFor(() =>
      expect(server.calls).toContainEqual({ procedure: "delete", input: { id: "whe_1" } }),
    );
    expect(router.blocker?.shouldBlockFn()).toBe(false);

    act(() => router.history?.push(endpointPath("whe_2")));
    expect(router.history?.location.pathname).toBe(endpointPath("whe_2"));
    expect(dialog.isConnected).toBe(true);
    await act(async () => old.release());
    await waitFor(() => expect(invalidated).toHaveBeenCalledWith({ queryKey: ["webhooks"] }));
    expect(router.navigate).not.toHaveBeenCalled();

    // A later list visit must not pick up the old page's focus request.
    view.unmount();
    const add = document.body.appendChild(document.createElement("button"));
    listFocusAfterDelete.receive(add);
    expect(document.activeElement).not.toBe(add);
    add.remove();
  });

  it("warns that no overlap invalidates the old secret at once", async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.rotate.action }));
    const dialog = await screen.findByRole("alertdialog");
    await choose(
      user,
      within(dialog).getByRole("combobox", { name: enWebhooks.rotate.overlap }),
      enWebhooks.rotate.overlapNone,
    );
    const caution = await screen.findByText(enWebhooks.rotate.overlapNoneCaution);
    // Announced when it appears, and read with the select that caused it.
    expect(caution.closest('[role="status"]')).toBeTruthy();
    expect(
      within(screen.getByRole("alertdialog"))
        .getByRole("combobox", { name: enWebhooks.rotate.overlap })
        .getAttribute("aria-describedby"),
    ).toBe(caution.id);
    await user.click(
      within(screen.getByRole("alertdialog")).getByRole("button", {
        name: enWebhooks.rotate.confirm,
      }),
    );
    await waitFor(() => expect(server.calls).toHaveLength(1));
    expect(server.calls[0]?.input).toEqual({ id: "whe_1", overlapSeconds: 0 });
  });

  it("keeps the delete dialog open with the refusal, then deletes on the next try", async () => {
    server.errors.delete = { code: "TOO_MANY_REQUESTS", status: 429 };
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.delete.action }));
    const dialog = await screen.findByRole("alertdialog");
    const confirm = () =>
      within(dialog).getByRole("button", { name: enWebhooks.delete.action }) as HTMLButtonElement;
    expect(confirm().disabled).toBe(true);
    await user.type(within(dialog).getByRole("textbox"), "hooks.example.com");
    await user.click(confirm());
    // The refusal lands in the dialog that asked, which stays open.
    expect(await within(dialog).findByRole("alert")).toBeTruthy();
    expect(within(dialog).getByRole("alert").textContent).toBe(enWebhooks.problem.rateLimited);
    expect(screen.getByRole("alertdialog")).toBe(dialog);
    expect(router.navigate).not.toHaveBeenCalled();
    server.errors = {};
    await user.type(within(dialog).getByRole("textbox"), "hooks.example.com");
    await user.click(confirm());
    await waitFor(() =>
      expect(router.navigate).toHaveBeenCalledWith({
        to: "/$lang/settings/webhooks",
        params: { lang: "en-US" },
      }),
    );
  });

  it("a refused delete arms no focus handoff for the list", async () => {
    server.errors.delete = { code: "TOO_MANY_REQUESTS", status: 429 };
    const user = userEvent.setup();
    const view = renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.delete.action }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByRole("textbox"), "hooks.example.com");
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.delete.action }));
    expect(await within(dialog).findByRole("alert")).toBeTruthy();
    view.unmount();
    const add = document.body.appendChild(document.createElement("button"));
    listFocusAfterDelete.receive(add);
    expect(document.activeElement).not.toBe(add);
    add.remove();
  });

  it("tells an empty log from a filter with no matches, and clears the filter", async () => {
    const user = userEvent.setup();
    renderPage();
    expect(await screen.findByText(enWebhooks.deliveries.empty)).toBeTruthy();
    expect(screen.getByText(enWebhooks.deliveries.emptyDescription)).toBeTruthy();
    expect(screen.queryByRole("button", { name: enWebhooks.deliveries.clearFilters })).toBeNull();
    const filter = screen.getByRole("combobox", { name: enWebhooks.deliveries.filter });
    await choose(user, filter, enWebhooks.deliveries.state.FAILED);
    expect(await screen.findByText(enWebhooks.deliveries.emptyFiltered)).toBeTruthy();
    expect(screen.queryByText(enWebhooks.deliveries.empty)).toBeNull();
    await user.click(screen.getByRole("button", { name: enWebhooks.deliveries.clearFilters }));
    expect(await screen.findByText(enWebhooks.deliveries.empty)).toBeTruthy();
    expect(filter.textContent).toContain(enWebhooks.deliveries.all);
    // "Clear filters" is gone: the select it reset has the focus.
    await settle();
    expect(document.activeElement).toBe(filter);
  });

  it("tells delivery states apart and names each row's Inspect button", async () => {
    server.deliveries = [
      delivery("whd_ok", "SUCCEEDED", 1),
      delivery("whd_failed", "FAILED", 8),
      delivery("whd_retrying", "PENDING", 2),
      delivery("whd_waiting", "PENDING", 0, "2026-11-01T00:00:01.000Z"),
      delivery("whd_cancelled", "CANCELLED", 1),
      // Same event and state as the first, three seconds later.
      delivery("whd_ok_again", "SUCCEEDED", 1, "2026-11-01T00:00:03.000Z"),
    ];
    const user = userEvent.setup();
    renderPage();
    await screen.findAllByText(enWebhooks.deliveries.state.SUCCEEDED);
    const row = (id: string) =>
      document.querySelector<HTMLElement>(`[data-delivery-id="${id}"]`) as HTMLElement;
    const badge = (id: string) => row(id).querySelector('[data-slot="badge"]')?.className ?? "";
    expect(badge("whd_ok")).toContain("bg-secondary");
    expect(badge("whd_failed")).toContain("text-destructive");
    expect(badge("whd_retrying")).toContain("text-state-warning");
    expect(badge("whd_waiting")).toContain("text-muted-foreground");
    expect(badge("whd_cancelled")).toContain("text-muted-foreground");
    const inspect = within(row("whd_failed")).getByRole("button");
    expect(inspect.textContent).toBe(enWebhooks.deliveries.open);
    // Label in name: the accessible name starts with the visible words.
    expect(inspect.getAttribute("aria-label")).toMatch(
      new RegExp(
        `^${enWebhooks.deliveries.open}: ${enWebhooks.event["sandbox.ready"]}, ${enWebhooks.deliveries.state.FAILED}, .*2026.*`,
      ),
    );
    // Same event, same relative time ("last month"): every name still differs.
    const names = [...document.querySelectorAll("[data-delivery-id] button")].map((button) =>
      button.getAttribute("aria-label"),
    );
    expect(new Set(names).size).toBe(names.length);
    await user.click(inspect);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { level: 2 }).textContent).toBe(
      `${enWebhooks.event["sandbox.ready"]} delivery`,
    );
    expect(dialog.textContent).toContain(`${enWebhooks.delivery.id}: `);
    expect(dialog.textContent).toContain("whd_failed");
    await user.click(await within(dialog).findByText(enWebhooks.delivery.response));
    expect(
      within(dialog).getByRole("button", { name: enWebhooks.delivery.copyResponse }),
    ).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: enWebhooks.delivery.redeliver }));
    await waitFor(() =>
      expect(server.calls).toEqual([{ procedure: "redeliver", input: { id: "whd_failed" } }]),
    );
  });

  it("the edit sheet hides operation kinds without their event and holds Cancel while saving", async () => {
    let release = () => {};
    server.updateGate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.edit.action }));
    const sheet = await screen.findByRole("dialog");
    const summaries = () =>
      [...sheet.querySelectorAll("details")].map(
        (node) => node.querySelector("summary")?.textContent,
      );
    // Subscribed to "Sandbox ready" only: nothing for operation kinds to filter.
    expect(summaries()).toEqual([
      `${enWebhooks.form.descriptionSection}${enWebhooks.form.noDescription}`,
    ]);
    await user.click(
      within(sheet).getByRole("checkbox", {
        name: new RegExp(enWebhooks.event["operation.completed"]),
      }),
    );
    expect(summaries()).toEqual([
      `${enWebhooks.form.descriptionSection}${enWebhooks.form.noDescription}`,
      `${enWebhooks.form.kindsSection}${enWebhooks.form.kindsAllShort}`,
    ]);
    const cancel = () =>
      within(sheet).getByRole("button", { name: enCommon.actions.cancel }) as HTMLButtonElement;
    expect(cancel().disabled).toBe(false);
    await user.click(within(sheet).getByRole("button", { name: enCommon.actions.saveChanges }));
    await waitFor(() => expect(server.calls).toHaveLength(1));
    await waitFor(() => expect(cancel().disabled).toBe(true));
    // The saved operation kinds go back as they were.
    expect(server.calls[0]?.input).toMatchObject({
      events: ["sandbox.ready", "operation.completed"],
      operationKinds: "all",
    });
    release();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it.each([
    ["all", "all" as const],
    ["default", [...WEBHOOK_DEFAULT_OPERATION_KINDS]],
    ["custom", WEBHOOK_DEFAULT_OPERATION_KINDS.slice(0, 1)],
  ])("the edit sheet keeps %s operation kinds through hiding the section", async (_name, saved) => {
    server.endpoint = {
      ...server.endpoint,
      events: ["sandbox.ready", "operation.completed"],
      operationKinds: saved,
    };
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.edit.action }));
    const sheet = await screen.findByRole("dialog");
    const completed = within(sheet).getByRole("checkbox", {
      name: new RegExp(enWebhooks.event["operation.completed"]),
    });
    const kindsShown = () =>
      [...sheet.querySelectorAll("details > summary")].some((node) =>
        node.textContent?.startsWith(enWebhooks.form.kindsSection),
      );
    const save = () =>
      user.click(within(sheet).getByRole("button", { name: enCommon.actions.saveChanges }));
    expect(kindsShown()).toBe(true);
    // Unticked and saved: the section is hidden, the saved kinds are sent untouched.
    await user.click(completed);
    expect(kindsShown()).toBe(false);
    await save();
    await waitFor(() => expect(server.calls).toHaveLength(1));
    expect(server.calls[0]?.input).toMatchObject({
      events: ["sandbox.ready"],
      operationKinds: saved,
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // Unticked then ticked again: the same kinds come back with the section.
    await user.click(screen.getByRole("button", { name: enWebhooks.edit.action }));
    const again = await screen.findByRole("dialog");
    const box = within(again).getByRole("checkbox", {
      name: new RegExp(enWebhooks.event["operation.completed"]),
    });
    await user.click(box);
    await user.click(box);
    await user.click(within(again).getByRole("button", { name: enCommon.actions.saveChanges }));
    await waitFor(() => expect(server.calls).toHaveLength(2));
    expect(server.calls[1]?.input).toMatchObject({
      events: ["sandbox.ready", "operation.completed"],
      operationKinds: saved,
    });
  });

  it.each([
    ["webhook.destination_blocked", enWebhooks.problem.destinationBlocked],
    ["webhook.destination_invalid", enWebhooks.problem.destinationUnreachable],
  ])("the edit sheet puts a %s refusal under the URL and focuses it", async (code, message) => {
    server.errors.update = { code: "BAD_REQUEST", data: { code } };
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole("button", { name: enWebhooks.edit.action }));
    const sheet = await screen.findByRole("dialog");
    const url = within(sheet).getByLabelText(enWebhooks.form.url);
    await user.click(within(sheet).getByRole("button", { name: enCommon.actions.saveChanges }));
    expect(await within(sheet).findByText(message)).toBeTruthy();
    expect(url.getAttribute("aria-invalid")).toBe("true");
    expect(url.getAttribute("aria-describedby")).toContain(
      within(sheet).getByText(message).closest("[id]")?.id,
    );
    await waitFor(() => expect(document.activeElement).toBe(url));
    // Under the field only, not repeated at the foot of the sheet.
    expect(within(sheet).getAllByText(message)).toHaveLength(1);
    // The refusal does not lock the form: the same URL can be sent again
    // (the host resolves now, or the operator allowlisted it meanwhile).
    // Enter in the still-focused field is the discriminating path: no blur
    // happens, so nothing but the next submit itself can clear the refusal.
    expect(server.calls).toHaveLength(1);
    await user.keyboard("{Enter}");
    await waitFor(() => expect(server.calls).toHaveLength(2));
    // Refused again: the message is back under the field, which keeps focus.
    expect(await within(sheet).findByText(message)).toBeTruthy();
    expect(url.getAttribute("aria-invalid")).toBe("true");
    await waitFor(() => expect(document.activeElement).toBe(url));
    await user.clear(url);
    await user.keyboard("{Enter}");
    expect(await within(sheet).findByText(enWebhooks.form.urlRequired)).toBeTruthy();
    expect(server.calls).toHaveLength(2);
    server.errors = {};
    await user.type(url, "https://hooks.example.com/wssp");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(server.calls).toHaveLength(3));
    expect(server.calls[2]?.input).toMatchObject({ url: "https://hooks.example.com/wssp" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });
});
