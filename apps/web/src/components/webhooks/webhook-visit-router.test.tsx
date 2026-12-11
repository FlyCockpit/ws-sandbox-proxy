// @vitest-environment jsdom

import {
  createMemoryHistory,
  createRootRouteWithContext,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
  useNavigate,
} from "@tanstack/react-router";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import webhooks from "@wssp/locales/src/en-US/webhooks.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";
import { useWebhookVisit } from "@/hooks/use-webhook-visit";
import { WebhookSecretLeaveGuard } from "./webhook-parts";

const initial = "/en-US/settings/webhooks/whe_1";
const destination = "/en-US/settings/webhooks/whe_2";
const security = "/en-US/settings/security";
afterEach(cleanup);

type RouteFixture = {
  request: Promise<void>;
  loader: Promise<void>;
  settled: (endpointId: string) => void;
};

const root = createRootRouteWithContext<RouteFixture>()({ component: Outlet });
const endpoint = createRoute({
  getParentRoute: () => root,
  path: "/$lang/settings/webhooks/$endpointId",
  loader: ({ params, context }) => (params.endpointId === "whe_2" ? context.loader : undefined),
  component: Endpoint,
});
const securityRoute = createRoute({
  getParentRoute: () => root,
  path: "/$lang/settings/security",
  component: () => <h1>Security</h1>,
});

function Endpoint() {
  const { endpointId } = endpoint.useParams();
  const { request, settled } = endpoint.useRouteContext();
  return <Page key={endpointId} endpointId={endpointId} request={request} settled={settled} />;
}

function Page({
  endpointId,
  request,
  settled,
}: { endpointId: string } & Pick<RouteFixture, "request" | "settled">) {
  const visit = useWebhookVisit<{ label: string }>();
  const navigate = useNavigate();
  return (
    <>
      <h1>{endpointId}</h1>
      <WebhookSecretLeaveGuard shouldBlock={visit.shouldBlock} />
      <button
        type="button"
        onClick={() => {
          const finish = visit.start("secret");
          finish?.(() => visit.publish({ label: "Earlier receipt" }));
        }}
      >
        Show earlier receipt
      </button>
      <button
        type="button"
        disabled={visit.pending}
        onClick={async () => {
          const finish = visit.start("secret");
          if (!finish) return;
          await request;
          finish(() => {
            settled(endpointId);
            void navigate({ href: security });
          });
        }}
      >
        Start request
      </button>
      {visit.receipt ? <p>{visit.receipt.label}</p> : null}
    </>
  );
}

async function setup() {
  const request = Promise.withResolvers<void>();
  const loader = Promise.withResolvers<void>();
  const settled = vi.fn();
  const router = createRouter({
    routeTree: root.addChildren([endpoint, securityRoute]),
    context: { request: request.promise, loader: loader.promise, settled },
    history: createMemoryHistory({ initialEntries: [initial] }),
    defaultPendingMs: 60_000,
  });
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { webhooks } } });
  render(
    <I18nextProvider i18n={i18n}>
      <RouterProvider router={router} />
    </I18nextProvider>,
  );
  await screen.findByRole("heading", { name: "whe_1" });
  return { router, request, loader, settled, user: userEvent.setup() };
}

it("revokes a stale completion on accepted same-route navigation before unmount", async () => {
  const { router, request, loader, settled, user } = await setup();
  const oldHeading = screen.getByRole("heading", { name: "whe_1" });
  await user.click(screen.getByRole("button", { name: "Start request" }));
  const go = () => {
    act(() => void router.navigate({ href: destination }));
  };
  go();
  await user.click(await screen.findByRole("button", { name: webhooks.leave.stay }));
  await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
  expect(router.history.location.pathname).toBe(initial);
  expect(screen.getByRole("button", { name: "Start request" })).toHaveProperty("disabled", true);

  go();
  await user.click(await screen.findByRole("button", { name: webhooks.leave.leave }));
  await waitFor(() => expect(router.history.location.pathname).toBe(destination));
  expect(oldHeading.isConnected).toBe(true);
  await act(async () => request.resolve());
  expect(settled).not.toHaveBeenCalled();
  expect(router.history.location.pathname).toBe(destination);
  await act(async () => loader.resolve());
  expect(await screen.findByRole("heading", { name: "whe_2" })).toBeTruthy();
});

it.each([false, true])(
  "settles an active refusal with earlier receipt = %s",
  async (hasReceipt) => {
    const { router, request, settled, user } = await setup();
    if (hasReceipt) await user.click(screen.getByRole("button", { name: "Show earlier receipt" }));
    const earlier = screen.queryByText("Earlier receipt");
    await user.click(screen.getByRole("button", { name: "Start request" }));
    await act(async () => request.resolve());
    expect(settled).toHaveBeenCalledWith("whe_1");
    if (hasReceipt) {
      await user.click(await screen.findByRole("button", { name: webhooks.leave.stay }));
      await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
      expect(router.history.location.pathname).toBe(initial);
      expect(screen.getByText("Earlier receipt")).toBe(earlier);
    } else {
      expect(await screen.findByRole("heading", { name: "Security" })).toBeTruthy();
      expect(screen.queryByRole("alertdialog")).toBeNull();
    }
  },
);
