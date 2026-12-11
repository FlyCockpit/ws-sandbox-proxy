// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/auth.json";
import common from "@wssp/locales/src/en-US/common.json";
import enSdk from "@wssp/locales/src/en-US/sdkKeys.json";
import { createInstance } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { UserLoginRequested } from "@/lib/user-login-grant";

const fake = vi.hoisted(() => ({
  kind: "host" as "host" | "user",
  fetch: vi.fn<typeof fetch>(),
  toast: { success: vi.fn(), error: vi.fn() },
  replaced: false,
  requested: undefined as UserLoginRequested | undefined,
  summary: vi.fn(),
  guard: vi.fn(),
  navigate: vi.fn(),
}));
vi.mock("@/lib/document-identity", () => ({
  isDocumentReplaced: () => fake.replaced,
  guardIdentityResponse: fake.guard,
}));
vi.mock("@wssp/env/web", () => ({ env: { VITE_SERVER_URL: "https://api.example.test" } }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: fake.toast }));
vi.mock("@tanstack/react-router", () => ({
  Link: ({
    children,
    to,
    search,
    className,
  }: {
    children: ReactNode;
    to: string;
    search?: Record<string, unknown>;
    className?: string;
  }) => (
    <a
      href="/en-US/settings"
      data-to={to}
      data-search={JSON.stringify(search)}
      className={className}
    >
      {children}
    </a>
  ),
  useNavigate: () => fake.navigate,
}));
vi.mock("@/utils/friendly-error", () => ({
  friendly: (_error: unknown, fallback: string) => fallback,
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    hostCredentials: {
      deviceLoginRequest: {
        queryOptions: () => ({
          queryFn: async () => {
            fake.summary();
            return {
              requested: fake.requested,
              kind: fake.kind,
              requestId: "request-1",
              slug: "desk-1",
              existingHost: null,
              status: "pending",
            };
          },
        }),
      },
    },
    sandboxHosts: { key: () => ["hosts"] },
    sdkKeys: { list: { key: () => ["sdk-keys"] } },
    sandboxPools: {
      listUsable: {
        key: () => ["pools"],
        infiniteOptions: () => ({
          queryKey: ["pools"],
          initialPageParam: undefined,
          queryFn: async () => ({
            items: [{ id: "pool-manual-id", label: "GPU farm", slug: "gpu" }],
            nextCursor: null,
          }),
          getNextPageParam: () => undefined,
        }),
      },
    },
    logins: {
      listLogins: {
        key: () => ["logins"],
        infiniteOptions: () => ({
          queryKey: ["logins"],
          initialPageParam: undefined,
          queryFn: async () => ({ items: [], nextCursor: null }),
          getNextPageParam: () => undefined,
        }),
      },
    },
  },
}));

import { DevicePage } from "./device-page";

let client: QueryClient;
beforeEach(() => {
  fake.fetch.mockReset();
  fake.replaced = false;
  fake.requested = undefined;
  fake.summary.mockReset();
  fake.navigate.mockReset();
  fake.guard.mockReset().mockImplementation(async (response: Response) => response);
  fake.toast.error.mockReset();
  fake.toast.success.mockReset();
  vi.stubGlobal("fetch", fake.fetch);
  vi.spyOn(console, "error").mockImplementation(() => {});
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
});
afterEach(() => {
  cleanup();
  client.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function actionName(kind: "host" | "user", action: "approve" | "deny") {
  return kind === "user" && action === "approve"
    ? fake.requested?.access
      ? en.device.user.approveAccess[fake.requested.access]
      : en.device.user.approve
    : en.device[action];
}

async function renderDevice(kind: "host" | "user", userCode = "ABCDEFGH") {
  fake.kind = kind;
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { auth: en, common, sdkKeys: enSdk } },
  });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <DevicePage lang="en-US" ownerId="owner-1" userCode={userCode} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

/** The two ways onward from a finished request. */
function expectNextSteps() {
  const another = screen.getByRole("link", { name: en.device.enterAnotherCode });
  expect(another.dataset.to).toBe("/$lang/device");
  // Back to the code entry form: no code is carried over.
  expect(another.dataset.search).toBe("{}");
  expect(another.className).toContain("min-h-[44px]");
  const home = screen.getByRole("link", { name: en.device.openSandboxes });
  expect(home.dataset.to).toBe("/$lang/dashboard/sandboxes");
  expect(home.className).toContain("min-h-[44px]");
}

async function mount(kind: "host" | "user") {
  await renderDevice(kind);
  const needsAccess = kind === "user" && !fake.requested?.access;
  if (needsAccess) await screen.findByText(en.device.user.chooseAccess);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: actionName(kind, "approve") })).toHaveProperty(
      "disabled",
      needsAccess,
    ),
  );
}

it.each([
  ["host", "approve", en.device.approveError, {}],
  ["host", "deny", en.device.denyError, {}],
  ["user", "approve", en.device.approveError, {}],
  ["user", "deny", en.device.denyError, {}],
  [
    "host",
    "approve",
    en.device.hostLimit_other.replace("{{count}}", "20"),
    { data: { code: "sandbox.owner_host_limit", limit: 20 } },
  ],
  ["user", "approve", en.device.user.poolNotFound, { data: { code: "sandbox.pool_not_found" } }],
  ["user", "approve", en.device.user.widenRefused, { data: { code: "user_login.widens_request" } }],
] as const)("%s %s refusal appears by the actions: %s", async (kind, action, message, body) => {
  fake.requested = { access: "read" };
  let releaseRetry!: (response: Response) => void;
  fake.fetch
    .mockResolvedValueOnce(Response.json({ deviceRequestId: "request-1" }))
    .mockResolvedValueOnce(
      Response.json(body, { status: message === en.device.user.widenRefused ? 400 : 409 }),
    )
    .mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          releaseRetry = resolve;
        }),
    );
  await mount(kind);
  const button = screen.getByRole("button", { name: actionName(kind, action) });
  fireEvent.click(button);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe(message);
  expect(alert.getAttribute("aria-live")).toBe("assertive");
  expect(alert.className).toContain("text-destructive");
  expect(alert.nextElementSibling?.contains(button)).toBe(true);
  if (kind === "user") expect(alert.closest("form")).not.toBeNull();
  expect(fake.toast.error).not.toHaveBeenCalled();
  expect(fake.fetch.mock.calls[1]?.[0]).toBe(`https://api.example.test/api/auth/device/${action}`);

  // Starting either decision clears the refusal while the new request is pending.
  const retryAction = action === "approve" ? "deny" : "approve";
  fireEvent.click(screen.getByRole("button", { name: actionName(kind, retryAction) }));
  await waitFor(() => expect(fake.fetch).toHaveBeenCalledTimes(3));
  expect(screen.queryByRole("alert")).toBeNull();
  releaseRetry(Response.json({ success: true }));
  await waitFor(() => expect(fake.toast.success).toHaveBeenCalledOnce());
  expect(fake.toast.error).not.toHaveBeenCalled();
});

it("carries the owner and stalls an identity-change response before showing an error", async () => {
  fake.fetch.mockResolvedValueOnce(Response.json({ code: "IDENTITY_CHANGED" }, { status: 409 }));
  fake.guard.mockImplementation(() => new Promise(() => {}));
  fake.kind = "host";
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { auth: en, common, sdkKeys: enSdk } },
  });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <DevicePage lang="en-US" ownerId="owner-1" userCode="ABCDEFGH" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  await waitFor(() => expect(fake.guard).toHaveBeenCalledTimes(1));
  expect(new Headers(fake.fetch.mock.calls[0]?.[1]?.headers).get("X-Expected-User")).toBe(
    "owner-1",
  );
  expect(fake.toast.error).not.toHaveBeenCalled();
});

it("does not dispatch a device request from a replaced document", async () => {
  fake.replaced = true;
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    resources: { "en-US": { auth: en, common, sdkKeys: enSdk } },
  });
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <DevicePage lang="en-US" ownerId="owner-1" userCode="ABCDEFGH" />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  await Promise.resolve();
  expect(fake.fetch).not.toHaveBeenCalled();
});

it("preselects the request and requires a fresh confirmation after widening changes", async () => {
  fake.requested = {
    access: "read",
    ownSandboxesOnly: true,
    maxLiveSandboxes: 3,
    expiresInDays: 7,
  };
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("user");
  const user = userEvent.setup();
  expect((screen.getByLabelText(en.device.user.maxLiveLabel) as HTMLInputElement).value).toBe("3");
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  const approve = screen.getByRole("button", { name: en.device.user.approveAccess.write });
  await user.click(approve);
  const confirm = screen.getByRole("checkbox", { name: en.device.user.confirmWiden });
  await waitFor(() => expect(document.activeElement).toBe(confirm));
  expect(fake.fetch).toHaveBeenCalledTimes(1);
  expect(screen.getByText(en.device.user.confirmWidenRequired)).toBeTruthy();
  await user.click(confirm);
  // Confirmation describes the reviewed grant; editing it clears that consent.
  await user.type(screen.getByLabelText(en.device.user.nameLabel), " laptop");
  expect(confirm.getAttribute("aria-checked")).toBe("false");
  await user.click(approve);
  expect(fake.fetch).toHaveBeenCalledTimes(1);
  await user.click(confirm);
  await user.click(approve);
  await waitFor(() => expect(fake.fetch).toHaveBeenCalledTimes(2));
  expect(JSON.parse(String(fake.fetch.mock.calls[1]?.[1]?.body))).toEqual({
    userCode: "ABCDEFGH",
    deviceRequestId: "request-1",
    confirmWiden: true,
    grant: {
      access: "write",
      templates: false,
      templatesRetire: false,
      credentialsRead: false,
      credentialsWrite: false,
      credentialsUse: "none",
      credentialIds: [],
      poolMode: "ALL_USABLE",
      poolIds: [],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 3,
      expiresInDays: 7,
      name: "wssp login laptop",
    },
  });
});

it("blocks implicit Enter in text fields but allows keyboard submission on Approve", async () => {
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("user");
  const user = userEvent.setup();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  await user.clear(screen.getByLabelText(en.device.user.nameLabel));
  await user.type(screen.getByLabelText(en.device.user.nameLabel), "laptop{Enter}");
  await user.type(screen.getByLabelText(en.device.user.maxLiveLabel), "3{Enter}");
  expect(fake.fetch).toHaveBeenCalledTimes(1);
  screen.getByRole("button", { name: en.device.user.approveAccess.write }).focus();
  await user.keyboard("{Enter}");
  await waitFor(() => expect(fake.fetch).toHaveBeenCalledTimes(2));
  const body = JSON.parse(String(fake.fetch.mock.calls[1]?.[1]?.body));
  expect(body.grant.access).toBe("write");
  expect(body.grant.name).toBe("laptop");
  expect(body).not.toHaveProperty("confirmWiden");
  await waitFor(() => expect(screen.getByText(/Approved: Read and write/)).toBeTruthy());
});

it("retains the draft without refetching when focus and connectivity return", async () => {
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("user");
  const user = userEvent.setup();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  expect(fake.summary).toHaveBeenCalledTimes(1);
  Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
  fireEvent(document, new Event("visibilitychange"));
  fireEvent(window, new Event("offline"));
  await new Promise((resolve) => setTimeout(resolve, 10));
  Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  fireEvent(window, new Event("focus"));
  fireEvent(document, new Event("visibilitychange"));
  fireEvent(window, new Event("online"));
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(fake.summary).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("radio", { name: /Read and write/ }).getAttribute("aria-checked")).toBe(
    "true",
  );
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() => expect(fake.fetch).toHaveBeenCalledTimes(2));
  expect(JSON.parse(String(fake.fetch.mock.calls[1]?.[1]?.body)).grant.access).toBe("write");
});

it("shows manually selected pool names in the review and approved card", async () => {
  fake.requested = { access: "read" };
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("user");
  const user = userEvent.setup();
  await user.click(screen.getByRole("radio", { name: en.device.user.poolMode.SELECTED }));
  await user.click(await screen.findByRole("checkbox", { name: /GPU farm/ }));
  const summary = document.querySelector("[data-grant-summary]");
  expect(summary?.textContent).toContain("GPU farm (gpu)");
  expect(summary?.textContent).not.toContain("pool-manual-id");
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.read }));
  const approved = await screen.findByText(/GPU farm \(gpu\)/);
  expect(approved.textContent).not.toContain("pool-manual-id");
});

it("requires choosing access and sends only one decision in a burst of clicks", async () => {
  let finish!: (response: Response) => void;
  fake.fetch
    .mockResolvedValueOnce(Response.json({ deviceRequestId: "request-1" }))
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
  await mount("user");
  expect(screen.getByText(en.device.user.chooseAccess)).toBeTruthy();
  expect(screen.getByRole("radio", { name: /Read only/ }).getAttribute("aria-checked")).toBe(
    "false",
  );
  const form = screen.getByRole("button", { name: en.device.user.approve }).closest("form");
  if (!form) throw new Error("Expected a device approval form");
  fireEvent.submit(form);
  expect(fake.fetch).toHaveBeenCalledTimes(1);
  await userEvent.click(screen.getByRole("radio", { name: /Read and write/ }));
  const approve = screen.getByRole("button", {
    name: en.device.user.approveAccess.write,
  });
  const deny = screen.getByRole("button", { name: en.device.deny });
  act(() => {
    approve.click();
    approve.click();
  });
  await waitFor(() => expect(fake.fetch).toHaveBeenCalledTimes(2));
  expect(deny).toHaveProperty("disabled", true);
  fireEvent.click(deny);
  expect(fake.fetch.mock.calls[1]?.[0]).toBe("https://api.example.test/api/auth/device/approve");
  expect(JSON.parse(String(fake.fetch.mock.calls[1]?.[1]?.body))).toMatchObject({
    deviceRequestId: "request-1",
    grant: { access: "write" },
  });
  finish(Response.json({ success: true }));
  expect(await screen.findByText(/Approved: Read and write/)).toBeTruthy();
  expect(fake.fetch).toHaveBeenCalledTimes(2);
});

it.each(["expired", "used", "unavailable"] as const)(
  "shows a terminal %s claim with instructions and no decision controls",
  async (state) => {
    fake.fetch.mockResolvedValue(
      Response.json({ data: { deviceRequestState: state } }, { status: 409 }),
    );
    await renderDevice("user");
    expect(await screen.findByText(en.device.request[state])).toBeTruthy();
    expect(screen.getByText(/Return to your terminal for a new code/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.device.deny })).toBeNull();
    expect(fake.summary).not.toHaveBeenCalled();
    // Not a dead end: a heading and somewhere to go.
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(en.device.request[state]);
    expectNextSteps();
  },
);

it("takes a typed code when the URL has none, and only navigates to the review", async () => {
  await renderDevice("host", "");
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(en.device.enterCodeTitle);
  const code = screen.getByLabelText(en.device.codeInputLabel) as HTMLInputElement;
  expect(code.id).toBe("device-user-code");
  expect(code.getAttribute("autocomplete")).toBe("off");
  expect(code.getAttribute("spellcheck")).toBe("false");
  const form = code.closest("form") as HTMLFormElement;
  expect(form.noValidate).toBe(true);
  const submit = screen.getByRole("button", { name: en.device.continueToReview });
  expect(submit.getAttribute("type")).toBe("submit");
  expect(submit.className).toContain("min-h-[44px]");

  // Empty: an inline error on the field, which takes focus; nothing else.
  const user = userEvent.setup();
  await user.click(submit);
  const alert = screen.getByRole("alert");
  expect(alert.textContent).toBe(en.device.codeRequired);
  expect(code.getAttribute("aria-invalid")).toBe("true");
  expect(code.getAttribute("aria-describedby")).toContain(alert.id);
  expect(document.activeElement).toBe(code);
  expect(fake.navigate).not.toHaveBeenCalled();

  await user.type(code, "  abcd-efgh ");
  expect(screen.queryByRole("alert")).toBeNull();
  await user.keyboard("{Enter}");
  expect(fake.navigate).toHaveBeenCalledExactlyOnceWith({
    to: "/$lang/device",
    params: { lang: "en-US" },
    search: { user_code: "abcd-efgh" },
  });
  // The form decides nothing: no claim, approval or denial was sent.
  expect(fake.fetch).not.toHaveBeenCalled();
  expect(fake.summary).not.toHaveBeenCalled();
});

it("names the host actions, heads the review, and offers next steps once denied", async () => {
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("host");
  expect(en.device.approve).toBe("Approve host");
  expect(en.device.deny).toBe("Deny request");
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(en.device.approveTitle);
  // The short host review keeps the narrow card.
  expect(screen.getByRole("heading", { level: 1 }).closest(".container")?.className).toContain(
    "max-w-md",
  );
  fireEvent.click(screen.getByRole("button", { name: en.device.deny }));
  expect(await screen.findByText(en.device.denied.description)).toBeTruthy();
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe(en.device.denied.title);
  expect(fake.fetch.mock.calls[1]?.[0]).toBe("https://api.example.test/api/auth/device/deny");
  expectNextSteps();
});

it("gives the CLI login review a wider card and keeps every grant control on the first layer", async () => {
  fake.requested = { access: "write" };
  fake.fetch.mockResolvedValue(Response.json({ deviceRequestId: "request-1" }));
  await mount("user");
  const heading = screen.getByRole("heading", { level: 1 });
  expect(heading.textContent).toBe(en.device.user.approveTitle);
  expect(heading.closest(".container")?.className).toContain("max-w-xl");
  // Nothing that decides the grant is folded into a disclosure.
  const form = screen.getByLabelText(en.device.user.nameLabel).closest("form") as HTMLFormElement;
  expect(form.querySelector("details")).toBeNull();
  for (const name of [
    en.device.user.templates,
    en.device.user.templatesRetire,
    en.device.user.credentialsRead,
    en.device.user.credentialsWrite,
    en.device.user.ownSandboxesOnly,
  ])
    expect(screen.getByRole("checkbox", { name }).getAttribute("aria-checked")).toBe("false");
  expect(
    screen
      .getByRole("radio", { name: en.device.user.credentialsUseMode.none })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect(
    screen
      .getByRole("radio", { name: new RegExp(`^${en.device.user.credentialsUseMode.all}`) })
      .getAttribute("aria-checked"),
  ).toBe("false");
});

it("shows the expired state when approval races expiry", async () => {
  fake.fetch
    .mockResolvedValueOnce(Response.json({ deviceRequestId: "request-1" }))
    .mockResolvedValueOnce(
      Response.json({ data: { deviceRequestState: "expired" } }, { status: 409 }),
    );
  await mount("host");
  fireEvent.click(screen.getByRole("button", { name: en.device.approve }));
  expect(await screen.findByText(en.device.request.expired)).toBeTruthy();
  expect(screen.queryByRole("button", { name: en.device.deny })).toBeNull();
  expect(fake.toast.success).not.toHaveBeenCalled();
});
