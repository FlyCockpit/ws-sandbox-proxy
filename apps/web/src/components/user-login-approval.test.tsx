// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/auth.json";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { afterEach, expect, it, vi } from "vitest";
import type { UserLoginRequested } from "@/lib/user-login-grant";

vi.mock("@/utils/orpc", () => ({
  orpc: {
    sandboxPools: {
      listUsable: {
        infiniteOptions: () => ({
          queryKey: ["pools"],
          initialPageParam: undefined,
          queryFn: async () => ({ items: [], nextCursor: null }),
          getNextPageParam: () => undefined,
        }),
      },
    },
  },
}));

import { UserLoginApproval } from "./user-login-approval";

const clients: QueryClient[] = [];
afterEach(() => {
  cleanup();
  for (const client of clients.splice(0)) client.clear();
});
async function mount(requested?: UserLoginRequested) {
  const i18n = createInstance();
  await i18n.init({ lng: "en-US", resources: { "en-US": { auth: en } } });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  clients.push(client);
  const approve = vi.fn();
  render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <UserLoginApproval
          requested={requested}
          actionsEnabled
          approving={false}
          denying={false}
          onApprove={approve}
          onDeny={vi.fn()}
        />
      </I18nextProvider>
    </QueryClientProvider>,
  );
  return { approve, user: userEvent.setup() };
}
const templates = () => screen.getByRole("checkbox", { name: en.device.user.templates });

it("hides authoring with read access and leaves it unchecked when write is chosen", async () => {
  const { user } = await mount();
  expect(screen.queryByRole("checkbox", { name: en.device.user.templates })).toBeNull();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  expect(templates().getAttribute("aria-checked")).toBe("false");
});

it("does not preselect authoring for a write request without --templates", async () => {
  const { approve, user } = await mount({ access: "write" });
  expect(templates().getAttribute("aria-checked")).toBe("false");
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({ templates: false }),
      undefined,
      expect.any(String),
    ),
  );
});

it("preselects requested authoring, echoes it, and submits it without widening", async () => {
  const { approve, user } = await mount({ access: "write", templates: true });
  expect(templates().getAttribute("aria-checked")).toBe("true");
  expect(screen.getAllByText(en.device.user.templates).length).toBeGreaterThan(1);
  expect(document.querySelector("[data-grant-summary]")?.textContent).toContain(
    en.device.user.templates,
  );
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({ access: "write", templates: true }),
      undefined,
      expect.stringContaining(en.device.user.templates),
    ),
  );
});

it("clears authoring when switching to read and does not restore it on write", async () => {
  const { approve, user } = await mount({ access: "write", templates: true });
  await user.click(screen.getByRole("radio", { name: /Read only/ }));
  expect(screen.queryByRole("checkbox", { name: en.device.user.templates })).toBeNull();
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.read }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({ access: "read", templates: false }),
      undefined,
      expect.any(String),
    ),
  );
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  expect(templates().getAttribute("aria-checked")).toBe("false");
});

it("requires explicit confirmation before submitting unrequested authoring", async () => {
  const { approve, user } = await mount({ access: "write" });
  await user.click(templates());
  expect(screen.getByText(en.device.user.widening.templates)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  expect(approve).not.toHaveBeenCalled();
  await user.click(screen.getByRole("checkbox", { name: en.device.user.confirmWiden }));
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({ templates: true }),
      true,
      expect.any(String),
    ),
  );
});
