// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import en from "@wssp/locales/src/en-US/auth.json";
import enSdk from "@wssp/locales/src/en-US/sdkKeys.json";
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
    logins: {
      listLogins: {
        infiniteOptions: () => ({
          queryKey: ["logins"],
          initialPageParam: undefined,
          queryFn: async () => ({
            items: [
              { id: "cred-1", name: "codex" },
              { id: "cred-2", name: "claude" },
            ],
            nextCursor: null,
          }),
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
  await i18n.init({ lng: "en-US", resources: { "en-US": { auth: en, sdkKeys: enSdk } } });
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
const templatesRetire = () =>
  screen.getByRole("checkbox", { name: en.device.user.templatesRetire });
const credentialsRead = () =>
  screen.getByRole("checkbox", { name: en.device.user.credentialsRead });
const credentialsWrite = () =>
  screen.getByRole("checkbox", { name: en.device.user.credentialsWrite });
const credentialsUseOption = (mode: "none" | "selected" | "all") =>
  screen.getByRole("radio", { name: new RegExp(en.device.user.credentialsUseMode[mode]) });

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

it("names permanent template deletion in the retire opt-in, never in template authoring", async () => {
  const { user } = await mount();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  expect(templatesRetire()).toBeTruthy();
  expect(en.device.user.templatesRetire).toBe(
    "Also archive, retire and permanently delete templates",
  );
  expect(screen.getByText(en.device.user.templatesRetireHint)).toBeTruthy();
  expect(en.device.user.templatesRetireHint).toMatch(/permanently delete/);
  expect(en.device.user.templatesHint).not.toMatch(/permanently delete/);
  expect(enSdk.scope.templates.retire).toMatch(/permanently delete/);
  expect(enSdk.scope.templates.write).not.toMatch(/delete/);
});

it("hides retire and credential opt-ins on read and never preselects them for bare write or use:all", async () => {
  const { user } = await mount();
  for (const label of [
    en.device.user.templatesRetire,
    en.device.user.credentialsRead,
    en.device.user.credentialsWrite,
  ]) {
    expect(screen.queryByRole("checkbox", { name: label })).toBeNull();
  }
  expect(document.querySelector("[data-credentials-use-all-section]")).toBeNull();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  for (const box of [templatesRetire(), credentialsRead(), credentialsWrite()]) {
    expect(box.getAttribute("aria-checked")).toBe("false");
  }
  expect(credentialsUseOption("none").getAttribute("aria-checked")).toBe("true");
  expect(credentialsUseOption("all").getAttribute("aria-checked")).toBe("false");
  expect(document.querySelector("[data-credentials-use-disclosure]")).toBeNull();
});

it("never preselects all logins even when CLI requests use:all, and shows strong warning when explicitly chosen", async () => {
  const { approve, user } = await mount({
    access: "write",
    credentialsUse: "all",
  });
  expect(credentialsUseOption("none").getAttribute("aria-checked")).toBe("true");
  expect(credentialsUseOption("all").getAttribute("aria-checked")).toBe("false");
  expect(document.querySelector("[data-credentials-use-all-warning]")).toBeNull();

  await user.click(credentialsUseOption("all"));
  expect(credentialsUseOption("all").getAttribute("aria-checked")).toBe("true");
  expect(document.querySelector("[data-credentials-use-all-warning]")?.textContent).toContain(
    en.device.user.credentialsUseAllWarning,
  );
  expect(document.querySelector("[data-credentials-use-disclosure]")?.textContent).toContain(
    enSdk.form.credentialsUseDisclosure,
  );
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({
        access: "write",
        credentialsUse: "all",
        credentialIds: [],
      }),
      undefined,
      expect.stringContaining(en.device.user.summaryCredentialsUseAll),
    ),
  );
});

it("never preselects requested opt-ins, prefills requested logins once chosen, and clears all opt-ins on read", async () => {
  const { approve, user } = await mount({
    access: "write",
    templatesRetire: true,
    credentials: ["read"],
    credentialsUse: [{ ref: "codex", credential: { id: "cred-1", name: "codex" } }],
  });
  for (const box of [templatesRetire(), credentialsRead(), credentialsWrite()]) {
    expect(box.getAttribute("aria-checked")).toBe("false");
  }
  expect(credentialsUseOption("none").getAttribute("aria-checked")).toBe("true");
  expect(document.querySelector("[data-credentials-use-disclosure]")).toBeNull();
  // Approving untouched grants none of the requested opt-ins.
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenLastCalledWith(
      expect.objectContaining({
        templatesRetire: false,
        credentialsRead: false,
        credentialsUse: "none",
        credentialIds: [],
      }),
      undefined,
      expect.any(String),
    ),
  );
  approve.mockClear();
  // Explicit opt-ins the CLI requested need no widening confirmation.
  await user.click(templatesRetire());
  await user.click(credentialsRead());
  await user.click(credentialsUseOption("selected"));
  expect(credentialsUseOption("selected").getAttribute("aria-checked")).toBe("true");
  await waitFor(() => expect(document.querySelector("[data-credential-id='cred-1']")).toBeTruthy());
  expect(document.querySelector("[data-credentials-use-disclosure]")?.textContent).toBe(
    enSdk.form.credentialsUseDisclosure,
  );
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({
        access: "write",
        templatesRetire: true,
        credentialsRead: true,
        credentialsWrite: false,
        credentialsUse: "selected",
        credentialIds: ["cred-1"],
      }),
      undefined,
      expect.stringContaining(en.device.user.templatesRetire),
    ),
  );

  // Switching to read clears every write-only opt-in and hides the disclosure.
  await user.click(screen.getByRole("radio", { name: /Read only/ }));
  expect(document.querySelector("[data-credentials-use-disclosure]")).toBeNull();
  await user.click(screen.getByRole("radio", { name: /Read and write/ }));
  for (const box of [templatesRetire(), credentialsRead(), credentialsWrite()]) {
    expect(box.getAttribute("aria-checked")).toBe("false");
  }
  expect(credentialsUseOption("none").getAttribute("aria-checked")).toBe("true");
});

it("requires widening confirmation when enabling unrequested retire or credential opt-ins", async () => {
  const { approve, user } = await mount({ access: "write" });
  await user.click(templatesRetire());
  await user.click(credentialsUseOption("selected"));
  const codexCheckbox = await screen.findByRole("checkbox", { name: "codex" });
  await user.click(codexCheckbox);
  expect(screen.getByText(en.device.user.widening.templatesRetire)).toBeTruthy();
  expect(screen.getByText(en.device.user.widening.credentialsUse)).toBeTruthy();
  expect(document.querySelector("[data-credentials-use-disclosure]")?.textContent).toBe(
    enSdk.form.credentialsUseDisclosure,
  );
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  expect(approve).not.toHaveBeenCalled();
  await user.click(screen.getByRole("checkbox", { name: en.device.user.confirmWiden }));
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({
        templatesRetire: true,
        credentialsUse: "selected",
        credentialIds: ["cred-1"],
      }),
      true,
      expect.any(String),
    ),
  );
});

it("says nothing will be approved while 'Only selected tool sign-ins' has none checked", async () => {
  const { approve, user } = await mount({ access: "write" });
  const summary = () => document.querySelector("[data-grant-summary]")?.textContent ?? "";
  expect(summary()).toContain("You will approve:");
  await user.click(credentialsUseOption("selected"));
  await waitFor(() => expect(document.querySelector("[data-credential-id='cred-1']")).toBeTruthy());
  // Never blank, never a grant: the summary names the gap and the next step.
  expect(summary()).toBe(en.device.user.summaryGap.credentials);
  // Approving refuses inline and sends nothing.
  await user.click(screen.getByRole("button", { name: en.device.user.approveAccess.write }));
  expect(await screen.findByText(en.device.user.credentialsRequired)).toBeTruthy();
  // Focus lands on the invalid group (repo form rule), even with no checkbox.
  await waitFor(() =>
    expect(document.activeElement).toBe(document.querySelector("[data-credentials-use-picker]")),
  );
  expect(approve).not.toHaveBeenCalled();
  // Checking one login restores a scoped summary naming it.
  await user.click(screen.getByRole("checkbox", { name: /codex/ }));
  await waitFor(() => expect(summary()).toContain("codex"));
  expect(summary()).toContain("You will approve:");
});
