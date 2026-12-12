// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { parseTunnelServerInput } from "@wssp/api/lib/tunnel-config-input";
import enAdmin from "@wssp/locales/src/en-US/admin.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import { createInstance, type i18n as I18n } from "i18next";
import type { ReactNode } from "react";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Admin settings against a fake server that holds the effective policy.
 * The page must render only what the server reports, confirm every change,
 * and show typed refusals.
 */

const server = vi.hoisted(() => ({
  policy: {
    signupEnabled: false,
    force2faInternalUsers: true,
    force2faPublicUsers: false,
  } as Record<string, boolean>,
  calls: [] as { procedure: string; input: unknown }[],
  nextError: null as unknown,
  /** When set, a write is acknowledged but the server keeps its old value. */
  ignoreWrites: false,
  /** the consumed-copy grace the server reports. */
  graceSeconds: 3600,
  tunnel: {
    configured: false,
    turningOff: false,
    apiUrl: null as string | null,
    maxTunnelsPerOwner: 10 as number | null,
    updatedAt: null,
    keyAvailable: true,
    tunnels: { total: 0, connected: 0 },
  },
  tunnelError: null as unknown,
}));

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast }));
vi.mock("@tanstack/react-router", () => ({
  Link: ({
    children,
    className,
    to,
    params,
  }: {
    children: ReactNode;
    className?: string;
    to: string;
    params?: { lang?: string };
  }) => (
    <a className={className} href={to.replace("$lang", params?.lang ?? "$lang")}>
      {children}
    </a>
  ),
}));

vi.mock("@/utils/orpc", () => ({
  orpc: {
    appConfig: { key: () => ["appConfig"] },
    adminTunnel: {
      key: () => ["adminTunnel"],
      get: {
        queryOptions: () => ({
          queryKey: ["adminTunnel", "get"],
          queryFn: async () => ({ ...server.tunnel }),
        }),
      },
      set: {
        mutationOptions: () => ({
          mutationFn: async (input: {
            apiUrl?: string;
            credential?: string;
            maxTunnelsPerOwner: number | null;
          }) => {
            server.calls.push({ procedure: "tunnelSet", input });
            if (server.tunnelError) {
              const error = server.tunnelError;
              server.tunnelError = null;
              throw error;
            }
            const quotaOnly =
              !input.credential &&
              server.tunnel.configured &&
              input.apiUrl === server.tunnel.apiUrl;
            const parsed = quotaOnly
              ? { apiUrl: server.tunnel.apiUrl }
              : parseTunnelServerInput(input.apiUrl, input.credential);
            if ("reason" in parsed) throw new Error(parsed.reason);
            server.tunnel = {
              ...server.tunnel,
              configured: true,
              apiUrl: parsed.apiUrl,
              maxTunnelsPerOwner: input.maxTunnelsPerOwner,
            };
            return { configured: true, apiUrl: parsed.apiUrl, changed: true };
          },
        }),
      },
      clear: {
        mutationOptions: () => ({
          mutationFn: async () => {
            server.calls.push({ procedure: "tunnelClear", input: undefined });
            server.tunnel = { ...server.tunnel, configured: false, turningOff: true };
            return { turningOff: true, tunnelsLeft: 0 };
          },
        }),
      },
    },
    settings: {
      key: () => ["settings"],
      adminGet: {
        queryOptions: () => ({
          queryKey: ["settings", "adminGet"],
          queryFn: async () => {
            server.calls.push({ procedure: "adminGet", input: undefined });
            return {
              ...server.policy,
              offloadConsumedGraceSeconds: server.graceSeconds,
              limits: {
                commandPayloadMaxBytes: 32768,
                commandTimeoutDefaultMs: 120_000,
                commandTimeoutMaxMs: 1_800_000,
                outputMaxBytes: 1_048_576,
                sandboxOutputMaxBytes: 67_108_864,
                transferMaxBytes: 1_073_741_824,
                transferDiskBytes: 10_737_418_240,
                transferOwnerActive: 4,
                transferGlobalActive: 16,
                transferIdleSeconds: 900,
                transferAbsoluteSeconds: 3600,
                sandboxLeaseMaxMs: null,
              },
            };
          },
        }),
      },
      update: {
        mutationOptions: () => ({
          mutationFn: async (input: { key: string; value: string }) => {
            server.calls.push({ procedure: "update", input });
            if (server.nextError) {
              const error = server.nextError;
              server.nextError = null;
              throw error;
            }
            if (server.ignoreWrites) return { success: true };
            if (input.key === "sandbox.offload.consumedGraceSeconds")
              server.graceSeconds = Number(input.value);
            else server.policy[input.key] = input.value === "true";
            return { success: true };
          },
        }),
      },
    },
  },
}));

import { AdminSettingsPage, isWeakeningChange } from "./admin-settings-page";

let i18n: I18n;
beforeAll(async () => {
  i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    fallbackLng: false,
    ns: ["admin", "common"],
    defaultNS: "admin",
    resources: { "en-US": { admin: enAdmin, common: enCommon } },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

function mount(adminHas2FA = true) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <I18nextProvider i18n={i18n}>
        <AdminSettingsPage lang="en-US" adminHas2FA={adminHas2FA} />
      </I18nextProvider>
    </QueryClientProvider>,
  );
}

const policyRow = (key: string) =>
  document.querySelector<HTMLElement>(`[data-policy="${key}"]`) as HTMLElement;
const updates = () => server.calls.filter((call) => call.procedure === "update");

beforeEach(() => {
  server.policy = { signupEnabled: false, force2faInternalUsers: true, force2faPublicUsers: false };
  server.calls = [];
  server.nextError = null;
  server.tunnelError = null;
  server.tunnel = {
    configured: false,
    turningOff: false,
    apiUrl: null,
    maxTunnelsPerOwner: 10,
    updatedAt: null,
    keyAvailable: true,
    tunnels: { total: 0, connected: 0 },
  };
  server.ignoreWrites = false;
  server.graceSeconds = 3600;
  toast.success.mockReset();
});
afterEach(() => cleanup());

describe("admin settings", () => {
  it("renders the server's effective policy and read-only limits", async () => {
    mount();
    await screen.findByText(enAdmin.settings.policies.force2faInternalUsers.title);
    expect(policyRow("force2faInternalUsers").getAttribute("data-enabled")).toBe("true");
    expect(policyRow("force2faPublicUsers").getAttribute("data-enabled")).toBe("false");
    expect(policyRow("signupEnabled").getAttribute("data-enabled")).toBe("false");
    expect(
      within(policyRow("signupEnabled")).getByText(enAdmin.settings.policies.signupEnabled.off),
    ).toBeTruthy();
    const limit = (key: string) => document.querySelector(`[data-limit="${key}"] dd`)?.textContent;
    expect(limit("commandPayloadMaxBytes")).toBe("32 KiB");
    expect(limit("transferMaxBytes")).toBe("1 GiB");
    expect(limit("commandTimeoutMaxMs")).toBe("30 minutes");
    expect(limit("sandboxLeaseMaxMs")).toBe("No limit");
    expect(limit("transferOwnerActive")).toBe("4");
    // Reference only: closed by default, under a title that says whose limits.
    const limits = document.querySelector<HTMLDetailsElement>("details[data-admin-limits]")!;
    expect(limits.open).toBe(false);
    expect(limits.querySelector("summary")?.textContent).toContain(enAdmin.settings.limitsTitle);
    expect(limits.querySelector("summary")?.textContent).toContain("12 limits");
    // Limits have no controls.
    expect(within(limits).queryAllByRole("button")).toHaveLength(0);
  });

  it("confirms before turning off the administrator 2FA requirement, then shows the server value", async () => {
    const u = userEvent.setup();
    mount();
    await screen.findByText(enAdmin.settings.policies.force2faInternalUsers.title);
    await u.click(
      within(policyRow("force2faInternalUsers")).getByRole("button", {
        name: enAdmin.settings.policies.force2faInternalUsers.disableAction,
      }),
    );
    const dialog = await screen.findByRole("alertdialog");
    expect(
      within(dialog).getByText(enAdmin.settings.confirm.force2faInternalUsers.offTitle),
    ).toBeTruthy();
    expect(updates()).toHaveLength(0);

    await u.click(within(dialog).getByRole("button", { name: enCommon.actions.cancel }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(updates()).toHaveLength(0);
    expect(server.policy.force2faInternalUsers).toBe(true);

    await u.click(
      within(policyRow("force2faInternalUsers")).getByRole("button", {
        name: enAdmin.settings.policies.force2faInternalUsers.disableAction,
      }),
    );
    const again = await screen.findByRole("alertdialog");
    // The confirm button says what it does, not a bare "Disable".
    await u.click(
      within(again).getByRole("button", {
        name: enAdmin.settings.policies.force2faInternalUsers.disableAction,
      }),
    );
    await waitFor(() =>
      expect(policyRow("force2faInternalUsers").getAttribute("data-enabled")).toBe("false"),
    );
    expect(updates()).toEqual([
      { procedure: "update", input: { key: "force2faInternalUsers", value: "false" } },
    ]);
    expect(toast.success).toHaveBeenCalledWith(enAdmin.settings.toast.force2faInternalUsers.off);
  });

  it("shows what the server kept, not what was requested", async () => {
    const u = userEvent.setup();
    server.ignoreWrites = true;
    mount();
    await screen.findByText(enAdmin.settings.policies.signupEnabled.description);
    await u.click(
      within(policyRow("signupEnabled")).getByRole("button", {
        name: enAdmin.settings.policies.signupEnabled.enableAction,
      }),
    );
    const dialog = await screen.findByRole("alertdialog");
    await u.click(
      within(dialog).getByRole("button", {
        name: enAdmin.settings.policies.signupEnabled.enableAction,
      }),
    );
    await waitFor(() =>
      expect(server.calls.filter((call) => call.procedure === "adminGet").length).toBe(2),
    );
    expect(policyRow("signupEnabled").getAttribute("data-enabled")).toBe("false");
  });

  it("blocks requiring 2FA of others until the admin has it, and explains a server refusal", async () => {
    const u = userEvent.setup();
    mount(false);
    await screen.findByText(enAdmin.settings.policies.force2faPublicUsers.title);
    expect(screen.getByText(enAdmin.settings.force2faAdminWarning, { exact: false })).toBeTruthy();
    const blocked = within(policyRow("force2faPublicUsers")).getByRole("button", {
      name: enAdmin.settings.policies.force2faPublicUsers.enableAction,
    });
    expect(blocked).toHaveProperty("disabled", true);
    // The disabled button points at the warning that explains it.
    expect(
      document.getElementById(blocked.getAttribute("aria-describedby") ?? "")?.textContent,
    ).toContain(enAdmin.settings.force2faAdminWarning);
    // Sign-up is not blocked by the admin's own 2FA.
    expect(
      within(policyRow("signupEnabled"))
        .getByRole("button", { name: enAdmin.settings.policies.signupEnabled.enableAction })
        .getAttribute("aria-describedby"),
    ).toBeNull();
    cleanup();

    // A stale session claimed 2FA; the server knows better and refuses.
    mount(true);
    await screen.findByText(enAdmin.settings.policies.force2faPublicUsers.title);
    await u.click(
      within(policyRow("force2faPublicUsers")).getByRole("button", {
        name: enAdmin.settings.policies.force2faPublicUsers.enableAction,
      }),
    );
    const dialog = await screen.findByRole("alertdialog");
    server.nextError = Object.assign(new Error("forbidden"), {
      code: "FORBIDDEN",
      data: { code: "admin.own_two_factor_required" },
    });
    await u.click(
      within(dialog).getByRole("button", {
        name: enAdmin.settings.policies.force2faPublicUsers.enableAction,
      }),
    );
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      enAdmin.problems.ownTwoFactorRequired,
    );
    expect(policyRow("force2faPublicUsers").getAttribute("data-enabled")).toBe("false");
  });

  it("links account security recovery outside the admin area", async () => {
    mount();
    await screen.findByText(enAdmin.settings.recoveryNote, { exact: false });
    const links = screen.getAllByRole("link", { name: enAdmin.settings.securityLink });
    for (const link of links) {
      expect(link.getAttribute("href")).toBe("/en-US/settings/security");
      expect(link.className).toContain("min-h-11");
    }
  });

  it("classifies which changes weaken a safeguard", () => {
    expect(isWeakeningChange({ key: "force2faInternalUsers", next: false })).toBe(true);
    expect(isWeakeningChange({ key: "force2faPublicUsers", next: false })).toBe(true);
    expect(isWeakeningChange({ key: "signupEnabled", next: true })).toBe(true);
    expect(isWeakeningChange({ key: "force2faInternalUsers", next: true })).toBe(false);
    expect(isWeakeningChange({ key: "signupEnabled", next: false })).toBe(false);
  });

  it("preview tunnels: optional, write-only credential, typed refusals", async () => {
    const u = userEvent.setup();
    mount();
    expect(await screen.findByText(enAdmin.settings.tunnel.statusOff)).toBeTruthy();
    // Off and optional: one closed line until an admin opens it.
    const setup = document.querySelector<HTMLDetailsElement>("details[data-admin-tunnel-setup]")!;
    expect(setup.open).toBe(false);
    expect(setup.querySelector("summary")?.textContent).toContain(enAdmin.settings.tunnel.title);
    await u.click(within(setup).getByText(enAdmin.settings.tunnel.title));
    const url = screen.getByLabelText(enAdmin.settings.tunnel.urlLabel) as HTMLInputElement;
    const credential = screen.getByLabelText(
      enAdmin.settings.tunnel.credentialLabel,
    ) as HTMLInputElement;
    expect(credential.type).toBe("password");
    const save = screen.getByRole("button", { name: enAdmin.settings.tunnel.save });
    await u.type(url, "http://tunnel.example.com/path");
    await u.click(save);
    expect(await screen.findByText(enAdmin.settings.tunnel.refused.url_invalid)).toBeTruthy();
    await u.clear(url);
    await u.click(credential);
    await u.paste(`tnenr_${"a".repeat(43)}@tunnel.example.com`);
    await u.click(save);
    expect(
      await screen.findByText(enAdmin.settings.tunnel.refused.credential_is_machine_login),
    ).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(credential));
    await u.clear(credential);
    const service = `tnsvc_${"a".repeat(43)}@tunnel.example.com`;
    await u.paste(service);
    expect(url.value).toBe("https://tunnel.example.com");
    await u.click(url);
    url.select();
    await u.paste("https://other.example.com");
    await u.click(save);
    expect(await screen.findByText(enAdmin.settings.tunnel.refused.url_mismatch)).toBeTruthy();
    expect(server.calls.filter((call) => call.procedure === "tunnelSet")).toEqual([]);
    await u.clear(url);
    expect(url.value).toBe("https://tunnel.example.com");
    const bare = service.split("@")[0]!;
    await u.clear(credential);
    await u.paste(bare);
    await u.type(url, "https://tunnel.example.com");
    server.tunnelError = Object.assign(new Error("refused"), {
      code: "CONFLICT",
      data: { code: "admin.tunnel_config_refused", reason: "credential_rejected" },
    });
    await u.click(save);
    expect(
      await screen.findByText(enAdmin.settings.tunnel.refused.credential_rejected),
    ).toBeTruthy();
    expect(server.calls.filter((call) => call.procedure === "tunnelSet").at(-1)?.input).toEqual({
      apiUrl: "https://tunnel.example.com",
      credential: bare,
      maxTunnelsPerOwner: 10,
    });
    await u.clear(url);
    await u.clear(credential);
    await u.paste(service);
    await u.click(save);
    await waitFor(() =>
      expect(server.calls.filter((call) => call.procedure === "tunnelSet").at(-1)?.input).toEqual({
        credential: service,
        maxTunnelsPerOwner: 10,
      }),
    );
    expect(toast.success).toHaveBeenCalledWith(enAdmin.settings.tunnel.saved);
    // Once configured, the server and credential are shown, not offered as
    // fields (the server refuses changing them); the credential is never
    // echoed back. Only the limit stays editable, beside Turn off tunnels.
    const fixed = await waitFor(() => {
      const found = document.querySelector<HTMLElement>("[data-tunnel-fixed]");
      if (!found) throw new Error("not configured yet");
      return found;
    });
    expect(fixed.textContent).toContain("https://tunnel.example.com");
    expect(fixed.textContent).toContain(enAdmin.settings.tunnel.credentialStored);
    expect(fixed.textContent).not.toContain("tnsvc_");
    expect(screen.queryByLabelText(enAdmin.settings.tunnel.urlLabel)).toBeNull();
    expect(screen.queryByLabelText(enAdmin.settings.tunnel.credentialLabel)).toBeNull();
    expect(document.querySelector("details[data-admin-tunnel-setup]")).toBeNull();
    const max = screen.getByLabelText(enAdmin.settings.tunnel.maxLabel) as HTMLInputElement;
    await u.clear(max);
    await u.type(max, "25");
    const card = fixed.closest("form") as HTMLElement;
    await u.click(within(card).getByRole("button", { name: enCommon.actions.saveChanges }));
    await waitFor(() =>
      expect(server.calls.filter((call) => call.procedure === "tunnelSet").at(-1)?.input).toEqual({
        apiUrl: "https://tunnel.example.com",
        maxTunnelsPerOwner: 25,
      }),
    );
    expect(within(card).getByRole("button", { name: enAdmin.settings.tunnel.clear })).toBeTruthy();
    await u.click(
      within(card).getByRole("checkbox", { name: enAdmin.settings.tunnel.maxUnlimited }),
    );
    expect(screen.queryByLabelText(enAdmin.settings.tunnel.maxLabel)).toBeNull();
    await u.click(within(card).getByRole("button", { name: enCommon.actions.saveChanges }));
    await waitFor(() => expect(server.tunnel.maxTunnelsPerOwner).toBeNull());
    cleanup();
    mount();
    const unlimited = await screen.findByRole("checkbox", {
      name: enAdmin.settings.tunnel.maxUnlimited,
    });
    expect(unlimited.getAttribute("aria-checked")).toBe("true");
    expect(screen.queryByLabelText(enAdmin.settings.tunnel.maxLabel)).toBeNull();
    await u.click(unlimited);
    expect(screen.getByLabelText(enAdmin.settings.tunnel.maxLabel)).toHaveProperty("value", "10");
    const configuredForm = unlimited.closest("form")!;
    await u.click(
      within(configuredForm).getByRole("button", { name: enCommon.actions.saveChanges }),
    );
    await waitFor(() => expect(server.tunnel.maxTunnelsPerOwner).toBe(10));
  });

  it("preview tunnels: an existing legacy origin can still change its per-account limit", async () => {
    const u = userEvent.setup();
    const apiUrl = "https://edge-.example.com";
    server.tunnel = { ...server.tunnel, apiUrl, configured: true };
    mount();
    const unlimited = await screen.findByRole("checkbox", {
      name: enAdmin.settings.tunnel.maxUnlimited,
    });
    const form = unlimited.closest("form")!;
    const save = within(form).getByRole("button", { name: enCommon.actions.saveChanges });
    await u.click(unlimited);
    await u.click(save);
    await waitFor(() => expect(server.tunnel.maxTunnelsPerOwner).toBeNull());
    await u.click(unlimited);
    await u.click(save);
    await waitFor(() => expect(server.tunnel.maxTunnelsPerOwner).toBe(10));
    const saves = server.calls.filter((call) => call.procedure === "tunnelSet");
    expect(saves.map((call) => call.input)).toEqual([
      { apiUrl, maxTunnelsPerOwner: null },
      { apiUrl, maxTunnelsPerOwner: 10 },
    ]);
  });

  it("offload grace (§6a): shows the server's value, refuses out-of-range input, saves a valid one", async () => {
    const u = userEvent.setup();
    mount();
    const field = (await screen.findByLabelText(
      enAdmin.settings.offloadGrace.label,
    )) as HTMLInputElement;
    expect(field.value).toBe("3600");
    // Optional and closed by default, showing the value in force as a duration.
    const section = field.closest<HTMLDetailsElement>("details[data-admin-offload-grace]")!;
    expect(section.open).toBe(false);
    expect(section.querySelector("summary")?.textContent).toContain("1 hour");
    const preview = () => section.querySelector("[data-admin-offload-preview]")?.textContent;
    expect(preview()).toBe(enAdmin.settings.offloadGrace.preview.replace("{{duration}}", "1 hour"));
    const save = within(section).getByRole("button", { name: enCommon.actions.saveChanges });
    await u.clear(field);
    await u.type(field, "604801");
    // Above the maximum: the reason shows as it is typed, in place of the
    // read-back, and the same single message stays after a refused submit.
    expect(await screen.findByText(enAdmin.settings.offloadGrace.invalid)).toBeTruthy();
    expect(preview()).toBeUndefined();
    expect(field.getAttribute("aria-invalid")).toBe("true");
    await u.click(save);
    await waitFor(() => expect(document.activeElement).toBe(field));
    expect(screen.getAllByText(enAdmin.settings.offloadGrace.invalid)).toHaveLength(1);
    expect(updates()).toEqual([]);
    // The read-back sits with the field, before the submit button.
    await u.clear(field);
    await u.type(field, "5400");
    expect(screen.queryByText(enAdmin.settings.offloadGrace.invalid)).toBeNull();
    const readBack = section.querySelector("[data-admin-offload-preview]")!;
    expect(readBack.textContent).toBe(
      enAdmin.settings.offloadGrace.preview.replace("{{duration}}", "90 minutes"),
    );
    expect(readBack.parentElement?.contains(field)).toBe(true);
    expect(readBack.compareDocumentPosition(save) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // A number input takes no thousands separator, so the hint and the error
    // show the limits the way they have to be typed.
    expect(enAdmin.settings.offloadGrace.hint).toContain("604800");
    expect(enAdmin.settings.offloadGrace.invalid).toContain("604800");
    await u.clear(field);
    await u.type(field, "604800");
    expect(preview()).toBe(enAdmin.settings.offloadGrace.preview.replace("{{duration}}", "7 days"));
    await u.clear(field);
    await u.type(field, "0");
    expect(preview()).toBe(enAdmin.settings.offloadGrace.previewZero);
    await u.click(save);
    await waitFor(() =>
      expect(updates()).toEqual([
        {
          procedure: "update",
          input: { key: "sandbox.offload.consumedGraceSeconds", value: "0" },
        },
      ]),
    );
    expect(toast.success).toHaveBeenCalledWith(enAdmin.settings.offloadGrace.saved);
    await waitFor(() => expect(server.graceSeconds).toBe(0));
  });
});
