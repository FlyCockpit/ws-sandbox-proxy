// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The security settings page's 2FA enrollment (routes/$lang/_app/_auth/
 * settings/security.tsx): every step past the Enable button has a Cancel
 * that returns to it with nothing kept, and is held while a request runs.
 */
const fx = vi.hoisted(() => ({
  enable: vi.fn(),
  verifyTotp: vi.fn(),
  disable: vi.fn(),
  twoFactorEnabled: false,
}));

vi.mock("@tanstack/react-router", async (importOriginal) => ({
  lazyRouteComponent: (await importOriginal<typeof import("@tanstack/react-router")>())
    .lazyRouteComponent,
  createFileRoute: () => (options: Record<string, unknown>) => ({
    options,
    useParams: () => ({ lang: "en-US" }),
    useRouteContext: () => ({ session: { user: { twoFactorEnabled: fx.twoFactorEnabled } } }),
  }),
}));
vi.mock("@tanstack/react-query", () => ({
  useQuery: () => ({ data: { canChangePassword: false }, isPending: false, isError: false }),
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: {
    twoFactor: { enable: fx.enable, verifyTotp: fx.verifyTotp, disable: fx.disable },
  },
}));
vi.mock("@/utils/orpc", () => ({
  orpc: { auth: { passwordCapabilities: { queryOptions: () => ({}) } } },
}));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/utils/friendly-error", () => ({
  friendly: () => "friendly",
  isRateLimit: (error: { status?: number } | null) => error?.status === 429,
}));
vi.mock("react-i18next", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-i18next")>()),
  useTranslation: () => ({ t: (key: string) => key }),
}));
vi.mock("@/components/settings/account-settings-layout", () => ({
  AccountSettingsLayout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));
vi.mock("@/components/settings/change-password-card", () => ({ ChangePasswordCard: () => null }));
vi.mock("@/components/leave-guard-dialog", () => ({
  LeaveGuardDialog: ({ active, title }: { active: boolean; title: string }) =>
    active ? <div data-leave-guard="">{title}</div> : null,
}));

type Page = (() => ReactNode) & { preload?: () => Promise<void> };
const mod = (await import("@/routes/$lang/_app/_auth/settings/security")) as unknown as {
  Route: { options: { component: Page } };
};
await mod.Route.options.component.preload?.();
const SecurityPage = mod.Route.options.component;

beforeEach(() => {
  fx.enable.mockReset().mockResolvedValue({
    data: {
      method: "totp",
      totpURI: "otpauth://totp/x?secret=TESTSETUPKEY",
      backupCodes: ["TEST-CODE-1", "TEST-CODE-2"],
    },
  });
  fx.verifyTotp.mockReset();
  fx.disable.mockReset().mockReturnValue(new Promise(() => {}));
  fx.twoFactorEnabled = false;
});
afterEach(() => cleanup());

const button = (name: string) => screen.getByRole("button", { name });
const enable = () => button("settings:security.enable2FA");

async function toSetupStep() {
  render(<SecurityPage />);
  fireEvent.click(enable());
  fireEvent.change(screen.getByLabelText("auth:fields.password"), { target: { value: "pw" } });
  fireEvent.click(button("settings:security.continueToSetup"));
  return screen.findByRole("button", { name: "settings:security.savedBackupCodes" });
}

describe("security settings 2FA Cancel", () => {
  it("cancels the password step and forgets the password", () => {
    render(<SecurityPage />);
    fireEvent.click(enable());
    fireEvent.change(screen.getByLabelText("auth:fields.password"), { target: { value: "typed" } });
    fireEvent.click(button("common:actions.cancel"));
    fireEvent.click(enable());
    expect((screen.getByLabelText("auth:fields.password") as HTMLInputElement).value).toBe("");
  });

  it("cancels the QR step back to the Enable button", async () => {
    await toSetupStep();
    fireEvent.click(button("common:actions.cancel"));
    expect(enable()).toBeTruthy();
    expect(screen.queryByRole("button", { name: "settings:security.savedBackupCodes" })).toBeNull();
  });

  it("cancels the verify step, and enabling again asks for the password again", async () => {
    fireEvent.click(await toSetupStep());
    const code = screen.getByLabelText("auth:fields.verificationCode") as HTMLInputElement;
    fireEvent.change(code, { target: { value: "123" } });
    fireEvent.click(button("common:actions.cancel"));

    expect(screen.queryByLabelText("auth:fields.verificationCode")).toBeNull();
    fireEvent.click(enable());
    expect((screen.getByLabelText("auth:fields.password") as HTMLInputElement).value).toBe("");
    expect(fx.verifyTotp).not.toHaveBeenCalled();
  });

  it("numbers the steps, guards the backup codes and goes back from the code to them", async () => {
    const user = userEvent.setup();
    render(<SecurityPage />);
    fireEvent.click(enable());
    expect(
      document.querySelector("[data-two-factor-step]")?.getAttribute("data-two-factor-step"),
    ).toBe("1");
    expect(document.querySelector("[data-leave-guard]")).toBeNull();
    fireEvent.change(screen.getByLabelText("auth:fields.password"), { target: { value: "pw" } });
    fireEvent.click(button("settings:security.continueToSetup"));
    const saved = await screen.findByRole("button", { name: "settings:security.savedBackupCodes" });
    expect(document.querySelector("[data-two-factor-step='2']")).toBeTruthy();
    await waitFor(() =>
      expect(document.querySelector('svg[width="180"][height="180"] path')).toBeTruthy(),
    );
    expect(document.body.textContent).not.toContain("TESTSETUPKEY");
    expect(document.body.textContent).not.toContain("TEST-CODE-1");
    await user.click(button("twoFactor.copySecretAriaLabel"));
    expect(await navigator.clipboard.readText()).toBe("TESTSETUPKEY");
    expect(document.body.textContent).not.toContain("TESTSETUPKEY");
    await user.click(button("twoFactor.showBackupCodes"));
    expect(document.body.textContent).toContain("TEST-CODE-1\nTEST-CODE-2");
    expect(document.body.textContent).not.toContain("TESTSETUPKEY");
    // The one-time backup codes can be saved here, so leaving asks first.
    expect(document.querySelector("[data-leave-guard]")?.textContent).toBe(
      "settings:security.leaveCodes.title",
    );
    fireEvent.click(saved);
    expect(document.querySelector("[data-two-factor-step='3']")).toBeTruthy();
    expect(document.querySelector("[data-leave-guard]")).toBeNull();
    fireEvent.change(screen.getByLabelText("auth:fields.verificationCode"), {
      target: { value: "123" },
    });
    fireEvent.click(button("settings:security.backToCodes"));
    // Same enrollment: no second enable call, and the typed code is dropped.
    expect(button("settings:security.savedBackupCodes")).toBeTruthy();
    expect(document.body.textContent).not.toContain("TEST-CODE-1");
    expect(fx.enable).toHaveBeenCalledOnce();
    fireEvent.click(button("settings:security.savedBackupCodes"));
    expect((screen.getByLabelText("auth:fields.verificationCode") as HTMLInputElement).value).toBe(
      "",
    );
  });

  it("holds Cancel while the code is being checked", async () => {
    fx.verifyTotp.mockReturnValue(new Promise(() => {}));
    fireEvent.click(await toSetupStep());
    fireEvent.change(screen.getByLabelText("auth:fields.verificationCode"), {
      target: { value: "123456" },
    });
    fireEvent.click(button("settings:security.verifyAndEnable"));
    expect(
      (await screen.findByRole("button", { name: "common:actions.cancel" })).hasAttribute(
        "disabled",
      ),
    ).toBe(true);
  });
});

describe("security settings 2FA disable", () => {
  it("Enter submits only with a password, and only once", () => {
    fx.twoFactorEnabled = true;
    render(<SecurityPage />);
    fireEvent.click(button("settings:security.disable2FA"));
    const password = screen.getByLabelText("auth:fields.password");
    fireEvent.keyDown(password, { key: "Enter" });
    expect(fx.disable).not.toHaveBeenCalled();
    fireEvent.change(password, { target: { value: "pw" } });
    fireEvent.keyDown(password, { key: "Enter" });
    fireEvent.keyDown(password, { key: "Enter" });
    expect(fx.disable).toHaveBeenCalledExactlyOnceWith({ password: "pw" });
  });
});
