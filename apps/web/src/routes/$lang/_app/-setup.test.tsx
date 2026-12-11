// @vitest-environment jsdom

import { waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import enAuth from "@wssp/locales/src/en-US/auth.json";
import enCommon from "@wssp/locales/src/en-US/common.json";
import enCredentials from "@wssp/locales/src/en-US/credentials.json";
import enValidation from "@wssp/locales/src/en-US/validation.json";
import { createInstance } from "i18next";
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { I18nextProvider } from "react-i18next";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const fixture = vi.hoisted(() => ({
  config: undefined as Record<string, unknown> | undefined,
  lang: "en-US",
  search: {} as { redirectTo?: string },
  sessionStatus: "anonymous" as "anonymous" | "pending" | "error",
  resolveRouteSession: vi.fn(),
  bootstrapMutateAsync: vi.fn(),
  bootstrapReset: vi.fn(),
  invalidateQueries: vi.fn(),
  signInEmail: vi.fn(),
  twoFactorEnable: vi.fn(),
  twoFactorVerifyTotp: vi.fn(),
  navigate: vi.fn(),
  announceDocumentIdentity: vi.fn(),
  clearAnonymousOnlyRoute: vi.fn(),
  markAnonymousOnlyRoute: vi.fn(),
  observeDocumentIdentity: vi.fn(() => false),
  replaceDocument: vi.fn(),
  setSessionHint: vi.fn(),
  toastError: vi.fn(),
  toastSuccess: vi.fn(),
}));

vi.mock("@tanstack/react-router", async (importOriginal) => ({
  lazyRouteComponent: (await importOriginal<typeof import("@tanstack/react-router")>())
    .lazyRouteComponent,
  createFileRoute: () => (options: Record<string, unknown>) => ({
    options,
    useParams: () => ({ lang: fixture.lang }),
    useSearch: () => fixture.search,
  }),
  redirect: (options: unknown) => ({ redirect: options }),
  useNavigate: () => fixture.navigate,
  Link: ({ to, children, className }: { to: string; children: ReactNode; className?: string }) => (
    <a data-to={to} className={className}>
      {children}
    </a>
  ),
}));

vi.mock("@tanstack/react-query", () => ({
  useQuery: () => ({
    data: fixture.config,
    isPending: fixture.config === undefined,
    isLoadingError: false,
    refetch: vi.fn(),
  }),
  useMutation: () => ({
    mutateAsync: fixture.bootstrapMutateAsync,
    reset: fixture.bootstrapReset,
  }),
  useQueryClient: () => ({
    invalidateQueries: fixture.invalidateQueries,
    setQueryData: vi.fn(),
  }),
}));

vi.mock("@/hooks/use-auth-session", () => ({
  useAuthSession: () => ({
    state: { status: fixture.sessionStatus },
    actions: { retry: vi.fn() },
  }),
}));

vi.mock("@/lib/route-session", () => ({
  resolveRouteSession: fixture.resolveRouteSession,
}));

vi.mock("@/lib/auth-client", () => ({
  authClient: {
    signIn: { email: fixture.signInEmail },
    twoFactor: { enable: fixture.twoFactorEnable, verifyTotp: fixture.twoFactorVerifyTotp },
  },
}));

vi.mock("@/lib/document-identity", () => ({
  announceDocumentIdentity: fixture.announceDocumentIdentity,
  clearAnonymousOnlyRoute: fixture.clearAnonymousOnlyRoute,
  markAnonymousOnlyRoute: fixture.markAnonymousOnlyRoute,
  observeDocumentIdentity: fixture.observeDocumentIdentity,
  replaceDocument: fixture.replaceDocument,
}));

vi.mock("@/lib/session-hint", () => ({
  setSessionHint: fixture.setSessionHint,
}));

vi.mock("@/utils/orpc", () => ({
  orpc: {
    appConfig: { queryKey: () => ["appConfig"], queryOptions: () => ({}), call: vi.fn() },
    setup: { bootstrapFirstAdmin: { mutationOptions: () => ({}) } },
  },
}));

vi.mock("@wssp/ui/components/sileo", () => ({
  toast: { error: fixture.toastError, success: fixture.toastSuccess },
}));

const { Route } = await import("./setup");
const Page = (
  Route as unknown as {
    options: { component: (() => ReactNode) & { preload?: () => Promise<void> } };
  }
).options.component;
await Page.preload?.();
const beforeLoad = (
  Route as unknown as { options: { beforeLoad: (ctx: unknown) => Promise<void> } }
).options.beforeLoad;

const i18n = createInstance();
beforeAll(async () => {
  await i18n.init({
    lng: "en-US",
    resources: {
      "en-US": {
        auth: enAuth,
        common: enCommon,
        credentials: enCredentials,
        validation: enValidation,
      },
    },
    interpolation: { escapeValue: false },
    react: { useSuspense: false },
  });
});

let container: HTMLDivElement;
let root: Root;
let locationAssign: ReturnType<typeof vi.fn>;
const originalLocation = window.location;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.clearAllMocks();
  fixture.config = undefined;
  fixture.search = {};
  fixture.sessionStatus = "anonymous";
  fixture.resolveRouteSession.mockResolvedValue({ status: "resolved", session: null });
  locationAssign = vi.fn();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: { ...originalLocation, pathname: "/en-US/setup", assign: locationAssign },
  });
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => {
    root.unmount();
  });
  container.remove();
  Object.defineProperty(window, "location", {
    configurable: true,
    value: originalLocation,
  });
  vi.unstubAllGlobals();
});

function renderStatic() {
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <Page />
    </I18nextProvider>,
  );
}

async function mountPage() {
  await act(async () => {
    root.render(
      <I18nextProvider i18n={i18n}>
        <Page />
      </I18nextProvider>,
    );
  });
}

function setInputValue(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  setter?.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

async function fillAndSubmitAccountForm(overrides?: Partial<Record<string, string>>) {
  const values = {
    token: "valid-bootstrap-token-43chars-aaaaaaaaaaaaa",
    name: "Primary Admin",
    email: "admin@example.test",
    password: "a-very-long-password-1234",
    confirmPassword: "a-very-long-password-1234",
    ...overrides,
  };
  await act(async () => {
    for (const [name, value] of Object.entries(values)) {
      const input = container.querySelector<HTMLInputElement>(`input[name="${name}"]`);
      if (!input) throw new Error(`missing input[name="${name}"]`);
      setInputValue(input, value);
    }
  });
  const form = container.querySelector("form");
  if (!form) throw new Error("missing setup form");
  await act(async () => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
}

describe("/$lang/setup", () => {
  it("renders the container-log token instructions and account fields when available", () => {
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: false,
    };
    const html = renderStatic();
    expect(html).toContain(enAuth.bootstrapSetup.title);
    expect(html).toContain(enAuth.bootstrapSetup.logHintTitle);
    expect(html).toContain("[bootstrap]");
    expect(html).toContain('name="token"');
    expect(html).toContain('name="name"');
    expect(html).toContain('name="email"');
    expect(html).toContain('name="password"');
    expect(html).toContain('name="confirmPassword"');
    expect(html).not.toContain(enAuth.bootstrapSetup.adminEmailRestriction);
  });

  it("shows the ADMIN_EMAILS hint only when bootstrapRequiresAdminEmail is true", () => {
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: true,
    };
    const html = renderStatic();
    expect(html).toContain(enAuth.bootstrapSetup.adminEmailRestriction);
  });

  it("renders the restart instructions when the boot token has expired", () => {
    fixture.config = {
      bootstrapSetupState: "expired",
      bootstrapRequiresAdminEmail: false,
    };
    const html = renderStatic();
    expect(html).toContain(enAuth.bootstrapSetup.expiredTitle);
    expect(html).toContain(enAuth.bootstrapSetup.expiredDescription);
    expect(html).toContain(enAuth.bootstrapSetup.checkAgain);
    expect(html).not.toContain('name="token"');
  });

  it("renders the completion card with Sign In when an admin already exists", () => {
    fixture.config = {
      bootstrapSetupState: null,
      bootstrapRequiresAdminEmail: false,
    };
    const html = renderStatic();
    expect(html).toContain(enAuth.bootstrapSetup.completeTitle);
    expect(html).toContain('data-to="/$lang/login"');
    expect(html).not.toContain('name="token"');
  });

  it("redirects authenticated users in beforeLoad", async () => {
    const ctx = {
      params: { lang: "en-US" },
      search: {},
    };

    await expect(beforeLoad(ctx)).resolves.toBeUndefined();

    fixture.resolveRouteSession.mockResolvedValueOnce({
      status: "resolved",
      session: { user: { id: "u1" } },
    });
    await expect(beforeLoad(ctx)).rejects.toMatchObject({
      redirect: { href: "/en-US/dashboard/sandboxes" },
    });
  });

  it.each([
    ["BOOTSTRAP_TOKEN_INVALID", enAuth.bootstrapSetup.invalidToken],
    ["BOOTSTRAP_EMAIL_NOT_ALLOWED", enAuth.bootstrapSetup.emailNotAllowed],
    ["BOOTSTRAP_EMAIL_TAKEN", enAuth.bootstrapSetup.emailTaken],
  ])("maps %s to an inline field error and resets mutation state", async (code, message) => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      fixture.config = {
        bootstrapSetupState: "available",
        bootstrapRequiresAdminEmail: false,
      };
      fixture.bootstrapMutateAsync.mockRejectedValueOnce({ code });
      await mountPage();
      await fillAndSubmitAccountForm();
      expect(container.textContent).toContain(message);
      expect(fixture.bootstrapReset).toHaveBeenCalledTimes(1);
      expect(fixture.signInEmail).not.toHaveBeenCalled();
    } finally {
      consoleError.mockRestore();
    }
  });

  it("transitions Step 1 → Step 2 optional TOTP enrollment and finishes to APP_HOME", async () => {
    const user = userEvent.setup();
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: false,
    };
    fixture.bootstrapMutateAsync.mockResolvedValueOnce({ success: true });
    fixture.signInEmail.mockResolvedValueOnce({
      data: { user: { id: "admin-1" } },
      error: null,
    });
    fixture.twoFactorEnable.mockResolvedValueOnce({
      data: {
        method: "totp",
        totpURI:
          "otpauth://totp/WS%20Sandbox%20Proxy:admin@example.test?secret=JBSWY3DPEHPK3PXP&issuer=WS%20Sandbox%20Proxy",
        backupCodes: ["CODE-1", "CODE-2"],
      },
      error: null,
    });
    fixture.twoFactorVerifyTotp.mockResolvedValueOnce({ data: { status: true }, error: null });

    await mountPage();
    await fillAndSubmitAccountForm();

    expect(fixture.bootstrapReset).toHaveBeenCalledTimes(1);
    expect(fixture.clearAnonymousOnlyRoute).toHaveBeenCalledTimes(1);
    expect(fixture.signInEmail).toHaveBeenCalledWith({
      email: "admin@example.test",
      password: "a-very-long-password-1234",
    });
    expect(fixture.observeDocumentIdentity).toHaveBeenCalledWith("admin-1");
    expect(fixture.replaceDocument).not.toHaveBeenCalled();
    expect(fixture.announceDocumentIdentity).toHaveBeenCalledWith("admin-1");
    expect(fixture.invalidateQueries).toHaveBeenCalledWith({ queryKey: ["appConfig"] });
    expect(fixture.clearAnonymousOnlyRoute.mock.invocationCallOrder[0]).toBeLessThan(
      fixture.signInEmail.mock.invocationCallOrder[0] ?? 0,
    );
    expect(fixture.observeDocumentIdentity.mock.invocationCallOrder[0]).toBeLessThan(
      fixture.invalidateQueries.mock.invocationCallOrder[0] ?? 0,
    );
    expect(container.textContent).toContain(enAuth.bootstrapSetup.totpTitle);

    const startBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes(enAuth.bootstrapSetup.totpStart),
    );
    if (!startBtn) throw new Error("missing TOTP start button");
    await act(async () => {
      startBtn.click();
    });
    expect(fixture.twoFactorEnable).toHaveBeenCalledWith({
      password: "a-very-long-password-1234",
      method: "totp",
    });
    await waitFor(() =>
      expect(container.querySelector('svg[width="180"][height="180"] path')).toBeTruthy(),
    );
    expect(container.textContent).not.toContain("JBSWY3DPEHPK3PXP");
    expect(container.textContent).not.toContain("CODE-1");
    const button = (name: string) => within(container).getByRole("button", { name });
    await act(async () => user.click(button(enAuth.twoFactor.copyBackupCodesAriaLabel)));
    expect(await navigator.clipboard.readText()).toBe("CODE-1\nCODE-2");
    expect(container.textContent).not.toContain("CODE-1");
    await act(async () => user.click(button(enAuth.twoFactor.showSetupKey)));
    expect(container.textContent).toContain("JBSWY3DPEHPK3PXP");
    expect(container.textContent).not.toContain("CODE-1");

    const codeInput = container.querySelector<HTMLInputElement>("#setup-verify-code");
    if (!codeInput) throw new Error("missing TOTP verification input");
    await act(async () => {
      setInputValue(codeInput, "123456");
    });
    const finishBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes(enAuth.bootstrapSetup.totpFinish),
    );
    if (!finishBtn) throw new Error("missing TOTP finish button");
    await act(async () => {
      finishBtn.click();
    });
    expect(fixture.twoFactorVerifyTotp).toHaveBeenCalledWith({ code: "123456" });
    expect(locationAssign).toHaveBeenCalledWith("/en-US/dashboard/sandboxes");
  });

  it("allows skipping optional TOTP on Step 2 and redirects to safeRedirectTo", async () => {
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: false,
    };
    fixture.search = { redirectTo: "/en-US/admin" };
    fixture.bootstrapMutateAsync.mockResolvedValueOnce({ success: true });
    fixture.signInEmail.mockResolvedValueOnce({
      data: { user: { id: "admin-1" } },
      error: null,
    });

    await mountPage();
    await fillAndSubmitAccountForm();
    const skipBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes(enAuth.bootstrapSetup.totpSkip),
    );
    if (!skipBtn) throw new Error("missing TOTP skip button");
    await act(async () => {
      skipBtn.click();
    });
    expect(fixture.twoFactorEnable).not.toHaveBeenCalled();
    expect(locationAssign).toHaveBeenCalledWith("/en-US/admin");
  });

  it("replaces the document and aborts Step 2 when a concurrent peer sign-in changed identity", async () => {
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: false,
    };
    fixture.bootstrapMutateAsync.mockResolvedValueOnce({ success: true });
    let resolveSignIn!: (value: { data: { user: { id: string } }; error: null }) => void;
    fixture.signInEmail.mockReturnValueOnce(
      new Promise((resolve) => {
        resolveSignIn = resolve;
      }),
    );
    fixture.observeDocumentIdentity.mockReturnValueOnce(true);

    await mountPage();
    await fillAndSubmitAccountForm();
    expect(fixture.signInEmail).toHaveBeenCalledTimes(1);
    await act(async () => {
      resolveSignIn({ data: { user: { id: "new-admin" } }, error: null });
    });

    expect(fixture.observeDocumentIdentity).toHaveBeenCalledWith("new-admin");
    expect(fixture.replaceDocument).toHaveBeenCalledTimes(1);
    expect(fixture.announceDocumentIdentity).not.toHaveBeenCalled();
    expect(fixture.invalidateQueries).not.toHaveBeenCalled();
    expect(container.textContent).not.toContain(enAuth.bootstrapSetup.totpTitle);
  });

  it("focuses the first invalid field when client-side validation fails on submit", async () => {
    fixture.config = {
      bootstrapSetupState: "available",
      bootstrapRequiresAdminEmail: false,
    };
    const raf = vi.spyOn(window, "requestAnimationFrame").mockImplementation((cb) => {
      cb(0);
      return 1;
    });
    try {
      await mountPage();
      const form = container.querySelector("form");
      if (!form) throw new Error("Setup form missing");
      await act(async () => {
        form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      });
      const tokenInput = container.querySelector<HTMLInputElement>('input[name="token"]');
      expect(document.activeElement).toBe(tokenInput);
      expect(fixture.bootstrapMutateAsync).not.toHaveBeenCalled();
    } finally {
      raf.mockRestore();
    }
  });

  it("numbers the two steps and keeps the log instructions one click away", async () => {
    fixture.config = { bootstrapSetupState: "available", bootstrapRequiresAdminEmail: false };
    await mountPage();
    expect(container.querySelector("[data-auth-eyebrow]")?.textContent).toBe("Step 1 of 2");
    const help = container.querySelector<HTMLDetailsElement>("details[data-setup-token-help]");
    expect(help?.open).toBe(false);
    expect(help?.querySelector("summary")?.textContent).toContain(
      enAuth.bootstrapSetup.logHintTitle,
    );
    expect(help?.querySelector("summary")?.className).toContain("min-h-11");
    expect(help?.textContent).toContain(enAuth.bootstrapSetup.logHint);
    // The token field still says where the token comes from on the first layer.
    const token = container.querySelector<HTMLInputElement>('input[name="token"]');
    expect(help?.contains(token)).toBe(false);
    expect(token?.getAttribute("autocomplete")).toBe("off");
    expect(container.textContent).toContain(enAuth.bootstrapSetup.tokenDescription);
  });

  it("shows a failure that belongs to no field inside the form, next to the action", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      fixture.config = { bootstrapSetupState: "available", bootstrapRequiresAdminEmail: false };
      fixture.bootstrapMutateAsync.mockRejectedValueOnce(new Error("boom"));
      await mountPage();
      await fillAndSubmitAccountForm();
      const alert = container.querySelector("form [data-form-alert]");
      expect(alert?.getAttribute("role")).toBe("alert");
      expect(alert?.textContent).toBe(enAuth.errors.couldNotCreateAccount);
      expect(fixture.toastError).not.toHaveBeenCalled();
      expect(fixture.bootstrapReset).toHaveBeenCalledTimes(1);
      expect(fixture.signInEmail).not.toHaveBeenCalled();
      // The typed values are kept for another attempt.
      expect(container.querySelector<HTMLInputElement>('input[name="email"]')?.value).toBe(
        "admin@example.test",
      );
    } finally {
      consoleError.mockRestore();
    }
  });

  it("holds the setup step and pasted TOTP draft during requests and releases both for retry", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      fixture.config = { bootstrapSetupState: "available", bootstrapRequiresAdminEmail: false };
      fixture.bootstrapMutateAsync.mockResolvedValueOnce({ success: true });
      fixture.signInEmail.mockResolvedValueOnce({ data: { user: { id: "admin-1" } }, error: null });
      let settleEnable: (value: unknown) => void = () => {};
      let settleVerify: (value: unknown) => void = () => {};
      fixture.twoFactorEnable
        .mockReturnValueOnce(new Promise((resolve) => (settleEnable = resolve)))
        .mockResolvedValueOnce({
          data: {
            method: "totp",
            totpURI: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
            backupCodes: [],
          },
          error: null,
        });
      fixture.twoFactorVerifyTotp
        .mockReturnValueOnce(new Promise((resolve) => (settleVerify = resolve)))
        .mockResolvedValueOnce({ data: { status: true }, error: null });
      await mountPage();
      await fillAndSubmitAccountForm();

      expect(container.querySelector("[data-auth-eyebrow]")?.textContent).toBe("Step 2 of 2");
      const byText = (text: string) =>
        Array.from(container.querySelectorAll("button")).find((b) => b.textContent === text);
      // Skipping says where 2FA can be set up later.
      expect(byText(enAuth.bootstrapSetup.totpSkip)).toBeTruthy();
      expect(enAuth.bootstrapSetup.totpSkip).toContain("Settings → Security");

      // A failed start is reported inline and can be retried.
      await act(async () => byText(enAuth.bootstrapSetup.totpStart)?.click());
      const offerSkip = byText(enAuth.bootstrapSetup.totpSkip);
      expect(offerSkip?.disabled).toBe(true);
      await act(async () => offerSkip?.click());
      expect(locationAssign).not.toHaveBeenCalled();
      await act(async () => settleEnable({ data: null, error: { status: 500 } }));
      expect(container.querySelector("[data-form-alert]")?.textContent).toBe(
        enAuth.twoFactor.couldNotStartSetup,
      );
      expect(fixture.toastError).not.toHaveBeenCalled();
      await act(async () => byText(enAuth.bootstrapSetup.totpStart)?.click());
      expect(container.querySelector("[data-form-alert]")).toBeNull();

      const code = container.querySelector<HTMLInputElement>("#setup-verify-code");
      if (!code) throw new Error("missing TOTP verification input");
      const form = code.closest("form");
      expect(form?.noValidate).toBe(true);
      expect(code.maxLength).toBe(-1);
      expect(code.getAttribute("autocomplete")).toBe("one-time-code");
      expect(code.getAttribute("aria-describedby")).toBeTruthy();
      const finish = form?.querySelector<HTMLButtonElement>("button[type=submit]");
      expect(finish?.textContent).toBe(enAuth.bootstrapSetup.totpFinish);
      expect(finish?.disabled).toBe(true);
      await act(async () => setInputValue(code, "123 456"));
      expect(code.value).toBe("123456");
      expect(finish?.disabled).toBe(false);
      const submitCode = () =>
        form?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      await act(async () => void submitCode());
      expect(code.readOnly).toBe(true);
      expect(finish?.disabled).toBe(true);
      const verifySkip = byText(enAuth.bootstrapSetup.totpSkip);
      expect(verifySkip?.disabled).toBe(true);
      await act(async () => {
        verifySkip?.click();
        setInputValue(code, "654321");
        submitCode();
      });
      expect(code.value).toBe("123456");
      expect(fixture.twoFactorVerifyTotp).toHaveBeenCalledExactlyOnceWith({ code: "123456" });
      expect(locationAssign).not.toHaveBeenCalled();
      await act(async () => settleVerify({ error: { code: "INVALID_CODE", status: 401 } }));
      expect(code.readOnly).toBe(false);
      expect(code.getAttribute("aria-invalid")).toBe("true");
      expect(document.activeElement).toBe(code);
      expect(code.selectionEnd).toBe(6);
      expect(verifySkip?.disabled).toBe(false);
      await act(async () => setInputValue(code, "654321"));
      await act(async () => void submitCode());
      expect(fixture.twoFactorVerifyTotp).toHaveBeenNthCalledWith(2, { code: "654321" });
      expect(locationAssign).toHaveBeenCalledWith("/en-US/dashboard/sandboxes");
    } finally {
      consoleError.mockRestore();
    }
  });

  it("falls back to /$lang/login when automatic sign-in fails after admin creation", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      fixture.config = {
        bootstrapSetupState: "available",
        bootstrapRequiresAdminEmail: false,
      };
      fixture.bootstrapMutateAsync.mockResolvedValueOnce({ success: true });
      fixture.signInEmail.mockResolvedValueOnce({
        data: null,
        error: { message: "network glitch" },
      });

      await mountPage();
      await fillAndSubmitAccountForm();

      expect(fixture.markAnonymousOnlyRoute).toHaveBeenCalled();
      expect(fixture.invalidateQueries).toHaveBeenCalledWith({ queryKey: ["appConfig"] });
      expect(fixture.navigate).toHaveBeenCalledWith({
        to: "/$lang/login",
        params: { lang: "en-US" },
        search: { redirectTo: undefined },
      });
    } finally {
      consoleError.mockRestore();
    }
  });
});
