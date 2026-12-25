// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import en from "../../../../../../packages/locales/src/en-US/auth.json";
import es from "../../../../../../packages/locales/src/es-MX/auth.json";

const fx = vi.hoisted(() => ({
  reset: vi.fn(),
  accept: vi.fn(),
  navigate: vi.fn(),
  claim: vi.fn(),
  invalidate: vi.fn(),
  toastError: vi.fn(),
  setup: false,
  invite: false,
  token: "valid-link" as string | undefined,
  error: undefined as string | undefined,
  emailEnabled: true,
  lang: "en-US",
  messages: {} as Record<string, unknown>,
}));
vi.mock("@tanstack/react-router", async (importOriginal) => ({
  lazyRouteComponent: (await importOriginal<typeof import("@tanstack/react-router")>())
    .lazyRouteComponent,
  createFileRoute: () => (options: Record<string, unknown>) => ({
    options,
    useParams: () => ({ lang: fx.lang }),
    useSearch: () => ({
      token: fx.token,
      error: fx.error,
      ...(fx.setup ? { setup: 1 } : {}),
      ...(fx.invite ? { invite: 1 } : {}),
    }),
  }),
  Link: ({ children, to, className }: { children: ReactNode; to: string; className?: string }) => (
    <a data-to={to} className={className}>
      {children}
    </a>
  ),
  redirect: vi.fn(),
  useNavigate: () => fx.navigate,
}));
vi.mock("@tanstack/react-query", () => ({
  useQuery: () => ({
    data: { emailEnabled: fx.emailEnabled },
    isPending: false,
    isError: false,
  }),
  useMutation: () => ({ mutateAsync: fx.claim }),
  useQueryClient: () => ({ invalidateQueries: fx.invalidate }),
}));
vi.mock("@/utils/orpc", () => ({
  orpc: {
    appConfig: { queryOptions: () => ({}), key: () => ["appConfig"] },
    setup: { claimFirstAdmin: { mutationOptions: () => ({}) } },
  },
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: { resetPassword: fx.reset, $fetch: fx.accept },
}));
vi.mock("@/lib/route-session", () => ({ resolveRouteSession: vi.fn() }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: fx.toastError } }));
vi.mock("@/utils/friendly-error", () => ({ friendly: () => "Retry", isRateLimit: () => false }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string) => {
      const parts = key.replace(/^auth:/, "").split(".");
      let value: unknown = fx.messages;
      for (const part of parts) value = (value as Record<string, unknown>)?.[part];
      return typeof value === "string" ? value : key;
    },
  }),
}));
const { Route } = await import("./reset-password");
const Page = Route.options.component as (() => ReactNode) & { preload?: () => Promise<void> };
await Page.preload?.();
beforeEach(() => {
  vi.clearAllMocks();
  fx.reset.mockReset();
  fx.claim.mockReset();
  fx.setup = false;
  fx.invite = false;
  fx.accept.mockReset();
  fx.token = "valid-link";
  fx.error = undefined;
  fx.emailEnabled = true;
});
afterEach(cleanup);

function submit(messages: typeof en, button = messages.resetPassword.submit) {
  fireEvent.change(screen.getByLabelText(messages.resetPassword.newPasswordLabel), {
    target: { value: "replacement-password" },
  });
  fireEvent.change(screen.getByLabelText(messages.resetPassword.confirmPasswordLabel), {
    target: { value: "replacement-password" },
  });
  fireEvent.click(screen.getByRole("button", { name: button }));
}

describe.each([
  ["en-US", en],
  ["es-MX", es],
] as const)("reset page %s", (lang, messages) => {
  beforeEach(() => {
    fx.lang = lang;
    fx.messages = messages;
  });
  it("accepts an invitation on the dedicated endpoint and goes to sign-in", async () => {
    fx.invite = true;
    fx.emailEnabled = false;
    fx.accept.mockResolvedValue({ data: { status: true }, error: null });
    render(<Page />);
    expect(screen.queryByText(messages.resetPassword.disconnectWarning)).toBeNull();
    submit(messages, messages.resetPassword.invite.submit);
    await waitFor(() =>
      expect(fx.navigate).toHaveBeenCalledWith(
        expect.objectContaining({
          to: "/$lang/login",
          params: { lang },
        }),
      ),
    );
    expect(fx.accept).toHaveBeenCalledWith("/accept-admin-invite", {
      method: "POST",
      body: { token: "valid-link", newPassword: "replacement-password" },
    });
    expect(fx.reset).not.toHaveBeenCalled();
  });

  it("sends someone with a dead invitation back to their administrator", async () => {
    fx.invite = true;
    fx.accept.mockResolvedValue({ data: null, error: { status: 400, code: "INVALID_TOKEN" } });
    render(<Page />);
    submit(messages, messages.resetPassword.invite.submit);
    expect(await screen.findByText(messages.resetPassword.invite.invalidDescription)).toBeTruthy();
    expect(screen.queryByText(messages.resetPassword.requestNewLink)).toBeNull();
  });

  it("keeps both passwords on a pre-sweep 503 and retries the same link", async () => {
    fx.reset
      .mockResolvedValueOnce({ error: { status: 503, code: "SERVICE_UNAVAILABLE" } })
      .mockResolvedValueOnce({ error: null });
    render(<Page />);
    submit(messages);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(messages.resetPassword.retryable);
    expect(screen.queryByText(messages.resetPassword.invalidTitle)).toBeNull();
    for (const label of [
      messages.resetPassword.newPasswordLabel,
      messages.resetPassword.confirmPasswordLabel,
    ]) {
      expect((screen.getByLabelText(label) as HTMLInputElement).value).toBe("replacement-password");
    }
    fireEvent.click(screen.getByRole("button", { name: messages.resetPassword.retry }));
    await waitFor(() => expect(fx.navigate).toHaveBeenCalledOnce());
    expect(fx.reset).toHaveBeenCalledTimes(2);
    expect(fx.reset.mock.calls[1]).toEqual([
      { token: "valid-link", newPassword: "replacement-password" },
    ]);
  });
  it("takes post-submit expiry to the same card, using current email availability without a toast", async () => {
    let settle: (value: unknown) => void = () => {};
    fx.reset.mockReturnValueOnce(new Promise((resolve) => (settle = resolve)));
    const { rerender } = render(<Page />);
    submit(messages);
    await waitFor(() => expect(fx.reset).toHaveBeenCalledOnce());
    fx.emailEnabled = false;
    rerender(<Page />);
    await act(async () => settle({ error: { status: 400, code: "INVALID_TOKEN" } }));
    expect(await screen.findByText(messages.resetPassword.invalidTitle)).toBeTruthy();
    expect(screen.queryByLabelText(messages.resetPassword.newPasswordLabel)).toBeNull();
    expect(screen.getByText(messages.resetPassword.invalidDescriptionNoEmail)).toBeTruthy();
    expect(screen.queryByText(messages.resetPassword.requestNewLink)).toBeNull();
    expect(screen.getByText(messages.forgotPassword.backToLogin).closest("a")?.dataset.to).toBe(
      "/$lang/login",
    );
    expect(fx.toastError).not.toHaveBeenCalled();
    fx.emailEnabled = true;
    rerender(<Page />);
    expect(screen.getByText(messages.resetPassword.invalidDescription)).toBeTruthy();
    expect(screen.getByText(messages.resetPassword.requestNewLink)).toBeTruthy();
  });
  it("keeps the form for errors other than invalid tokens", async () => {
    fx.reset.mockResolvedValueOnce({ error: { status: 400, code: "PASSWORD_TOO_SHORT" } });
    render(<Page />);
    submit(messages);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByText(messages.resetPassword.invalidTitle)).toBeNull();
    expect(screen.getByLabelText(messages.resetPassword.newPasswordLabel)).toBeTruthy();
  });
  it("drops the cached sign-up mode once the first administrator is claimed", async () => {
    fx.setup = true;
    fx.claim.mockResolvedValueOnce({});
    render(<Page />);
    submit(messages, messages.resetPassword.setup.submit);
    await waitFor(() => expect(fx.navigate).toHaveBeenCalledOnce());
    expect(fx.claim).toHaveBeenCalledWith({
      token: "valid-link",
      newPassword: "replacement-password",
    });
    expect(fx.invalidate).toHaveBeenCalledWith({ queryKey: ["appConfig"] });
  });
  it("states what a reset costs in a warning callout, not in the muted description", () => {
    render(<Page />);
    const note = screen.getByRole("note");
    expect(note.textContent).toBe(messages.resetPassword.disconnectWarning);
    expect(note.hasAttribute("data-reset-warning")).toBe(true);
    expect(note.className).toContain("border-state-warning/40");
    expect(note.className).toContain("bg-state-warning-bg");
    expect(note.querySelector("svg")?.getAttribute("aria-hidden")).toBe("true");
    // Before the first field, so it is read before a password is typed.
    const first = screen.getByLabelText(messages.resetPassword.newPasswordLabel);
    expect(note.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText(messages.resetPassword.description)).toBeTruthy();
    expect(messages.resetPassword.description).not.toMatch(/host/i);
    expect(first.getAttribute("autocomplete")).toBe("new-password");
  });
  it("shows no session warning on the first-administrator setup link", () => {
    fx.setup = true;
    render(<Page />);
    expect(screen.queryByRole("note")).toBeNull();
    expect(screen.getByText(messages.resetPassword.setup.description)).toBeTruthy();
  });
  it("offers a new link from the invalid-link card only when email can deliver one", () => {
    fx.token = undefined;
    render(<Page />);
    expect(screen.getByText(messages.resetPassword.invalidDescription)).toBeTruthy();
    const request = screen.getByText(messages.resetPassword.requestNewLink).closest("a");
    expect(request?.dataset.to).toBe("/$lang/forgot-password");
    expect(request?.className).toContain("bg-primary");
    const back = screen.getByText(messages.forgotPassword.backToLogin).closest("a");
    expect(back?.dataset.to).toBe("/$lang/login");
    expect(back?.className).not.toContain("bg-primary");
    cleanup();

    fx.token = "unusable-link";
    fx.error = "INVALID_TOKEN";
    fx.emailEnabled = false;
    render(<Page />);
    expect(screen.queryByText(messages.resetPassword.requestNewLink)).toBeNull();
    expect(screen.queryByText(messages.resetPassword.invalidDescription)).toBeNull();
    expect(screen.getByText(messages.resetPassword.invalidDescriptionNoEmail)).toBeTruthy();
    const only = screen.getByText(messages.forgotPassword.backToLogin).closest("a");
    expect(only?.dataset.to).toBe("/$lang/login");
    expect(only?.className).toContain("bg-primary");
    expect(only?.className).toContain("min-h-[44px]");
  });
  it("directs the server administrator to configure mail for ordinary recovery", () => {
    expect(messages.resetPassword.invalidDescriptionNoEmail).toMatch(
      lang === "en-US"
        ? /administrator to configure email delivery/
        : /administrador.*configure el envío de correo/,
    );
  });
  it("keeps deployment instructions for a first-administrator setup link", () => {
    fx.setup = true;
    fx.token = undefined;
    fx.emailEnabled = false;
    render(<Page />);
    expect(screen.getByText(messages.resetPassword.setup.invalidDescription)).toBeTruthy();
    expect(screen.queryByText(messages.resetPassword.invalidDescriptionNoEmail)).toBeNull();
    expect(screen.queryByText(messages.resetPassword.requestNewLink)).toBeNull();
  });
  it("reports a request that never got an answer inline and keeps both passwords", async () => {
    fx.reset.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<Page />);
    submit(messages);
    const alert = await screen.findByRole("alert");
    logged.mockRestore();
    expect(alert.textContent).toBe("Retry");
    expect(alert.hasAttribute("data-form-alert")).toBe(true);
    expect(screen.queryByText(messages.resetPassword.invalidTitle)).toBeNull();
    for (const label of [
      messages.resetPassword.newPasswordLabel,
      messages.resetPassword.confirmPasswordLabel,
    ]) {
      expect((screen.getByLabelText(label) as HTMLInputElement).value).toBe("replacement-password");
    }
    expect(fx.navigate).not.toHaveBeenCalled();
  });
  it("moves focus to the first invalid field when submitted empty", async () => {
    render(<Page />);
    const first = screen.getByLabelText(messages.resetPassword.newPasswordLabel);
    expect((first.closest("form") as HTMLFormElement).noValidate).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: messages.resetPassword.submit }));
    await waitFor(() => expect(document.activeElement).toBe(first));
    expect(first.getAttribute("aria-invalid")).toBe("true");
    expect(fx.reset).not.toHaveBeenCalled();
  });
  it("keeps the cached sign-up mode when the claim fails", async () => {
    fx.setup = true;
    fx.claim.mockRejectedValueOnce(new Error("down"));
    render(<Page />);
    submit(messages, messages.resetPassword.setup.submit);
    expect((await screen.findByRole("alert")).textContent).toBe("Retry");
    expect(fx.navigate).not.toHaveBeenCalled();
    expect(fx.invalidate).not.toHaveBeenCalled();
  });
  it("replaces the setup form with recovery guidance when the setup email is already taken", async () => {
    fx.setup = true;
    fx.claim.mockRejectedValueOnce(
      Object.assign(new Error("conflict"), { code: "SETUP_EMAIL_TAKEN" }),
    );
    render(<Page />);
    submit(messages, messages.resetPassword.setup.submit);
    expect(await screen.findByText(messages.resetPassword.setup.emailTakenTitle)).toBeTruthy();
    expect(screen.getByText(messages.resetPassword.setup.emailTakenDescription)).toBeTruthy();
    expect(messages.resetPassword.setup.emailTakenDescription).toContain(
      "pnpm deploy:generate-admin",
    );
    // The password-only form is removed; the operator gets recovery guidance and back-to-login.
    expect(screen.queryByLabelText(messages.resetPassword.newPasswordLabel)).toBeNull();
    expect(screen.queryByRole("button", { name: messages.resetPassword.setup.submit })).toBeNull();
    expect(screen.queryByText(messages.resetPassword.setup.invalidTitle)).toBeNull();
    expect(screen.getByText(messages.forgotPassword.backToLogin).closest("a")?.dataset.to).toBe(
      "/$lang/login",
    );
    expect(fx.navigate).not.toHaveBeenCalled();
    expect(fx.invalidate).not.toHaveBeenCalled();
    expect(fx.toastError).not.toHaveBeenCalled();
  });
});
