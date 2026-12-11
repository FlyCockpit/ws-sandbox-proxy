// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const auth = vi.hoisted(() => ({
  verifyTotp: vi.fn(),
  verifyOtp: vi.fn(),
  verifyBackupCode: vi.fn(),
  sendOtp: vi.fn(),
  transport: vi.fn(),
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/lib/auth-client", () => ({
  authClient: {
    twoFactor: {
      verifyTotp: auth.verifyTotp,
      verifyOtp: auth.verifyOtp,
      verifyBackupCode: auth.verifyBackupCode,
      sendOtp: auth.sendOtp,
    },
  },
}));
vi.mock("@/utils/orpc", () => ({
  orpc: { auth: { verifyEmailTransport: { call: auth.transport } } },
}));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: auth.toast }));
vi.mock("react-i18next", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-i18next")>()),
  useTranslation: () => ({ t: (key: string) => key }),
}));

import enErrors from "@wssp/locales/src/en-US/errors.json";
import esErrors from "@wssp/locales/src/es-MX/errors.json";
import i18n, { loadLocale } from "@/i18n";

import {
  codeIsComplete,
  normalizeBackupCode,
  sanitizeSixDigitCode,
  TwoFactorChallenge,
} from "./two-factor-challenge";

const onVerified = vi.fn();
const onCancel = vi.fn();

beforeEach(() => {
  for (const fn of [auth.verifyTotp, auth.verifyOtp, auth.verifyBackupCode, auth.sendOtp])
    fn.mockReset();
  auth.toast.error.mockReset();
  auth.toast.success.mockReset();
  auth.transport.mockReset().mockResolvedValue({ ok: true });
  onVerified.mockReset();
  onCancel.mockReset();
});
afterEach(() => cleanup());

function mount(emailEnabled = true) {
  return render(
    <TwoFactorChallenge emailEnabled={emailEnabled} onVerified={onVerified} onCancel={onCancel} />,
  );
}
const button = (name: string) => screen.getByRole("button", { name });
const field = () => screen.getByRole("textbox") as HTMLInputElement;

describe("backup codes", () => {
  it("normalizes what people paste or type to the stored xxxxx-xxxxx form", () => {
    expect(normalizeBackupCode("AbCde-12345")).toBe("AbCde-12345");
    expect(normalizeBackupCode(" AbCde 12345 ")).toBe("AbCde-12345");
    expect(normalizeBackupCode("AbCde12345")).toBe("AbCde-12345");
    expect(normalizeBackupCode("abc")).toBe("abc");
    expect(codeIsComplete("backup", "AbCde12345")).toBe(true);
    expect(codeIsComplete("backup", "AbCde-")).toBe(false);
    expect(codeIsComplete("totp", "123456")).toBe(true);
    expect(codeIsComplete("totp", "12345a")).toBe(false);
  });

  it("switches to a text field that takes the whole code, verifies it once, and signs in", async () => {
    auth.verifyBackupCode.mockResolvedValue({ data: { token: "t" }, error: null });
    mount();
    // No `maxLength` on the 6-digit field: see the paste test below.
    expect(field().maxLength).toBe(-1);
    expect(field().inputMode).toBe("numeric");

    fireEvent.click(button("auth:twoFactor.useBackupCode"));
    const backup = field();
    expect(backup.id).toBe("backup-code");
    expect(backup.inputMode).toBe("text");
    expect(backup.getAttribute("autocomplete")).toBe("off");
    expect(backup.maxLength).toBeGreaterThanOrEqual(11);
    expect(document.activeElement).toBe(backup);
    // "Each code works once" is the field's description.
    const hint = screen.getByText("auth:twoFactor.backupCodeHint");
    expect(backup.getAttribute("aria-describedby")).toContain(hint.id);
    expect(screen.queryByRole("button", { name: "auth:twoFactor.useBackupCode" })).toBeNull();

    fireEvent.change(backup, { target: { value: "AbCde-12345" } });
    expect(backup.value).toBe("AbCde-12345");
    fireEvent.click(button("auth:twoFactor.verify"));
    await waitFor(() => expect(onVerified).toHaveBeenCalledOnce());
    expect(auth.verifyBackupCode).toHaveBeenCalledWith({ code: "AbCde-12345" });
    expect(auth.verifyTotp).not.toHaveBeenCalled();
  });

  it("puts a refused backup code under the field, focused, and keeps the mode", async () => {
    auth.verifyBackupCode.mockResolvedValue({
      error: { code: "INVALID_BACKUP_CODE", status: 401 },
    });
    mount();
    fireEvent.click(button("auth:twoFactor.useBackupCode"));
    fireEvent.change(field(), { target: { value: "AbCde12345" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("auth:errors.invalidBackupCode");
    expect(field().getAttribute("aria-invalid")).toBe("true");
    expect(field().getAttribute("aria-describedby")).toContain(alert.id);
    expect(document.activeElement).toBe(field());
    expect(auth.verifyBackupCode).toHaveBeenCalledWith({ code: "AbCde-12345" });
    expect(onVerified).not.toHaveBeenCalled();
  });

  it("goes back to the authenticator code from backup mode", () => {
    mount();
    fireEvent.click(button("auth:twoFactor.useBackupCode"));
    fireEvent.click(button("auth:twoFactor.useAuthenticator"));
    expect(field().id).toBe("totp-code");
    expect(field().value).toBe("");
    expect(screen.queryByRole("button", { name: "auth:twoFactor.useAuthenticator" })).toBeNull();
  });
});

describe("authenticator and email codes", () => {
  it("puts a wrong authenticator code under the field and clears it on edit", async () => {
    auth.verifyTotp.mockResolvedValue({ error: { code: "INVALID_CODE", status: 401 } });
    mount();
    fireEvent.change(field(), { target: { value: "123456" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    expect((await screen.findByRole("alert")).textContent).toBe("auth:errors.invalidTotp");
    expect(document.activeElement).toBe(field());
    fireEvent.change(field(), { target: { value: "12345" } });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(field().getAttribute("aria-invalid")).toBeNull();
  });

  it.each([
    ["en-US", enErrors],
    ["es-MX", esErrors],
  ] as const)("classifies verification failures in %s", async (lang, errors) => {
    await loadLocale(lang);
    await i18n.changeLanguage(lang);
    for (const kind of ["server", "offline", "unreachable"] as const) {
      Object.defineProperty(navigator, "onLine", { configurable: true, value: kind !== "offline" });
      if (kind === "server") auth.verifyTotp.mockResolvedValueOnce({ error: { status: 503 } });
      else auth.verifyTotp.mockRejectedValueOnce(new TypeError("Failed to fetch"));
      mount();
      fireEvent.change(field(), { target: { value: "123456" } });
      fireEvent.click(button("auth:twoFactor.verify"));
      // Inline, above the submit button: not the code's fault, so the field
      // is not marked invalid and keeps what was typed.
      const alert = await screen.findByRole("alert");
      expect(alert.textContent).toBe(kind === "server" ? errors.serverError : errors[kind]);
      expect(alert.hasAttribute("data-form-alert")).toBe(true);
      expect(alert.closest("form")).toBe(field().closest("form"));
      expect(auth.toast.error).not.toHaveBeenCalled();
      expect(field().value).toBe("123456");
      expect(field().getAttribute("aria-invalid")).toBeNull();
      cleanup();
    }
    Object.defineProperty(navigator, "onLine", { configurable: true, value: true });
    await i18n.changeLanguage("en-US");
  });

  it("shows a rate limit inline without marking the code invalid or clearing it", async () => {
    auth.verifyTotp.mockResolvedValue({ error: { status: 429 } });
    mount();
    fireEvent.change(field(), { target: { value: "123456" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(enErrors.rateLimited);
    expect(alert.hasAttribute("data-form-alert")).toBe(true);
    expect(auth.toast.error).not.toHaveBeenCalled();
    expect(field().value).toBe("123456");
    expect(field().getAttribute("aria-invalid")).toBeNull();
    // The next edit clears it; it never blocks another attempt.
    fireEvent.change(field(), { target: { value: "12345" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("keeps only digits, so a pasted '123 456' is the whole code", async () => {
    expect(sanitizeSixDigitCode("123 456")).toBe("123456");
    expect(sanitizeSixDigitCode(" 12-34-56 ")).toBe("123456");
    expect(sanitizeSixDigitCode("1234567")).toBe("123456");
    expect(sanitizeSixDigitCode("abc")).toBe("");
    auth.verifyTotp.mockResolvedValue({ data: { token: "t" }, error: null });
    mount();
    const code = field();
    // What sign-in automation and password managers rely on.
    expect(code.id).toBe("totp-code");
    expect(code.getAttribute("autocomplete")).toBe("one-time-code");
    const submit = code.closest("form")?.querySelector<HTMLButtonElement>("button[type=submit]");
    expect(submit?.textContent).toBe("auth:twoFactor.verify");
    expect(submit?.disabled).toBe(true);
    // A paste arrives as one change carrying the clipboard text.
    fireEvent.change(code, { target: { value: "123 456" } });
    expect(code.value).toBe("123456");
    expect(submit?.disabled).toBe(false);
    fireEvent.click(submit as HTMLButtonElement);
    await waitFor(() => expect(onVerified).toHaveBeenCalledOnce());
    expect(auth.verifyTotp).toHaveBeenCalledWith({ code: "123456" });
  });

  it("says what kind of code is expected, per mode", async () => {
    auth.sendOtp.mockResolvedValue({ data: { status: true }, error: null });
    const view = mount();
    const totpHint = screen.getByText("auth:twoFactor.totpCodeHint");
    expect(field().getAttribute("aria-describedby")).toContain(totpHint.id);
    fireEvent.click(button("auth:twoFactor.emailMeCode"));
    await waitFor(() =>
      expect(
        view.container.querySelector("[data-challenge-mode]")?.getAttribute("data-challenge-mode"),
      ).toBe("email"),
    );
    const emailHint = screen.getByText("auth:twoFactor.emailCodeHint");
    expect(field().getAttribute("aria-describedby")).toContain(emailHint.id);
  });

  it("groups the other ways to verify in one closed disclosure, outside the code form", () => {
    const view = mount();
    const other = view.container.querySelector<HTMLDetailsElement>("details[data-other-options]");
    expect(other?.open).toBe(false);
    expect(other?.querySelector("summary")?.textContent).toContain("auth:twoFactor.otherOptions");
    expect(other?.querySelector("summary")?.className).toContain("min-h-11");
    for (const name of ["auth:twoFactor.emailMeCode", "auth:twoFactor.useBackupCode"])
      expect(other?.contains(button(name))).toBe(true);
    // The challenge itself and Cancel stay on the first layer.
    expect(other?.contains(field())).toBe(false);
    expect(other?.contains(button("auth:twoFactor.verify"))).toBe(false);
    expect(other?.contains(button("common:actions.cancel"))).toBe(false);
  });

  it("after emailing a code, verifies it by email and can go back to the authenticator", async () => {
    auth.sendOtp.mockResolvedValue({ data: { status: true }, error: null });
    auth.verifyOtp.mockResolvedValue({ error: { code: "INVALID_CODE", status: 401 } });
    auth.verifyTotp.mockResolvedValue({ data: { token: "t" }, error: null });
    const view = mount();
    fireEvent.click(button("auth:twoFactor.emailMeCode"));
    await waitFor(() =>
      expect(
        view.container.querySelector("[data-challenge-mode]")?.getAttribute("data-challenge-mode"),
      ).toBe("email"),
    );
    expect(button("auth:twoFactor.resendEmailCode")).toBeTruthy();
    fireEvent.change(field(), { target: { value: "654321" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    expect((await screen.findByRole("alert")).textContent).toBe("auth:errors.invalidEmailCode");
    expect(auth.verifyOtp).toHaveBeenCalledWith({ code: "654321" });

    fireEvent.click(button("auth:twoFactor.useAuthenticator"));
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(field(), { target: { value: "111111" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    await waitFor(() => expect(onVerified).toHaveBeenCalledOnce());
    expect(auth.verifyTotp).toHaveBeenCalledWith({ code: "111111" });
  });

  it("offers no email option without a mail transport, and Cancel returns to sign-in", () => {
    mount(false);
    expect(screen.queryByRole("button", { name: "auth:twoFactor.emailMeCode" })).toBeNull();
    expect(button("auth:twoFactor.useBackupCode")).toBeTruthy();
    fireEvent.click(button("common:actions.cancel"));
    expect(onCancel).toHaveBeenCalledOnce();
  });

  it("keeps the verification draft and excludes email, switches and Cancel until verification settles", async () => {
    let settle: (value: unknown) => void = () => {};
    auth.verifyTotp.mockReturnValue(new Promise((resolve) => (settle = resolve)));
    mount();
    const code = field();
    fireEvent.change(code, { target: { value: "123456" } });
    fireEvent.click(button("auth:twoFactor.verify"));
    for (const name of [
      "auth:twoFactor.verifying",
      "auth:twoFactor.emailMeCode",
      "auth:twoFactor.useBackupCode",
      "common:actions.cancel",
    ]) {
      const control = button(name) as HTMLButtonElement;
      expect(control.disabled).toBe(true);
      fireEvent.click(control);
    }
    expect(code.readOnly).toBe(true);
    fireEvent.change(code, { target: { value: "654321" } });
    fireEvent.submit(code.form!);
    expect(code.value).toBe("123456");
    expect(auth.verifyTotp).toHaveBeenCalledExactlyOnceWith({ code: "123456" });
    expect(auth.transport).not.toHaveBeenCalled();
    expect(onCancel).not.toHaveBeenCalled();
    await act(async () => settle({ data: null, error: { code: "INVALID_CODE", status: 401 } }));
    expect(screen.getByRole("alert").textContent).toBe("auth:errors.invalidTotp");
    expect(document.activeElement).toBe(code);
    expect(code.readOnly).toBe(false);
    fireEvent.click(button("auth:twoFactor.useBackupCode"));
    expect(field().id).toBe("backup-code");
    expect(field().value).toBe("");
  });

  it("keeps the current draft through a rejected send and retries without overlapping verification", async () => {
    let reject: (error: Error) => void = () => {};
    auth.sendOtp
      .mockReturnValueOnce(new Promise((_, fail) => (reject = fail)))
      .mockResolvedValueOnce({ data: { status: true }, error: null });
    mount();
    fireEvent.click(button("auth:twoFactor.useBackupCode"));
    const code = field();
    fireEvent.change(code, { target: { value: "AbCde-12345" } });
    fireEvent.click(button("auth:twoFactor.emailMeCode"));
    expect(code.readOnly).toBe(true);
    for (const name of [
      "auth:twoFactor.verify",
      "auth:twoFactor.sendingCode",
      "auth:twoFactor.useAuthenticator",
      "common:actions.cancel",
    ]) {
      const control = button(name) as HTMLButtonElement;
      expect(control.disabled).toBe(true);
      fireEvent.click(control);
    }
    fireEvent.change(code, { target: { value: "ZZZZZ-00000" } });
    fireEvent.submit(code.form!);
    expect(auth.verifyBackupCode).not.toHaveBeenCalled();
    await waitFor(() => expect(auth.sendOtp).toHaveBeenCalledOnce());
    await act(async () => reject(new TypeError("Failed to fetch")));
    expect(screen.getByRole("alert").textContent).toBe("auth:twoFactor.couldNotSendCode");
    expect(field()).toBe(code);
    expect(code.value).toBe("AbCde-12345");
    expect(code.readOnly).toBe(false);
    expect(onCancel).not.toHaveBeenCalled();
    expect(auth.toast.success).not.toHaveBeenCalled();

    fireEvent.click(button("auth:twoFactor.emailMeCode"));
    await waitFor(() => expect(button("auth:twoFactor.resendEmailCode")).toBeTruthy());
    expect(auth.sendOtp).toHaveBeenCalledTimes(2);
    expect(auth.toast.success).toHaveBeenCalledExactlyOnceWith("auth:twoFactor.codeSent");
    expect(field().value).toBe("");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    "negative preflight",
    "rejected preflight",
    "returned send error",
    "rate limit",
  ] as const)(
    "reports a %s inline during resend without clearing the current email code",
    async (failure) => {
      auth.sendOtp.mockResolvedValueOnce({ data: { status: true }, error: null });
      mount();
      fireEvent.click(button("auth:twoFactor.emailMeCode"));
      await waitFor(() => expect(button("auth:twoFactor.resendEmailCode")).toBeTruthy());
      fireEvent.change(field(), { target: { value: "654321" } });
      if (failure === "negative preflight") auth.transport.mockResolvedValueOnce({ ok: false });
      else if (failure === "rejected preflight") auth.transport.mockRejectedValueOnce(new Error());
      else
        auth.sendOtp.mockResolvedValueOnce({
          error: { status: failure === "rate limit" ? 429 : 503 },
        });
      fireEvent.click(button("auth:twoFactor.resendEmailCode"));
      expect((await screen.findByRole("alert")).textContent).toBe(
        failure === "rate limit" ? enErrors.rateLimited : "auth:twoFactor.couldNotSendCode",
      );
      expect(field().value).toBe("654321");
      expect(auth.toast.success).toHaveBeenCalledOnce();
      expect(auth.sendOtp).toHaveBeenCalledTimes(failure.endsWith("preflight") ? 1 : 2);
      expect((button("auth:twoFactor.resendEmailCode") as HTMLButtonElement).disabled).toBe(false);
    },
  );

  it.each(["preflight", "send", "verify"] as const)(
    "drops a retired %s continuation after leaving and re-entering the challenge",
    async (request) => {
      let settle: (value: unknown) => void = () => {};
      const deferred = new Promise((resolve) => (settle = resolve));
      const view = mount();
      if (request === "verify") {
        auth.verifyTotp.mockReturnValueOnce(deferred);
        fireEvent.change(field(), { target: { value: "123456" } });
        fireEvent.submit(field().form!);
      } else {
        if (request === "preflight") auth.transport.mockReturnValueOnce(deferred);
        else auth.sendOtp.mockReturnValueOnce(deferred);
        fireEvent.click(button("auth:twoFactor.emailMeCode"));
        if (request === "send") await waitFor(() => expect(auth.sendOtp).toHaveBeenCalledOnce());
      }
      view.unmount();
      mount();
      fireEvent.change(field(), { target: { value: "111111" } });
      await act(async () => settle({ ok: true, data: { token: "t" }, error: null }));
      expect(field().value).toBe("111111");
      expect(screen.queryByRole("alert")).toBeNull();
      expect(onVerified).not.toHaveBeenCalled();
      expect(auth.toast.success).not.toHaveBeenCalled();
      if (request === "preflight") expect(auth.sendOtp).not.toHaveBeenCalled();
    },
  );

  it("keeps every action a 44px target", () => {
    mount();
    for (const b of screen.getAllByRole("button")) expect(b.className).toContain("min-h-[44px]");
  });
});
