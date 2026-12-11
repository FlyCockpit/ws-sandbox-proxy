// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Resending a verification link reports only what does not depend on the
 * address (a rate limit, a request that never got an answer), inline next to
 * the action; every answer the server gave ends in the same neutral
 * confirmation, so the page never says whether an account exists.
 */
const fx = vi.hoisted(() => ({ send: vi.fn(), toastError: vi.fn() }));
vi.mock("@/lib/auth-client", () => ({ authClient: { sendVerificationEmail: fx.send } }));
vi.mock("@wssp/ui/components/sileo", () => ({ toast: { success: vi.fn(), error: fx.toastError } }));
vi.mock("@/utils/friendly-error", () => ({
  friendly: (error: { status?: number }) => (error?.status === 429 ? "rate-limited" : "no-answer"),
  isRateLimit: (error: { status?: number }) => error?.status === 429,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

import { ResendVerification } from "./resend-verification";

beforeEach(() => {
  fx.send.mockReset();
  fx.toastError.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const email = () => screen.getByLabelText("auth:fields.email") as HTMLInputElement;
const submit = () =>
  fireEvent.click(screen.getByRole("button", { name: "auth:verifyEmail.resend" }));

describe("with an email field (an expired link)", () => {
  it("focuses the field and shows the inline error for an invalid address", async () => {
    render(<ResendVerification />);
    expect((email().closest("form") as HTMLFormElement).noValidate).toBe(true);
    expect(email().getAttribute("autocomplete")).toBe("email");
    fireEvent.change(email(), { target: { value: "nope" } });
    submit();
    await waitFor(() => expect(email().getAttribute("aria-invalid")).toBe("true"));
    await waitFor(() => expect(document.activeElement).toBe(email()));
    expect(fx.send).not.toHaveBeenCalled();
  });

  it.each([
    ["a rate limit", () => fx.send.mockResolvedValue({ error: { status: 429 } }), "rate-limited"],
    ["no answer", () => fx.send.mockRejectedValue(new TypeError("Failed to fetch")), "no-answer"],
  ] as const)("reports %s inline and keeps the form", async (_name, arrange, message) => {
    arrange();
    render(<ResendVerification />);
    fireEvent.change(email(), { target: { value: "person@example.test" } });
    submit();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(message);
    expect(alert.hasAttribute("data-form-alert")).toBe(true);
    expect(alert.closest("form")).toBe(email().closest("form"));
    expect(fx.toastError).not.toHaveBeenCalled();
    expect(screen.queryByText("auth:verifyEmail.resent")).toBeNull();
    expect(email().value).toBe("person@example.test");
    fireEvent.change(email(), { target: { value: "other@example.test" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["an unknown address", { error: { status: 400, code: "USER_NOT_FOUND" } }],
    ["a server error", { error: { status: 500 } }],
    ["success", { data: { status: true }, error: null }],
  ] as const)("answers %s with the same neutral confirmation", async (_name, result) => {
    fx.send.mockResolvedValue(result);
    render(<ResendVerification />);
    fireEvent.change(email(), { target: { value: "person@example.test" } });
    submit();
    expect(await screen.findByText("auth:verifyEmail.resent")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(fx.toastError).not.toHaveBeenCalled();
  });
});

describe("with a known address (just signed up)", () => {
  it("reports a rate limit above the button, then confirms once it goes through", async () => {
    fx.send
      .mockResolvedValueOnce({ error: { status: 429 } })
      .mockResolvedValueOnce({ data: { status: true }, error: null });
    render(<ResendVerification email="person@example.test" />);
    expect(screen.queryByRole("textbox")).toBeNull();
    submit();
    expect((await screen.findByRole("alert")).textContent).toBe("rate-limited");
    expect(screen.getByRole("button", { name: "auth:verifyEmail.resend" }).className).toContain(
      "min-h-[44px]",
    );
    submit();
    expect(await screen.findByText("auth:verifyEmail.resent")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(fx.send).toHaveBeenCalledWith({ email: "person@example.test" });
  });
});
