import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sendEmail } from "./index";

const { sendMail } = vi.hoisted(() => ({ sendMail: vi.fn() }));
vi.mock("nodemailer", () => ({
  default: { createTransport: () => ({ sendMail }) },
}));
vi.mock("@wssp/env/shared", () => ({
  env: { SMTP_HOST: "mail.example.test", SMTP_FROM: "sender@example.test" },
}));

const message = { to: "recipient@example.test", subject: "Invitation", html: "<p>Test</p>" };

describe("sendEmail retries", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    sendMail.mockReset();
    sendMail.mockRejectedValueOnce(new Error("injected SMTP error")).mockResolvedValue(undefined);
  });

  afterEach(() => vi.useRealTimers());

  it("continues normal retry after an SMTP error", async () => {
    const sent = sendEmail(message);
    await vi.advanceTimersByTimeAsync(500);
    await sent;
    expect(sendMail).toHaveBeenCalledTimes(2);
  });

  it("stops before a retry when the caller no longer authorizes delivery", async () => {
    const beforeAttempt = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("obsolete"));
    const sent = expect(sendEmail({ ...message, beforeAttempt })).rejects.toThrow("obsolete");
    await vi.advanceTimersByTimeAsync(500);
    await sent;
    expect(beforeAttempt).toHaveBeenCalledTimes(2);
    expect(sendMail).toHaveBeenCalledOnce();
  });
});
