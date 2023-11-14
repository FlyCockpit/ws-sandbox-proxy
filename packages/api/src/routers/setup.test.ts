import { createRouterClient, ORPCError } from "@orpc/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Context } from "../context";

vi.mock("@wssp/db", async () => {
  const { mockDeep } = await import("vitest-mock-extended");
  return { default: mockDeep() };
});
const env = vi.hoisted(() => ({}) as { SETUP_KEY?: string });
vi.mock("@wssp/env/server", () => ({ env, ADMIN_EMAILS: new Set<string>() }));
const claimFirstAdmin = vi.hoisted(() => vi.fn());
const claimBootstrapAdmin = vi.hoisted(() => vi.fn());
vi.mock("../lib/admin-bootstrap", () => ({
  BOOTSTRAP_TOKEN_MAX_LENGTH: 256,
  claimFirstAdmin,
  claimBootstrapAdmin,
}));
const consumeBudget = vi.hoisted(() => vi.fn());
vi.mock("../lib/procedure-budget", () => ({ createProcedureBudget: () => consumeBudget }));

const { setupRouter } = await import("./setup");

const anonymous: Context = { session: null, clientIp: "203.0.113.9" };
const client = createRouterClient(setupRouter, { context: anonymous });
const input = { token: "tok", newPassword: "a-long-new-password" };

function code(error: unknown): string | undefined {
  return error instanceof ORPCError ? error.code : undefined;
}

let auditLines: string[] = [];

beforeEach(() => {
  vi.clearAllMocks();
  env.SETUP_KEY = "k".repeat(32);
  consumeBudget.mockResolvedValue(undefined);
  auditLines = [];
  vi.spyOn(console, "info").mockImplementation((line: unknown) => {
    auditLines.push(String(line));
  });
});

function audits() {
  return auditLines.map((line) => JSON.parse(line.replace(/^\[audit\] /, "")));
}

describe("setup.claimFirstAdmin", () => {
  it("does not exist while SETUP_KEY is unset, so removing the key kills unspent links", async () => {
    delete env.SETUP_KEY;
    await expect(client.claimFirstAdmin(input)).rejects.toSatisfy(
      (error) =>
        error instanceof ORPCError &&
        error.code === "NOT_FOUND" &&
        (error.data as { code?: unknown } | undefined)?.code === "SETUP_KEY_UNSET",
    );
    expect(claimFirstAdmin).not.toHaveBeenCalled();
    expect(consumeBudget).not.toHaveBeenCalled();
  });

  it("is a 404 before any input validation while SETUP_KEY is unset", async () => {
    delete env.SETUP_KEY;
    const malformed = { token: 42 } as unknown as typeof input;
    await expect(client.claimFirstAdmin(malformed)).rejects.toSatisfy(
      (error) => code(error) === "NOT_FOUND",
    );
    expect(auditLines).toEqual([]);
  });

  it("charges and audits a malformed call before rejecting it", async () => {
    for (const malformed of [{ token: 42 }, { token: "", newPassword: "x" }, null]) {
      await expect(client.claimFirstAdmin(malformed as unknown as typeof input)).rejects.toSatisfy(
        (error) => code(error) === "BAD_REQUEST",
      );
    }
    expect(consumeBudget).toHaveBeenCalledTimes(3);
    expect(claimFirstAdmin).not.toHaveBeenCalled();
    expect(audits()).toEqual(
      Array(3).fill({
        event: "setup.first_admin_claim",
        outcome: "invalid_request",
        ip: "203.0.113.9",
      }),
    );
  });

  it("works anonymously: the link's token is the credential", async () => {
    claimFirstAdmin.mockResolvedValue({ kind: "claimed", userId: "u1" });
    expect(await client.claimFirstAdmin(input)).toEqual({ success: true });
    expect(claimFirstAdmin).toHaveBeenCalledWith(input);
    expect(audits()).toEqual([
      { event: "setup.first_admin_claim", outcome: "claimed", ip: "203.0.113.9", userId: "u1" },
    ]);
    // Never the token or the password.
    expect(auditLines.join(" ")).not.toContain("tok");
    expect(auditLines.join(" ")).not.toContain("a-long-new-password");
  });

  it("answers SETUP_LINK_INVALID for a dead link", async () => {
    claimFirstAdmin.mockResolvedValue({ kind: "invalid_token" });
    await expect(client.claimFirstAdmin(input)).rejects.toSatisfy(
      (error) => code(error) === "SETUP_LINK_INVALID",
    );
    expect(audits()[0]).toMatchObject({ outcome: "invalid_token" });
  });

  it("answers SETUP_EMAIL_TAKEN with 409 for an address an account already uses", async () => {
    claimFirstAdmin.mockResolvedValue({ kind: "email_taken" });
    await expect(client.claimFirstAdmin(input)).rejects.toSatisfy(
      (error) =>
        error instanceof ORPCError && error.code === "SETUP_EMAIL_TAKEN" && error.status === 409,
    );
    expect(audits()[0]).toMatchObject({ event: "setup.first_admin_claim", outcome: "email_taken" });
  });

  it("answers BAD_REQUEST for a password outside the policy", async () => {
    claimFirstAdmin.mockResolvedValue({ kind: "password_too_short" });
    await expect(client.claimFirstAdmin(input)).rejects.toSatisfy(
      (error) => code(error) === "BAD_REQUEST",
    );
  });

  it("charges the per-IP budget before the lookup and hash, and audits a refusal", async () => {
    consumeBudget.mockRejectedValue(new ORPCError("TOO_MANY_REQUESTS"));
    await expect(client.claimFirstAdmin(input)).rejects.toSatisfy(
      (error) => code(error) === "TOO_MANY_REQUESTS",
    );
    expect(consumeBudget).toHaveBeenCalledWith("ip:203.0.113.9");
    expect(claimFirstAdmin).not.toHaveBeenCalled();
    expect(audits()).toEqual([
      { event: "setup.first_admin_claim", outcome: "rate_limited", ip: "203.0.113.9" },
    ]);
  });

  it("audits an internal failure", async () => {
    claimFirstAdmin.mockRejectedValue(new Error("db down"));
    await expect(client.claimFirstAdmin(input)).rejects.toThrow();
    expect(audits()[0]).toMatchObject({ outcome: "error" });
  });
});

describe("setup.bootstrapFirstAdmin", () => {
  const bootInput = {
    token: "boot-secret-token-value",
    name: "Ada Lovelace",
    email: "ada@example.com",
    password: "a-long-secret-password",
    locale: "en-US",
  };

  it("works anonymously even when SETUP_KEY is unset and writes secret-free audit logs", async () => {
    delete env.SETUP_KEY;
    claimBootstrapAdmin.mockResolvedValue({ kind: "claimed", userId: "admin-1" });

    expect(await client.bootstrapFirstAdmin(bootInput)).toEqual({ success: true });
    expect(claimBootstrapAdmin).toHaveBeenCalledWith({
      ...bootInput,
      adminEmails: expect.any(Set),
    });
    expect(audits()).toEqual([
      {
        event: "setup.bootstrap_first_admin",
        outcome: "claimed",
        ip: "203.0.113.9",
        userId: "admin-1",
      },
    ]);
    const joined = auditLines.join(" ");
    expect(joined).not.toContain(bootInput.token);
    expect(joined).not.toContain(bootInput.password);
    expect(joined).not.toContain(bootInput.email);
  });

  it("charges per-IP budget before validation/claim and audits rate limits and limiter outages", async () => {
    consumeBudget.mockRejectedValueOnce(new ORPCError("TOO_MANY_REQUESTS"));
    await expect(client.bootstrapFirstAdmin(bootInput)).rejects.toSatisfy(
      (error) => code(error) === "TOO_MANY_REQUESTS",
    );
    expect(consumeBudget).toHaveBeenCalledWith("ip:203.0.113.9");
    expect(claimBootstrapAdmin).not.toHaveBeenCalled();

    consumeBudget.mockRejectedValueOnce(new ORPCError("SERVICE_UNAVAILABLE"));
    await expect(client.bootstrapFirstAdmin(bootInput)).rejects.toSatisfy(
      (error) => code(error) === "SERVICE_UNAVAILABLE",
    );
    expect(audits()).toEqual([
      { event: "setup.bootstrap_first_admin", outcome: "rate_limited", ip: "203.0.113.9" },
      {
        event: "setup.bootstrap_first_admin",
        outcome: "limiter_unavailable",
        ip: "203.0.113.9",
      },
    ]);
  });

  it("charges and audits malformed inputs before rejecting with BAD_REQUEST", async () => {
    for (const malformed of [
      { ...bootInput, token: "   " },
      { ...bootInput, name: "A" },
      { ...bootInput, email: "not-an-email" },
      null,
    ]) {
      await expect(
        client.bootstrapFirstAdmin(malformed as unknown as typeof bootInput),
      ).rejects.toSatisfy((error) => code(error) === "BAD_REQUEST");
    }
    expect(consumeBudget).toHaveBeenCalledTimes(4);
    expect(claimBootstrapAdmin).not.toHaveBeenCalled();
  });

  it.each([
    ["invalid_token", "BOOTSTRAP_TOKEN_INVALID"],
    ["email_not_allowed", "BOOTSTRAP_EMAIL_NOT_ALLOWED"],
    ["email_taken", "BOOTSTRAP_EMAIL_TAKEN"],
    ["password_too_short", "BAD_REQUEST"],
    ["password_too_long", "BAD_REQUEST"],
  ] as const)("maps %s to %s", async (kind, expectedCode) => {
    claimBootstrapAdmin.mockResolvedValue({ kind });
    await expect(client.bootstrapFirstAdmin(bootInput)).rejects.toSatisfy(
      (error) => code(error) === expectedCode,
    );
    expect(audits()[0]).toMatchObject({ event: "setup.bootstrap_first_admin", outcome: kind });
  });

  it("audits internal failures without leaking input", async () => {
    claimBootstrapAdmin.mockRejectedValue(new Error("db down"));
    await expect(client.bootstrapFirstAdmin(bootInput)).rejects.toThrow("db down");
    expect(audits()).toEqual([
      { event: "setup.bootstrap_first_admin", outcome: "error", ip: "203.0.113.9" },
    ]);
  });
});
