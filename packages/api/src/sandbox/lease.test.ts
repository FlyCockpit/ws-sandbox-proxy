import { describe, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
}));

vi.mock("@wssp/db", () => ({ default: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));

import type { Prisma } from "@wssp/db";
import { mockDeep } from "vitest-mock-extended";
import { RequestInputError } from "../lib/request-input";

import {
  initialLeaseFields,
  leaseExpiryIdempotencyKey,
  leaseExpiryRequestHash,
  rememberedLeaseTimeoutMs,
  resolveLeaseTimeout,
  validateRequestLeaseTimeout,
} from "./lease";

describe("lease helpers", () => {
  it("builds revision-scoped expiry identity", () => {
    expect(leaseExpiryIdempotencyKey("sbx-1", 3, 2, "STOP")).toBe("lease-expire:sbx-1:3:2:STOP");
    const hash = leaseExpiryRequestHash({
      sandboxId: "sbx-1",
      action: "expire-stop",
      generation: 3,
      leaseRevision: 2,
    });
    expect(hash).toHaveLength(64);
    expect(hash).not.toEqual(
      leaseExpiryRequestHash({
        sandboxId: "sbx-1",
        action: "expire-stop",
        generation: 3,
        leaseRevision: 1,
      }),
    );
  });

  it("initializes create lease fields with requested values", () => {
    const now = Date.parse("2026-01-01T00:00:00.000Z");
    vi.setSystemTime(now);
    const fields = initialLeaseFields({
      timeoutMs: 60_000,
      onExpire: "destroy",
      now,
    });
    expect(fields).toMatchObject({
      leaseRevision: 1,
      leaseExpireAction: "DESTROY",
      leaseExpireActionRequested: "DESTROY",
      leaseExpiresAtEffective: null,
    });
    vi.useRealTimers();
  });

  it("checks only the lease shape; zero is the far-future no-timer deadline", () => {
    const now = Date.parse("2026-01-01T00:00:00.000Z");
    expect(resolveLeaseTimeout(0, now).toISOString()).toBe("9999-12-31T23:59:59.999Z");
    expect(resolveLeaseTimeout(25 * 60 * 60 * 1000, now).getTime()).toBe(now + 90_000_000);
    expect(resolveLeaseTimeout(2_073_600_000, now).getTime()).toBe(now + 2_073_600_000);
    for (const invalid of [-1, 1.5, 2_073_600_001, Number.NaN])
      expect(() => resolveLeaseTimeout(invalid, now)).toThrow(
        expect.objectContaining({
          code: "BAD_REQUEST",
          message: "Invalid sandbox timeout.",
          data: undefined,
        }),
      );
  });
});

it.each([-1, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN])(
  "keeps invalid CURRENT request timeouts typed: %s",
  (timeoutMs) => {
    expect(() => validateRequestLeaseTimeout(timeoutMs)).toThrow(RequestInputError);
    expect(() => validateRequestLeaseTimeout(timeoutMs)).toThrow(
      expect.objectContaining({
        message: "Invalid sandbox timeout.",
        data: { issues: [{ path: ["timeoutMs"], message: "Invalid sandbox timeout." }] },
      }),
    );
  },
);

it.each([undefined, 0, 60_000, 2_073_600_000, 2_073_600_001, Number.MAX_SAFE_INTEGER])(
  "leaves well-formed lease requests to policy: %s",
  (timeoutMs) => expect(() => validateRequestLeaseTimeout(timeoutMs)).not.toThrow(),
);

it.each([-1, 1.5, 2_073_600_001])(
  "remembered timeout %s with an omitted request stays plain, as do durable create/restore leases",
  async (storedTimeout) => {
    const tx = mockDeep<Prisma.TransactionClient>();
    tx.sandboxOperation.findFirst.mockResolvedValue({ leaseTimeoutMs: storedTimeout } as never);
    validateRequestLeaseTimeout(undefined);
    const remembered = await rememberedLeaseTimeoutMs(tx, { id: "sbx", userId: "owner" });
    for (const compute of [
      () => resolveLeaseTimeout(remembered, 0),
      () => initialLeaseFields({ timeoutMs: storedTimeout, now: 0 }),
      () => resolveLeaseTimeout(storedTimeout, 0),
    ]) {
      try {
        compute();
        throw new Error("expected a stored-value refusal");
      } catch (error) {
        expect(error).not.toBeInstanceOf(RequestInputError);
        expect(error).toMatchObject({ code: "BAD_REQUEST", message: "Invalid sandbox timeout." });
        expect(error).not.toHaveProperty("data.issues");
      }
    }
  },
);

it("valid remembered and default leases still re-arm normally", async () => {
  const tx = mockDeep<Prisma.TransactionClient>();
  tx.sandboxOperation.findFirst.mockResolvedValueOnce({ leaseTimeoutMs: 60_000 } as never);
  validateRequestLeaseTimeout(undefined);
  expect(
    resolveLeaseTimeout(await rememberedLeaseTimeoutMs(tx, { id: "s", userId: "u" }), 0).getTime(),
  ).toBe(60_000);
  tx.sandboxOperation.findFirst.mockResolvedValueOnce(null);
  expect(await rememberedLeaseTimeoutMs(tx, { id: "s", userId: "u" })).toBe(300_000);
});
