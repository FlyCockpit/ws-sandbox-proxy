import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "sharing-test-credential-secret-long-enough",
    SANDBOX_REQUEST_HMAC_SECRET: "a".repeat(64),
  },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("../budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("../../lib/procedure-budget", () => ({ createProcedureBudget: () => async () => {} }));
vi.mock("@wssp/mailer", () => ({
  renderPoolShare: () => ({ subject: "Invitation", html: "mail" }),
  sendEmail: vi.fn(async () => {}),
}));

import { grantPoolShare, resolveUsablePoolRefs, revokePoolShare } from "./sharing";

const db = await pgTestDatabase();
afterAll(() => db.close());
const session = (ownerId: string) => ({ kind: "session" as const, ownerId });

it("resolves only currently usable pools, preferring an owned slug", async () => {
  async function user(name: string) {
    const id = randomUUID();
    return db.inspect.user.create({
      data: {
        id,
        name,
        email: `${id}@example.test`,
        emailVerified: true,
        twoFactorEnabled: true,
        createdAt: new Date(0),
      },
    });
  }
  const approver = await user("Approver");
  const owner = await user("Other owner");
  const stranger = await user("Stranger");
  const pool = (userId: string, slug: string) =>
    db.inspect.sandboxPool.create({ data: { userId, slug, label: slug } });
  const own = await pool(approver.id, "build");
  const shared = await pool(owner.id, "build");
  const sharedSlug = await pool(owner.id, "shared-only");
  const denied = await pool(owner.id, "denied");
  await pool(stranger.id, "gpu");
  for (const [item, canUse] of [
    [shared, true],
    [sharedSlug, true],
    [denied, false],
  ] as const) {
    await grantPoolShare(session(owner.id), {
      poolId: item.id,
      email: approver.email,
      canUse,
      canContribute: !canUse,
      maxMemoryMiB: null,
      maxVcpu: null,
      maxDiskGiB: null,
      signupAllowed: false,
    });
  }
  const refs = ["build", shared.id, "shared-only", denied.id, "gpu"];
  expect(await resolveUsablePoolRefs(session(approver.id), refs)).toEqual([
    { ref: "build", pool: { id: own.id, slug: "build", label: "build", ownerName: null } },
    {
      ref: shared.id,
      pool: { id: shared.id, slug: "build", label: "build", ownerName: owner.name },
    },
    {
      ref: "shared-only",
      pool: { id: sharedSlug.id, slug: "shared-only", label: "shared-only", ownerName: owner.name },
    },
    { ref: denied.id, pool: null },
    { ref: "gpu", pool: null },
  ]);
  await revokePoolShare(session(owner.id), { poolId: shared.id, granteeUserId: approver.id });
  expect(await resolveUsablePoolRefs(session(approver.id), [shared.id])).toEqual([
    { ref: shared.id, pool: null },
  ]);
});
