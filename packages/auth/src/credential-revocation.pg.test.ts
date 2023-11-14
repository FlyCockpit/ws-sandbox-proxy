import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const database = await (await import("@wssp/db/testing/pg")).pgTestDatabase();
  const { createPrismaClient } = await import("@wssp/db/client");
  return { default: createPrismaClient({ connectionString: database.url, max: 3 }) };
});
vi.mock("@wssp/env/shared", () => ({ env: { DATABASE_POOL_MAX: 3 } }));

const database = await pgTestDatabase();
const { default: prisma } = await import("@wssp/db");
const { revokeCredentialsAfterPasswordChange, revokePasswordResetLinks } = await import(
  "./credential-revocation"
);
afterAll(async () => {
  await prisma.$disconnect();
  await database.close();
});

it("revokes an approved extended user-login code on password change but preserves host enrollment", async () => {
  const userId = randomUUID();
  await database.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, emailVerified: true },
  });
  const makeCode = (scope: string) =>
    database.inspect.deviceCode.create({
      data: {
        userId,
        deviceCode: randomUUID(),
        userCode: randomUUID(),
        scope,
        status: "approved",
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
  const login = await makeCode("user-login access:write");
  const host = await makeCode("host-slug:x");
  await revokeCredentialsAfterPasswordChange(userId, { keepSessionToken: "changer-token" });
  expect(await database.inspect.deviceCode.findUnique({ where: { id: login.id } })).toBeNull();
  expect(await database.inspect.deviceCode.findUnique({ where: { id: host.id } })).not.toBeNull();
});

/** A verification row shaped like a mailed reset link for `owner`. */
const link = (owner: string, suffix: string, createdAt: Date) =>
  database.inspect.verification.create({
    data: {
      identifier: `reset-password:${suffix}`,
      value: owner,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdAt,
    },
  });

it("deletes the owner's reset links at or before the fence and keeps the rest (real DB)", async () => {
  const userId = randomUUID();
  const otherUserId = randomUUID();
  await database.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, emailVerified: true },
  });
  await database.inspect.user.create({
    data: {
      id: otherUserId,
      name: "Other",
      email: `${otherUserId}@example.test`,
      emailVerified: true,
    },
  });
  // Two links for the changing owner straddle the fence; another owner's older
  // link must survive regardless.
  const oldLink = await link(userId, `old-${randomUUID()}`, new Date(Date.now() - 60_000));
  const freshLink = await link(userId, `fresh-${randomUUID()}`, new Date(Date.now() + 60_000));
  const otherLink = await link(otherUserId, `other-${randomUUID()}`, new Date(Date.now() - 60_000));
  const fence = new Date();
  await revokePasswordResetLinks(userId, { createdAtLte: fence });
  expect(await database.inspect.verification.findUnique({ where: { id: oldLink.id } })).toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: freshLink.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: otherLink.id } }),
  ).not.toBeNull();
});
