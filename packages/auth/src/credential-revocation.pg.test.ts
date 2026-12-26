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
const { revokeCredentialsAfterPasswordChange, revokePasswordResetLinks, snapshotResetLinkIds } =
  await import("./credential-revocation");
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

it("snapshots pre-existing reset links under the owner lock and deletes only those exact IDs (real DB)", async () => {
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
  const baseMs = Date.now();
  // Pre-existing links include both same-ms and future-skewed timestamps, plus
  // another owner's link and a non-reset verification row for the same owner.
  const preSameMs = await link(userId, `pre-same-${randomUUID()}`, new Date(baseMs));
  const preFutureSkew = await link(userId, `pre-future-${randomUUID()}`, new Date(baseMs + 60_000));
  const otherLink = await link(otherUserId, `other-${randomUUID()}`, new Date(baseMs - 60_000));
  const nonReset = await database.inspect.verification.create({
    data: {
      identifier: `2fa-${randomUUID()}`,
      value: userId,
      expiresAt: new Date(baseMs + 3_600_000),
      createdAt: new Date(baseMs - 60_000),
    },
  });

  const snapshot = await snapshotResetLinkIds(userId);
  expect([...snapshot].sort()).toEqual([preSameMs.id, preFutureSkew.id].sort());

  // Post-snapshot links (same-ms and past-skewed) must survive exact-ID revocation.
  const postSameMs = await link(userId, `post-same-${randomUUID()}`, new Date(baseMs));
  const postPastSkew = await link(userId, `post-past-${randomUUID()}`, new Date(baseMs - 60_000));

  await revokePasswordResetLinks(userId, { resetLinkIds: snapshot });
  expect(
    await database.inspect.verification.findUnique({ where: { id: preSameMs.id } }),
  ).toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: preFutureSkew.id } }),
  ).toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postSameMs.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postPastSkew.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: otherLink.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: nonReset.id } }),
  ).not.toBeNull();

  // Empty snapshot skips deletion completely, preserving post-snapshot links.
  await revokePasswordResetLinks(userId, { resetLinkIds: Object.freeze([]) });
  expect(
    await database.inspect.verification.findUnique({ where: { id: postSameMs.id } }),
  ).not.toBeNull();
  expect(
    await database.inspect.verification.findUnique({ where: { id: postPastSkew.id } }),
  ).not.toBeNull();
});
