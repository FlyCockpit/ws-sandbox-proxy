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
const { revokeCredentialsAfterPasswordChange } = await import("./credential-revocation");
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
