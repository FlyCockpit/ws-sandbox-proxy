vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "host-capability-placement-fixture",
  },
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("./sharing-budgets", () => ({
  consumePoolCapacityRead: async () => {},
  consumeSharingWrite: async () => {},
  consumeInviteAccept: async () => {},
  consumeLeasePreview: async () => {},
  consumeInviteIssue: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, expect, it, vi } from "vitest";
import { getHost } from "./services/hosts";
import { createSandbox } from "./services/sandboxes";
import { poolFixture } from "./testing/pool-fixtures";

const db = await pgTestDatabase();
afterAll(() => db.close());

it.each(["direct", "pool"] as const)(
  "places a published image on the admitted %s target",
  async (kind) => {
    const f = await poolFixture(db);
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.revision.id },
      data: { requiredCapabilities: ["image.bootIdentity"] },
    });
    const input =
      kind === "direct"
        ? { template: "base", sandboxHostId: f.host.id, idempotencyKey: randomUUID() }
        : f.input;
    const sandbox = await createSandbox(f.owner, input);
    expect(sandbox.sandboxHostId).toBeTruthy();
  },
);

it("reports boot identity only for a current guest admission", async () => {
  const f = await poolFixture(db);
  const read = () => getHost(f.owner, { id: f.host.id });
  expect((await read()).hostCapabilities).toEqual(["image.bootIdentity"]);
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: { relayUpdateOnly: true, admissionEpoch: null, admissionRuntime: null },
  });
  expect((await read()).hostCapabilities).toEqual([]);
});
