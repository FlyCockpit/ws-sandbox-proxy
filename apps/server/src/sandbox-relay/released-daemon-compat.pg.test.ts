import { randomUUID } from "node:crypto";
import {
  HOST_CAPABILITIES,
  hostCapabilitiesSql,
  publishedImageCapabilities,
  UNRELEASED_HOST_CAPABILITIES,
} from "@wssp/api/sandbox/host-capabilities";
import { requestDigestMetadata } from "@wssp/api/sandbox/idempotency";
import { lockHostByEpoch } from "@wssp/api/sandbox/relay-fence";
import { createSandbox } from "@wssp/api/sandbox/services/sandboxes";
import {
  expectedHostCapabilities,
  expectedMissingCapability,
  helloFixture,
} from "@wssp/config/released-daemon";
import { lockOwnerForAdmission } from "@wssp/db/account-deletion";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { poolFixture } from "../../../../packages/api/src/sandbox/testing/pool-fixtures";
import legacyHello from "../../../../packages/config/src/released-daemon/hello-1.4.1.json";
import { launchCapabilityVerdict } from "./dispatch-gates";
import { commitHostHello } from "./host-hello";
import { recordHostAdmission } from "./inventory-reconcile";
import { classifyRelayHello } from "./protocol";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "released-daemon-contract",
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("../../../../packages/api/src/sandbox/sharing-budgets", () => ({
  consumePoolCapacityRead: async () => {},
  consumeSharingWrite: async () => {},
  consumeInviteAccept: async () => {},
  consumeLeasePreview: async () => {},
  consumeInviteIssue: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {}, ensureRunnableJob: vi.fn() }));

const db = await pgTestDatabase();
afterAll(() => db.close());

const mainCapabilities = HOST_CAPABILITIES.filter(
  (capability) => !UNRELEASED_HOST_CAPABILITIES.includes(capability),
);

describe.each(["previous", "current", "main", "1.4.1"] as const)(
  "released daemon %s (PostgreSQL)",
  (role) => {
    it("F5/F6: committed hello → pending SQL → admission → placement and admitted dispatch", async () => {
      const f = await poolFixture(db);
      const required = publishedImageCapabilities();
      expect(required.length).toBeGreaterThan(0);
      await db.inspect.sandboxTemplateRevision.update({
        where: { id: f.revision.id },
        data: { requiredCapabilities: required },
      });
      await db.inspect.sandboxPoolMember.updateMany({
        where: { poolId: f.pool.id, sandboxHostId: f.other.id },
        data: { enabled: false },
      });
      const parsed = classifyRelayHello(role === "1.4.1" ? legacyHello : helloFixture(role), "1.0");
      if (parsed.kind !== "full") throw new Error(`${role}: hello refused`);
      const message = parsed.hello;
      // Bind the recorded wire frame to this file's disposable owner/host.
      message.daemon.hostId = f.host.id;
      message.inventory.hostId = f.host.id;
      for (const pool of message.storagePools) pool.marker = `marker_${f.host.id}`;
      const identity = { hostId: f.host.id, userId: f.id };
      const now = new Date();
      const connectionEpoch = await commitHostHello({ identity, message, now });
      const expected = role === "1.4.1" ? [] : expectedHostCapabilities(role, mainCapabilities);
      const missing = expectedMissingCapability(required, expected);
      const capable = missing === null;
      const passes = async (pending: boolean) =>
        (
          await db.prisma.$queryRaw<{ ok: boolean }[]>`
        SELECT ${hostCapabilitiesSql(required, { pending })} AS ok
        FROM sandbox_host h WHERE h.id = ${f.host.id}`
        )[0]?.ok;
      expect(await passes(true)).toBe(capable);
      expect(await passes(false)).toBe(false);
      const verdict = () =>
        db.prisma.$transaction(async (tx) => {
          // Same owner → host order as the production dispatch transaction.
          await lockOwnerForAdmission(tx, f.id);
          await lockHostByEpoch(tx, f.host.id, connectionEpoch, f.id);
          return launchCapabilityVerdict(tx, f.host.id, f.id, {
            userId: f.id,
            templateRevisionId: f.revision.id,
          });
        });
      expect(await verdict()).toBe("pending");
      expect(
        await recordHostAdmission(
          { ...identity, connectionEpoch },
          {
            type: "host.admission",
            connectionEpoch,
            journalId: "b".repeat(32),
            runtimeKind: message.daemon.capabilities.runtimeKind,
            schedulable: message.inventory.schedulable,
            egressPolicy: message.daemon.capabilities.egressPolicy,
            egressOpen: message.daemon.capabilities.egress.open,
            terminal: message.daemon.capabilities.terminal,
            vmCapacity: message.vmCapacity,
            storagePools: message.storagePools,
            image: {
              capBytes: 1024 ** 3,
              usedBytes: 0,
              foreignUsedBytes: 0,
              captureStorageMarkers: [],
            },
          },
          now,
          {},
        ),
      ).toBe(true);
      expect(await passes(false)).toBe(capable);
      expect(await verdict()).toEqual(capable ? "admitted" : { refused: missing });

      // Complete unrelated reconciliation/guard fixtures for actual placement.
      // Never write daemonFeatures: hello/admission alone must prove the capability.
      await db.inspect.sandboxHost.update({
        where: { id: f.host.id },
        data: {
          inventoryAcknowledgedEpoch: connectionEpoch,
          journalKeyVersion: 1,
          journalKeyId: requestDigestMetadata().requestDigestKeyId,
          journalKeyAcknowledgedEpoch: connectionEpoch,
          daemonEgressGuardOk: true,
          daemonEgressGuardEpoch: connectionEpoch,
          daemonEgressGuardLeaseUntil: new Date("2999-01-01T00:00:00.000Z"),
        },
      });
      await db.inspect.sandboxTemplateAvailability.updateMany({
        where: { hostId: f.host.id, revisionId: f.revision.id },
        data: { status: "AVAILABLE", verifiedConnectionEpoch: connectionEpoch },
      });
      for (const target of [{ sandboxHostId: f.host.id }, { poolId: f.pool.id }]) {
        const create = createSandbox(f.owner, {
          template: "base",
          idempotencyKey: randomUUID(),
          ...target,
        });
        if (capable) {
          const created = await create;
          expect(
            await db.inspect.sandbox.findUniqueOrThrow({ where: { id: created.id } }),
          ).toMatchObject({ sandboxHostId: f.host.id, templateRevisionId: f.revision.id });
        } else {
          await expect(create).rejects.toMatchObject({
            data: { code: "sandbox.host_capability_missing", capability: missing },
          });
        }
      }
    });
  },
);
