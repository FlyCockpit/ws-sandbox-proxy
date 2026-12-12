import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, afterEach, expect, it, vi } from "vitest";
import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedMintSession,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";
import { capacityFixture, helloFixture } from "./capacity-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/api/lib/host-token-access", () => ({
  revalidateSandboxHostIdentity: vi.fn().mockResolvedValue({
    status: "active",
    hostDeletionRequested: false,
  }),
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));

const db = await pgTestDatabase();
const { sandboxRelaySessionManager: manager } = await import("./session-manager");
const { processSandboxOutboxBatch } = await import("./outbox-processor");
const { applyOperationResult } = await import("./operation-handlers");
const { killSandbox, stopSandbox } = await import("@wssp/api/sandbox/services/sandboxes");
const { cancelAction } = await import("@wssp/api/sandbox/process-controls");
const { principalForMcpGrant, revalidateSdkKey } = await import("@wssp/api/lib/sdk-key-access");
const { recordMcpConsent } = await import("@wssp/api/sandbox/services/mcp-consent");
const owners: string[] = [];
const disconnect: (() => void)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const close of disconnect.splice(0)) close();
  await db.inspect.outboxEvent.updateMany({
    where: { userId: { in: owners.splice(0) }, processedAt: null },
    data: { processedAt: new Date() },
  });
});
afterAll(async () => {
  await manager.dispose();
  await db.close();
});

async function fixture() {
  const userId = randomUUID();
  owners.push(userId);
  await db.inspect.user.create({
    data: { id: userId, name: "Owner", email: `${userId}@example.test`, twoFactorEnabled: true },
  });
  const owner = await seedMintSession(db.inspect, { kind: "session" as const, ownerId: userId });
  const host = await seedLaunchHost(db.inspect, {
    data: { userId, slug: "host", label: "Host", connectionEpoch: 0, status: "DISCONNECTED" },
  });
  const frames: Record<string, unknown>[] = [];
  async function connect() {
    const socket = {
      readyState: 1,
      send(data: string | ArrayBuffer | Uint8Array) {
        if (typeof data === "string") frames.push(JSON.parse(data));
      },
      close() {},
    };
    manager.acceptAuthenticatedSocket({
      socket,
      identity: {
        hostId: host.id,
        userId,
        tokenId: randomUUID(),
        credentialKind: "hostToken",
        expiresAt: null,
      },
    });
    disconnect.push(() => manager.removeSession(socket));
    const receive = async (message: object) => {
      manager.handleTextFrame(socket, JSON.stringify(message));
      await manager.drain(socket);
    };
    await receive(helloFixture(host.id, false));
    const { connectionEpoch: epoch } = await db.inspect.sandboxHost.findUniqueOrThrow({
      where: { id: host.id },
      select: { connectionEpoch: true },
    });
    await receive({
      type: "host.admission",
      connectionEpoch: epoch,
      journalId: "1234567890abcdef1234567890abcdef",
      runtimeKind: "fake",
      schedulable: true,
      egressPolicy: true,
      terminal: false,
      vmCapacity: { memoryBudgetMiB: 65536, maxCpuCount: 32, vcpuBudget: 64 },
      storagePools: capacityFixture(host.id).storagePools,
    });
    const reconcile = async (entries: object[]) => {
      await receive({ type: "sandbox.inventory", page: 0, complete: true, entries });
      await receive({ type: "reconcile.complete" });
      expect(manager.isHostConnected(host.id, epoch)).toBe(true);
    };
    return { socket, receive, epoch, reconcile };
  }
  const session = await connect();
  await session.reconcile([]);

  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId,
      sandboxHostId: host.id,
      slug: "base",
      label: "Base",
      incusFingerprint: `sha256:${"a".repeat(64)}`,
    },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      userId,
      templateId: revision.id,
      sandboxHostId: host.id,
      originHostId: host.id,
      state: "READY",
      liveResourcesHeld: true,
    },
  });
  const placement = await db.inspect.sandboxPlacement.findUniqueOrThrow({
    where: { id: sandbox.currentPlacementId! },
  });
  await db.inspect.sandboxHost.update({
    where: { id: host.id },
    data: {
      liveCount: 1,
      memoryReservedMiB: placement.chargedMemoryMiB!,
      vcpuReserved: placement.chargedVcpu!,
    },
  });
  const key = await db.inspect.sdkKey.create({
    data: {
      userId,
      name: "Cleanup",
      lookupPrefix: randomUUID(),
      secretDigest: randomUUID(),
      resourceMode: "ALL_OWNED",
      scopes: [
        "sandboxes:manage",
        "sandboxes:destroy",
        "operations:cancel",
        "commands:execute",
        "files:write",
      ],
    },
  });
  const principal = await revalidateSdkKey(key.id, userId);
  if (!principal) throw new Error("Fixture key is inactive");
  const revoke = () =>
    db.inspect.sdkKey.update({
      where: { id: key.id },
      data: { revokedAt: new Date() },
    });
  const row = () => db.inspect.sandbox.findUniqueOrThrow({ where: { id: sandbox.id } });
  const operation = (id: string) =>
    db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id } });
  const cleanupFrames = () =>
    frames.filter(
      (frame) => frame.type === "operation.dispatch" || frame.type === "operation.cancel",
    );
  return {
    userId,
    owner,
    host,
    sandbox,
    principal,
    revoke,
    row,
    operation,
    cleanupFrames,
    connect,
    session,
    frames,
  };
}

function acceptedCommand(f: Awaited<ReturnType<typeof fixture>>) {
  return seedAcceptedOperation(db.inspect, {
    data: {
      userId: f.userId,
      sandboxId: f.sandbox.id,
      generation: f.sandbox.generation,
      kind: "RUN_COMMAND",
      state: "ACCEPTED",
      dispatchAttempt: 1,
      acceptedAttempt: 1,
      dispatchedHostId: f.host.id,
      dispatchedConnectionEpoch: 1,
      idempotencyKey: randomUUID(),
      requestBodyHash: "a".repeat(64),
    },
  });
}

function afterEarlySenderCheck(writer: () => Promise<void>) {
  const sender = manager as unknown as {
    authorizeOperation(...args: unknown[]): Promise<(() => boolean) | null>;
  };
  const authorize = sender.authorizeOperation.bind(sender);
  return vi.spyOn(sender, "authorizeOperation").mockImplementationOnce(async (...args) => {
    const current = await authorize(...args);
    expect(current?.()).toBe(true);
    // The early sender's transaction is committed. The writer wins before the
    // sender can acquire the final fence, without an in-process ticket change.
    await writer();
    return current;
  });
}

it.each([
  ["stop", "reattribution"],
  ["kill", "reattribution"],
  ["cancel", "share grant removal"],
] as const)(
  "B1 %s refuses after %s wins following the early sender check",
  async (action, change) => {
    const f = await fixture();
    const poolOwnerId = randomUUID();
    await db.inspect.user.create({
      data: { id: poolOwnerId, name: "Pool owner", email: `${poolOwnerId}@example.test` },
    });
    const pool = await db.inspect.sandboxPool.create({
      data: { userId: poolOwnerId, slug: "shared", label: "Shared pool" },
    });
    const share = await db.inspect.share.create({
      data: { poolId: pool.id, ownerUserId: poolOwnerId, granteeUserId: f.userId, canUse: true },
    });
    const grant = await db.inspect.sdkKeyPoolAllowlist.create({
      data: {
        userId: f.userId,
        sdkKeyId: f.principal.keyId,
        poolId: pool.id,
        poolOwnerId,
        shareId: share.id,
        useWitness: true,
      },
    });
    await db.inspect.sandbox.update({
      where: { id: f.sandbox.id },
      data: { usagePoolId: pool.id },
    });
    const principal = await revalidateSdkKey(f.principal.keyId, f.userId);
    if (!principal) throw new Error("Fixture key is inactive");
    const target = action === "cancel" ? await acceptedCommand(f) : null;
    const idempotencyKey = randomUUID();
    const request = action === "stop" ? stopSandbox : killSandbox;
    if (target) await cancelAction(principal, { operationId: target.id, idempotencyKey });
    else await request(principal, { id: f.sandbox.id, idempotencyKey });
    const operationId =
      target?.id ??
      (
        await db.inspect.sandboxOperation.findUniqueOrThrow({
          where: { userId_idempotencyKey: { userId: f.userId, idempotencyKey } },
          select: { id: true },
        })
      ).id;
    const before = await f.row();
    const otherPool =
      change === "reattribution"
        ? await db.inspect.sandboxPool.create({
            data: { userId: f.userId, slug: "outside-grant", label: "Outside grant" },
          })
        : null;
    const otherMember = otherPool
      ? await db.inspect.sandboxPoolMember.create({
          data: {
            userId: f.userId,
            hostOwnerId: f.userId,
            poolId: otherPool.id,
            sandboxHostId: f.host.id,
          },
        })
      : null;
    const early = afterEarlySenderCheck(async () => {
      if (otherPool) {
        await db.inspect.sandbox.update({
          where: { id: f.sandbox.id },
          data: { usagePoolId: otherPool.id, usageMemberId: otherMember?.id },
        });
      } else {
        await db.inspect.share.delete({ where: { id: share.id } });
        expect(
          await db.inspect.sdkKeyPoolAllowlist.findUnique({ where: { id: grant.id } }),
        ).toBeNull();
      }
    });
    await processSandboxOutboxBatch();
    expect(early).toHaveBeenCalled();
    expect(f.cleanupFrames()).toEqual([]);
    expect(await f.row()).toMatchObject({
      sandboxHostId: f.host.id,
      generation: before.generation,
      usagePoolId: otherPool?.id ?? pool.id,
    });
    expect(await db.inspect.outboxEvent.findFirstOrThrow({ where: { operationId } })).toMatchObject(
      {
        processedAt: expect.any(Date),
        sentAt: null,
        claimToken: null,
        ...(target ? { payload: { dispatchRefusal: "credential_inactive" } } : {}),
      },
    );
    expect(await f.operation(operationId)).toMatchObject(
      target
        ? { state: "CANCEL_REQUESTED", dispatchAttempt: 1, acceptedAttempt: 1 }
        : { state: "FAILED", errorCode: "credential_inactive", dispatchAttempt: 1 },
    );
  },
);

it.each(["before claim", "after early send check"] as const)(
  "B2 same-key reconsent %s refuses a pending cancel and the issued attempt settles",
  async (when) => {
    const f = await fixture();
    const clientId = randomUUID();
    const referenceId = randomUUID().replaceAll("-", "").repeat(2);
    const scopes = ["operations:cancel", "commands:execute"];
    const requestedScopes = [...scopes, "sandboxes:read"];
    const consent = (approved: string[]) =>
      recordMcpConsent({
        userId: f.userId,
        sessionId: f.owner.sessionId,
        clientId,
        referenceId,
        requestedScopes,
        choices: { scopes: approved, resourceMode: "ALL_OWNED", ownSandboxesOnly: false },
        query: { signature: randomUUID(), expiresAt: new Date(Date.now() + 600_000) },
      });
    const oldReference = await consent(scopes);
    const grant = await db.inspect.mcpGrant.findFirstOrThrow({
      where: { userId: f.userId, clientId, referenceId: oldReference },
    });
    const principal = await principalForMcpGrant(grant.id, f.userId, clientId);
    if (!principal) throw new Error("Fixture OAuth grant is inactive");

    const issued = await acceptedCommand(f);
    const pending = await acceptedCommand(f);
    const cancel = (operationId: string) =>
      cancelAction(principal, { operationId, idempotencyKey: randomUUID() });
    await cancel(issued.id);
    await processSandboxOutboxBatch();
    const issuedFrame = expect.objectContaining({
      type: "operation.cancel",
      operationId: issued.id,
      generation: issued.generation,
      attempt: 1,
    });
    expect(f.cleanupFrames()).toEqual([issuedFrame]);

    await cancel(pending.id);
    const event = await db.inspect.outboxEvent.findFirstOrThrow({
      where: { operationId: pending.id, eventType: "sandbox.operation_cancel_requested" },
    });
    expect(event.payload).toMatchObject({
      authorizingPrincipal: { keyId: grant.sdkKeyId, mcpGrantId: grant.id },
    });
    const before = await f.row();
    const rotate = async () => {
      const replacementReference = await consent(requestedScopes);
      const replacement = await db.inspect.mcpGrant.findFirstOrThrow({
        where: { userId: f.userId, clientId, referenceId: replacementReference },
      });
      expect(replacement.id).not.toBe(grant.id);
      expect(replacement.sdkKeyId).toBe(grant.sdkKeyId);
      expect(await principalForMcpGrant(replacement.id, f.userId, clientId)).toMatchObject({
        keyId: grant.sdkKeyId,
        scopes: new Set(requestedScopes),
      });
    };
    const early = when === "after early send check" ? afterEarlySenderCheck(rotate) : null;
    const send = vi.spyOn(manager, "cancelOperation");
    if (when === "before claim") await rotate();
    await processSandboxOutboxBatch();
    if (early) expect(early).toHaveBeenCalled();
    else expect(send).not.toHaveBeenCalled();
    expect(await f.row()).toEqual(before);
    expect(f.cleanupFrames()).toEqual([issuedFrame]);
    expect(
      await db.inspect.outboxEvent.findUniqueOrThrow({ where: { id: event.id } }),
    ).toMatchObject({
      processedAt: expect.any(Date),
      claimToken: null,
      sentAt: null,
      payload: { dispatchRefusal: "credential_inactive" },
    });
    expect(
      await applyOperationResult({
        sender: { userId: f.userId, hostId: f.host.id, connectionEpoch: 1 },
        operationId: issued.id,
        sandboxId: f.sandbox.id,
        generation: issued.generation,
        attempt: 1,
        state: "cancelled",
        error: { code: "cancelled", message: "Operation cancelled." },
      }),
    ).toEqual({ written: true });
    expect(await f.operation(issued.id)).toMatchObject({ state: "CANCELLED", dispatchAttempt: 1 });
    expect(await f.operation(pending.id)).toMatchObject({
      state: "CANCEL_REQUESTED",
      dispatchAttempt: 1,
    });
  },
);

it.each([
  ["STOP_SANDBOX", "before-claim"],
  ["STOP_SANDBOX", "before-send"],
  ["KILL_SANDBOX", "before-claim"],
  ["KILL_SANDBOX", "before-send"],
] as const)("a refused first %s (%s) can be retried by the owner", async (kind, when) => {
  const f = await fixture();
  const request = kind === "STOP_SANDBOX" ? stopSandbox : killSandbox;
  const oldKey = randomUUID();
  await request(f.principal, { id: f.sandbox.id, idempotencyKey: oldKey });
  const old = await db.inspect.sandboxOperation.findUniqueOrThrow({
    where: { userId_idempotencyKey: { userId: f.userId, idempotencyKey: oldKey } },
  });
  const accepted = await f.row();
  if (when === "before-claim") await f.revoke();
  else {
    const send = manager.dispatchOperation.bind(manager);
    vi.spyOn(manager, "dispatchOperation").mockImplementationOnce(async (hostId, input) => {
      await f.revoke();
      return send(hostId, input);
    });
  }
  await processSandboxOutboxBatch();
  expect(f.cleanupFrames()).toEqual([]);
  expect(await f.operation(old.id)).toMatchObject({
    state: "FAILED",
    errorCode: "credential_inactive",
    failure: null,
  });
  expect(
    await db.inspect.outboxEvent.findFirstOrThrow({ where: { operationId: old.id } }),
  ).toMatchObject({ processedAt: expect.any(Date), sentAt: null, claimToken: null });
  expect(await f.row()).toMatchObject({
    state: "STOPPING",
    generation: accepted.generation,
    liveResourcesHeld: true,
    diskReservationHeld: true,
  });
  if (kind === "KILL_SANDBOX")
    await expect(
      stopSandbox(f.owner, { id: f.sandbox.id, idempotencyKey: randomUUID() }),
    ).rejects.toMatchObject({ code: "CONFLICT" });
  const idempotencyKey = randomUUID();
  await request(f.owner, { id: f.sandbox.id, idempotencyKey });
  const fresh = await db.inspect.sandboxOperation.findUniqueOrThrow({
    where: { userId_idempotencyKey: { userId: f.userId, idempotencyKey } },
  });
  expect(fresh).toMatchObject({ kind, generation: accepted.generation + 1, state: "QUEUED" });
  await processSandboxOutboxBatch();
  expect(f.cleanupFrames()).toEqual([
    expect.objectContaining({
      type: "operation.dispatch",
      operationId: fresh.id,
      attempt: 1,
    }),
  ]);
  expect((await f.row()).liveResourcesHeld).toBe(true);
  const stopping = kind === "STOP_SANDBOX";
  expect(
    await applyOperationResult({
      sender: { userId: f.userId, hostId: f.host.id, connectionEpoch: 1 },
      operationId: fresh.id,
      sandboxId: f.sandbox.id,
      generation: fresh.generation,
      attempt: 1,
      state: "succeeded",
      receipt: {
        bodyHash: fresh.requestBodyHash,
        idempotencyKey,
        kind: stopping ? "sandbox.stop" : "sandbox.kill",
      },
      result: { state: stopping ? "stopped" : "deleted" },
    }),
  ).toEqual({ written: true });
  expect(await f.operation(fresh.id)).toMatchObject({ state: "SUCCEEDED" });
  expect(await f.row()).toMatchObject({
    state: stopping ? "STOPPED" : "DELETED",
    liveResourcesHeld: false,
    diskReservationHeld: stopping,
  });
});

it.each([
  ["RUN_COMMAND", "before-claim"],
  ["RUN_COMMAND", "before-send"],
  ["PUT_FILE", "before-claim"],
  ["PUT_FILE", "before-send"],
] as const)(
  "a refused live %s cancel (%s) can be retried for the same attempt",
  async (kind, when) => {
    const f = await fixture();
    const target = await seedAcceptedOperation(db.inspect, {
      data: {
        userId: f.userId,
        sandboxId: f.sandbox.id,
        generation: f.sandbox.generation,
        kind,
        state: "ACCEPTED",
        dispatchAttempt: 1,
        acceptedAttempt: 1,
        dispatchedHostId: f.host.id,
        dispatchedConnectionEpoch: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "a".repeat(64),
      },
    });
    const transfer =
      kind === "PUT_FILE"
        ? await db.inspect.sandboxTransfer.create({
            data: {
              id: randomUUID(),
              userId: f.userId,
              sandboxId: target.sandboxId,
              acceptedHostId: f.host.id,
              generation: target.generation,
              direction: "UPLOAD",
              guestPath: "/tmp/upload",
              idempotencyKey: randomUUID(),
              requestBodyHash: "a".repeat(64),
              state: "SEALED",
              sha256: "b".repeat(64),
              totalBytes: 1n,
              receivedBytes: 1n,
              operationId: target.id,
              idleExpiresAt: new Date(Date.now() + 600_000),
              expiresAt: new Date(Date.now() + 3_600_000),
            },
          })
        : null;
    const input = () => ({ operationId: target.id, idempotencyKey: randomUUID() });
    const controls = {
      userId: f.userId,
      aggregateId: f.sandbox.id,
      operationId: target.id,
      eventType: "sandbox.operation_cancel_requested",
    };
    const first = await cancelAction(f.principal, input());
    expect(first.state).toBe("CANCEL_REQUESTED");
    const refused = await db.inspect.outboxEvent.findFirstOrThrow({ where: controls });
    // Even a fresh owner receipt is a no-op while delivery is already pending.
    await cancelAction(f.owner, input());
    expect(await db.inspect.outboxEvent.count({ where: controls })).toBe(1);
    if (when === "before-claim") await f.revoke();
    else {
      const send = manager.cancelOperation.bind(manager);
      vi.spyOn(manager, "cancelOperation").mockImplementationOnce(async (...args) => {
        await f.revoke();
        return send(...args);
      });
    }
    await processSandboxOutboxBatch();
    expect(f.cleanupFrames()).toEqual([]);
    expect(
      await db.inspect.outboxEvent.findUniqueOrThrow({ where: { id: refused.id } }),
    ).toMatchObject({
      processedAt: expect.any(Date),
      sentAt: null,
      claimToken: null,
      payload: { dispatchRefusal: "credential_inactive" },
    });
    expect(await f.operation(target.id)).toMatchObject({
      state: "CANCEL_REQUESTED",
      dispatchAttempt: 1,
      acceptedAttempt: 1,
    });

    if (transfer)
      expect(
        await db.inspect.sandboxTransfer.findUniqueOrThrow({ where: { id: transfer.id } }),
      ).toMatchObject({ state: "SEALED", reservationHeld: true });
    const [a, b] = await Promise.all([
      cancelAction(f.owner, input()),
      cancelAction(f.owner, input()),
    ]);
    expect(new Set([first.operationId, a.operationId, b.operationId]).size).toBe(3);
    expect(await db.inspect.outboxEvent.count({ where: { ...controls, processedAt: null } })).toBe(
      1,
    );
    expect(await db.inspect.outboxEvent.count({ where: controls })).toBe(2);
    await processSandboxOutboxBatch();
    expect(f.cleanupFrames()).toEqual([
      expect.objectContaining({
        type: "operation.cancel",
        operationId: target.id,
        generation: target.generation,
        attempt: 1,
      }),
    ]);
    await cancelAction(f.owner, input());
    expect(await db.inspect.outboxEvent.count({ where: controls })).toBe(2);
    expect(
      await db.inspect.outboxEvent.findFirstOrThrow({
        where: { ...controls, processedAt: null },
      }),
    ).toMatchObject({ sentAt: null, claimToken: expect.any(String) });
    expect(
      await applyOperationResult({
        sender: { userId: f.userId, hostId: f.host.id, connectionEpoch: 1 },
        operationId: target.id,
        sandboxId: f.sandbox.id,
        generation: target.generation,
        attempt: 1,
        state: kind === "RUN_COMMAND" ? "cancelled" : "failed",
        error: { code: "cancelled", message: "Operation cancelled." },
      }),
    ).toEqual({ written: true });
    expect(await f.operation(target.id)).toMatchObject({
      state: kind === "RUN_COMMAND" ? "CANCELLED" : "FAILED",
      errorCode: "cancelled",
      dispatchAttempt: 1,
    });
    expect(
      await db.inspect.sandboxActionReceipt.findUniqueOrThrow({
        where: { id: first.operationId },
      }),
    ).toMatchObject({ state: "CANCEL_REQUESTED" });
    expect(await db.inspect.outboxEvent.count({ where: { ...controls, processedAt: null } })).toBe(
      0,
    );
  },
);

it.each([
  ["sandbox.stop", "rotation before adoption"],
  ["sandbox.kill", "rotation before adoption"],
  ["sandbox.stop", "rotation after rebind"],
  ["sandbox.kill", "rotation after rebind"],
  ["sandbox.stop", "issued effect"],
] as const)("a carried %s preserves the original attempt with %s", async (kind, scenario) => {
  const f = await fixture();
  const stop = kind === "sandbox.stop";
  const scope = stop ? "sandboxes:manage" : "sandboxes:destroy";
  const request = stop ? stopSandbox : killSandbox;
  const clientId = randomUUID();
  const referenceId = randomUUID().replaceAll("-", "").repeat(2);
  const reference = await recordMcpConsent({
    userId: f.userId,
    sessionId: f.owner.sessionId,
    clientId,
    referenceId,
    requestedScopes: [scope, "sandboxes:read"],
    choices: { scopes: [scope], resourceMode: "ALL_OWNED", ownSandboxesOnly: false },
    query: { signature: randomUUID(), expiresAt: new Date(Date.now() + 600_000) },
  });
  const grant = await db.inspect.mcpGrant.findFirstOrThrow({
    where: { userId: f.userId, clientId, referenceId: reference },
  });
  const principal = await principalForMcpGrant(grant.id, f.userId, clientId);
  if (!principal) throw new Error("Fixture OAuth grant is inactive");
  const idempotencyKey = randomUUID();
  await request(principal, { id: f.sandbox.id, idempotencyKey });
  expect(await processSandboxOutboxBatch()).toBe(1);
  const first = await db.inspect.sandboxOperation.findUniqueOrThrow({
    where: { userId_idempotencyKey: { userId: f.userId, idempotencyKey } },
  });
  expect(first).toMatchObject({ state: "DISPATCHED", dispatchAttempt: 1 });
  const frames = f.cleanupFrames();
  expect(frames).toEqual([expect.objectContaining({ kind, operationId: first.id, attempt: 1 })]);
  const next = await f.connect();
  expect(next.epoch).toBeGreaterThan(f.session.epoch);
  const rotate = async () => {
    // Model reconsent on another server: rotate the durable generation under
    // the same key lock, without invalidating this process's socket ticket.
    const replacement = await db.inspect.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM sdk_key WHERE id = ${grant.sdkKeyId} FOR NO KEY UPDATE`;
      await tx.mcpGrant.delete({ where: { id: grant.id } });
      return tx.mcpGrant.create({
        data: {
          userId: f.userId,
          clientId,
          sdkKeyId: grant.sdkKeyId,
          referenceId: `${referenceId}.${randomUUID().replaceAll("-", "")}`,
          createdAt: grant.createdAt,
        },
      });
    });
    expect(replacement.id).not.toBe(grant.id);
    expect(await principalForMcpGrant(replacement.id, f.userId, clientId)).toMatchObject({
      keyId: grant.sdkKeyId,
      scopes: new Set([scope]),
    });
  };
  const outbox = () =>
    db.inspect.outboxEvent.findFirstOrThrow({ where: { operationId: first.id } });
  const originalOutbox = await outbox();
  if (scenario === "rotation after rebind") {
    const persistence = manager as unknown as {
      containFramePersistence(
        type: string,
        work: () => Promise<boolean>,
      ): Promise<{ ok: true; value: boolean } | { ok: false }>;
    };
    const contain = persistence.containFramePersistence.bind(persistence);
    vi.spyOn(persistence, "containFramePersistence").mockImplementationOnce((type, work) =>
      contain(type, async () => {
        const adopted = await work();
        expect(await f.operation(first.id)).toMatchObject({
          state: "ACCEPTED",
          dispatchedConnectionEpoch: next.epoch,
          acceptedAttempt: 1,
        });
        await rotate();
        return adopted;
      }),
    );
  } else {
    await rotate();
  }
  const identity = {
    kind,
    bodyHash: first.requestBodyHash,
    idempotencyKey,
    sandboxOwnerId: f.userId,
    sandboxId: f.sandbox.id,
    operationId: first.id,
    generation: first.generation,
    attempt: 1,
  };
  await next.receive({
    ...identity,
    type: "operation.adopt",
    phase: scenario === "issued effect" ? "effect" : "intent",
    stdinNextSequence: null,
  });
  const refused = scenario === "rotation before adoption";
  expect(f.frames.filter((frame) => frame.type === "operation.adopt.result")).toEqual([
    {
      type: "operation.adopt.result",
      operationId: first.id,
      generation: first.generation,
      attempt: 1,
      adopted: !refused,
    },
  ]);
  expect(await f.row()).toMatchObject({
    generation: first.generation,
    state: "STOPPING",
    liveResourcesHeld: true,
    diskReservationHeld: true,
  });
  if (refused) {
    expect(await f.operation(first.id)).toEqual(first);
    expect(await outbox()).toEqual(originalOutbox);
  }
  expect(f.cleanupFrames()).toEqual(frames);

  const receipt = {
    ...identity,
    type: "operation.receipt",
    state: "succeeded",
    result: { state: stop ? "stopped" : "deleted" },
    error: null,
  };
  await next.receive(receipt);
  expect(f.frames).toContainEqual(
    expect.objectContaining({ type: "receipt.confirmed", operationId: first.id, attempt: 1 }),
  );
  const settled = await f.operation(first.id);
  expect(settled).toMatchObject({
    state: "SUCCEEDED",
    dispatchAttempt: 1,
    dispatchedConnectionEpoch: next.epoch,
  });
  expect(await f.row()).toMatchObject({
    state: stop ? "STOPPED" : "DELETED",
    liveResourcesHeld: false,
  });
  const liveCount = () =>
    db.inspect.sandboxHost.findUniqueOrThrow({
      where: { id: f.host.id },
      select: { liveCount: true },
    });
  expect(await liveCount()).toEqual({ liveCount: 0 });
  await next.receive(receipt);
  expect(await f.operation(first.id)).toEqual(settled);
  expect(await liveCount()).toEqual({ liveCount: 0 });
  expect(f.cleanupFrames()).toEqual(frames);
});

it.each(["moved custody", "transaction error", "possible enqueue"] as const)(
  "an audit-requeued STOP handles %s on its new epoch",
  async (fault) => {
    const f = await fixture();
    const pool = await db.inspect.sandboxPool.create({
      data: { userId: f.userId, slug: "selected", label: "Selected" },
    });
    const member = await db.inspect.sandboxPoolMember.create({
      data: { userId: f.userId, hostOwnerId: f.userId, poolId: pool.id, sandboxHostId: f.host.id },
    });
    await db.inspect.sdkKeyPoolAllowlist.create({
      data: {
        userId: f.userId,
        poolOwnerId: f.userId,
        sdkKeyId: f.principal.keyId,
        poolId: pool.id,
      },
    });
    await db.inspect.sandbox.update({
      where: { id: f.sandbox.id },
      data: { usagePoolId: pool.id, usageMemberId: member.id },
    });
    const principal = await revalidateSdkKey(f.principal.keyId, f.userId);
    if (!principal) throw new Error("Fixture key is inactive");
    const requested = await stopSandbox(principal, {
      id: f.sandbox.id,
      idempotencyKey: randomUUID(),
    });
    expect(await processSandboxOutboxBatch()).toBe(1);
    const operation = await f.operation(requested.operationId);
    const next = await f.connect();
    expect(next.epoch).toBeGreaterThan(f.session.epoch);
    await next.receive({ type: "dispatch.audit.request", page: 0 });
    expect(f.frames).toContainEqual(
      expect.objectContaining({
        type: "dispatch.audit.page",
        entries: [expect.objectContaining({ operationId: operation.id, attempt: 1 })],
      }),
    );
    await next.receive({
      type: "dispatch.audit.result",
      page: 0,
      entries: [
        {
          operationId: operation.id,
          generation: operation.generation,
          attempt: 1,
          received: false,
        },
      ],
    });
    expect(await f.operation(operation.id)).toMatchObject({ state: "QUEUED", dispatchAttempt: 1 });
    await next.reconcile([
      { sandboxOwnerId: f.userId, sandboxId: f.sandbox.id, root: null, state: "ready" },
    ]);
    f.frames.length = 0;

    if (fault === "possible enqueue") {
      const send = next.socket.send.bind(next.socket);
      vi.spyOn(next.socket, "send").mockImplementationOnce((frame) => {
        send(frame);
        throw new Error("Injected transport error after enqueue");
      });
      await expect(processSandboxOutboxBatch()).rejects.toThrow();
      expect(await f.operation(operation.id)).toMatchObject({
        state: "DISPATCHED",
        dispatchAttempt: 2,
        dispatchedConnectionEpoch: next.epoch,
      });
      expect(await processSandboxOutboxBatch()).toBe(0);
      expect(f.cleanupFrames()).toEqual([
        expect.objectContaining({ operationId: operation.id, attempt: 2 }),
      ]);
      expect(
        await applyOperationResult({
          sender: { userId: f.userId, hostId: f.host.id, connectionEpoch: next.epoch },
          sandboxId: f.sandbox.id,
          operationId: operation.id,
          generation: operation.generation,
          attempt: 2,
          state: "succeeded",
          result: { state: "stopped" },
        }),
      ).toEqual({ written: true });
      return;
    }

    const gate = db.pauseAt("scan", { before: /^sql:SELECT id FROM sandbox_pool WHERE id = ANY/ });
    const scan = db.run("scan", () => processSandboxOutboxBatch());
    // Attach the rejection handler before injecting the fault.
    const outcome = scan.then(
      (sent) => ({ sent }),
      (error: unknown) => ({ error }),
    );
    try {
      await gate.waitReached();
      if (fault === "transaction error") gate.fail(new Error("Injected cleanup fence failure"));
      else
        await db.inspect.sandbox.update({
          where: { id: f.sandbox.id },
          data: { usagePoolId: null, usageMemberId: null },
        });
    } finally {
      gate.release();
    }
    expect(await outcome).toEqual(
      fault === "transaction error" ? { error: expect.any(Error) } : { sent: 0 },
    );
    expect(f.cleanupFrames()).toEqual([]);
    expect(await f.operation(operation.id)).toMatchObject({ state: "QUEUED", dispatchAttempt: 2 });
    expect(await processSandboxOutboxBatch()).toBe(1);
    expect(await processSandboxOutboxBatch()).toBe(0);
    expect(f.cleanupFrames()).toEqual([
      expect.objectContaining({ operationId: operation.id, attempt: 3 }),
    ]);
    expect(await f.operation(operation.id)).toMatchObject({
      state: "DISPATCHED",
      dispatchAttempt: 3,
      dispatchedConnectionEpoch: next.epoch,
    });
  },
);

it("a later teardown attempt remains uncertain after an authority refusal", async () => {
  const f = await fixture();
  const requested = await stopSandbox(f.principal, {
    id: f.sandbox.id,
    idempotencyKey: randomUUID(),
  });
  await processSandboxOutboxBatch();
  expect(f.cleanupFrames()).toHaveLength(1);
  // Model a previous attempt returned to the queue by reconciliation.
  await db.inspect.sandboxOperation.update({
    where: { id: requested.operationId },
    data: { state: "QUEUED", dispatchedHostId: null, dispatchedConnectionEpoch: null },
  });
  await db.inspect.outboxEvent.updateMany({
    where: { operationId: requested.operationId },
    data: { processedAt: null, sentAt: null, claimToken: null, claimedAt: null },
  });
  await f.revoke();
  await processSandboxOutboxBatch();
  expect(f.cleanupFrames()).toHaveLength(1);
  expect(await f.operation(requested.operationId)).toMatchObject({
    state: "UNKNOWN_OUTCOME",
    dispatchAttempt: 2,
    errorCode: "credential_inactive",
    failure: null,
  });
  expect(await f.row()).toMatchObject({
    state: "STOPPING",
    liveResourcesHeld: true,
    diskReservationHeld: true,
  });
});

it("retries failed no-frame settlements at attempts one and two on the same epoch", async () => {
  const f = await fixture();
  const request = await stopSandbox(f.principal, {
    id: f.sandbox.id,
    idempotencyKey: randomUUID(),
  });
  const dispatch = vi.spyOn(manager, "dispatchOperation");
  for (const attempt of [1, 2]) {
    let commit: ReturnType<typeof db.pauseAt> | undefined;
    dispatch.mockImplementationOnce(async (_hostId, input) => {
      expect(input.attempt).toBe(attempt);
      // Arm after the claim has committed. Fail the settlement at its commit boundary.
      commit = db.pauseAt("scan", { before: "$transaction.commit" });
      commit.fail(new Error("Injected settlement transaction failure"));
      if (attempt === 2) throw new Error("Injected sender error before I/O");
      return "refused_before_frame";
    });

    const scan = db.run("scan", () => processSandboxOutboxBatch());
    if (attempt === 1) await expect(scan).resolves.toBe(0);
    else await expect(scan).rejects.toThrow();
    expect(commit).toBeDefined();
    await commit?.waitReached();
    expect(await f.operation(request.operationId)).toMatchObject({
      state: "QUEUED",
      dispatchAttempt: attempt,
      dispatchedConnectionEpoch: f.session.epoch,
    });
    const event = await db.inspect.outboxEvent.findFirstOrThrow({
      where: { operationId: request.operationId },
    });
    expect(event).toMatchObject({ processedAt: null, sentAt: null, claimToken: null });
    expect(f.cleanupFrames()).toEqual([]);
  }

  expect(await processSandboxOutboxBatch()).toBe(1);
  expect(await processSandboxOutboxBatch()).toBe(0);
  expect(f.cleanupFrames()).toEqual([
    expect.objectContaining({ operationId: request.operationId, attempt: 3 }),
  ]);
  expect(await f.operation(request.operationId)).toMatchObject({
    state: "DISPATCHED",
    dispatchAttempt: 3,
    dispatchedConnectionEpoch: f.session.epoch,
  });
});

it("a lost teardown claim rolls back refusal settlement and preserves the successor", async () => {
  const f = await fixture();
  const requested = await stopSandbox(f.principal, {
    id: f.sandbox.id,
    idempotencyKey: randomUUID(),
  });
  const send = manager.dispatchOperation.bind(manager);
  let gate: ReturnType<typeof db.pauseAt> | undefined;
  vi.spyOn(manager, "dispatchOperation").mockImplementationOnce(async (hostId, input) => {
    await f.revoke();
    gate = db.pauseAt("scan", { before: "outboxEvent.updateMany" });
    return send(hostId, input);
  });
  const scan = db.run("scan", () => processSandboxOutboxBatch());
  // The initial claim must have committed before the real sender runs.
  const sending = vi.mocked(manager.dispatchOperation);
  await vi.waitFor(() => expect(sending).toHaveBeenCalledTimes(1));
  await vi.waitFor(() => expect(gate).toBeDefined());
  const successor = randomUUID();
  try {
    await gate!.waitReached();
    await db.inspect.outboxEvent.updateMany({
      where: { operationId: requested.operationId, processedAt: null },
      data: { claimToken: successor, claimedAt: new Date() },
    });
  } finally {
    gate!.release();
  }
  await scan;
  expect(f.cleanupFrames()).toEqual([]);
  expect(await f.operation(requested.operationId)).toMatchObject({
    state: "DISPATCHED",
    errorCode: null,
    failure: null,
  });
  expect(
    await db.inspect.outboxEvent.findFirstOrThrow({
      where: { operationId: requested.operationId },
    }),
  ).toMatchObject({ processedAt: null, claimToken: successor });
});

it("an old cancel sender cannot retire the successor's claimed control", async () => {
  const f = await fixture();
  const target = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: f.userId,
      sandboxId: f.sandbox.id,
      generation: f.sandbox.generation,
      kind: "RUN_COMMAND",
      state: "ACCEPTED",
      dispatchAttempt: 1,
      acceptedAttempt: 1,
      dispatchedHostId: f.host.id,
      dispatchedConnectionEpoch: 1,
      idempotencyKey: randomUUID(),
      requestBodyHash: "a".repeat(64),
    },
  });
  const receipt = await cancelAction(f.principal, {
    operationId: target.id,
    idempotencyKey: randomUUID(),
  });
  const control = await db.inspect.outboxEvent.findFirstOrThrow({
    where: { operationId: target.id, eventType: "sandbox.operation_cancel_requested" },
  });
  const event = () => db.inspect.outboxEvent.findUniqueOrThrow({ where: { id: control.id } });
  const send = manager.cancelOperation.bind(manager);
  let successor: Awaited<ReturnType<typeof event>> | undefined;
  vi.spyOn(manager, "cancelOperation").mockImplementationOnce(async (...args) => {
    const first = await event();
    expect(first).toMatchObject({ claimToken: expect.any(String), sentConnectionEpoch: 1 });
    // Expire the first lease and let the real poller take the next one while
    // the recorded credential still authorizes delivery.
    await db.inspect.outboxEvent.update({
      where: { id: control.id },
      data: { claimedAt: new Date(0) },
    });
    await processSandboxOutboxBatch();
    successor = await event();
    expect(successor).toMatchObject({
      claimToken: expect.any(String),
      sentConnectionEpoch: 1,
      processedAt: null,
      sentAt: null,
    });
    expect(successor.claimToken).not.toBe(first.claimToken);
    const sent = await send(...args);
    expect(sent).toBe(false);
    // The stale sender lost its claim while its key was still authorized.
    // Revocation before settlement still cannot retire the successor.
    await f.revoke();
    return sent;
  });
  await processSandboxOutboxBatch();
  expect(successor).toBeDefined();
  expect(await event()).toEqual(successor);
  expect(f.cleanupFrames()).toEqual([
    expect.objectContaining({
      type: "operation.cancel",
      operationId: target.id,
      generation: target.generation,
      attempt: 1,
    }),
  ]);
  expect(await f.operation(target.id)).toMatchObject({
    state: "CANCEL_REQUESTED",
    dispatchAttempt: 1,
  });
  expect(
    await db.inspect.sandboxActionReceipt.findUniqueOrThrow({ where: { id: receipt.operationId } }),
  ).toMatchObject({ state: "CANCEL_REQUESTED" });
});
