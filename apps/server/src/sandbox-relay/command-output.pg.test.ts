import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedMintSession,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";
import { commandResultFixture } from "./command-result-fixtures";

vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { OUTPUT_HEAD_BYTES, SANDBOX_OUTPUT_RETENTION_BYTES } from "@wssp/sandbox-contracts";
import { afterAll, expect, it, vi } from "vitest";
import {
  seedSandboxInstance,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

const transactions = vi.hoisted(() => ({ count: 0 }));
vi.mock("@wssp/db", async () => {
  const prisma = (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma;
  // The instrumented client, counting top-level transactions (D3b batching).
  return {
    default: new Proxy(prisma, {
      get(target, key, receiver) {
        const value: unknown = Reflect.get(target, key, receiver);
        if (key !== "$transaction" || typeof value !== "function") return value;
        return (...args: unknown[]) => {
          transactions.count += 1;
          return Reflect.apply(value, target, args);
        };
      },
    }),
  };
});
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
const db = await pgTestDatabase();
const {
  acceptFencedBinaryChunk,
  acceptFencedOutputBatch,
  applyOperationResult,
  confirmOperationReceipt,
  recoverCommandOutput,
  finishHostReconciliation,
} = await import("./operation-handlers.js");
const { purgeDeletedSandboxOutput, readCommandOutputPage, sweepCommandOutputPressure } =
  await import("@wssp/api/sandbox/command-output");
afterAll(() => db.close());

const receipt = { bodyHash: "a".repeat(64), idempotencyKey: "cmd", kind: "command.run" };

async function seed(state = "RUNNING" as const) {
  const id = randomUUID();
  await db.inspect.user.create({ data: { id, name: "Owner", email: `${id}@example.test` } });
  const host = await seedLaunchHost(db.inspect, {
    data: { userId: id, slug: "host", label: "host", status: "CONNECTED", connectionEpoch: 1 },
  });
  const template = await seedTemplateRevision(db.inspect, {
    data: {
      userId: id,
      sandboxHostId: host.id,
      slug: "image",
      label: "image",
      imageRef: "image",
      incusFingerprint: `sha256:${"a".repeat(64)}`,
    },
  });
  const sandbox = await seedSandboxInstance(db.inspect, {
    data: {
      userId: id,
      sandboxHostId: host.id,
      originHostId: host.id,
      templateId: template.id,
      originPoolId: null,
      state: "READY",
    },
  });
  const operation = await seedAcceptedOperation(db.inspect, {
    data: {
      userId: id,
      sandboxId: sandbox.id,
      kind: "RUN_COMMAND",
      resultVersion: 1,
      processId: randomUUID(),
      generation: 1,
      idempotencyKey: "cmd",
      requestBodyHash: "a".repeat(64),
      state,
      dispatchAttempt: 1,
      acceptedAttempt: 1,
      dispatchedHostId: host.id,
      dispatchedConnectionEpoch: 1,
    },
  });
  const sender = { userId: id, hostId: host.id, connectionEpoch: 1 };
  const chunk = (sequence: number, offset: number, body: number[], extra = {}) => ({
    sender,
    operationId: operation.id,
    generation: 1,
    attempt: 1,
    sequence,
    ended: false,
    body: new Uint8Array(body),
    output: {
      type: "stream.chunk" as const,
      streamId: operation.id,
      operationId: operation.id,
      generation: 1,
      attempt: 1,
      sequence,
      offset,
      flags: { stdout: true },
      ...extra,
    },
  });
  const result = (
    state: string,
    extra: { receipt?: typeof receipt; result?: Record<string, unknown> } = {},
  ) => ({
    sender,
    operationId: operation.id,
    sandboxId: sandbox.id,
    generation: 1,
    attempt: 1,
    state,
    ...extra,
    ...(extra.result &&
    (typeof extra.result.exitCode === "number" || extra.result.exitCode === null)
      ? {
          result: commandResultFixture(operation, {
            exitCode: extra.result.exitCode,
            ...(typeof extra.result.outputBytes === "number"
              ? { outputBytes: extra.result.outputBytes }
              : {}),
          }),
        }
      : {}),
  });
  const page = (cursor?: string) =>
    readCommandOutputPage({ ownerId: id, operationId: operation.id, cursor });
  const rows = async () => ({
    header: await db.inspect.sandboxCommandOutput.findUnique({ where: { id: operation.id } }),
    segments: await db.inspect.sandboxCommandOutputSegment.count({
      where: { outputId: operation.id },
    }),
  });
  return { id, host, sandbox, operation, sender, chunk, result, page, rows };
}

it("fences output by owner host epoch generation attempt and commits it only with the transaction", async () => {
  const s = await seed();
  const input = s.chunk(0, 0, [1, 2]);
  for (const bad of [
    { ...input, sender: { ...input.sender, userId: "foreign" } },
    { ...input, sender: { ...input.sender, hostId: "foreign" } },
    { ...input, sender: { ...input.sender, connectionEpoch: 2 } },
    { ...input, generation: 2 },
    { ...input, attempt: 2 },
  ])
    expect(await acceptFencedBinaryChunk(bad)).toBe(false);
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  const gate = db.pauseAt("output", { after: "sandboxCommandOutput.create" });
  const pending = db.run("output", () => acceptFencedBinaryChunk(input));
  await gate.waitReached();
  // Uncommitted: another connection (and so every reader) sees nothing yet.
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  gate.release();
  expect(await pending).toBe(true);
  expect((await s.rows()).segments).toBe(1);
  // An exact retransmit is acknowledged again without storing twice.
  expect(await acceptFencedBinaryChunk(input)).toBe(true);
  expect((await s.page()).receivedBytes).toBe(2);

  // Interim UNKNOWN (no byte total) keeps the exact dispatch writable.
  expect(
    await applyOperationResult(s.result("unknown_outcome", { result: { exitCode: null } })),
  ).toEqual({ written: true });
  expect(await acceptFencedBinaryChunk({ ...s.chunk(1, 2, [3]), attempt: 2 })).toBe(false);
  expect(await acceptFencedBinaryChunk(s.chunk(1, 2, [3]))).toBe(true);
  expect(await s.page()).toMatchObject({ receivedBytes: 3, complete: false });

  // Final UNKNOWN commits the watermark; nothing reopens it, not even a replay.
  expect(
    await applyOperationResult(
      s.result("unknown_outcome", { receipt, result: { exitCode: null, outputBytes: 3 } }),
    ),
  ).toEqual({ written: true });
  expect(await acceptFencedBinaryChunk(s.chunk(2, 3, [4]))).toBe(false);
  expect(await acceptFencedBinaryChunk(input)).toBe(false);
  expect(await s.page()).toMatchObject({ complete: true, totalBytes: 3, state: "UNKNOWN_OUTCOME" });

  // A later exact receipt with the same total resolves the outcome.
  expect(
    await applyOperationResult(s.result("succeeded", { result: { stdout: "forbidden" } })),
  ).toEqual({ written: false });
  expect(
    await applyOperationResult(
      s.result("succeeded", { receipt, result: { exitCode: 0, outputBytes: 3 } }),
    ),
  ).toEqual({ written: true });
  const final = await s.page();
  expect(final).toMatchObject({ state: "SUCCEEDED", exitCode: 0, complete: true, gaps: [] });
  expect(Buffer.concat(final.chunks.map((c) => Buffer.from(c.data, "base64")))).toEqual(
    Buffer.from([1, 2, 3]),
  );
});

it("resumes at the committed old-epoch cursor and seals only after the explicit gap commits", async () => {
  const s = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [0xe2, 0x82]))).toBe(true);
  await db.inspect.sandboxHost.update({
    where: { id: s.host.id },
    data: { connectionEpoch: 2 },
  });
  const sender = { ...s.sender, connectionEpoch: 2 };
  const evidence = { ...s.result("unknown_outcome", { receipt }), sender };
  expect(await recoverCommandOutput(evidence)).toEqual([1, 2]);
  expect(
    await recoverCommandOutput({ ...evidence, receipt: { ...receipt, bodyHash: "b".repeat(64) } }),
  ).toBeNull();
  expect(await acceptFencedBinaryChunk(s.chunk(1, 2, [0xac]))).toBe(false);
  const terminal = {
    ...s.result("succeeded", { receipt, result: { exitCode: 7, outputBytes: 4 } }),
    sender,
  };
  expect(await applyOperationResult(terminal)).toEqual({ written: false, outputPending: true });
  expect(await s.page()).toMatchObject({ complete: false, receivedBytes: 2, gaps: [] });
  const replay = s.chunk(0, 0, [0xe2, 0x82]);
  const gap = s.chunk(1, 3, [], { gapStart: 2 });
  const recover = (...frames: ReturnType<typeof s.chunk>[]) =>
    acceptFencedOutputBatch({
      sender,
      operationId: s.operation.id,
      generation: 1,
      attempt: 1,
      frames: frames.map(({ output: metadata, body }) => ({ metadata, body })),
      recovery: evidence,
      current: () => true,
    });
  expect(await recover(replay, gap)).toBe(true);
  expect(await recoverCommandOutput(evidence)).toEqual([2, 3]);
  expect(await recover(s.chunk(2, 3, [0x7f]))).toBe(true);
  expect(await recoverCommandOutput(evidence)).toEqual([3, 4]);
  expect(await applyOperationResult(terminal)).toEqual({ written: true });
  expect(await recoverCommandOutput(evidence)).toBeNull();
  const page = await s.page();
  expect(page).toMatchObject({
    state: "SUCCEEDED",
    exitCode: 7,
    complete: true,
    truncated: true,
    receivedBytes: 4,
    totalBytes: 4,
    gaps: [{ start: 2, end: 3 }],
    nextCursor: "1_4",
  });
  expect(page.chunks).toEqual([
    { stream: "stdout", offset: 0, data: "4oI=" },
    { stream: "stdout", offset: 3, data: "fw==" },
  ]);
  expect(await s.page(page.nextCursor)).toMatchObject({ chunks: [], gaps: [], offset: 4 });
  expect((await s.rows()).header).toMatchObject({ sandboxId: s.sandbox.id });
  expect(await db.inspect.sandbox.findUniqueOrThrow({ where: { id: s.sandbox.id } })).toMatchObject(
    { retainedOutputBytes: 3n },
  );
});

it("commits a restart's unknown-length trailing gap after an interim UNKNOWN", async () => {
  const s = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1, 2]))).toBe(true);
  expect(
    await applyOperationResult(s.result("unknown_outcome", { result: { exitCode: null } })),
  ).toEqual({ written: true });
  await db.inspect.sandboxHost.update({ where: { id: s.host.id }, data: { connectionEpoch: 2 } });
  const sender = { ...s.sender, connectionEpoch: 2 };
  const lost = {
    ...s.result("unknown_outcome", { receipt, result: { outputLost: true } }),
    error: { code: "unknown_outcome" as const, message: "unknown_outcome" },
    sender,
  };
  const outcome = await applyOperationResult(lost);
  expect(outcome).toEqual({ written: true });
  expect(await confirmOperationReceipt({ ...lost, ...outcome })).toMatchObject({
    retireCommand: true,
  });
  expect(await s.page()).toMatchObject({
    state: "UNKNOWN_OUTCOME",
    attempt: 1,
    complete: true,
    truncated: true,
    receivedBytes: 2,
    totalBytes: null,
    nextCursor: "1_2",
    gaps: [],
    chunks: [{ stream: "stdout", offset: 0, data: "AQI=" }],
  });
  expect(await recoverCommandOutput(lost)).toBeNull();
  expect(await acceptFencedBinaryChunk({ ...s.chunk(1, 2, [3]), sender })).toBe(false);
  expect(await db.inspect.sandbox.findUniqueOrThrow({ where: { id: s.sandbox.id } })).toMatchObject(
    { retainedOutputBytes: 2n },
  );
});

it("records lost output under exact historical custody without changing a superseded outcome", async () => {
  const s = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1]))).toBe(true);
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { state: "CANCELLED", errorCode: "superseded", completedAt: new Date() },
  });
  await db.inspect.sandbox.update({
    where: { id: s.sandbox.id },
    data: { generation: 2 },
  });
  await seedAcceptedOperation(db.inspect, {
    data: {
      userId: s.id,
      sandboxId: s.sandbox.id,
      generation: 2,
      kind: "STOP_SANDBOX",
      state: "SUCCEEDED",
      idempotencyKey: "stop",
      requestBodyHash: "b".repeat(64),
      dispatchAttempt: 1,
      dispatchedHostId: s.host.id,
      dispatchedConnectionEpoch: 1,
      result: { state: "stopped" },
    },
  });
  const lost = s.result("unknown_outcome", { receipt, result: { outputLost: true } });
  const outcome = await applyOperationResult(lost);
  expect(outcome.written).toBe(false);
  const confirmation = await confirmOperationReceipt({ ...lost, ...outcome });
  expect(confirmation).toMatchObject({ cleanupGeneration: 2 });
  expect(await s.page()).toMatchObject({
    state: "CANCELLED",
    complete: true,
    truncated: true,
    totalBytes: null,
    receivedBytes: 1,
  });
  // A lost confirmation can be returned again under this same exact binding.
  expect(await confirmOperationReceipt({ ...lost, ...outcome })).toEqual(confirmation);
});

it("recovers an old interim UNKNOWN and retains its prefix across maintenance", async () => {
  const s = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1]))).toBe(true);
  expect(
    await applyOperationResult(s.result("unknown_outcome", { result: { exitCode: null } })),
  ).toEqual({ written: true });
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { completedAt: new Date("2020-01-01") },
  });
  const signal = new AbortController().signal;
  await purgeDeletedSandboxOutput("", signal);
  await sweepCommandOutputPressure("", signal);
  expect(await recoverCommandOutput(s.result("unknown_outcome", { receipt }))).toEqual([1, 1]);
  expect(await acceptFencedBinaryChunk(s.chunk(1, 1, [2]))).toBe(true);
  expect(await s.page()).toMatchObject({ receivedBytes: 2, retainedBytes: 2, expiresAt: null });
});

it("stale-generation output is fenced and writes no rows", async () => {
  const s = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1]))).toBe(true);
  await db.inspect.sandbox.update({ where: { id: s.sandbox.id }, data: { generation: 2 } });
  expect(await acceptFencedBinaryChunk(s.chunk(1, 1, [2]))).toBe(false);
  const header = (await s.rows()).header;
  expect(header).toMatchObject({ receivedEnd: 1n, nextSequence: 1 });
  expect((await s.rows()).segments).toBe(1);
});

it("retains the exact head and tail of a >1 MiB run in real PostgreSQL within bounded rows", async () => {
  const s = await seed();
  const frame = 8192;
  const produced = 1.25 * 1024 * 1024;
  let sequence = 0;
  for (let offset = 0; offset < produced; offset += frame) {
    const body = Array.from({ length: frame }, (_, i) => (offset + i) % 251);
    const input = s.chunk(sequence, offset, body, {
      flags: sequence % 2 ? { stderr: true } : { stdout: true },
    });
    sequence++;
    expect(await acceptFencedBinaryChunk(input)).toBe(true);
  }
  expect(
    await applyOperationResult(
      s.result("succeeded", { receipt, result: { exitCode: 0, outputBytes: produced } }),
    ),
  ).toEqual({ written: true });
  const { header, segments } = await s.rows();
  expect(header).toMatchObject({ headBytes: 256 * 1024, tailBytes: 768 * 1024 });
  expect(segments).toBe(128);
  const bytes: Buffer[] = [];
  const gaps: { start: number; end: number }[] = [];
  let cursor: string | undefined;
  for (let pages = 0; ; pages++) {
    expect(pages).toBeLessThan(40);
    const next = await s.page(cursor);
    for (const chunk of next.chunks) {
      expect(chunk.stream).toBe(Math.floor(chunk.offset / frame) % 2 ? "stderr" : "stdout");
      bytes.push(Buffer.from(chunk.data, "base64"));
    }
    gaps.push(...next.gaps);
    cursor = next.nextCursor;
    if (!next.hasMore) break;
  }
  const tailStart = produced - 768 * 1024;
  expect(gaps).toEqual([{ start: 256 * 1024, end: tailStart }]);
  const expected = Buffer.from(
    [
      ...Array.from({ length: 256 * 1024 }, (_, i) => i),
      ...Array.from({ length: 768 * 1024 }, (_, i) => tailStart + i),
    ].map((offset) => offset % 251),
  );
  expect(Buffer.concat(bytes).equals(expected)).toBe(true);
});

it("retains completed output across age and stop, cleans it on confirmed destroy, and fences reads", async () => {
  const s = await seed();
  const other = await seed();
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1]))).toBe(true);
  expect(await acceptFencedBinaryChunk(other.chunk(0, 0, [2]))).toBe(true);
  expect(
    await applyOperationResult(
      s.result("failed", { receipt, result: { exitCode: 2, outputBytes: 1 } }),
    ),
  ).toEqual({ written: true });
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { completedAt: new Date("2020-01-01") },
  });
  await db.inspect.sandbox.update({ where: { id: s.sandbox.id }, data: { state: "STOPPED" } });
  await purgeDeletedSandboxOutput("", new AbortController().signal);
  expect(await s.page()).toMatchObject({ retainedBytes: 1, expiresAt: null, exitCode: 2 });
  await db.inspect.sandbox.update({ where: { id: s.sandbox.id }, data: { state: "DELETED" } });
  await expect(s.page()).rejects.toMatchObject({ code: "NOT_FOUND" });
  expect((await s.rows()).segments).toBe(1);
  await purgeDeletedSandboxOutput("", new AbortController().signal);
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  expect((await other.rows()).segments).toBe(1);
  expect(await db.inspect.sandbox.findUniqueOrThrow({ where: { id: s.sandbox.id } })).toMatchObject(
    { retainedOutputBytes: 0n },
  );
});

it("releases a replaced attempt charge and keeps output through cancellation", async () => {
  const s = await seed();
  const owner = await seedMintSession(db.inspect, { kind: "session" as const, ownerId: s.id });
  const { cancelAction } = await import("@wssp/api/sandbox/process-controls");
  await acceptFencedBinaryChunk(s.chunk(0, 0, [1, 2, 3]));
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { dispatchAttempt: 2, acceptedAttempt: 2 },
  });
  const oldCursor = (await s.page()).nextCursor;
  expect(await acceptFencedBinaryChunk({ ...s.chunk(0, 0, [4], { attempt: 2 }), attempt: 2 })).toBe(
    true,
  );
  expect(await s.page(oldCursor)).toMatchObject({ reset: true, retainedBytes: 1 });
  const cancel = await cancelAction(owner, {
    operationId: s.operation.id,
    idempotencyKey: randomUUID(),
  });
  expect(cancel.state).toBe("CANCEL_REQUESTED");
  const drained = { ...s.chunk(1, 1, [5], { attempt: 2 }), attempt: 2 };
  expect(await acceptFencedBinaryChunk(drained)).toBe(true);
  expect(
    await applyOperationResult({
      ...s.result("cancelled", { receipt }),
      attempt: 2,
      result: commandResultFixture(
        { ...s.operation, dispatchAttempt: 2 },
        { exitCode: null, outputBytes: 2 },
      ),
      error: { code: "cancelled", message: "Cancelled." },
    }),
  ).toEqual({ written: true });
  expect(await s.page()).toMatchObject({ state: "CANCELLED", retainedBytes: 2, totalBytes: 2 });
  expect(await db.inspect.sandbox.findUniqueOrThrow({ where: { id: s.sandbox.id } })).toMatchObject(
    { retainedOutputBytes: 2n },
  );
});

it("rejects legacy purged output only with recorded nonzero byte evidence", async () => {
  const s = await seed();
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { state: "SUCCEEDED", result: { exitCode: 0, outputBytes: 0 } },
  });
  expect(await s.page()).toMatchObject({ chunks: [], retainedBytes: 0, complete: true });
  await db.inspect.sandboxOperation.update({
    where: { id: s.operation.id },
    data: { result: { exitCode: 0, outputBytes: 9 } },
  });
  await expect(s.page("1_9")).rejects.toMatchObject({
    status: 410,
    data: { code: "OUTPUT_EXPIRED", evicted: false },
  });
});

it("counts concurrent ingress once, then evicts the oldest inactive output on pressure", async () => {
  const s = await seed();
  const cap = BigInt(SANDBOX_OUTPUT_RETENTION_BYTES);
  const seedVictim = async (bytes: number, year: number) => {
    const victim = await seedAcceptedOperation(db.inspect, {
      data: {
        userId: s.id,
        sandboxId: s.sandbox.id,
        kind: "RUN_COMMAND",
        state: "UNKNOWN_OUTCOME",
        generation: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "a".repeat(64),
        completedAt: new Date(Date.UTC(year, 0, 1)),
        dispatchAttempt: 1,
        dispatchedHostId: s.host.id,
        dispatchedConnectionEpoch: 1,
      },
    });
    await db.inspect.sandboxCommandOutput.create({
      data: {
        id: victim.id,
        sandboxId: s.sandbox.id,
        createdAt: new Date(Date.UTC(year, 0, 1)),
        attempt: 1,
        headBytes: bytes,
        headSegments: 1,
        nextSequence: 1,
        receivedEnd: BigInt(bytes),
        Segments: {
          create: {
            tail: false,
            startOffset: 0n,
            endOffset: BigInt(bytes),
            bytes: new Uint8Array(bytes),
            stderrMask: new Uint8Array(Math.ceil(bytes / 8)),
          },
        },
      },
    });
    return victim;
  };
  const older = await seedVictim(2, 2020);
  const newer = await seedVictim(1, 2021);
  // Model an already-filled sandbox; the test only loads the small pressure delta and victims.
  await db.inspect.sandbox.update({
    where: { id: s.sandbox.id },
    data: { retainedOutputBytes: cap },
  });
  const frame = s.chunk(0, 0, [7, 8]);
  expect(
    await Promise.all([acceptFencedBinaryChunk(frame), acceptFencedBinaryChunk(frame)]),
  ).toEqual([true, true]);
  expect(await db.inspect.sandbox.findUniqueOrThrow({ where: { id: s.sandbox.id } })).toMatchObject(
    { retainedOutputBytes: cap },
  );
  const header = (id: string) =>
    db.inspect.sandboxCommandOutput.findUniqueOrThrow({ where: { id } });
  expect(await header(older.id)).toMatchObject({ evictedAt: expect.any(Date), headBytes: 0 });
  expect(await header(newer.id)).toMatchObject({ evictedAt: null, headBytes: 1 });
  expect((await s.rows()).header).toMatchObject({ evictedAt: null, headBytes: 2 });
  expect(
    await db.inspect.sandboxCommandOutputSegment.count({ where: { outputId: older.id } }),
  ).toBe(0);
  await expect(
    readCommandOutputPage({ ownerId: s.id, operationId: older.id, cursor: "1_2" }),
  ).rejects.toMatchObject({ status: 410, data: { code: "OUTPUT_EXPIRED", evicted: true } });
  const evictedFrame = {
    ...s.chunk(1, 2, [9]),
    operationId: older.id,
    output: { ...s.chunk(1, 2, [9]).output, streamId: older.id, operationId: older.id },
  };
  expect(await acceptFencedBinaryChunk(evictedFrame)).toBe(true);
  expect(await header(older.id)).toMatchObject({ evictedAt: expect.any(Date), headBytes: 0 });
});

it.each(["seal", "restart loss", "new attempt"] as const)(
  "keeps the evicted output cursor durable through %s",
  async (ending) => {
    const s = await seed();
    const first = s.chunk(0, 0, [1, 2]);
    expect(await acceptFencedBinaryChunk(first)).toBe(true);
    expect(
      await applyOperationResult(s.result("unknown_outcome", { result: { exitCode: null } })),
    ).toEqual({ written: true });
    const beforeEviction = (await s.rows()).header!;
    // Model a full sandbox with one older eligible window to debit.
    await db.inspect.sandbox.update({
      where: { id: s.sandbox.id },
      data: { retainedOutputBytes: capBytes + 2n },
    });
    await sweepCommandOutputPressure("", new AbortController().signal);
    const expired = { status: 410, data: { code: "OUTPUT_EXPIRED", evicted: true } };
    const assertTombstone = async (cursor: Record<string, unknown>) => {
      const rows = await s.rows();
      expect(rows.segments).toBe(0);
      expect(rows.header).toMatchObject({
        evictedAt: expect.any(Date),
        headBytes: 0,
        tailBytes: 0,
        headSegments: 0,
        tailSegments: 0,
        ...cursor,
      });
      expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes });
      await expect(s.page("1_2")).rejects.toMatchObject(expired);
      return rows.header!;
    };
    const tombstone = await assertTombstone({
      attempt: 1,
      nextSequence: 1,
      receivedEnd: 2n,
      recent: beforeEviction.recent,
    });
    const next = s.chunk(1, 2, [3]);
    expect(await acceptFencedBinaryChunk(next)).toBe(true);
    expect(await acceptFencedBinaryChunk(first)).toBe(true);
    await expect(acceptFencedBinaryChunk(s.chunk(1, 2, [9]))).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(acceptBatch(s, [s.chunk(2, 4, [9])])).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    expect(await acceptBatch(s, [s.chunk(2, 3, [4])], { current: () => false })).toBe(false);
    const afterSingle = await assertTombstone({
      evictedAt: tombstone.evictedAt,
      nextSequence: 2,
      receivedEnd: 3n,
    });
    expect(afterSingle.recent).toMatchObject([{ sequence: 0 }, { sequence: 1 }]);

    await db.inspect.sandboxHost.update({ where: { id: s.host.id }, data: { connectionEpoch: 2 } });
    const sender = { ...s.sender, connectionEpoch: 2 };
    const evidence = { ...s.result("unknown_outcome", { receipt }), sender };
    expect(await recoverCommandOutput(evidence)).toEqual([2, 3]);
    const gap = s.chunk(2, 5, [], { gapStart: 3 });
    const suffix = s.chunk(3, 5, [6]);
    const recover = (...frames: ChunkInput[]) =>
      acceptFencedOutputBatch({
        sender,
        operationId: s.operation.id,
        generation: 1,
        attempt: 1,
        frames: frames.map(({ output: metadata, body }) => ({ metadata, body })),
        current: () => true,
        recovery: evidence,
      });
    expect(await recover(next, gap, suffix)).toBe(true);
    expect(await recoverCommandOutput(evidence)).toEqual([4, 6]);
    const advanced = await assertTombstone({ nextSequence: 4, receivedEnd: 6n, totalBytes: null });

    if (ending === "restart loss") {
      const lost = {
        ...evidence,
        result: { outputLost: true },
        error: { code: "unknown_outcome" as const, message: "unknown_outcome" },
      };
      const outcome = await applyOperationResult(lost);
      expect(outcome).toEqual({ written: true });
      expect(await confirmOperationReceipt({ ...lost, ...outcome })).toMatchObject({
        retireCommand: true,
      });
      expect(await recoverCommandOutput(evidence)).toBeNull();
      expect(await recover(s.chunk(4, 6, [7]))).toBe(false);
      expect(await assertTombstone({ nextSequence: 4, receivedEnd: 6n, totalBytes: null })).toEqual(
        advanced,
      );
      return;
    }

    const seal = (outputBytes: number, state = "succeeded") =>
      applyOperationResult({
        ...s.result(state, {
          receipt,
          result: { exitCode: state === "succeeded" ? 0 : null, outputBytes },
        }),
        sender,
      });
    expect(await seal(7)).toEqual({ written: false, outputPending: true });
    expect(await recoverCommandOutput(evidence)).toEqual([4, 6]);
    expect(await seal(6, ending === "seal" ? "succeeded" : "unknown_outcome")).toEqual({
      written: true,
    });
    expect(await recoverCommandOutput(evidence)).toBeNull();
    await assertTombstone({ nextSequence: 4, receivedEnd: 6n, totalBytes: 6n });
    if (ending === "seal") return;

    // Model an authorized new dispatch, with all normal relay admission checks.
    await db.inspect.sandboxOperation.update({
      where: { id: s.operation.id },
      data: {
        state: "RUNNING",
        dispatchAttempt: 2,
        acceptedAttempt: 2,
        dispatchedConnectionEpoch: 2,
      },
    });
    expect(await recover(first)).toBe(false);
    expect(
      await acceptFencedBinaryChunk({ ...s.chunk(0, 0, [7], { attempt: 2 }), attempt: 2, sender }),
    ).toBe(true);
    await assertTombstone({
      evictedAt: tombstone.evictedAt,
      attempt: 2,
      nextSequence: 1,
      receivedEnd: 1n,
      totalBytes: null,
      recent: [{ sequence: 0 }],
    });
  },
);

it("C26 output of a permanently superseded command reports completion", async () => {
  const s = await seed(); // still RUNNING
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [1, 2]))).toBe(true);
  // A failed stop/kill retired this sandbox generation: no byte of this
  // dispatch can ever commit again, so the truncated output is complete.
  await db.inspect.sandbox.update({ where: { id: s.sandbox.id }, data: { generation: 2 } });
  expect(await acceptFencedBinaryChunk(s.chunk(1, 2, [3]))).toBe(false);
  expect(await s.page()).toMatchObject({ receivedBytes: 2, complete: true, totalBytes: null });
});

const windowBytes = 1024 * 1024;
const capBytes = BigInt(SANDBOX_OUTPUT_RETENTION_BYTES);

/** Seed committed windows with exact segment lengths and the same charge as
 * the migration backfill, without thousands of relay round trips. */
async function seedWindows(
  s: Seeded,
  count: number,
  bytes: number,
  createdAt: Date,
  state: "RUNNING" | "SUCCEEDED" = "SUCCEEDED",
) {
  const ids = Array.from({ length: count }, () => randomUUID()).sort();
  const headBytes = Math.min(bytes, OUTPUT_HEAD_BYTES);
  const tailBytes = bytes - headBytes;
  // Zero-byte fixtures here are already-evicted tombstones.
  const evictedAt = bytes === 0 ? createdAt : null;
  await db.inspect.$transaction(async (tx) => {
    await tx.sandboxOperation.createMany({
      data: ids.map((id) => ({
        id,
        userId: s.id,
        sandboxId: s.sandbox.id,
        kind: "RUN_COMMAND",
        state,
        generation: 1,
        idempotencyKey: id,
        requestBodyHash: s.operation.requestBodyHash,
        requestDigestScheme: s.operation.requestDigestScheme,
        digestContext: {},
        createdAt,
        completedAt: state === "SUCCEEDED" ? new Date() : null,
      })),
    });
    await tx.sandboxCommandOutput.createMany({
      data: ids.map((id) => ({
        id,
        sandboxId: s.sandbox.id,
        attempt: 1,
        receivedEnd: BigInt(bytes),
        headBytes,
        tailBytes,
        headSegments: Math.ceil(headBytes / 8192),
        tailSegments: Math.ceil(tailBytes / 8192),
        createdAt,
        evictedAt,
      })),
    });
    await tx.$executeRaw`
      INSERT INTO sandbox_command_stream_segment
        (id, "outputId", tail, "startOffset", "endOffset", bytes, "stderrMask")
      SELECT h.id || ':' || start, h.id, start >= ${OUTPUT_HEAD_BYTES}, start, start + length,
        decode(repeat('00', length), 'hex'), decode(repeat('00', (length + 7) / 8), 'hex')
      FROM sandbox_command_stream h
      CROSS JOIN LATERAL generate_series(0, h."headBytes" + h."tailBytes" - 1, 8192) AS offsets(start)
      CROSS JOIN LATERAL (SELECT LEAST(8192, h."headBytes" + h."tailBytes" - start) AS length) piece
      WHERE h.id = ANY(${ids}::text[])`;
    await tx.sandbox.update({
      where: { id: s.sandbox.id },
      data: { retainedOutputBytes: { increment: BigInt(count * bytes) } },
    });
  });
  return ids;
}

function retainedBytes(s: Seeded) {
  return db.inspect.sandbox.findUniqueOrThrow({
    where: { id: s.sandbox.id },
    select: { retainedOutputBytes: true },
  });
}

function evictedIds(ids: string[]) {
  return db.inspect.sandboxCommandOutput
    .findMany({
      where: { id: { in: ids }, evictedAt: { not: null } },
      select: { id: true },
      orderBy: { id: "asc" },
    })
    .then((rows) => rows.map(({ id }) => id));
}

it.each(["STOPPED", "DELETED"] as const)(
  "sweeps seeded pressure for an idle sandbox in state %s only if it is extant",
  async (state) => {
    const s = await seed();
    const ids = await seedWindows(s, 65, windowBytes, new Date("2020-01-01"));
    await db.inspect.sandbox.update({ where: { id: s.sandbox.id }, data: { state } });
    const signal = new AbortController().signal;
    await sweepCommandOutputPressure("", signal);
    if (state === "DELETED") {
      expect(await evictedIds(ids)).toEqual([]);
      expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: 65n * BigInt(windowBytes) });
      await purgeDeletedSandboxOutput("", signal);
      expect(await db.inspect.sandboxCommandOutput.count({ where: { id: { in: ids } } })).toBe(0);
      expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: 0n });
    } else {
      expect(await evictedIds(ids)).toEqual(ids.slice(0, 1));
      expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes });
    }
  },
);

it("keeps active windows and resumes pressure after reconnect settles a command UNKNOWN", async () => {
  const s = await seed();
  const active = await seedWindows(s, 64, windowBytes, new Date("2020-01-01"), "RUNNING");
  expect(await acceptFencedBinaryChunk(s.chunk(0, 0, [7]))).toBe(true);
  const signal = new AbortController().signal;
  await sweepCommandOutputPressure("", signal);
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes + 1n });
  expect(await evictedIds([...active, s.operation.id])).toEqual([]);

  await db.inspect.sandboxHost.update({ where: { id: s.host.id }, data: { connectionEpoch: 2 } });
  expect(await finishHostReconciliation({ ...s.sender, connectionEpoch: 2 })).toBe(true);
  expect(
    await db.inspect.sandboxOperation.findUniqueOrThrow({ where: { id: s.operation.id } }),
  ).toMatchObject({ state: "UNKNOWN_OUTCOME" });
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes + 1n });
  await sweepCommandOutputPressure("", signal);
  expect(await evictedIds([...active, s.operation.id])).toEqual([s.operation.id]);
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes });
  await expect(s.page("1_1")).rejects.toMatchObject({
    status: 410,
    data: { code: "OUTPUT_EXPIRED", evicted: true },
  });
});

it("bounds the charged horizon before eligibility and retries it after settlement", async () => {
  const s = await seed();
  const active = await seedWindows(s, 513, 1, new Date("2020-01-01"), "RUNNING");
  const newer = await seedWindows(s, 64, windowBytes, new Date("2021-01-01"));
  const signal = new AbortController().signal;
  const sweep = () => sweepCommandOutputPressure("", signal);

  await sweep();
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes + 513n });
  expect(await evictedIds([...active, ...newer])).toEqual([]);

  await db.inspect.sandboxOperation.updateMany({
    where: { id: { in: active } },
    data: { state: "SUCCEEDED", completedAt: new Date() },
  });
  await db.inspect.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT id FROM sandbox_mutation_operation WHERE id = ${active[0]} FOR UPDATE`;
    await sweep();
    expect(await evictedIds(active)).toEqual(active.slice(1, 129));
  });
  await sweep();
  expect(await evictedIds(active)).toEqual(active.slice(0, 256));
  expect(await evictedIds(newer)).toEqual([]);
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes + 257n });
});

it("caps ingress reclamation at one victim batch and resumes past tombstones", async () => {
  const s = await seed();
  const tombstones = await seedWindows(s, 150, 0, new Date("2020-01-01"));
  const tiny = await seedWindows(s, 132, 1, new Date("2021-01-01"));
  const full = await seedWindows(s, 63, windowBytes, new Date("2022-01-01"));
  const rest = await seedWindows(s, 1, windowBytes - tiny.length, new Date("2022-01-02"));
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes });

  expect(
    await acceptFencedBinaryChunk(
      s.chunk(
        0,
        0,
        Array.from(tiny, () => 7),
      ),
    ),
  ).toBe(true);
  expect(await evictedIds(tiny)).toEqual(tiny.slice(0, 128));
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes + 4n });
  await sweepCommandOutputPressure("", new AbortController().signal);
  expect(await evictedIds(tiny)).toEqual(tiny);
  expect(await evictedIds(tombstones)).toEqual(tombstones);
  expect(await evictedIds([...full, ...rest, s.operation.id])).toEqual([]);
  expect(await retainedBytes(s)).toEqual({ retainedOutputBytes: capBytes });
  expect((await s.rows()).header).toMatchObject({
    sandboxId: s.sandbox.id,
    headBytes: tiny.length,
  });
});

// ── D3b: batched admission and negotiated chunk sizes ──

type Seeded = Awaited<ReturnType<typeof seed>>;
type ChunkInput = ReturnType<Seeded["chunk"]>;

function acceptBatch(
  s: Seeded,
  inputs: readonly ChunkInput[],
  options: { outputChunkBytes?: number; current?: () => boolean } = {},
) {
  return acceptFencedOutputBatch({
    sender: s.sender,
    operationId: s.operation.id,
    generation: inputs[0]?.generation ?? 1,
    attempt: inputs[0]?.attempt ?? 1,
    frames: inputs.map((input) => ({ metadata: input.output, body: input.body })),
    outputChunkBytes: options.outputChunkBytes,
    current: options.current ?? (() => true),
  });
}

/** Every stored row of one output, ids and owner keys left out. */
async function storedRows(operationId: string) {
  const header = await db.inspect.sandboxCommandOutput.findUniqueOrThrow({
    where: { id: operationId },
    select: {
      attempt: true,
      nextSequence: true,
      receivedEnd: true,
      totalBytes: true,
      headBytes: true,
      tailBytes: true,
      headSegments: true,
      tailSegments: true,
      recent: true,
    },
  });
  const segments = await db.inspect.sandboxCommandOutputSegment.findMany({
    where: { outputId: operationId },
    orderBy: { startOffset: "asc" },
    select: { tail: true, startOffset: true, endOffset: true, bytes: true, stderrMask: true },
  });
  return {
    header,
    segments: segments.map((row) => ({
      ...row,
      bytes: Buffer.from(row.bytes).toString("hex"),
      stderrMask: Buffer.from(row.stderrMask).toString("hex"),
    })),
  };
}

/** A varied stream: sizes up to `max`, both streams, a declared gap, crossing
 * the 256 KiB head boundary; `replayAt` repeats one chunk verbatim. */
function workload(s: Seeded, total: number, max: number) {
  const inputs: ChunkInput[] = [];
  let offset = 0;
  for (let sequence = 0; offset < total; sequence++) {
    const length = sequence % 5 === 3 ? 100 + sequence : max;
    const gap = sequence === 7 ? 1000 : 0;
    const body = Array.from({ length }, (_, i) => (offset + gap + i) % 251);
    inputs.push(
      s.chunk(sequence, offset + gap, body, {
        flags: sequence % 3 ? { stdout: true } : { stderr: true },
        ...(gap ? { gapStart: offset } : {}),
      }),
    );
    // The stored chunk keeps its stream bit too.
    offset += gap + length;
  }
  return inputs;
}

it("D3b a batch of queued chunks costs one transaction and stores byte-identical rows", async () => {
  const single = await seed();
  const batched = await seed();
  const singles = workload(single, 300 * 1024, 8192);
  const batches = workload(batched, 300 * 1024, 8192);
  // An exact retransmit inside a batch is acknowledged without storing twice.
  batches.splice(5, 0, batches[4]!);
  transactions.count = 0;
  for (const input of singles) expect(await acceptFencedBinaryChunk(input)).toBe(true);
  expect(transactions.count).toBe(singles.length);
  transactions.count = 0;
  for (let at = 0; at < batches.length; at += 16)
    expect(await acceptBatch(batched, batches.slice(at, at + 16))).toBe(true);
  expect(transactions.count).toBe(Math.ceil(batches.length / 16));
  expect(await storedRows(batched.operation.id)).toEqual(await storedRows(single.operation.id));
  const [a, b] = [await single.page(), await batched.page()];
  expect({ ...b, operationId: a.operationId }).toEqual(a);
});

it("D3b 64 KiB chunks are stored as the same 8 KiB segments as 8 KiB chunks, tail eviction included", async () => {
  const small = await seed();
  const large = await seed();
  const produced = 1.25 * 1024 * 1024;
  const block = 64 * 1024;
  const flags = (offset: number) =>
    Math.floor(offset / block) % 2 ? { stderr: true } : { stdout: true };
  const bytes = (offset: number, length: number) =>
    Array.from({ length }, (_, i) => (offset + i) % 253);
  for (let offset = 0, sequence = 0; offset < produced; offset += 8192, sequence++)
    expect(
      await acceptFencedBinaryChunk(
        small.chunk(sequence, offset, bytes(offset, 8192), { flags: flags(offset) }),
      ),
    ).toBe(true);
  const largeInputs: ChunkInput[] = [];
  for (let offset = 0, sequence = 0; offset < produced; offset += block, sequence++)
    largeInputs.push(large.chunk(sequence, offset, bytes(offset, block), { flags: flags(offset) }));
  // Half one at a time, half in one bounded batch.
  for (const input of largeInputs.slice(0, 10))
    expect(await acceptFencedBinaryChunk({ ...input, outputChunkBytes: block })).toBe(true);
  expect(await acceptBatch(large, largeInputs.slice(10), { outputChunkBytes: block })).toBe(true);
  const [a, b] = [await storedRows(small.operation.id), await storedRows(large.operation.id)];
  expect(b.segments).toEqual(a.segments);
  expect(b.segments).toHaveLength(128);
  const counters = ({ header }: typeof a) => ({
    ...header,
    nextSequence: undefined,
    recent: undefined,
  });
  expect(counters(b)).toEqual(counters(a));
  // An explicitly negotiated 8 KiB ceiling refuses a larger chunk.
  const bounded = await seed();
  await expect(
    acceptFencedBinaryChunk({
      ...bounded.chunk(0, 0, bytes(0, 8193), { flags: { stdout: true } }),
      outputChunkBytes: 8192,
    }),
  ).rejects.toThrow();
  expect(await bounded.rows()).toEqual({ header: null, segments: 0 });
});

it("D3b a batch commits whole or not at all: authority, fence and protocol refusals write nothing", async () => {
  const s = await seed();
  const inputs = [0, 1, 2, 3].map((n) => s.chunk(n, n, [n]));
  // The connection's authority ticket went stale before commit.
  let checks = 0;
  expect(
    await acceptBatch(s, inputs, {
      current: () => {
        checks += 1;
        return false;
      },
    }),
  ).toBe(false);
  expect(checks).toBe(1);
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  // A frame of another attempt never joins the batch.
  expect(
    await acceptBatch(s, [
      inputs[0]!,
      { ...inputs[1]!, output: { ...inputs[1]!.output, attempt: 2 } },
    ]),
  ).toBe(false);
  // A wrong sender epoch fails the shared fence.
  expect(await acceptBatch({ ...s, sender: { ...s.sender, connectionEpoch: 2 } }, inputs)).toBe(
    false,
  );
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  // An invalid cursor in the middle rolls back the chunks before it…
  await expect(acceptBatch(s, [inputs[0]!, inputs[1]!, inputs[3]!])).rejects.toThrow();
  expect(await s.rows()).toEqual({ header: null, segments: 0 });
  // …and the per-chunk replay the caller then runs keeps exactly the prefix.
  expect(await acceptFencedBinaryChunk(inputs[0]!)).toBe(true);
  expect(await acceptFencedBinaryChunk(inputs[1]!)).toBe(true);
  await expect(acceptFencedBinaryChunk(inputs[3]!)).rejects.toThrow();
  expect((await s.rows()).header).toMatchObject({ receivedEnd: 2n, nextSequence: 2 });
  // A sealed watermark refuses a batch exactly as it refuses one chunk.
  expect(
    await applyOperationResult(
      s.result("succeeded", { receipt, result: { exitCode: 0, outputBytes: 2 } }),
    ),
  ).toEqual({ written: true });
  expect(await acceptBatch(s, [inputs[2]!, inputs[3]!])).toBe(false);
  expect((await s.rows()).header).toMatchObject({ receivedEnd: 2n, totalBytes: 2n });
});

it("D3b micro-benchmark: fenced output admission, per chunk vs batched vs 64 KiB", async () => {
  const total = 1024 * 1024;
  const run = async (label: string, size: number, batch: number) => {
    const s = await seed();
    const inputs: ChunkInput[] = [];
    for (let offset = 0, sequence = 0; offset < total; offset += size, sequence++)
      inputs.push(
        s.chunk(
          sequence,
          offset,
          Array.from({ length: size }, (_, i) => i % 251),
        ),
      );
    const started = performance.now();
    for (let at = 0; at < inputs.length; at += batch)
      if (batch === 1)
        expect(await acceptFencedBinaryChunk({ ...inputs[at]!, outputChunkBytes: size })).toBe(
          true,
        );
      else
        expect(await acceptBatch(s, inputs.slice(at, at + batch), { outputChunkBytes: size })).toBe(
          true,
        );
    const seconds = (performance.now() - started) / 1000;
    const result = {
      label,
      chunksPerSecond: Math.round(inputs.length / seconds),
      kibPerSecond: Math.round(total / 1024 / seconds),
    };
    console.info("[D3b bench]", JSON.stringify(result));
    return result;
  };
  const perChunk = await run("8 KiB, one transaction per chunk", 8192, 1);
  const batched = await run("8 KiB, batches of 4 (one window)", 8192, 4);
  await run("8 KiB, batches of 16", 8192, 16);
  await run("64 KiB, one transaction per chunk", 65536, 1);
  const large = await run("64 KiB, batches of 4 (one window)", 65536, 4);
  // Throughput direction only; absolute numbers depend on the machine.
  expect(batched.kibPerSecond).toBeGreaterThan(perChunk.kibPerSecond);
  expect(large.kibPerSecond).toBeGreaterThan(perChunk.kibPerSecond);
});
