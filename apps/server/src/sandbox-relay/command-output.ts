import { ORPCError } from "@orpc/server";
import {
  type CommandOutputChunk,
  OUTPUT_CHUNK_MAX_BYTES,
  purgeDeletedSandboxOutput,
  sweepCommandOutputPressure,
} from "@wssp/api/sandbox/command-output";
import { sweepOperationResults } from "@wssp/api/sandbox/operation-results";
import { pruneDeletedSandboxOutbox } from "@wssp/api/sandbox/outbox-retention";
import { safeErrorLog } from "@wssp/api/sandbox/sensitive-errors";
import type { StreamBinaryMetadata } from "./protocol.js";

/**
 * The output chunk ceiling a hello negotiates (D3b): a daemon offering
 * `maxOutputChunkBytes` gets `min(offer, OUTPUT_CHUNK_MAX_BYTES)`; one that
 * offers nothing keeps the historical 8 KiB and is never told a ceiling.
 */
export function negotiatedOutputChunkBytes(offer: number): number {
  return Math.min(offer, OUTPUT_CHUNK_MAX_BYTES);
}

/**
 * Relay metadata → durable output chunk. The bytes themselves are stored by
 * `appendCommandOutput` inside the fenced relay transaction, so they become
 * visible (and acknowledged) only after that transaction commits. `maxBytes`
 * is the ceiling negotiated on the sending connection.
 */
export function commandOutputChunk(
  m: StreamBinaryMetadata,
  body: Uint8Array,
  maxBytes: number = OUTPUT_CHUNK_MAX_BYTES,
): CommandOutputChunk {
  const { offset, flags } = m;
  if (
    m.streamId !== m.operationId ||
    offset === undefined ||
    (body.length === 0 && (m.gapStart === undefined || m.gapStart >= offset)) ||
    body.length > Math.min(maxBytes, OUTPUT_CHUNK_MAX_BYTES) ||
    !Number.isSafeInteger(offset + body.length) ||
    m.type !== "stream.chunk" ||
    m.final ||
    Boolean(flags?.stdout) === Boolean(flags?.stderr) ||
    flags?.fileDownload ||
    flags?.fileUpload ||
    flags?.stdin
  ) {
    throw new ORPCError("BAD_REQUEST", { message: "Invalid command output metadata." });
  }
  return {
    operationId: m.operationId,
    attempt: m.attempt,
    sequence: m.sequence,
    offset,
    ...(m.gapStart === undefined ? {} : { gapStart: m.gapStart }),
    stderr: flags?.stderr === true,
    body,
  };
}

const OUTPUT_RETENTION_SWEEP_MS = 5 * 60_000;
/** Reclaim output pressure, purge DELETED output and maintain results and the outbox. */
export function startCommandOutputRetention(
  signal: AbortSignal,
  intervalMs = OUTPUT_RETENTION_SWEEP_MS,
): () => Promise<void> {
  let running: Promise<unknown> = Promise.resolve();
  let active = false;
  let outputCursor = "";
  let pressureCursor = "";
  let resultOwnerCursor = "";
  let outboxPruneCursor = "";
  const sweep = () => {
    if (active || signal.aborted) return;
    active = true;
    running = (async () => {
      // A failed phase keeps its cursor and leaves the other phases runnable.
      try {
        outputCursor = await purgeDeletedSandboxOutput(outputCursor, signal);
      } catch (error) {
        console.error(
          "[sandbox-relay] deleted output purge failed:",
          safeErrorLog(error, "retention_failed"),
        );
      }
      if (signal.aborted) return;
      try {
        pressureCursor = await sweepCommandOutputPressure(pressureCursor, signal);
      } catch (error) {
        console.error(
          "[sandbox-relay] output pressure sweep failed:",
          safeErrorLog(error, "retention_failed"),
        );
      }
      if (signal.aborted) return;
      try {
        resultOwnerCursor = await sweepOperationResults(resultOwnerCursor, 10, signal);
      } catch (error) {
        console.error(
          "[sandbox-relay] operation result sweep failed:",
          safeErrorLog(error, "retention_failed"),
        );
      }
      if (signal.aborted) return;
      try {
        outboxPruneCursor = (await pruneDeletedSandboxOutbox({ cursor: outboxPruneCursor, signal }))
          .cursor;
      } catch (error) {
        console.error(
          "[sandbox-relay] deleted outbox prune failed:",
          safeErrorLog(error, "retention_failed"),
        );
      }
    })().finally(() => {
      active = false;
    });
  };
  const timer = setInterval(sweep, intervalMs);
  timer.unref();
  const stop = async () => {
    clearInterval(timer);
    signal.removeEventListener("abort", onAbort);
    await running;
  };
  const onAbort = () => void stop();
  if (signal.aborted) void stop();
  else {
    signal.addEventListener("abort", onAbort, { once: true });
    sweep();
  }
  return stop;
}
