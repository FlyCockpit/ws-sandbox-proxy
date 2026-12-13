import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { ORPCError } from "@orpc/server";
import { requestInputRefusal } from "@wssp/api/lib/request-input";
import { authorizeServiceAction, type ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { SERVICE_ACTION_REQUIREMENTS, type ServiceAction } from "@wssp/api/lib/service-scopes";
import { type MCP_TOOLS, type McpToolName } from "@wssp/api/mcp/tool-contracts";
import {
  createSandboxInput,
  createTemplateInput,
  killSandboxInput,
  listDirInput,
  listProcessesInput,
  mkdirInput,
  movePathInput,
  readFileInput,
  reconnectSandboxInput,
  removePathInput,
  runCommandInput,
  setSandboxTimeoutInput,
  statPathInput,
  stopSandboxInput,
  writeStdinInput,
} from "@wssp/api/sandbox/contracts";
import { operationNotFound } from "@wssp/api/sandbox/errors";
import { captureSandbox } from "@wssp/api/sandbox/image-store/captures";
import { getOperationResult } from "@wssp/api/sandbox/operation-results";
import { withOperationWait } from "@wssp/api/sandbox/operation-waiters";
import {
  addPoolMemberInput,
  createPoolInput,
  poolIdInput,
  poolMemberInput,
  updatePoolInput,
  updatePoolMemberInput,
} from "@wssp/api/sandbox/pool-input";
import {
  cancelOperationReceipt,
  mutationOperationReceipt,
  registerTemplateFromAgentReceipt,
  writeStdinReceipt,
} from "@wssp/api/sandbox/sdk-mutations";
import {
  sdkGetOperation,
  sdkGetPool,
  sdkGetSandbox,
  sdkListHosts,
  sdkListPoolMembers,
  sdkListPools,
  sdkListSandboxes,
  sdkListTemplateRevisions,
  sdkListTemplates,
  toHostDto,
} from "@wssp/api/sandbox/sdk-reads";
import {
  cancelHostCommand,
  getHostCommand,
  runHostCommand,
} from "@wssp/api/sandbox/services/host-commands";
import {
  editHostFile,
  listHostDir,
  readHostFile,
  writeHostFile,
} from "@wssp/api/sandbox/services/host-files";
import { queueHostCommand } from "@wssp/api/sandbox/services/host-queued";
import { getHost } from "@wssp/api/sandbox/services/hosts";
import { listCommands } from "@wssp/api/sandbox/services/operation-views";
import {
  addPoolMember,
  createPool,
  deletePool,
  removePoolMember,
  updatePool,
  updatePoolMember,
} from "@wssp/api/sandbox/services/pools";
import {
  createSandbox,
  getCommandOutput,
  killSandbox,
  listDir,
  listProcesses,
  mkdir,
  movePath,
  readFile,
  reconnectSandbox,
  removePath,
  runCommand,
  setSandboxTimeout,
  signalProcess,
  statPath,
  stopSandbox,
} from "@wssp/api/sandbox/services/sandboxes";
import {
  deleteTemplateFromAgent,
  getTemplate,
  retireTemplate,
} from "@wssp/api/sandbox/services/templates";
import type { SetupReceiptRequest } from "@wssp/api/sandbox/setup-receipts";
import {
  closeSandboxTunnel,
  exposeSandboxTunnel,
  getSandboxTunnel,
  updateSandboxTunnelPorts,
} from "@wssp/api/sandbox/tunnels/service";
import { operationOutcome, updateTunnelPortsBodySchema } from "@wssp/sandbox-contracts";
import type { z } from "zod";
import { requestInput } from "../sandbox-api/errors.js";
import { readOperation } from "../sandbox-api/operation-read.js";
import { admitted } from "../sandbox-transfers/http-admission.js";
import { transferStore } from "../sandbox-transfers/runtime.js";

type Input<N extends McpToolName> = z.output<
  Extract<(typeof MCP_TOOLS)[number], { name: N }>["input"]
>;
// callMcpTool has already normalized and validated this tool's input.
function validatedInput<N extends McpToolName>(_name: N, input: unknown): Input<N> {
  return input as Input<N>;
}
async function pause(signal?: AbortSignal) {
  await delay(250, undefined, { signal });
}
async function output(
  p: ServicePrincipal,
  input: { operationId: string; cursor?: string; maxBytes?: number; waitMs: number },
  signal?: AbortSignal,
) {
  return withOperationWait({
    ownerId: p.ownerId,
    operationId: input.operationId,
    waitMs: input.waitMs,
    signal,
    read: () => getCommandOutput(p, input),
    ready: (page) =>
      page.complete || page.hasMore || operationOutcome(page.state) !== "pending"
        ? true
        : page.chunks.length || page.gaps.length || page.reset
          ? "progress"
          : false,
  });
}
async function waitOperation(
  p: ServicePrincipal,
  operationId: string,
  waitMs: number,
  signal?: AbortSignal,
) {
  return withOperationWait({
    ownerId: p.ownerId,
    operationId,
    waitMs,
    signal,
    read: () => sdkGetOperation(p, operationId),
    ready: (operation) => operationOutcome(operation.state) !== "pending",
  });
}
/**
 * A queued file or process operation (file_list, file_stat, ...): with every
 * scope its result read needs (the native `operations.get*Result` gate), wait
 * up to waitMs and return the result; otherwise, or while it is pending or
 * did not succeed, the receipt (with the operation once it could be read).
 */
async function settle(
  p: ServicePrincipal,
  receipt: { operationId: string },
  waitMs: number,
  resultAction: ServiceAction,
  signal?: AbortSignal,
) {
  if (!SERVICE_ACTION_REQUIREMENTS[resultAction].scopes.every((scope) => p.scopes.has(scope)))
    return receipt;
  const operation = await waitOperation(p, receipt.operationId, waitMs, signal);
  return operation.state === "SUCCEEDED"
    ? getOperationResult(p, { operationId: receipt.operationId })
    : { ...receipt, operation };
}
/**
 * All branches call the same credential services as native HTTP; never a session router.
 * Setup writes (pool_create … template_retire) return only the ids they touched
 * and record `receipt` (from `setup-replay.ts`) inside their own transaction;
 * `setup-replay.ts` renders the reply from a fresh read.
 */
export async function dispatchMcpTool(
  p: ServicePrincipal,
  name: McpToolName,
  parsedInput: unknown,
  signal?: AbortSignal,
  receipt?: SetupReceiptRequest,
  onCommittedPoolDelete?: (poolId: string) => void,
): Promise<unknown> {
  if (signal?.aborted) throw new ORPCError("BAD_REQUEST");
  switch (name) {
    case "sandbox_list":
      return sdkListSandboxes(p, validatedInput(name, parsedInput));
    case "sandbox_get":
      return sdkGetSandbox(p, validatedInput(name, parsedInput).id);
    case "sandbox_wait_ready": {
      const i = validatedInput(name, parsedInput),
        end = Date.now() + i.waitMs;
      for (;;) {
        const sandbox = await sdkGetSandbox(p, i.id);
        if (
          !["REQUESTED", "SCHEDULED", "PROVISIONING", "WAITING_FOR_CAPACITY"].includes(
            sandbox.state,
          ) ||
          Date.now() >= end ||
          signal?.aborted
        )
          return sandbox;
        await pause(signal);
      }
    }
    case "sandbox_create": {
      const i = validatedInput(name, parsedInput);
      await createSandbox(p, requestInput(createSandboxInput, i));
      return mutationOperationReceipt(p, i.idempotencyKey!, "sandboxes.create");
    }
    case "sandbox_stop":
      return stopSandbox(p, requestInput(stopSandboxInput, validatedInput(name, parsedInput)));
    case "sandbox_capture": {
      const { idempotencyKey, ...input } = validatedInput(name, parsedInput);
      if (idempotencyKey === undefined)
        throw requestInputRefusal(["idempotencyKey"], "invalid idempotency key", {
          message: "Bad Request",
        });
      return captureSandbox(p, { ...input, idempotencyKey });
    }
    case "sandbox_destroy": {
      const i = validatedInput(name, parsedInput);
      await killSandbox(p, requestInput(killSandboxInput, i));
      return mutationOperationReceipt(p, i.idempotencyKey!, "sandboxes.kill", { sandboxId: i.id });
    }
    case "sandbox_set_timeout": {
      const i = validatedInput(name, parsedInput);
      await setSandboxTimeout(p, requestInput(setSandboxTimeoutInput, i));
      return mutationOperationReceipt(p, i.idempotencyKey!, "sandboxes.setTimeout", {
        sandboxId: i.id,
      });
    }
    case "sandbox_start": {
      const { id, timeoutMs, idempotencyKey } = validatedInput(name, parsedInput);
      // The CLI's `wssp sandbox start`: a cold reconnect, nothing else.
      return reconnectSandbox(
        p,
        requestInput(reconnectSandboxInput, {
          id,
          mode: "cold",
          idempotencyKey,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        }),
      );
    }
    case "operation_get": {
      const i = validatedInput(name, parsedInput);
      return readOperation(p, i.operationId, i.waitMs, signal);
    }
    case "sandbox_tunnel_ports": {
      const i = validatedInput(name, parsedInput);
      const body = requestInput(updateTunnelPortsBodySchema, { add: i.add, remove: i.remove });
      return updateSandboxTunnelPorts(p, {
        id: i.id,
        ...(body.add ? { add: body.add } : {}),
        ...(body.remove ? { remove: body.remove } : {}),
      });
    }
    case "sandbox_tunnel_get":
      return getSandboxTunnel(p, { id: validatedInput(name, parsedInput).id });
    case "sandbox_tunnel_expose": {
      const { id, ports } = validatedInput(name, parsedInput);
      return exposeSandboxTunnel(p, { id, ...(ports ? { ports } : {}) });
    }
    case "sandbox_tunnel_close":
      return closeSandboxTunnel(p, { id: validatedInput(name, parsedInput).id });
    case "command_start": {
      const input = validatedInput(name, parsedInput);
      return runCommand(p, requestInput(runCommandInput, { ...input, detached: true }));
    }
    case "command_run": {
      const { waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = await runCommand(p, requestInput(runCommandInput, i));
      const end = Date.now() + waitMs;
      const pages: unknown[] = [];
      let cursor: string | undefined;
      let bytes = 0;
      for (;;) {
        const page = await output(
          p,
          {
            operationId: receipt.operationId,
            cursor,
            maxBytes: 65_536,
            waitMs: Math.max(0, end - Date.now()),
          },
          signal,
        );
        pages.push(page);
        bytes += Buffer.byteLength(JSON.stringify(page));
        cursor = page.nextCursor ?? undefined;
        if (page.complete && !page.hasMore) {
          const result = await getOperationResult(p, { operationId: receipt.operationId });
          return { ...receipt, output: pages, result, complete: true };
        }
        if (Date.now() >= end || bytes >= 1_048_576 || signal?.aborted)
          return {
            ...receipt,
            output: pages,
            cursor,
            complete: false,
            truncated: bytes >= 1_048_576,
          };
        if (!page.hasMore) await pause(signal);
      }
    }
    case "command_output":
      return output(p, validatedInput(name, parsedInput), signal);
    case "command_stdin": {
      const { idempotencyKey, ...i } = validatedInput(name, parsedInput);
      return writeStdinReceipt(p, {
        ...requestInput(writeStdinInput, i),
        idempotencyKey: idempotencyKey!,
      });
    }
    case "command_cancel": {
      const i = validatedInput(name, parsedInput);
      const target = await authorizeServiceAction(p, "operations.cancel", {
        operationId: i.operationId,
      });
      if (target.operationKind !== "RUN_COMMAND") throw operationNotFound();
      return cancelOperationReceipt(p, { ...i, idempotencyKey: i.idempotencyKey! });
    }
    case "file_read": {
      const { operationId, waitMs, offset, maxBytes, ...i } = validatedInput(name, parsedInput);
      const receipt = operationId
        ? { operationId }
        : await readFile(p, requestInput(readFileInput, i));
      if (!p.scopes.has("operations:read")) return receipt;
      const operation = await waitOperation(p, receipt.operationId, waitMs, signal);
      if (operation.state !== "SUCCEEDED") return { ...receipt, operation };
      return admitted(p, async () => {
        const source = await transferStore().downloadSource(p, receipt.operationId);
        try {
          const bytes = await source.read(
            offset,
            Math.max(0, Math.min(maxBytes, source.size - offset)),
          );
          source.delivered(offset, bytes.length);
          return {
            ...receipt,
            contentBase64: Buffer.from(bytes).toString("base64"),
            offset,
            size: source.size,
            truncated: offset + bytes.length < source.size,
          };
        } finally {
          source.close();
        }
      });
    }
    case "file_list": {
      const { operationId, waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = operationId
        ? { operationId }
        : await listDir(p, requestInput(listDirInput, i));
      return settle(p, receipt, waitMs, "operations.getFileResult", signal);
    }
    case "file_stat": {
      const { operationId, waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = operationId
        ? { operationId }
        : await statPath(p, requestInput(statPathInput, i));
      return settle(p, receipt, waitMs, "operations.getFileResult", signal);
    }
    case "file_mkdir": {
      const { waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = await mkdir(p, requestInput(mkdirInput, i));
      return settle(p, receipt, waitMs, "operations.getFileMutationResult", signal);
    }
    case "file_remove": {
      const { waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = await removePath(p, requestInput(removePathInput, i));
      return settle(p, receipt, waitMs, "operations.getFileMutationResult", signal);
    }
    case "file_move": {
      const { waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = await movePath(p, requestInput(movePathInput, i));
      return settle(p, receipt, waitMs, "operations.getRenameResult", signal);
    }
    case "process_list": {
      const { operationId, waitMs, all, ...i } = validatedInput(name, parsedInput);
      if (all === true) return listCommands(p, { id: i.id, limit: i.limit, cursor: i.cursor });
      if (operationId) {
        const target = await authorizeServiceAction(p, "operations.getCommandResult", {
          operationId,
        });
        if (target.operationKind !== "LIST_PROCESSES" || target.sandboxId !== i.id)
          throw operationNotFound();
      }
      const receipt = operationId
        ? { operationId }
        : await listProcesses(p, requestInput(listProcessesInput, i));
      return settle(p, receipt, waitMs, "operations.getCommandResult", signal);
    }
    case "process_signal": {
      const { idempotencyKey, waitMs, ...i } = validatedInput(name, parsedInput);
      const receipt = await signalProcess(p, { ...i, idempotencyKey: idempotencyKey! });
      // SIGKILL is a cancel: its receipt is final and has no signal result.
      return i.signal === "SIGKILL"
        ? receipt
        : settle(p, receipt, waitMs, "operations.getSignalResult", signal);
    }
    case "file_write": {
      const i = validatedInput(name, parsedInput),
        bytes = Buffer.from(i.content, "utf8");
      return admitted(p, async () => {
        const store = transferStore();
        const transfer = await store.create(p, {
          sandboxId: i.id,
          direction: "UPLOAD",
          guestPath: i.path,
          totalBytes: bytes.length,
          idempotencyKey: i.idempotencyKey!,
        });
        if (bytes.length && transfer.receivedBytes < bytes.length)
          await store.write(p, transfer.id, 0, bytes);
        return store.commit(
          p,
          transfer.id,
          `mcp:${createHash("sha256").update(`mcp-file-write-commit\0${i.idempotencyKey}`).digest("hex")}`,
          createHash("sha256").update(bytes).digest("hex"),
        );
      });
    }
    case "host_list": {
      const page = await sdkListHosts(p, validatedInput(name, parsedInput));
      return { ...page, items: page.items.filter((host) => host.agentAccess.owned) };
    }
    case "host_get":
      return toHostDto(await getHost(p, { id: validatedInput(name, parsedInput).hostId }));
    case "host_command_run":
      return runHostCommand(p, validatedInput(name, parsedInput));
    case "host_command_get":
      return getHostCommand(p, validatedInput(name, parsedInput));
    case "host_command_cancel":
      return cancelHostCommand(p, validatedInput(name, parsedInput));
    case "host_command_queue":
      return queueHostCommand(p, validatedInput(name, parsedInput));
    case "host_file_read":
      return readHostFile(p, validatedInput(name, parsedInput));
    case "host_file_list":
      return listHostDir(p, validatedInput(name, parsedInput));
    case "host_file_write":
      return writeHostFile(p, validatedInput(name, parsedInput));
    case "host_file_edit":
      return editHostFile(p, validatedInput(name, parsedInput));
    case "pool_list":
      return sdkListPools(p, validatedInput(name, parsedInput));
    case "pool_get": {
      const { poolId } = validatedInput(name, parsedInput);
      const pool = await sdkGetPool(p, poolId);
      // Member hosts are a hosts:read disclosure, exactly as on /v1.
      if (!p.scopes.has("hosts:read")) return pool;
      return { ...pool, members: await sdkListPoolMembers(p, poolId, { limit: 100 }) };
    }
    case "pool_create": {
      const { idempotencyKey: _key, ...i } = validatedInput(name, parsedInput);
      const created = await createPool(p, requestInput(createPoolInput, i), { receipt });
      return { poolId: created.id };
    }
    case "pool_update": {
      const { idempotencyKey: _key, poolId, ...i } = validatedInput(name, parsedInput);
      await updatePool(p, requestInput(updatePoolInput, { ...i, id: poolId }), { receipt });
      return { poolId };
    }
    case "pool_delete": {
      const { poolId } = validatedInput(name, parsedInput);
      await deletePool(p, requestInput(poolIdInput, { id: poolId }), {
        receipt,
        ...(onCommittedPoolDelete ? { onCommittedPoolDelete } : {}),
      });
      return { poolId };
    }
    case "pool_host_add": {
      const { poolId, hostId, enabled } = validatedInput(name, parsedInput);
      await addPoolMember(
        p,
        requestInput(addPoolMemberInput, { poolId, sandboxHostId: hostId, enabled }),
        {
          receipt,
        },
      );
      return { poolId, hostId, enabled };
    }
    case "pool_host_update": {
      const { poolId, hostId, enabled } = validatedInput(name, parsedInput);
      await updatePoolMember(
        p,
        requestInput(updatePoolMemberInput, { poolId, sandboxHostId: hostId, enabled }),
        { receipt },
      );
      return { poolId, hostId, enabled };
    }
    case "pool_host_remove": {
      const { poolId, hostId } = validatedInput(name, parsedInput);
      await removePoolMember(p, requestInput(poolMemberInput, { poolId, sandboxHostId: hostId }), {
        receipt,
      });
      return { poolId, hostId };
    }
    case "template_list":
      return sdkListTemplates(p, validatedInput(name, parsedInput));
    case "template_get": {
      const { templateId } = validatedInput(name, parsedInput);
      const template = await getTemplate(p, { id: templateId });
      return {
        id: template.id,
        slug: template.slug,
        label: template.label,
        archivedAt: template.archivedAt?.toISOString() ?? null,
        createdAt: template.createdAt.toISOString(),
        updatedAt: template.updatedAt.toISOString(),
        revisions: await sdkListTemplateRevisions(p, { templateId, limit: 50 }),
      };
    }
    case "template_create": {
      const { idempotencyKey, ...i } = validatedInput(name, parsedInput);
      // The native receipt is the idempotency record, as POST /v1/templates, but
      // admission, replay and the creating transaction also require setup:write.
      return registerTemplateFromAgentReceipt(p, {
        ...requestInput(createTemplateInput, i),
        idempotencyKey: idempotencyKey!,
      });
    }
    case "template_retire": {
      const { templateId } = validatedInput(name, parsedInput);
      await retireTemplate(p, { id: templateId }, { receipt });
      return { templateId };
    }
    case "template_delete": {
      const { templateId } = validatedInput(name, parsedInput);
      await deleteTemplateFromAgent(p, { id: templateId }, { receipt });
      return { templateId };
    }
  }
}
