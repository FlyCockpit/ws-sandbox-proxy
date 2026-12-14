import {
  createSandboxInput,
  killSandboxInput,
  reconnectSandboxInput,
  resizeSandboxInput,
  setSandboxTimeoutInput,
  stopSandboxInput,
} from "@wssp/api/sandbox/contracts";
import { captureSandbox } from "@wssp/api/sandbox/image-store/captures";
import { mutationOperationReceipt, probeSandboxReceipt } from "@wssp/api/sandbox/sdk-mutations";
import { sdkUpdateSandbox } from "@wssp/api/sandbox/sdk-reads";
import {
  createSandbox,
  killSandbox,
  reconnectSandbox,
  setSandboxTimeout,
  stopSandbox,
} from "@wssp/api/sandbox/services/sandboxes";
import {
  closeSandboxTunnel,
  createSandboxTunnelLink,
  exposeSandboxTunnel,
  getSandboxTunnel,
  revokeSandboxTunnelLink,
  updateSandboxTunnelPorts,
} from "@wssp/api/sandbox/tunnels/service";
import { requestInput } from "./errors.js";
import type { RouteHandlers } from "./reads.js";

const updateTunnelPorts: RouteHandlers["updateSandboxTunnelPorts"] = (owner, { params, body }) =>
  updateSandboxTunnelPorts(owner, {
    id: params.id,
    ...(body.add ? { add: body.add } : {}),
    ...(body.remove ? { remove: body.remove } : {}),
  });

export const sandboxMutationHandlers = {
  createSandbox: async (owner, { body, idempotencyKey }) => {
    await createSandbox(owner, requestInput(createSandboxInput, { ...body, idempotencyKey }));
    return mutationOperationReceipt(owner, idempotencyKey, "sandboxes.create");
  },
  /** Update: returns the fresh Sandbox (not an operation, no idempotency key). */
  updateSandbox: (owner, { params, body }) => sdkUpdateSandbox(owner, params.id, body),
  destroySandbox: async (owner, { params, body, idempotencyKey }) => {
    await killSandbox(
      owner,
      requestInput(killSandboxInput, { ...(body ?? {}), id: params.id, idempotencyKey }),
    );
    return mutationOperationReceipt(owner, idempotencyKey, "sandboxes.kill", {
      sandboxId: params.id,
    });
  },
  stopSandbox: (owner, { params, body, idempotencyKey }) =>
    stopSandbox(
      owner,
      requestInput(stopSandboxInput, { ...(body ?? {}), id: params.id, idempotencyKey }),
    ),
  reconnectSandbox: (owner, { params, body, idempotencyKey }) =>
    reconnectSandbox(
      owner,
      requestInput(reconnectSandboxInput, { ...body, id: params.id, idempotencyKey }),
    ),
  resizeSandbox: (owner, { params, body, idempotencyKey }) =>
    reconnectSandbox(owner, {
      ...requestInput(resizeSandboxInput, { ...body, id: params.id, idempotencyKey }),
      mode: "cold",
    }),
  renewSandboxLease: async (owner, { params, body, idempotencyKey }) => {
    await setSandboxTimeout(
      owner,
      requestInput(setSandboxTimeoutInput, { ...body, id: params.id, idempotencyKey }),
    );
    return mutationOperationReceipt(owner, idempotencyKey, "sandboxes.setTimeout", {
      sandboxId: params.id,
    });
  },
  probeSandbox: (owner, { params, idempotencyKey }) =>
    probeSandboxReceipt(owner, { id: params.id, idempotencyKey }),
  captureSandbox: (owner, { params, body, idempotencyKey }) =>
    captureSandbox(owner, { ...body, id: params.id, idempotencyKey }),
  getSandboxTunnel: (owner, { params }) => getSandboxTunnel(owner, { id: params.id }),
  exposeSandboxTunnel: (owner, { params, body }) =>
    exposeSandboxTunnel(owner, { id: params.id, ...(body.ports ? { ports: body.ports } : {}) }),
  closeSandboxTunnel: (owner, { params }) => closeSandboxTunnel(owner, { id: params.id }),
  createSandboxTunnelLink: (owner, { params, body }) =>
    createSandboxTunnelLink(owner, { ...body, id: params.id }),
  revokeSandboxTunnelLink: (owner, { params }) =>
    revokeSandboxTunnelLink(owner, { id: params.id, linkId: params.linkId }),
  updateSandboxTunnelPorts: updateTunnelPorts,
  putSandboxTunnelPorts: updateTunnelPorts,
} satisfies Pick<
  RouteHandlers,
  | "createSandbox"
  | "updateSandbox"
  | "destroySandbox"
  | "stopSandbox"
  | "reconnectSandbox"
  | "resizeSandbox"
  | "renewSandboxLease"
  | "probeSandbox"
  | "captureSandbox"
  | "getSandboxTunnel"
  | "exposeSandboxTunnel"
  | "closeSandboxTunnel"
  | "createSandboxTunnelLink"
  | "revokeSandboxTunnelLink"
  | "updateSandboxTunnelPorts"
  | "putSandboxTunnelPorts"
>;
