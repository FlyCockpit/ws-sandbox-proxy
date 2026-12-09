import type { UserLoginGrant } from "@wssp/config/user-device-login";
import { env } from "@wssp/env/web";
import { guardIdentityResponse, isDocumentReplaced } from "./document-identity";

export type DeviceRequestState = "expired" | "used" | "unavailable";

export function deviceRequestState(error: unknown): DeviceRequestState | null {
  const state = errorData(error)?.deviceRequestState;
  return state === "expired" || state === "used" || state === "unavailable" ? state : null;
}

/** The request is gone or not this approver's: never keep showing its form. */
export function requestGoneError(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const code = "code" in error ? error.code : undefined;
  const status = "status" in error ? error.status : undefined;
  return (
    code === "NOT_FOUND" ||
    code === "FORBIDDEN" ||
    code === "CONFLICT" ||
    status === 404 ||
    status === 403 ||
    status === 409
  );
}

/** Host approvals send the reviewed intent; user logins send the approver's grant. */
type ApproveBody =
  | { intent: { kind: "create" } | { kind: "replace"; hostId: string } }
  | { grant: UserLoginGrant; confirmWiden?: true };

type DeviceClaimResult = { deviceRequestId: string };

/** C52-R2-3: approval refused because the account is at its host limit. */
export class DeviceHostLimitError extends Error {
  constructor(readonly limit: number) {
    super("host limit reached");
  }
}

class DeviceDecisionError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly data: DeviceErrorData | null,
  ) {
    super(message);
  }
}

export class DeviceWideningError extends Error {}

export class DevicePoolNotFoundError extends Error {
  constructor() {
    super("pool not found");
  }
}

export class DeviceCredentialNotFoundError extends Error {
  constructor() {
    super("credential not found");
  }
}

type DeviceErrorData = { code?: unknown; limit?: unknown; deviceRequestState?: unknown };

function errorData(body: unknown): DeviceErrorData | null {
  if (!body || typeof body !== "object" || !("data" in body)) return null;
  const data = body.data;
  return data && typeof data === "object" ? (data as DeviceErrorData) : null;
}

export async function deviceDecision(
  action: "claim" | "approve" | "deny",
  ownerId: string,
  userCode: string,
  fallbackMessage: string,
  deviceRequestId?: string,
  approval?: ApproveBody,
): Promise<DeviceClaimResult | undefined> {
  if (isDocumentReplaced()) return new Promise<never>(() => {});
  const suffix = action === "claim" ? "" : `/${action}`;
  const response = await guardIdentityResponse(
    await fetch(`${env.VITE_SERVER_URL}/api/auth/device${suffix}`, {
      method: "POST",
      credentials: "include",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Expected-User": ownerId,
      },
      body: JSON.stringify({ userCode, deviceRequestId, ...approval }),
    }),
  );
  if (!response.ok) {
    let message: string | undefined;
    let hostLimit: number | null = null;
    let poolNotFound = false;
    let credentialNotFound = false;
    let widensRequest = false;
    let data: DeviceErrorData | null = null;
    try {
      const body = (await response.json()) as { error_description?: unknown; message?: unknown };
      data = errorData(body);
      if (data?.code === "sandbox.owner_host_limit" && typeof data.limit === "number")
        hostLimit = data.limit;
      widensRequest = data?.code === "user_login.widens_request";
      poolNotFound = data?.code === "sandbox.pool_not_found";
      credentialNotFound = data?.code === "credential.not_found";
      message =
        typeof body.error_description === "string"
          ? body.error_description
          : typeof body.message === "string"
            ? body.message
            : undefined;
    } catch {
      message = undefined;
    }
    if (hostLimit !== null) throw new DeviceHostLimitError(hostLimit);
    if (widensRequest) throw new DeviceWideningError();
    if (poolNotFound) throw new DevicePoolNotFoundError();
    if (credentialNotFound) throw new DeviceCredentialNotFoundError();
    throw new DeviceDecisionError(message ?? fallbackMessage, response.status, data);
  }
  if (action !== "claim") return;
  const body = (await response.json().catch(() => null)) as {
    deviceRequestId?: unknown;
  } | null;
  const claimedRequestId =
    typeof body?.deviceRequestId === "string" ? body.deviceRequestId : undefined;
  if (!claimedRequestId) throw new Error(fallbackMessage);
  return { deviceRequestId: claimedRequestId };
}
