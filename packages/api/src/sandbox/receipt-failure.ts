import prisma from "@wssp/db";
import { isSdkErrorCode, publicOperationErrorCode, SDK_ERRORS } from "@wssp/sandbox-contracts";
import type { Principal } from "./contracts";
import { recordedKeyIdOf } from "./principal-kinds";
import { operationPublicSelect, toOperationDto } from "./public-dto";
import { GUEST_PYTHON3_MISSING } from "./readiness-detail";
import { safeOperationError } from "./sensitive-errors";

/** Fixed public guidance. Stored operation details are private. */
export function publicErrorMessage(code: string | null | undefined): string | undefined {
  if (code === "unknown_outcome") return safeOperationError(code).message;
  return isSdkErrorCode(code) ? SDK_ERRORS[code][1] : undefined;
}

/**
 * Why a FAILED receipt failed, for the MCP reply of the mutation that has just
 * returned that receipt to this caller: exactly the error fields
 * GET /v1/operations/{id} shows (same redaction: `toOperationDto` and the SDK
 * catalog), never stored message text. Only a row of this owner recorded
 * under this credential: null for anything else, so another owner's or another
 * credential's operation reads like a missing one. Callers pass only an id
 * their own authorized mutation returned; it is not a general operation read.
 */
export async function receiptFailure(owner: Principal, id: string) {
  const where = { id, userId: owner.ownerId, authorizingKeyId: recordedKeyIdOf(owner) };
  const operation = await prisma.sandboxOperation.findFirst({
    where,
    select: operationPublicSelect,
  });
  if (operation) {
    // Exactly the GET /v1/operations/{id} path: `getOperation` makes the code
    // public before the DTO (a private refusal reads `internal` there too).
    const dto = toOperationDto({
      ...operation,
      errorCode: publicOperationErrorCode(operation.errorCode),
    });
    const errorMessage =
      dto.readinessReason === "guest_tooling" && dto.readinessCheck === "python3_missing"
        ? GUEST_PYTHON3_MISSING
        : publicErrorMessage(dto.errorCode);
    return {
      errorCode: dto.errorCode,
      ...(errorMessage ? { errorMessage } : {}),
      ...(dto.readinessReason ? { readinessReason: dto.readinessReason } : {}),
      ...(dto.readinessCheck ? { readinessCheck: dto.readinessCheck } : {}),
      ...(dto.reason ? { reason: dto.reason } : {}),
      ...(dto.captureDetail ? { captureDetail: dto.captureDetail } : {}),
      ...(dto.failure?.reason ? { failureReason: dto.failure.reason } : {}),
    };
  }
  const receipt = await prisma.sandboxActionReceipt.findFirst({
    where,
    select: { errorCode: true },
  });
  if (!receipt) return null;
  const errorCode = isSdkErrorCode(receipt.errorCode) ? receipt.errorCode : null;
  const errorMessage = publicErrorMessage(errorCode);
  return { errorCode, ...(errorMessage ? { errorMessage } : {}) };
}
