import {
  failureSchema,
  type ReadinessCheck,
  type ReadinessFailureReason,
  readinessCheckFits,
  readinessCheckSchema,
  readinessErrorCodeFits,
  readinessFailureReasonSchema,
} from "@wssp/sandbox-contracts";
import { z } from "zod";

/**
 * Operator-facing readiness failure text: fixed per reason, never host text.
 * Pure (no env, queue or Prisma-client imports), shared with `public-dto.ts`.
 */
const READINESS_FAILURE_DETAIL: Record<ReadinessFailureReason, string> = {
  agent_timeout: "the guest agent did not answer within the readiness budget",
  vm_not_running: "the VM stopped, or entered an error state, during readiness",
  guest_restarts: "the guest kept restarting during readiness",
  architecture: "the VM architecture differs from the template's",
  guest_user: "the template's guest user, uid or gid does not match",
  guest_home: "the guest user's HOME is missing, not writable or wrongly owned",
  guest_shell: "the guest user's login shell is missing or differs",
  guest_repo: "$HOME/repo is missing, not writable or wrongly owned",
  guest_tooling: "a required guest tool (setsid, python3, coreutils) is missing",
  guest_check: "a guest readiness check failed",
  guest_sudo_unavailable:
    "guestSudo was requested but the image has no usable `sudo` or the grant did not take effect",
  guest_root_granted:
    "guestSudo is off but the image grants the guest user root (a sudoers rule, a privileged group or doas)",
  root_disk_not_grown:
    "the guest root partition or filesystem did not grow to the sandbox's disk (no growpart or resize tool, or an unsupported root layout)",
  ssh_identity_incomplete:
    "the image runs without cloud-init, and its SSH host keys were not complete or an sshd enabled at boot was not running in time",
};

const DETAIL_PREFIX = "Sandbox guest readiness failed (";

export const GUEST_PYTHON3_MISSING =
  "guest_python3_missing: the guest has no python3 on PATH; wssp's guest helpers need it. Install python3 in the image.";

/** Non-lifecycle diagnostics never claim that sandbox cleanup was queued. */
export function guestOperationFailureDetail(
  reason: ReadinessFailureReason,
  check?: ReadinessCheck,
): string {
  if (reason === "guest_tooling" && check === "python3_missing") return GUEST_PYTHON3_MISSING;
  return `${reason}: ${READINESS_FAILURE_DETAIL[reason]}${check && readinessCheckFits(reason, check) ? `; check: ${check}` : ""}`;
}

/** The stored error detail of a readiness failure (`true`: no reason reported). */
export function readinessFailureDetail(
  reason: true | ReadinessFailureReason,
  check?: ReadinessCheck,
): string {
  return reason === true
    ? "Sandbox guest readiness failed; cleanup queued."
    : `${DETAIL_PREFIX}${reason}: ${READINESS_FAILURE_DETAIL[reason]}${check && readinessCheckFits(reason, check) ? `; check: ${check}` : ""}); cleanup queued.`;
}

/**
 * The operation `failure` record of a readiness failure: only the fixed
 * label, never the detail text. It is not a public `failure` (that schema is
 * strict), so public consumers expose its validated reason/check separately.
 */
export function readinessFailureRecord(reason: ReadinessFailureReason, check?: ReadinessCheck) {
  return {
    readinessReason: reason,
    ...(check && readinessCheckFits(reason, check) ? { readinessCheck: check } : {}),
  };
}

const readinessFields = {
  readinessReason: readinessFailureReasonSchema,
  readinessCheck: readinessCheckSchema.optional(),
};
const readinessFailureRecordSchema = z
  .union([
    z.object(readinessFields).strict(),
    // The same parser owns command/file failure records: keep the
    // existing strict resource/effect contract and add validated readiness fields.
    failureSchema.extend({
      ...readinessFields,
      readinessReason: readinessFailureReasonSchema.optional(),
    }),
  ])
  .refine(
    (record) =>
      record.readinessCheck === undefined ||
      (record.readinessReason !== undefined &&
        readinessCheckFits(record.readinessReason, record.readinessCheck)),
  );

/** Single strict parse point for lifecycle and resource/effect failure records. */
export function readinessOfFailure(failure: unknown) {
  const record = readinessFailureRecordSchema.safeParse(failure).data;
  return record?.readinessReason
    ? readinessFailureRecord(record.readinessReason, record.readinessCheck)
    : undefined;
}

/** Retain resource/effect when the stored record also carries readiness. */
export function operationFailureOf(failure: unknown) {
  const record = readinessFailureRecordSchema.safeParse(failure).data;
  if (!record || !("resource" in record)) return undefined;
  return {
    resource: record.resource,
    effect: record.effect,
    ...(record.reason ? { reason: record.reason } : {}),
  };
}

export function operationReadiness(
  errorCode: string | null,
  failure: unknown,
): {
  readinessReason?: ReadinessFailureReason;
  readinessCheck?: ReadinessCheck;
} {
  const readiness = readinessOfFailure(failure);
  return readiness && readinessErrorCodeFits(errorCode, readiness.readinessReason) ? readiness : {};
}

/** The label of a stored readiness failure record, if it is exactly one. */
export function readinessReasonOfFailure(failure: unknown): ReadinessFailureReason | undefined {
  return readinessOfFailure(failure)?.readinessReason;
}
