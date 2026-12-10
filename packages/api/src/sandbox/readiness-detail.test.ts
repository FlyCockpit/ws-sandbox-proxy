import { READINESS_CHECKS, READINESS_FAILURE_REASONS } from "@wssp/sandbox-contracts";
import { describe, expect, it } from "vitest";
import {
  operationFailureOf,
  operationReadiness,
  readinessFailureDetail,
  readinessFailureRecord,
  readinessOfFailure,
  readinessReasonOfFailure,
} from "./readiness-detail";

describe("readiness failure detail and record", () => {
  it("writes fixed text and a label-only record for every reason", () => {
    for (const reason of READINESS_FAILURE_REASONS) {
      const detail = readinessFailureDetail(reason);
      expect(detail.startsWith(`Sandbox guest readiness failed (${reason}: `)).toBe(true);
      expect(detail.endsWith("); cleanup queued.")).toBe(true);
      expect(readinessReasonOfFailure(readinessFailureRecord(reason))).toBe(reason);
    }
    expect(readinessFailureDetail(true)).toBe("Sandbox guest readiness failed; cleanup queued.");
  });

  it("derives no reason from any other failure record", () => {
    for (const failure of [
      null,
      undefined,
      { resource: "sandbox", effect: "unknown" },
      { readinessReason: "not_a_reason" },
      { readinessReason: "guest_home", detail: "free text" },
    ])
      expect(readinessReasonOfFailure(failure)).toBeUndefined();
  });

  it("retains every fitting check in fixed text and both strict stored record shapes", () => {
    for (const reason of READINESS_FAILURE_REASONS)
      for (const check of READINESS_CHECKS[reason]) {
        const record = { readinessReason: reason, readinessCheck: check };
        expect(readinessFailureRecord(reason, check)).toEqual(record);
        expect(readinessFailureDetail(reason, check)).toContain(
          `; check: ${check}); cleanup queued.`,
        );
        expect(readinessOfFailure(record)).toEqual(record);
        expect(readinessOfFailure({ resource: "filesystem", effect: "none", ...record })).toEqual(
          record,
        );
        expect(operationFailureOf({ resource: "filesystem", effect: "none", ...record })).toEqual({
          resource: "filesystem",
          effect: "none",
        });
      }
    for (const record of [
      { readinessReason: "ssh_identity_incomplete", readinessCheck: "invalid" },
      { readinessReason: "guest_home", readinessCheck: "sshd_inactive" },
      { readinessReason: "ssh_identity_incomplete", readinessCheck: "unknown_check" },
      { readinessCheck: "sshd_inactive" },
      { resource: "filesystem", effect: "none", readinessCheck: "sshd_inactive" },
      { resource: "filesystem", readinessReason: "guest_check" },
      {
        readinessReason: "ssh_identity_incomplete",
        readinessCheck: "sshd_inactive",
        text: "guest text",
      },
    ])
      expect(readinessOfFailure(record)).toBeUndefined();
    expect(operationFailureOf({ resource: "filesystem", effect: "none" })).toEqual({
      resource: "filesystem",
      effect: "none",
    });
    expect(
      operationFailureOf({ resource: "filesystem", effect: "none", extra: "private" }),
    ).toBeUndefined();
  });

  it("preserves checks for promoted public codes and restore failures without widening other errors", () => {
    for (const [reason, check] of [
      ["ssh_identity_incomplete", "sshd_inactive"],
      ["root_disk_not_grown", "fs_not_grown"],
      ["guest_sudo_unavailable", "sudo_missing"],
      ["guest_root_granted", "sudo_rule"],
    ] as const) {
      const record = readinessFailureRecord(reason, check);
      for (const code of ["guest_unavailable", reason, "restore_boot_failed"])
        expect(operationReadiness(code, record)).toEqual(record);
      expect(operationReadiness("internal", record)).toEqual({});
      expect(operationReadiness("timeout", record)).toEqual({});
    }
    expect(readinessFailureRecord("guest_home", "sshd_inactive")).toEqual({
      readinessReason: "guest_home",
    });
    expect(readinessFailureDetail("guest_home", "sshd_inactive")).not.toContain("check:");
  });
});
