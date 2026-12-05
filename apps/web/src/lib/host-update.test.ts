import en from "@wssp/locales/src/en-US/hosts.json";
import { describe, expect, it } from "vitest";
import { updateAttempt, updateBatch, updateHost, updateOverview } from "@/test/host-update";
import {
  HOST_UPDATE_REASONS,
  HOST_UPDATE_STEPS,
  hostGuardCommand,
  hostGuardUpgrade,
  hostUpdateBatchReason,
  hostUpdateErrorReason,
  hostUpdateMode,
  hostUpdatePollInterval,
  hostUpdateReason,
  hostUpdateSteps,
} from "./host-update";

describe("host update derivation", () => {
  it("prioritizes an active update over eligibility and stale guard notices", () => {
    expect(
      hostUpdateMode(
        updateHost({
          active: updateAttempt({ phase: "VERIFYING", endedAt: null }),
          eligible: false,
          pendingAction: {
            kind: "guard_install",
            version: "1.1.0",
            binary: "/opt/wssp-1.1.0",
            daemonUser: "u",
            sha256: "a".repeat(64),
          },
        }),
        "1.1.0",
      ),
    ).toBe("running");
  });
  it("distinguishes current, available and blocked without treating update-only as ineligible", () => {
    expect(
      hostUpdateMode(updateHost({ blockedReason: "already_current", eligible: false }), "1.1.0"),
    ).toBe("current");
    expect(hostUpdateMode(updateHost({ updateOnly: true }), "1.1.0")).toBe("available");
    expect(
      hostUpdateMode(updateHost({ blockedReason: "host_offline", eligible: false }), "1.1.0"),
    ).toBe("blocked");
  });
  it("derives guard guidance from current state, retaining eligibility to stage the command", () => {
    const view = updateHost({
      guardVersion: 0,
      lastEnded: updateAttempt({ phase: "REFUSED", reason: "guard_upgrade_required" }),
    });
    expect(hostGuardUpgrade(view, "1.1.0")).toBe(true);
    expect(hostUpdateMode(view, "1.1.0")).toBe("blocked");
    expect(hostGuardUpgrade(view, "1.2.0")).toBe(true);
    expect(hostGuardUpgrade({ ...view, guardVersion: 1 }, "1.1.0")).toBe(false);
    expect(hostGuardUpgrade({ ...view, blockedReason: "already_current" }, "1.1.0")).toBe(false);
  });
  it("never displays a stale guard command from another release", () => {
    const view = updateHost({
      pendingAction: {
        kind: "guard_install",
        version: "1.0.1",
        binary: "/opt/wssp-1.0.1",
        daemonUser: "u",
        sha256: "a".repeat(64),
      },
      lastEnded: updateAttempt({
        phase: "REFUSED",
        reason: "guard_upgrade_required",
        detail: "sudo arbitrary-command",
      }),
    });
    expect(hostGuardCommand(view, "1.1.0")).toBeNull();
    expect(hostGuardCommand(view, "1.0.1")).toBe(
      "sudo /opt/wssp-1.0.1 host guard install --daemon-user u",
    );
    expect(hostGuardCommand(view, "1.2.0")).toBeNull();
  });
  it("uses the Rust shell quoting rule for guard paths and users", () => {
    const action = {
      kind: "guard_install" as const,
      version: "1.1.0+build",
      sha256: "a".repeat(64),
      binary: "/home/user@host/wssp-1.1.0+build",
      daemonUser: "Host.User-1",
    };
    expect(hostGuardCommand(updateHost({ pendingAction: action }), action.version)).toBe(
      "sudo /home/user@host/wssp-1.1.0+build host guard install --daemon-user Host.User-1",
    );
    expect(
      hostGuardCommand(
        updateHost({
          pendingAction: { ...action, binary: "/home/a b/wssp-1.1.0+build", daemonUser: "a'b" },
        }),
        action.version,
      ),
    ).toBe("sudo '/home/a b/wssp-1.1.0+build' host guard install --daemon-user 'a'\\''b'");
  });
  it.each(HOST_UPDATE_STEPS)(
    "highlights only %s and marks only preceding steps complete",
    (phase) => {
      const steps = hostUpdateSteps(phase);
      expect(steps.filter((step) => step.current).map((step) => step.step)).toEqual([phase]);
      expect(steps.filter((step) => step.complete).map((step) => step.step)).toEqual(
        HOST_UPDATE_STEPS.slice(0, HOST_UPDATE_STEPS.indexOf(phase)),
      );
    },
  );
  it("does not falsely highlight downloading while waiting for acknowledgement", () => {
    expect(hostUpdateSteps("REQUESTED").some((step) => step.current || step.complete)).toBe(false);
  });
  it("polls at 3 seconds for a host or batch, otherwise at 30 seconds", () => {
    expect(hostUpdatePollInterval(undefined)).toBe(30_000);
    expect(hostUpdatePollInterval(updateOverview())).toBe(30_000);
    expect(
      hostUpdatePollInterval(updateOverview({ hosts: [updateHost({ active: updateAttempt() })] })),
    ).toBe(3000);
    expect(hostUpdatePollInterval(updateOverview({ batch: updateBatch() }))).toBe(3000);
    expect(
      hostUpdatePollInterval(updateOverview({ batch: updateBatch({ state: "STOPPED" }) })),
    ).toBe(30_000);
  });
  it("has human guidance for every server and wire reason and safely handles unknown codes", () => {
    for (const reason of HOST_UPDATE_REASONS) expect(en.update.reason[reason]).toBeTruthy();
    expect(hostUpdateReason("future_code")).toBe("other");
    expect(hostUpdateErrorReason({ data: { code: "opted_out" } })).toBe("opted_out");
    expect(hostUpdateErrorReason(new Error("private server text"))).toBe("other");
    expect(hostUpdateBatchReason("future_code")).toBe("other");
  });
});
