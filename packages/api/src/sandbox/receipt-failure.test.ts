import { beforeEach, expect, it, vi } from "vitest";

vi.mock("@wssp/db", async () => {
  const { mockDeep } = await import("vitest-mock-extended");
  return { default: mockDeep<typeof import("@wssp/db").default>() };
});

const { default: db } = await import("@wssp/db");
const { publicErrorMessage, receiptFailure } = await import("./receipt-failure");

const owner = { kind: "sdkKey", keyId: "key", ownerId: "owner" } as Parameters<
  typeof receiptFailure
>[0];
const operation = (data: Record<string, unknown>) =>
  ({
    id: "op",
    sandboxId: "sbx",
    kind: "CREATE_SANDBOX",
    state: "FAILED",
    generation: 1,
    errorCode: null,
    failure: null,
    dispatchedAt: null,
    completedAt: null,
    createdAt: new Date(0),
    updatedAt: new Date(0),
    ...data,
  }) as never;
beforeEach(() => {
  vi.mocked(db.sandboxOperation.findFirst).mockReset().mockResolvedValue(null);
  vi.mocked(db.sandboxActionReceipt.findFirst).mockReset().mockResolvedValue(null);
});

it("reads only this owner's rows recorded under this credential; anything else is missing", async () => {
  expect(await receiptFailure(owner, "foreign")).toBeNull();
  const where = { id: "foreign", userId: "owner", authorizingKeyId: "key" };
  expect(db.sandboxOperation.findFirst).toHaveBeenCalledWith(expect.objectContaining({ where }));
  expect(db.sandboxActionReceipt.findFirst).toHaveBeenCalledWith({
    where,
    select: { errorCode: true },
  });
});

it("a FAILED template receipt answers its catalog code and message", async () => {
  vi.mocked(db.sandboxActionReceipt.findFirst).mockResolvedValue({
    errorCode: "sandbox.template_image_missing",
  } as never);
  expect(await receiptFailure(owner, "receipt")).toEqual({
    errorCode: "sandbox.template_image_missing",
    errorMessage: "The exact template image is missing on this host.",
  });
});

it("an operation answers the /v1 public code, with the same redaction", async () => {
  vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
    operation({ errorCode: "private_config_refused" }),
  );
  // As GET /v1/operations/{id}: getOperation makes the code public first.
  expect(await receiptFailure(owner, "op")).toEqual({ errorCode: "internal" });
  vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
    operation({ errorCode: "some_internal_detail" }),
  );
  expect(await receiptFailure(owner, "op")).toEqual({ errorCode: "internal" });
  vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
    operation({ errorCode: "sandbox.template_image_missing" }),
  );
  expect(await receiptFailure(owner, "op")).toEqual({
    errorCode: "sandbox.template_image_missing",
    errorMessage: "The exact template image is missing on this host.",
  });
  expect(db.sandboxActionReceipt.findFirst).not.toHaveBeenCalled();
});

it("MCP missing python3 names the tool and preserves the combined failure record", async () => {
  vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
    operation({
      errorCode: "guest_unavailable",
      failure: {
        resource: "command",
        effect: "none",
        readinessReason: "guest_tooling",
        readinessCheck: "python3_missing",
      },
    }),
  );
  expect(await receiptFailure(owner, "op")).toMatchObject({
    errorCode: "guest_unavailable",
    readinessReason: "guest_tooling",
    readinessCheck: "python3_missing",
    errorMessage:
      "guest_python3_missing: the guest has no python3 on PATH; wssp's guest helpers need it. Install python3 in the image.",
  });
});

it("has catalog messages only for catalog codes", () => {
  expect(publicErrorMessage("sandbox.host_draining")).toEqual(expect.any(String));
  expect(publicErrorMessage("guest_unavailable")).toBeUndefined();
  expect(publicErrorMessage(null)).toBeUndefined();
});

it("MCP receipt failures preserve fitting readiness checks for dedicated and restore codes", async () => {
  for (const errorCode of ["guest_unavailable", "ssh_identity_incomplete", "restore_boot_failed"]) {
    vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
      operation({
        errorCode,
        failure: { readinessReason: "ssh_identity_incomplete", readinessCheck: "sshd_inactive" },
      }),
    );
    expect(await receiptFailure(owner, "op")).toMatchObject({
      errorCode,
      readinessReason: "ssh_identity_incomplete",
      readinessCheck: "sshd_inactive",
    });
  }
  vi.mocked(db.sandboxOperation.findFirst).mockResolvedValue(
    operation({
      errorCode: "ssh_identity_incomplete",
      failure: { readinessReason: "ssh_identity_incomplete", readinessCheck: "python3_missing" },
    }),
  );
  expect(await receiptFailure(owner, "op")).not.toHaveProperty("readinessCheck");
});
