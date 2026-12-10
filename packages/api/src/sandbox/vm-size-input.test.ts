import { ORPCError } from "@orpc/server";
import { expect, it } from "vitest";
import {
  assertDiskFitsImage,
  rethrowLaunchInputValidationError,
  revisionVmSize,
  validateVmSizeOverrides,
} from "./vm-size-input";

it("normalizes a self-contained revision without filling create omission", () => {
  expect(validateVmSizeOverrides({})).toEqual({});
  expect(revisionVmSize({})).toEqual({
    defaultDiskGiB: 32,
    minDiskGiB: 32,
    cpuCount: 1,
    memoryMiB: 1024,
  });
  expect(revisionVmSize({ memoryMiB: 2048, defaultDiskGiB: 16, minDiskGiB: 4 })).toEqual({
    defaultDiskGiB: 16,
    minDiskGiB: 4,
    cpuCount: 1,
    memoryMiB: 2048,
  });
  // A floor above the default is a size error, never a silent clamp.
  expect(() => revisionVmSize({ defaultDiskGiB: 8, minDiskGiB: 16 })).toThrow(
    expect.objectContaining({ data: { code: "sandbox.vm_size_invalid" } }),
  );
});
it.each([
  [["metadata", "egress", "cpuCount"], "sandbox.metadata_invalid"],
  [["egress", "memoryMiB"], "sandbox.egress_policy_invalid"],
  [["cpuCount", "envs"], "sandbox.vm_size_invalid"],
  [["memoryMiB"], "sandbox.vm_size_invalid"],
] as const)("safe input classifier precedence %j", (paths, code) => {
  const sentinel = "private-env-sentinel";
  const error = new ORPCError("BAD_REQUEST", {
    data: { issues: paths.map((path) => ({ path: [path], input: sentinel, message: sentinel })) },
  });
  try {
    rethrowLaunchInputValidationError(error);
    throw new Error("expected rejection");
  } catch (caught) {
    expect(caught).toMatchObject({ data: { code } });
    expect(JSON.stringify(caught)).not.toContain(sentinel);
  }
});

it("refuses a disk below any revision's minDiskGiB, whatever its source (E1-A-04)", () => {
  expect(() => assertDiskFitsImage({ minDiskGiB: 8 }, 4)).toThrow(
    expect.objectContaining({ data: { code: "sandbox.disk_below_image" } }),
  );
  expect(() => assertDiskFitsImage({ minDiskGiB: 8 }, 8)).not.toThrow();
  expect(() => assertDiskFitsImage({ minDiskGiB: 8 }, 64)).not.toThrow();
});

it("maps a top-level `name` issue to sandbox.name_invalid only for a sandbox create", () => {
  const error = new ORPCError("BAD_REQUEST", {
    data: { issues: [{ path: ["name"], input: "Bad_Name", message: "x" }] },
  });
  expect(() => rethrowLaunchInputValidationError(error, { sandboxName: true })).toThrow(
    expect.objectContaining({ data: { code: "sandbox.name_invalid" } }),
  );
  // Another input's `name` (a template, a login) keeps its own error.
  expect(() => rethrowLaunchInputValidationError(error)).not.toThrow();
});

it("does not reclassify newly typed service input errors", async () => {
  const { RequestInputError } = await import("../lib/request-input");
  const error = new RequestInputError([{ path: ["name"], message: "expected string" }]);
  expect(() => rethrowLaunchInputValidationError(error, { sandboxName: true })).not.toThrow();
});

it("launch middleware sees raw oRPC issues before the client interceptor, while services keep BAD_REQUEST", async () => {
  const { createProcedureClient, os, ValidationError } = await import("@orpc/server");
  const { z } = await import("zod");
  const { parseRequestInput, requestInputInterceptor, RequestInputError } = await import(
    "../lib/request-input"
  );
  const observed: unknown[] = [];
  const builder = os.use(async ({ next }) => {
    try {
      return await next();
    } catch (error) {
      observed.push(error);
      rethrowLaunchInputValidationError(error, { sandboxName: true });
      throw error;
    }
  });
  const procedure = builder.input(z.object({ name: z.string() })).handler(({ input }) => {
    // Schema-valid strings can still fail a stricter service rule.
    parseRequestInput(z.object({ name: z.string().min(10) }), input);
    return "ok";
  });
  const client = createProcedureClient(procedure, { interceptors: [requestInputInterceptor] });
  // The actual raw framework path still maps to the existing domain code.
  await expect(client({ name: 7 } as unknown as { name: string })).rejects.toMatchObject({
    data: { code: "sandbox.name_invalid" },
  });
  expect(observed[0]).toBeInstanceOf(ORPCError);
  expect(observed[0]).not.toBeInstanceOf(RequestInputError);
  expect((observed[0] as ORPCError<string, unknown>).cause).toBeInstanceOf(ValidationError);
  // A service refusal at the very same path must keep BAD_REQUEST + issues.
  await expect(client({ name: "short" })).rejects.toMatchObject({
    code: "BAD_REQUEST",
    data: { issues: [{ path: ["name"], message: "must contain at least 10 characters" }] },
  });
  expect(observed[1]).toBeInstanceOf(RequestInputError);
  await expect(client({ name: "long-enough-name" })).resolves.toBe("ok");
});
