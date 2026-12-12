import { afterEach, expect, it, vi } from "vitest";
import { FS_PROCESS_LIMITS, guestApiCapabilities } from "./dto";
import { commandBodySchema } from "./mutations";
import { commandOutputPageSchema } from "./output";
import { enabledSdkFeatures, SDK_ROUTE_IDS, SDK_ROUTES, sdkRouteErrorStatuses } from "./routes";

const zeroPolicy = vi.hoisted(() => ({ enabled: false }));
vi.mock("./command-timeout-policy", () => ({
  get commandTimeoutZeroEnabled() {
    return zeroPolicy.enabled;
  },
}));
afterEach(() => {
  zeroPolicy.enabled = false;
});
it.each([false, true])("reports command zero policy state %s", (enabled) => {
  zeroPolicy.enabled = enabled;
  expect(FS_PROCESS_LIMITS.commandTimeoutZero).toBe(enabled);
  expect(FS_PROCESS_LIMITS.commandTimeoutPositiveMaxMs).toBe(Number.MAX_SAFE_INTEGER);
  const command = { argv: ["true"], detached: true };
  expect(commandBodySchema.safeParse(command).success).toBe(enabled);
  expect(commandBodySchema.safeParse({ ...command, timeoutMs: 0 }).success).toBe(enabled);
  expect(
    commandBodySchema.safeParse({ ...command, timeoutMs: Number.MAX_SAFE_INTEGER }).success,
  ).toBe(true);
  expect(
    commandBodySchema.safeParse({ ...command, timeoutMs: Number.MAX_SAFE_INTEGER + 1 }).success,
  ).toBe(false);
});

it("requires every endpoint for a feature, including status/result/output dependencies", () => {
  const dependencies = {
    "pools.write": ["createPool", "updatePool", "deletePool"],
    "files.list": ["listDir", "getOperation", "getOperationResult"],
    "processes.list": ["listProcesses", "listCommands", "getOperation", "getOperationResult"],
    "commands.background": ["startCommand", "getOperation", "getOperationResult"],
    "processes.connect": ["connectProcess", "getOperation", "getCommandOutput"],
    "processes.signal": ["signalProcess", "killProcess", "getOperation"],
  } as const;
  for (const [feature, required] of Object.entries(dependencies)) {
    for (const missing of required)
      expect(
        enabledSdkFeatures(SDK_ROUTE_IDS.filter((id) => id !== missing)),
        `${feature}: missing ${missing}`,
      ).not.toContain(feature);
    for (const only of required) expect(enabledSdkFeatures([only])).not.toContain(feature);
  }
  expect(enabledSdkFeatures()).toContain("processes.signal");
});

it("advertises kill only while process signals are unavailable", () => {
  expect(guestApiCapabilities(false).supportedSignals).toEqual(["SIGKILL"]);
  expect(guestApiCapabilities(true).supportedSignals).toEqual([
    "SIGTERM",
    "SIGINT",
    "SIGHUP",
    "SIGKILL",
  ]);
  expect(guestApiCapabilities(true).signalSupport).toBe("checked-at-call");
});

it("qualifies multi-parameter process routes explicitly and declares result/output expiry", () => {
  for (const id of [
    "connectProcess",
    "signalProcess",
    "killProcess",
    "sendProcessStdin",
  ] as const) {
    const params = SDK_ROUTES[id].params;
    expect(params.safeParse({ id: "sandbox", pid: "42" }).success).toBe(true);
    for (const pid of ["1", "0", "-1", "42x", "2147483648"])
      expect(params.safeParse({ id: "sandbox", pid }).success).toBe(false);
    expect(params.safeParse({ id: "sandbox", pid: "42", private: "x" }).success).toBe(false);
  }
  expect(sdkRouteErrorStatuses(SDK_ROUTES.getCommandOutput)).toContain(410);
  expect(sdkRouteErrorStatuses(SDK_ROUTES.getOperationResult)).toContain(410);
  expect(SDK_ROUTES.getOperationResult.errors).toEqual([
    "OPERATION_RESULT_NOT_READY",
    "OPERATION_RESULT_UNSUPPORTED",
    "OPERATION_RESULT_EXPIRED",
  ]);
});

it("keeps the exact output-page structure, with identity supplied only by start/connect", () => {
  expect(Object.keys(commandOutputPageSchema.shape).sort()).toEqual(
    [
      "operationId",
      "attempt",
      "state",
      "exitCode",
      "offset",
      "nextCursor",
      "reset",
      "chunks",
      "gaps",
      "totalBytes",
      "hasMore",
      "receivedBytes",
      "retainedBytes",
      "truncated",
      "complete",
      "expiresAt",
    ].sort(),
  );
});

it("documents alternative scopes for build metadata only", async () => {
  const { buildSdkOpenApiDocument } = await import("./openapi");
  const doc = buildSdkOpenApiDocument();
  for (const id of ["listTemplateBuilds", "getTemplateBuild"] as const) {
    const route = SDK_ROUTES[id];
    expect(route.scopes).toEqual([]);
    expect(route.scopesAnyOf).toEqual([["templates:read"], ["templates:build"]]);
    const paths = doc.paths as Record<string, Record<string, Record<string, unknown>>>;
    expect(paths[route.path]?.get?.["x-wssp-scopes-any-of"]).toEqual(route.scopesAnyOf);
    expect(paths[route.path]?.get?.["x-wssp-scopes"]).toEqual([]);
  }
  for (const id of ["createTemplateBuild", "cancelTemplateBuild", "getTemplateBuildLogs"] as const)
    expect(SDK_ROUTES[id].scopes).toEqual(["templates:build"]);
  expect(SDK_ROUTES.captureSandbox.errors).toContain("sandbox.template_revision_exists");
  for (const id of ["captureSandbox", "registerTemplate", "createTemplateBuild"] as const) {
    expect(SDK_ROUTES[id].errors).toContain("sandbox.template_slug_exists");
    expect(sdkRouteErrorStatuses(SDK_ROUTES[id])).toContain(409);
  }
  expect(SDK_ROUTES.captureSandbox.errors).toContain("template.community_managed");
});

it("publishes pool writes requiring both scopes and without idempotency keys", () => {
  expect(SDK_ROUTES.createPool.method).toBe("post");
  expect(SDK_ROUTES.updatePool.method).toBe("patch");
  expect(SDK_ROUTES.deletePool.method).toBe("delete");
  for (const route of [SDK_ROUTES.createPool, SDK_ROUTES.updatePool, SDK_ROUTES.deletePool]) {
    expect(route.scopes).toEqual(["pools:read", "pools:write"]);
    expect(route.idempotency).toBe(false);
  }
  expect(sdkRouteErrorStatuses(SDK_ROUTES.createPool)).toContain(409);
  expect(sdkRouteErrorStatuses(SDK_ROUTES.updatePool)).toContain(409);
  expect(SDK_ROUTES.updatePool.body.safeParse({}).success).toBe(false);
  expect(SDK_ROUTES.updatePool.body.parse({ label: "Production" })).toEqual({
    label: "Production",
  });
});
