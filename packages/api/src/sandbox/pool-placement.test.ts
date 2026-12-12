import { ORPCError } from "@orpc/server";
import prisma from "@wssp/db";
import { expect, it, vi } from "vitest";

vi.mock("@wssp/db", () => ({ default: {} }));
vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("./host-admission", () => ({ STORAGE_HEALTH_STALE_MS: 15000 }));

vi.mock("./direct-placement", () => ({
  lockOwnerPlacement: vi.fn(),
  resolveDirectPlacement: vi.fn(),
}));
vi.mock("./pool-visibility", () => ({ visiblePool: vi.fn() }));
vi.mock("./relay-fence", () => ({ hostDatabaseNow: vi.fn() }));
vi.mock("./template-resolution", () => ({ resolveTemplateRevision: vi.fn() }));
vi.mock("./idempotency", () => ({ requestDigestMetadata: vi.fn() }));

import { sessionPrincipal } from "./contracts";
import {
  hostCapacityConflict,
  hostDrainingConflict,
  hostUnavailable,
  retryPlacement,
  templateImageRejected,
  unsupportedCapability,
  vmSizeUnsupported,
} from "./errors";
import { poolHostRecheck } from "./pool-placement";
import { viewerOf } from "./principal-kinds";

it.each([
  hostCapacityConflict(),
  vmSizeUnsupported(),
  hostDrainingConflict(),
  hostUnavailable(),
  templateImageRejected(),
  unsupportedCapability("egress"),
])(
  "selected host refusal $data.code retries within the existing bound and never leaks",
  async (error) => {
    const work = vi.fn(async () => {
      throw error;
    });
    await expect(retryPlacement(() => poolHostRecheck("pool", work))).rejects.toMatchObject({
      code: "SERVICE_UNAVAILABLE",
    });
    expect(work).toHaveBeenCalledTimes(3);
    work.mockClear();
    await expect(retryPlacement(() => poolHostRecheck(null, work))).rejects.toBe(error);
    expect(work).toHaveBeenCalledTimes(1);
  },
);
it.each([new ORPCError("FORBIDDEN"), new Error("database fault"), unsupportedCapability("pause")])(
  "pool host rechecks preserve unrelated failures",
  async (error) => {
    const work = vi.fn(async () => {
      throw error;
    });
    await expect(retryPlacement(() => poolHostRecheck("pool", work))).rejects.toBe(error);
    expect(work).toHaveBeenCalledTimes(1);
  },
);

it("orders the build and startup stages right after compatible, in the static set too", async () => {
  const { PLACEMENT_STAGES, STATIC_STAGES } = await import("./pool-placement");
  // The tunnel stage and CLI logins' static owner stage follow them, then the
  // image's host capabilities (imgcap), before templateKnown.
  const head = [
    "enabled",
    "compatible",
    "builder",
    "nestedVirt",
    "startup",
    "tunnel",
    "credentialOwner",
    "hostCapability",
    "templateKnown",
  ];
  expect(PLACEMENT_STAGES.slice(0, 9)).toEqual(head);
  expect(STATIC_STAGES.slice(0, 9)).toEqual(head);
});

it("the tunnel stage is inert unless the create declares tunnel ports", async () => {
  const { placementSql } = await import("./pool-placement");
  const { requestDigestMetadata } = await import("./idempotency");
  vi.mocked(requestDigestMetadata).mockReturnValue({ requestDigestKeyId: "kid" } as never);
  const base = {
    viewer: { ownerId: "owner", allowedHostIds: "allOwned" as const },
    poolId: "pool",
    revision: {
      id: "rev",
      incusFingerprint: "f",
      architecture: "x86_64",
      manifestDigest: "d",
      requiredCapabilities: [],
    } as never,
    size: { cpuCount: 1, memoryMiB: 1024, diskGiB: 32 },
    now: new Date(),
  };
  const off = placementSql(base).stages.tunnel;
  const on = placementSql({ ...base, tunnel: true }).stages.tunnel;
  expect(off.sql).toBe("TRUE");
  expect(on.sql).toContain('"daemonTunnel" IS NOT NULL');
  expect(on.sql).toContain("allowForOthers");
  expect(on.values).toContain("owner");
});

it("the startup stage is inert unless the revision has a start command", async () => {
  const { placementSql } = await import("./pool-placement");
  const { requestDigestMetadata } = await import("./idempotency");
  vi.mocked(requestDigestMetadata).mockReturnValue({ requestDigestKeyId: "k" } as never);
  const query = {
    viewer: viewerOf(sessionPrincipal("owner-1")),
    poolId: "pool-1",
    revision: {
      id: "r",
      incusFingerprint: "f",
      architecture: "x86_64",
      manifestDigest: "d",
      requiredCapabilities: [],
    },
    size: { cpuCount: 1, memoryMiB: 512, diskGiB: 1 },
    now: new Date(0),
  };
  expect(placementSql(query).stages.startup.sql).toBe("TRUE");
  expect(placementSql({ ...query, startup: true }).stages.startup.sql).toContain(
    "'templateStartup'",
  );
});

it("the builder stage is inert unless the query is a build", async () => {
  const { placementSql } = await import("./pool-placement");
  const { requestDigestMetadata } = await import("./idempotency");
  vi.mocked(requestDigestMetadata).mockReturnValue({ requestDigestKeyId: "k" } as never);
  const query = {
    viewer: viewerOf(sessionPrincipal("owner-1")),
    poolId: "pool-1",
    revision: {
      id: "r",
      incusFingerprint: "f",
      architecture: "x86_64",
      manifestDigest: "d",
      requiredCapabilities: [],
    },
    size: { cpuCount: 1, memoryMiB: 512, diskGiB: 1 },
    now: new Date(0),
  };
  const plain = placementSql(query);
  expect(plain.builder).toBeNull();
  expect(plain.stages.builder.sql).toBe("TRUE");
  const build = placementSql({
    ...query,
    build: { avoidHostIds: [], allowForeign: false, targetPlacement: "ANY_NODE", imageMode: "s3" },
  });
  expect(build.builder).not.toBeNull();
  expect(build.stages.builder.sql).toContain("'build'");
});

it("explains the first failed stage with one bounded query and the placement fragments", async () => {
  const { explainBuildPlacement, PLACEMENT_STAGES } = await import("./pool-placement");
  const tx = {
    $queryRaw: vi.fn(async () => [
      { hostId: "a", label: "Halo 0", reason: "egress_guard" },
      { hostId: null, label: null, reason: "memory" },
      { hostId: null, label: null, reason: "disabled" },
      { hostId: null, label: null, reason: "memory" },
      { hostId: null, label: null, reason: null },
      { hostId: "c", label: "Halo 2", reason: null },
    ]),
  };
  const query = {
    viewer: viewerOf(sessionPrincipal("owner-1")),
    poolId: "pool-1",
    revision: {
      id: "r",
      incusFingerprint: "f",
      architecture: "x86_64",
      manifestDigest: "d",
      requiredCapabilities: [],
    },
    size: { cpuCount: 1, memoryMiB: 512, diskGiB: 1 },
    now: new Date(0),
    build: {
      avoidHostIds: ["failed"],
      allowForeign: false,
      targetPlacement: "ANY_NODE" as const,
      imageMode: "s3" as const,
    },
  };
  const result = await explainBuildPlacement(tx as never, query, {
    hostRead: false,
    poolRead: true,
  });
  expect(result).toEqual({
    hosts: [
      { hostId: "a", label: "Halo 0", status: "skipped", reason: "egress_guard" },
      { hostId: "c", label: "Halo 2", status: "eligible" },
    ],
    otherHostReasons: ["disabled", "memory"],
  });
  expect(tx.$queryRaw).toHaveBeenCalledTimes(1);
  const [parts, ...values] = tx.$queryRaw.mock.calls[0] as unknown as [
    TemplateStringsArray,
    ...unknown[],
  ];
  const sql = parts.join("?");
  // All stage fragments live in the composed Prisma.Sql parameter.
  const { Prisma } = await import("@wssp/db/client");
  const full = Prisma.sql(parts, ...values);
  expect(full.sql).toContain("CASE");
  expect(full.sql.match(/WHEN NOT COALESCE/g)).toHaveLength(PLACEMENT_STAGES.length + 2);
  expect(full.values).toContain(250);
  expect(full.values).toContain("egress_guard");
  expect(sql).toContain("LIMIT");
});

it.each(["request", "stored"] as const)("placement target provenance: %s", async (inputSource) => {
  const { RequestInputError } = await import("../lib/request-input");
  const { resolvePlacement } = await import("./pool-placement");
  const failure = await resolvePlacement(
    {} as never,
    sessionPrincipal("owner"),
    {
      template: "revision/rev",
      poolId: "pool",
      sandboxHostId: "host",
    },
    { inputSource },
  ).catch((error: unknown) => error);
  expect(failure instanceof RequestInputError).toBe(inputSource === "request");
  expect(failure).toMatchObject({
    code: "BAD_REQUEST",
    message: "Choose exactly one placement target.",
  });
  if (inputSource === "stored") expect(failure).not.toHaveProperty("data.issues");
});

it("placement shape rules carry root issues and restore accepts single targets", async () => {
  const { resolvePlacement } = await import("./pool-placement");
  const { authorizeRestoreIntent } = await import("../lib/sdk-key-access");
  const { sessionPrincipal } = await import("./contracts");
  const owner = sessionPrincipal("owner-a");
  const refusal = {
    code: "BAD_REQUEST",
    message: "Choose exactly one placement target.",
    data: { issues: [{ path: [], message: "Choose exactly one placement target." }] },
  };
  for (const target of [{}, { poolId: "pool1", sandboxHostId: "host1" }]) {
    await expect(
      resolvePlacement(prisma, owner, {
        template: "base",
        ...target,
      }),
    ).rejects.toMatchObject(refusal);
  }
  expect(() =>
    authorizeRestoreIntent(owner, {
      target: { hostId: "host1", poolId: "pool1" },
      overrideCreatorAllowlist: false,
    }),
  ).toThrow(expect.objectContaining(refusal));
  for (const target of [null, { hostId: "host1" }, { poolId: "pool1" }]) {
    expect(() =>
      authorizeRestoreIntent(owner, { target, overrideCreatorAllowlist: false }),
    ).not.toThrow();
  }
});
