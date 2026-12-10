import { createRouterClient } from "@orpc/server";
import type { Session } from "@wssp/auth";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Context } from "../context";

vi.mock("@wssp/db", async () => {
  const { createMockPrisma } = await import("@wssp/api/test/mock-prisma");
  return { default: await createMockPrisma() };
});
vi.mock("@wssp/env/server", () => ({
  env: {},
  SIGNUP_ENABLED: false,
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));

const services = vi.hoisted(() => ({
  failureTail: vi.fn(async () => ({ tail: "boom\n" })),
  usage: vi.fn(async () => ({ enabled: true })),
  get: vi.fn(async () => ({ id: "b1", templateId: "tpl_1", revisionId: null, state: "PLACING" })),
  list: vi.fn(async () => ({
    items: [
      { id: "b1", templateId: "tpl_1", revisionId: "rev_1" },
      { id: "b2", templateId: "tpl_gone", revisionId: null },
    ],
    nextCursor: null,
  })),
}));
vi.mock("../template-builds/views", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../template-builds/views")>()),
  getTemplateBuildFailureTail: services.failureTail,
  getTemplateBuildUsage: services.usage,
  getTemplateBuild: services.get,
  listTemplateBuilds: services.list,
}));

const { default: prisma } = await import("@wssp/db");
const { wireSensitiveSessionGateUser } = await import("@wssp/api/test/mock-prisma");
const { templateBuildsRouter } = await import("./template-builds");

function context(): Context {
  const user = {
    id: "owner-1",
    email: "owner@example.com",
    name: "Owner",
    emailVerified: true,
    role: "user",
    twoFactorEnabled: true,
    image: null,
    banned: false,
    banReason: null,
    banExpires: null,
    createdAt: new Date("2025-01-01"),
    updatedAt: new Date("2025-01-01"),
  };
  wireSensitiveSessionGateUser(prisma as never, {
    role: user.role,
    emailVerified: user.emailVerified,
    twoFactorEnabled: user.twoFactorEnabled,
    createdAt: user.createdAt,
    banned: user.banned,
    banExpires: user.banExpires,
  });
  return {
    session: {
      user,
      session: {
        id: "s",
        userId: user.id,
        token: "t",
        expiresAt: new Date(Date.now() + 86_400_000),
        ipAddress: "127.0.0.1",
        userAgent: "vitest",
        createdAt: new Date("2025-01-01"),
        updatedAt: new Date("2025-01-01"),
      },
    } as Session,
  };
}

describe("templateBuildsRouter session-only reads", () => {
  beforeEach(() => vi.clearAllMocks());

  it("failureTail and usage run as the session's own principal", async () => {
    const client = createRouterClient(templateBuildsRouter, { context: context() });
    await expect(client.failureTail({ id: "build_1" })).resolves.toEqual({ tail: "boom\n" });
    expect(services.failureTail).toHaveBeenCalledWith(
      { kind: "session", ownerId: "owner-1" },
      { id: "build_1" },
    );
    await expect(client.usage()).resolves.toEqual({ enabled: true });
    expect(services.usage).toHaveBeenCalledWith({ kind: "session", ownerId: "owner-1" }, undefined);
  });

  it("refuses a signed-out caller before any read", async () => {
    const client = createRouterClient(templateBuildsRouter, { context: { session: null } });
    await expect(client.failureTail({ id: "build_1" })).rejects.toMatchObject({
      code: "UNAUTHORIZED",
    });
    await expect(client.usage()).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(services.failureTail).not.toHaveBeenCalled();
    expect(services.usage).not.toHaveBeenCalled();
  });
});

describe("templateBuildsRouter template names", () => {
  it("lists builds with their template's name and build eligibility, owner-scoped (E1-A P3)", async () => {
    vi.mocked(prisma.sandboxTemplate.findMany).mockResolvedValue([
      { id: "tpl_1", slug: "my-app", label: "My app", archivedAt: null, communitySource: null },
    ] as never);
    vi.mocked(prisma.sandboxTemplateRevision.findMany).mockResolvedValue([] as never);
    const client = createRouterClient(templateBuildsRouter, { context: context() });
    const page = await client.list({});
    expect(
      page.items.map((build) => [build.id, build.templateName, build.templateCanBuild]),
    ).toEqual([
      ["b1", "My app", true],
      ["b2", null, false],
    ]);
    expect(prisma.sandboxTemplate.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { userId: "owner-1", id: { in: ["tpl_1", "tpl_gone"] } },
        take: 2,
      }),
    );
  });

  it("marks archived and community-managed templates as not manually buildable", async () => {
    vi.mocked(prisma.sandboxTemplate.findMany).mockResolvedValue([
      {
        id: "tpl_1",
        slug: "community-ubuntu",
        label: "Ubuntu",
        archivedAt: null,
        communitySource: "ubuntu-24.04",
      },
      {
        id: "tpl_gone",
        slug: "old-app",
        label: "Old app",
        archivedAt: new Date("2026-01-01T00:00:00Z"),
        communitySource: null,
      },
    ] as never);
    vi.mocked(prisma.sandboxTemplateRevision.findMany).mockResolvedValue([] as never);
    const client = createRouterClient(templateBuildsRouter, { context: context() });
    const page = await client.list({});
    expect(page.items.map((build) => [build.id, build.templateCanBuild])).toEqual([
      ["b1", false],
      ["b2", false],
    ]);
  });

  it("adds the template slug and the result revision's number, owner-scoped", async () => {
    vi.mocked(prisma.sandboxTemplate.findMany).mockResolvedValue([
      { id: "tpl_1", slug: "my-app", label: "My app", archivedAt: null, communitySource: null },
    ] as never);
    vi.mocked(prisma.sandboxTemplateRevision.findMany).mockResolvedValue([
      { id: "rev_1", revision: 3 },
    ] as never);
    const client = createRouterClient(templateBuildsRouter, { context: context() });
    const page = await client.list({});
    expect(page.items.map((build) => [build.id, build.templateSlug, build.revisionNumber])).toEqual(
      [
        ["b1", "my-app", 3],
        ["b2", null, null],
      ],
    );
    expect(prisma.sandboxTemplateRevision.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: { in: ["rev_1"] }, Template: { userId: "owner-1" } },
        take: 1,
      }),
    );
  });
});

describe("templateBuildsRouter get target", () => {
  it("adds the owner's chosen pool or host to one build, owner-scoped", async () => {
    vi.mocked(prisma.sandboxTemplateBuild.findFirst).mockResolvedValueOnce({
      poolId: "pool_1",
      requestedHostId: null,
    } as never);
    vi.mocked(prisma.sandboxTemplate.findMany).mockResolvedValue([] as never);
    vi.mocked(prisma.sandboxTemplateRevision.findMany).mockResolvedValue([] as never);
    const client = createRouterClient(templateBuildsRouter, { context: context() });
    const build = await client.get({ id: "b1" });
    expect(build.target).toEqual({ poolId: "pool_1", hostId: null });
    expect(prisma.sandboxTemplateBuild.findFirst).toHaveBeenLastCalledWith({
      where: { id: "b1", userId: "owner-1" },
      select: { poolId: true, requestedHostId: true },
    });
  });
});
