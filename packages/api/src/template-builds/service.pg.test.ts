vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "build-service-fixture",
  },
}));
vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("../sandbox/image-store/config", async (original) => ({
  ...(await original<typeof import("../sandbox/image-store/config")>()),
  imageDistributionMode: () => "peer",
}));

/**
 * Template-build acceptance and cancel against PostgreSQL:
 * mutation authority is revalidated under the key lock inside the mutation
 * transaction, and cache hits / active joins key on the resolved VM size.
 */
import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, describe, expect, it, vi } from "vitest";
import { authenticateSdkKeySecret } from "../lib/sdk-key-access";
import { API_KEY_SCOPES } from "../lib/sdk-key-rules";
import { createSdkKey, revokeSdkKey } from "../sandbox/services/sdk-keys";
import { acceptTemplateBuild, requestTemplateBuildCancel } from "./service";
import { buildOwnerFixture, completeBuild, fakeDaemon } from "./testing/build-fixtures";

const db = await pgTestDatabase();
afterAll(() => db.close());
const daemon = fakeDaemon(db);

type Owner = Awaited<ReturnType<typeof buildOwnerFixture>>;
const recipe = (value: string) => ({
  version: 1,
  from: { template: "base" },
  steps: [
    { type: "env", values: { FOO: value } },
    { type: "run", script: "echo $FOO > out" },
  ],
});
const request = (f: Owner, value: string, over: Record<string, unknown> = {}) => ({
  idempotencyKey: randomUUID(),
  template: { slug: "built" },
  recipe: recipe(value),
  sandboxHostId: f.host.id,
  timeoutMinutes: 30,
  ...over,
});
const latest = async (f: Owner) =>
  (
    await db.inspect.sandboxTemplateTag.findFirstOrThrow({
      where: { userId: f.id, tag: "latest", Template: { slug: "built" } },
    })
  ).revisionId;

/** An authenticated key principal, as the entry authorization leaves it. */
async function keyPrincipal(f: Owner) {
  const key = await createSdkKey(f.session, {
    name: "builder",
    resourceMode: "ALL_OWNED",
    hostIds: [],
    templateRevisionIds: [],
    poolIds: [],
    scopes: [...API_KEY_SCOPES],
  });
  const principal = await authenticateSdkKeySecret(key.secret);
  if (!principal) throw new Error("fixture key inactive");
  return principal;
}

describe("mutation authority serializes with key revocation (§3.6, §3.8)", () => {
  it("a revocation committed after entry authorization refuses the cache hit: the tag does not move", async () => {
    const f = await buildOwnerFixture(db);
    const first = await acceptTemplateBuild(f.session, request(f, "one"));
    const one = await completeBuild(db, daemon, f, first.build.id);
    const second = await acceptTemplateBuild(f.session, request(f, "two"));
    const two = await completeBuild(db, daemon, f, second.build.id);
    expect(await latest(f)).toBe(two);
    // The key passed entry authorization; the owner revokes it before the
    // acceptance transaction runs. The request is a cache hit of `one`.
    const principal = await keyPrincipal(f);
    await revokeSdkKey(f.session, { id: principal.keyId });
    await expect(acceptTemplateBuild(principal, request(f, "one"))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    expect(await latest(f)).toBe(two);
    expect(one).not.toBe(two);
    expect(await db.inspect.sandboxTemplateBuild.count({ where: { userId: f.id } })).toBe(2);
  });

  it("a revocation committed after entry authorization refuses the cancel", async () => {
    const f = await buildOwnerFixture(db);
    const principal = await keyPrincipal(f);
    const { build } = await acceptTemplateBuild(principal, request(f, "x", { noCache: true }));
    await revokeSdkKey(f.session, { id: principal.keyId });
    await expect(requestTemplateBuildCancel(principal, build.id)).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    const row = await db.inspect.sandboxTemplateBuild.findUniqueOrThrow({
      where: { id: build.id },
    });
    expect(row).toMatchObject({ state: "QUEUED", cancelRequestedAt: null });
  });
});

describe("reuse keys on the resolved VM size (§3.2 cache, §3.6 join)", () => {
  it("publishes the nested default while the build VM stays masked; cache and joins distinguish it", async () => {
    const f = await buildOwnerFixture(db);
    // An opted-in base never grants nesting to the managed build VM.
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.base.id },
      data: { nestedVirt: true },
    });
    const first = await acceptTemplateBuild(f.session, request(f, "nested", { nestedVirt: true }));
    const revisionId = await completeBuild(db, daemon, f, first.build.id);
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: revisionId },
        select: { nestedVirt: true },
      }),
    ).toEqual({ nestedVirt: true });
    const vm = await db.inspect.sandbox.findFirstOrThrow({ where: { buildId: first.build.id } });
    expect(vm.nestedVirt).toBe(false);
    expect(
      await acceptTemplateBuild(f.session, request(f, "nested", { nestedVirt: true })),
    ).toMatchObject({ cacheHit: true });
    const off = await acceptTemplateBuild(f.session, request(f, "nested", { nestedVirt: false }));
    expect(off).toMatchObject({ cacheHit: false, joined: false });
    const on = await acceptTemplateBuild(
      f.session,
      request(f, "nested", { nestedVirt: true, noCache: true }),
    );
    expect(on.build.id).not.toBe(off.build.id);
    expect(
      await acceptTemplateBuild(f.session, request(f, "nested", { nestedVirt: false })),
    ).toMatchObject({ joined: true, build: { id: off.build.id } });
  });

  it("a cache hit needs the same resolved size; a different override builds", async () => {
    const f = await buildOwnerFixture(db);
    const first = await acceptTemplateBuild(f.session, request(f, "sized"));
    const revision = await completeBuild(db, daemon, f, first.build.id);
    const same = await acceptTemplateBuild(f.session, request(f, "sized"));
    expect(same).toMatchObject({ cacheHit: true, build: { cacheHitRevisionId: revision } });
    const bigger = await acceptTemplateBuild(
      f.session,
      request(f, "sized", { resources: { cpuCount: 2 } }),
    );
    expect(bigger).toMatchObject({ cacheHit: false, joined: false, build: { state: "QUEUED" } });
    const row = await db.inspect.sandboxTemplateBuild.findUniqueOrThrow({
      where: { id: bigger.build.id },
    });
    expect(row.cpuCount).toBe(2);
  });

  it("an active build is joined only with the same resolved size", async () => {
    const f = await buildOwnerFixture(db);
    const first = await acceptTemplateBuild(f.session, request(f, "join"));
    const other = await acceptTemplateBuild(
      f.session,
      request(f, "join", { resources: { memoryMiB: 2048 } }),
    );
    expect(other.joined).toBe(false);
    expect(other.build.id).not.toBe(first.build.id);
    const again = await acceptTemplateBuild(
      f.session,
      request(f, "join", { resources: { memoryMiB: 2048 } }),
    );
    expect(again).toMatchObject({ joined: true, build: { id: other.build.id } });
  });
});

describe("sized builds (disk minimum vs default)", () => {
  it.each([
    { measured: 14, minimum: 32, defaultDisk: 32 },
    { measured: 33, minimum: 33, defaultDisk: 33 },
    { measured: undefined, minimum: 34, defaultDisk: 34 },
  ])(
    "keeps a 34 GiB workspace and publishes a $minimum GiB minimum from $measured",
    async ({ measured, minimum, defaultDisk }) => {
      const f = await buildOwnerFixture(db);
      await db.inspect.sandboxTemplateRevision.update({
        where: { id: f.base.id },
        data: { minDiskGiB: 32, defaultDiskGiB: 32 },
      });
      const accepted = await acceptTemplateBuild(f.session, request(f, "small"));
      expect(
        await db.inspect.sandboxTemplateBuild.findUniqueOrThrow({
          where: { id: accepted.build.id },
          select: { diskGiB: true, defaultDiskGiB: true },
        }),
      ).toEqual({ diskGiB: 34, defaultDiskGiB: 32 });
      const revision = await completeBuild(db, daemon, f, accepted.build.id, measured);
      expect(
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
          where: { id: revision },
          select: { minDiskGiB: true, defaultDiskGiB: true },
        }),
      ).toEqual({ minDiskGiB: minimum, defaultDiskGiB: defaultDisk });
    },
  );

  it("saves a default smaller than the workspace and refuses sizes below the base floor", async () => {
    const f = await buildOwnerFixture(db);
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.base.id },
      data: { minDiskGiB: 8, defaultDiskGiB: 32 },
    });
    const sized = await acceptTemplateBuild(
      f.session,
      request(f, "sized-disk", { resources: { diskGiB: 12 }, defaultDiskGiB: 10 }),
    );
    expect(
      await db.inspect.sandboxTemplateBuild.findUniqueOrThrow({
        where: { id: sized.build.id },
        select: { diskGiB: true, defaultDiskGiB: true },
      }),
    ).toEqual({ diskGiB: 12, defaultDiskGiB: 10 });
    // Only the default differs: a different result, not a join.
    const otherDefault = await acceptTemplateBuild(
      f.session,
      request(f, "sized-disk", { resources: { diskGiB: 12 }, defaultDiskGiB: 48 }),
    );
    expect(otherDefault.joined).toBe(false);
    for (const over of [
      { resources: { diskGiB: 6 } },
      { resources: { diskGiB: 12 }, defaultDiskGiB: 7 },
    ]) {
      await expect(
        acceptTemplateBuild(f.session, request(f, "refused", over)),
      ).rejects.toMatchObject({ data: { code: "sandbox.disk_below_image" } });
    }
  });
});
