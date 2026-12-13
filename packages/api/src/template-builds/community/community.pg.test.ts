vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "community-base-fixture",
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
/** The image distribution mode (peer unless a test stores to S3). */
const imageMode = vi.hoisted(() => ({ value: "peer" as "peer" | "s3" }));
vi.mock("../../sandbox/image-store/config", async (original) => ({
  ...(await original<typeof import("../../sandbox/image-store/config")>()),
  imageDistributionMode: () => imageMode.value,
}));

/**
 * Community base templates end to end on a real database (community-base
 * §6, §8, §11): the dedicated UPSTREAM insert, the bootstrap build VM with
 * its upstream plan, capture into a pending revision, the verify VM in
 * CAPTURING (its own role, cleanup rule and key namespace), publish on pass,
 * retire on failure, cancel and manual retire, and UPSTREAM containment.
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { Prisma } from "@wssp/db/client";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { checkAcceptedDispatchAuthority } from "../../lib/sdk-key-access";
import { recordCaptureResult } from "../../sandbox/image-store/capture-result";
import { finalizeCapture } from "../../sandbox/image-store/captures";
import { createSandbox } from "../../sandbox/services/sandboxes";
import { retireTemplateRevisionFromApi } from "../../sandbox/services/template-retire";
import { retireTemplate, retireTemplateRevision } from "../../sandbox/services/templates";
import { resolveTemplateRevision } from "../../sandbox/template-resolution";
import { poolFixture } from "../../sandbox/testing/pool-fixtures";
import { writeLegacyTagState } from "../../sandbox/testing/resource-fixtures";
import { buildActionKey } from "../decide";
import { advanceTemplateBuild, finishVerify, runTemplateBuildCleanup } from "../orchestrator";
import { requestTemplateBuildCancel } from "../service";
import { buildOwnerFixture, currentOperation, fakeDaemon } from "../testing/build-fixtures";
import { CommunityIndexClient } from "./index-client";
import {
  createCommunityTemplate,
  refreshCommunityTemplate,
  retryCommunityTemplate,
  runCommunityRefreshScan,
  setCommunityRefresh,
} from "./service";

const db = await pgTestDatabase();
afterAll(() => db.close());
afterEach(() => {
  imageMode.value = "peer";
});
const daemon = fakeDaemon(db);
const fixture = readFileSync(new URL("./fixtures/images.json", import.meta.url), "utf8");
const index = () => new CommunityIndexClient(async () => new Response(fixture));
const PIN = "sha256:370bafec5a904285398c108f6c75bd8e644abb645ffe81c1524b153cfb617aca";
const BUILT_FP = `sha256:${"e".repeat(64)}`;
const row = (id: string) => db.inspect.sandboxTemplateBuild.findUniqueOrThrow({ where: { id } });

async function owner() {
  const f = await buildOwnerFixture(db);
  await db.inspect.sandboxHost.update({
    where: { id: f.host.id },
    data: { imageCacheCapBytes: 1n << 34n, imageCacheUsedBytes: 0n, imageCacheForeignBytes: 0n },
  });
  return f;
}

/** Create the community template and drive its build until the host's
 * capture result is recorded (CAPTURING, capture CAPTURED). */
async function toCaptured(f: Awaited<ReturnType<typeof owner>>) {
  const created = await createCommunityTemplate(
    f.session,
    {
      source: "ubuntu-26.04",
      idempotencyKey: `c-${Math.random()}`,
      target: { sandboxHostId: f.host.id },
    },
    new Date(),
    index(),
  );
  const buildId = created.build!.id;
  const advance = () => advanceTemplateBuild({ id: buildId, userId: f.id });
  await advance(); // build VM create
  const vm = await db.inspect.sandbox.findUniqueOrThrow({
    where: { buildId_buildAttempt: { buildId: buildId, buildAttempt: 0 } },
  });
  await daemon.ready(buildId);
  await advance(); // READY → RUNNING
  for (let op = await currentOperation(db, buildId); op?.kind === "RUN_COMMAND"; ) {
    await daemon.command(op.id, 0);
    await advance();
    op = await currentOperation(db, buildId);
  }
  await advance(); // lease → stop
  const stop = await currentOperation(db, buildId);
  await daemon.stopped(stop!.id, vm.id);
  await advance(); // capture claimed
  const capture = (await row(buildId)).captureOperationId!;
  await db.inspect.$transaction((tx) =>
    recordCaptureResult(tx, {
      operationId: capture,
      hostId: f.host.id,
      epoch: f.host.connectionEpoch,
      result: { fingerprint: BUILT_FP, sizeBytes: 4096, architecture: "x86_64" },
    }),
  );
  return { created, buildId, vm, capture, advance };
}

/** Create the community template and drive its build to the verify phase. */
async function toVerify(f: Awaited<ReturnType<typeof owner>>) {
  const { created, buildId, vm, capture, advance } = await toCaptured(f);
  const finalized = await finalizeCapture(capture);
  expect(finalized.kind).toBe("finalized");
  const revisionId = (finalized as { revisionId: string }).revisionId;
  return { created, buildId, vm, revisionId, advance };
}

async function verifyVmReady(buildId: string) {
  const vvm = await db.inspect.sandbox.findUniqueOrThrow({ where: { verifyBuildId: buildId } });
  const create = await db.inspect.sandboxOperation.findFirstOrThrow({
    where: { sandboxId: vvm.id, kind: "CREATE_SANDBOX" },
  });
  await daemon.succeed(create.id);
  await db.inspect.sandbox.update({ where: { id: vvm.id }, data: { state: "READY" } });
  return vvm;
}

/** Durable history only: preparation records without driving extra fake VMs. */
async function latestFixture() {
  const f = await owner();
  const created = await createCommunityTemplate(
    f.session,
    {
      source: "ubuntu-26.04",
      idempotencyKey: randomUUID(),
      target: { sandboxHostId: f.host.id },
    },
    new Date(),
    index(),
  );
  const add = async (
    revision: number,
    patch: Partial<Prisma.SandboxTemplateRevisionUncheckedCreateInput> = {},
  ) => {
    const id = randomUUID();
    const buildId = patch.buildId === undefined ? randomUUID() : patch.buildId;
    if ((patch.sourceKind ?? "BUILD") === "BUILD" && buildId && buildId !== created.build!.id) {
      const build = await row(created.build!.id);
      await db.inspect.sandboxTemplateBuild.create({
        data: {
          ...build,
          id: buildId,
          idempotencyKey: randomUUID(),
          recipe: build.recipe as Prisma.InputJsonObject,
          buildArgs: build.buildArgs as Prisma.InputJsonObject,
          steps: build.steps as Prisma.InputJsonArray,
          egressHints: build.egressHints as Prisma.InputJsonArray,
          placementFailures: build.placementFailures as Prisma.InputJsonArray,
          egressRequest: build.egressRequest ?? Prisma.DbNull,
          pendingAction: Prisma.DbNull,
          state: "SUCCEEDED",
          revisionId: id,
          completedAt: new Date(),
          minutesSettled: true,
          chargedMinutes: 0,
          cleanupState: "DONE",
          cleanupDoneAt: new Date(),
        },
      });
    }
    return db.inspect.sandboxTemplateRevision.create({
      data: {
        id,
        userId: f.id,
        templateId: created.template.id,
        revision,
        architecture: "x86_64",
        incusFingerprint: BUILT_FP,
        manifestDigest: "d".repeat(64),
        sourceKind: "BUILD",
        buildId,
        recipeDigest: "d".repeat(64),
        builtWithRoot: true,
        builtWithWsspRecipe: true,
        captureTag: "latest",
        ...patch,
      },
    });
  };
  const older = await add(2, { buildId: created.build!.id });
  const newest = await add(5);
  await db.inspect.sandboxTemplateBuild.update({
    where: { id: created.build!.id },
    data: {
      state: "SUCCEEDED",
      revisionId: older.id,
      completedAt: new Date(),
      minutesSettled: true,
      chargedMinutes: 0,
      cleanupState: "DONE",
      cleanupDoneAt: new Date(),
    },
  });
  await db.inspect.sandboxTemplateTag.create({
    data: {
      userId: f.id,
      templateId: created.template.id,
      tag: "latest",
      revisionId: newest.id,
    },
  });
  const latest = () =>
    db.inspect.sandboxTemplateTag.findUnique({
      where: { templateId_tag: { templateId: created.template.id, tag: "latest" } },
    });
  const resolve = () =>
    db.prisma.$transaction((tx) => resolveTemplateRevision(tx, f.session, created.template.slug));
  return { ...f, created, older, newest, add, latest, resolve };
}

type LatestFixture = Awaited<ReturnType<typeof latestFixture>>;
type TagMoves = { tag: string; revisionId: string | null }[];
const retireLatestRevision = (
  f: LatestFixture,
  revisionId: string,
  via: "browser" | "api",
  tagMoves?: TagMoves,
  idempotencyKey = randomUUID(),
) =>
  via === "browser"
    ? retireTemplateRevision(f.session, { id: revisionId, ...(tagMoves ? { tagMoves } : {}) })
    : retireTemplateRevisionFromApi(f.session, {
        templateId: f.created.template.id,
        revisionId,
        idempotencyKey,
        ...(tagMoves ? { tagMoves } : {}),
      });
const moveLatest = (revisionId: string | null): TagMoves => [{ tag: "latest", revisionId }];

describe("community latest retirement and legacy repair (R4, tagretire)", () => {
  it.each(["browser", "api"] as const)(
    "%s retirement refuses an unnamed latest, moves it where named, is idempotent, and refresh rebuilds after a drop",
    async (via) => {
      const f = await latestFixture();
      // Never silent: the community latest does not move unless named.
      await expect(retireLatestRevision(f, f.newest.id, via)).rejects.toMatchObject({
        data: { code: "sandbox.template_revision_tagged" },
      });
      expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
      expect(
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: f.newest.id } }),
      ).toMatchObject({ retiredAt: null });
      await retireLatestRevision(f, f.newest.id, via, moveLatest(f.older.id));
      expect(await f.latest()).toMatchObject({ revisionId: f.older.id });
      expect(await f.resolve()).toMatchObject({ id: f.older.id });
      const first = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
        where: { id: f.newest.id },
      });
      expect(first).toMatchObject({ retiredAt: expect.any(Date), retiredReason: "manual" });
      // A retry of the same request is a no-op (the tag already moved).
      await retireLatestRevision(f, f.newest.id, via, moveLatest(f.older.id));
      expect(
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: first.id } }),
      ).toMatchObject({ retiredAt: first.retiredAt, retiredReason: first.retiredReason });
      // The last prepared revision: latest cannot move to a retired one.
      await expect(
        retireLatestRevision(f, f.older.id, via, moveLatest(f.newest.id)),
      ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
      expect(await f.latest()).toMatchObject({ revisionId: f.older.id });
      await retireLatestRevision(f, f.older.id, via, moveLatest(null));
      expect(await f.latest()).toBeNull();
      await expect(f.resolve()).rejects.toMatchObject({
        data: { code: "sandbox.template_not_found" },
      });
      const refreshed = await refreshCommunityTemplate(
        f.session,
        { templateId: f.created.template.id, idempotencyKey: randomUUID() },
        new Date(),
        index(),
      );
      expect(refreshed).toMatchObject({ existing: false, build: { state: "QUEUED" } });
      // Retry does not expose a revision before its verification passes.
      expect(await f.latest()).toBeNull();
    },
  );

  it("a named community destination must be a live prepared revision: pending, upstream, manual, capture and USER build outputs are refused", async () => {
    const f = await latestFixture();
    const replacement = await f.add(3, { createdAt: new Date("2000-01-01T00:00:00Z") });
    const refused = [
      await f.add(6, { pendingVerifyBuildId: randomUUID() }),
      await f.add(7, {
        sourceKind: "UPSTREAM",
        buildId: null,
        builtWithRoot: false,
        builtWithWsspRecipe: false,
        recipeDigest: null,
        captureTag: null,
      }),
      await f.add(8, { sourceKind: "MANUAL", buildId: null, builtWithWsspRecipe: false }),
      await f.add(9, { sourceKind: "CAPTURE", buildId: null, builtWithWsspRecipe: false }),
    ];
    const userOutput = await f.add(10, { builtWithWsspRecipe: false });
    await db.inspect.sandboxTemplateBuild.update({
      where: { id: userOutput.buildId! },
      data: { origin: "USER" },
    });
    const orphan = await f.add(11, { builtWithWsspRecipe: false });
    await db.inspect.sandboxTemplateBuild.delete({ where: { id: orphan.buildId! } });
    for (const target of [...refused, userOutput, orphan]) {
      await expect(
        retireLatestRevision(f, f.newest.id, "browser", moveLatest(target.id)),
      ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
      expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
    }
    await retireLatestRevision(f, f.newest.id, "browser", moveLatest(replacement.id));
    expect(await f.latest()).toMatchObject({ revisionId: replacement.id });
    expect(await f.resolve()).toMatchObject({ id: replacement.id });
  });

  it("refresh repairs a legacy latest left on a retired revision by revision number order, skipping ineligible outputs", async () => {
    const f = await latestFixture();
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: f.older.id },
      data: { createdAt: new Date("2040-01-01T00:00:00Z") },
    });
    const replacement = await f.add(3, { createdAt: new Date("2000-01-01T00:00:00Z") });
    await f.add(6, { pendingVerifyBuildId: randomUUID() });
    await f.add(8, { sourceKind: "MANUAL", buildId: null, builtWithWsspRecipe: false });
    // Legacy state from before tagretire: latest on a retired revision.
    // legacy: written by a release before tagretire
    await writeLegacyTagState(db.inspect, async (tx) => {
      await tx.sandboxTemplateRevision.update({
        where: { id: f.newest.id },
        data: { retiredAt: new Date(), retiredReason: "manual" },
      });
    });
    await refreshCommunityTemplate(
      f.session,
      { templateId: f.created.template.id, idempotencyKey: randomUUID() },
      new Date(),
      index(),
    );
    expect(await f.latest()).toMatchObject({ revisionId: replacement.id });
  });

  it.each(["refresh", "scan", "browser", "api"] as const)(
    "%s preserves a healthy foreign-host latest without recipe provenance",
    async (via) => {
      const f = await latestFixture();
      await db.inspect.sandboxTemplateRevision.update({
        where: { id: f.newest.id },
        data: { builtWithWsspRecipe: false, builtOnForeignHost: true },
      });
      // A newer eligible preparation must not displace the healthy holder.
      await f.add(10);
      if (via === "refresh")
        await refreshCommunityTemplate(
          f.session,
          { templateId: f.created.template.id, idempotencyKey: randomUUID() },
          new Date(),
          index(),
        );
      else if (via === "scan") await runCommunityRefreshScan(new Date(), index());
      else await retireLatestRevision(f, f.older.id, via);
      expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
      expect(await f.resolve()).toMatchObject({ id: f.newest.id });
    },
  );

  it("moves latest to a verified foreign-host COMMUNITY_PREP revision without recipe provenance", async () => {
    const f = await latestFixture();
    const foreign = await f.add(4, { builtWithWsspRecipe: false, builtOnForeignHost: true });
    await retireLatestRevision(f, f.newest.id, "api", moveLatest(foreign.id));
    expect(await f.latest()).toMatchObject({ revisionId: foreign.id });
    expect(await f.resolve()).toMatchObject({ id: foreign.id });
  });

  it("verification publishes a foreign-host community output and later refresh keeps it", async () => {
    const f = await owner();
    const { created, buildId, revisionId } = await toVerify(f);
    await db.inspect.sandboxTemplateRevision.update({
      where: { id: revisionId },
      data: { builtWithWsspRecipe: false, builtOnForeignHost: true },
    });
    await finishVerify({ id: buildId, userId: f.id }, { pass: true, revisionId }, new Date());
    const latest = () =>
      db.inspect.sandboxTemplateTag.findUnique({
        where: { templateId_tag: { templateId: created.template.id, tag: "latest" } },
      });
    expect(await latest()).toMatchObject({ revisionId });
    await refreshCommunityTemplate(
      f.session,
      { templateId: created.template.id, idempotencyKey: randomUUID() },
      new Date(),
      index(),
    );
    expect(await latest()).toMatchObject({ revisionId });
    expect(await row(buildId)).toMatchObject({ state: "SUCCEEDED" });
  });

  it("keeps the old upstream pin when the original pool has no enabled member", async () => {
    const f = await latestFixture();
    const templateId = f.created.template.id;
    const pool = await db.inspect.sandboxPool.create({
      data: { userId: f.id, slug: "disabled", label: "Disabled" },
    });
    await db.inspect.sandboxPoolMember.create({
      data: {
        userId: f.id,
        hostOwnerId: f.id,
        poolId: pool.id,
        sandboxHostId: f.host.id,
        enabled: false,
      },
    });
    await db.inspect.sandboxTemplateBuild.updateMany({
      where: { userId: f.id, templateId },
      data: { poolId: pool.id, requestedHostId: null, targetKey: pool.id },
    });
    const pin = await db.inspect.sandboxTemplateRevision.findFirstOrThrow({
      where: { userId: f.id, templateId, sourceKind: "UPSTREAM", retiredAt: null },
    });
    const newDigest = "f".repeat(64);
    const updatedIndex = new CommunityIndexClient(
      async () => new Response(fixture.replaceAll(PIN.slice(7), newDigest)),
    );
    await expect(
      refreshCommunityTemplate(
        f.session,
        { templateId, idempotencyKey: randomUUID() },
        new Date(),
        updatedIndex,
      ),
    ).resolves.toEqual({ kind: "skipped", reason: "no_target" });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: pin.id } }),
    ).toMatchObject({ retiredAt: null });
    expect(
      await db.inspect.sandboxTemplateBuild.count({
        where: { userId: f.id, templateId, state: "QUEUED" },
      }),
    ).toBe(0);
  });

  it("verification refuses an output whose history is not a COMMUNITY_PREP build and rolls back publication", async () => {
    const f = await owner();
    const { created, buildId, revisionId } = await toVerify(f);
    await db.inspect.sandboxTemplateBuild.update({
      where: { id: buildId },
      data: { origin: "USER" },
    });
    await expect(
      finishVerify({ id: buildId, userId: f.id }, { pass: true, revisionId }, new Date()),
    ).rejects.toThrow("Community verify output is not eligible for latest");
    expect(
      await db.inspect.sandboxTemplateTag.findUnique({
        where: { templateId_tag: { templateId: created.template.id, tag: "latest" } },
      }),
    ).toBeNull();
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }),
    ).toMatchObject({ pendingVerifyBuildId: buildId });
    expect(await row(buildId)).toMatchObject({ state: "CAPTURING" });
  });

  it.each(["older", "pending", "upstream"] as const)(
    "retiring a non-latest %s revision preserves healthy latest",
    async (kind) => {
      const f = await latestFixture();
      // A newer live preparation alone must not displace a healthy tag.
      await f.add(10);
      const target =
        kind === "older"
          ? f.older
          : kind === "pending"
            ? await f.add(6, { pendingVerifyBuildId: randomUUID() })
            : await db.inspect.sandboxTemplateRevision.findFirstOrThrow({
                where: { templateId: f.created.template.id, sourceKind: "UPSTREAM" },
              });
      await retireLatestRevision(f, target.id, "browser");
      expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
      expect(await f.resolve()).toMatchObject({ id: f.newest.id });
    },
  );

  it.each([true, false])(
    "refresh repairs legacy retired latest; replacement=%s",
    async (hasReplacement) => {
      const f = await latestFixture();
      const retiredAt = new Date("2026-01-01T00:00:00Z");
      // legacy: written by a release before tagretire
      await writeLegacyTagState(db.inspect, async (tx) => {
        await tx.sandboxTemplateRevision.updateMany({
          where: { id: { in: hasReplacement ? [f.newest.id] : [f.newest.id, f.older.id] } },
          data: { retiredAt, retiredReason: "manual" },
        });
      });
      const result = await refreshCommunityTemplate(
        f.session,
        { templateId: f.created.template.id, idempotencyKey: randomUUID() },
        new Date(),
        index(),
      );
      if (hasReplacement) {
        expect(await f.latest()).toMatchObject({ revisionId: f.older.id });
        expect(await f.resolve()).toMatchObject({ id: f.older.id });
        // Same upstream is unchanged only AFTER choosing the live holder.
        expect(result).toEqual({ kind: "skipped", reason: "unchanged" });
      } else {
        expect(await f.latest()).toBeNull();
        expect(result).toMatchObject({ existing: false, build: { state: "QUEUED" } });
      }
    },
  );

  it("a legacy latest on a retired revision moves only when named, and re-retiring keeps the original reason", async () => {
    const f = await latestFixture();
    const retiredAt = new Date("2026-01-01T00:00:00Z");
    // legacy: written by a release before tagretire
    await writeLegacyTagState(db.inspect, async (tx) => {
      await tx.sandboxTemplateRevision.update({
        where: { id: f.newest.id },
        data: { retiredAt, retiredReason: "auto_prune" },
      });
    });
    const other = await f.add(4, { retiredAt, retiredReason: "retention" });
    await retireLatestRevision(f, other.id, "api");
    // Retiring an untagged revision never moves a tag it does not hold.
    expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: other.id } }),
    ).toMatchObject({ retiredAt, retiredReason: "retention" });
    // The legacy holder is repaired through the same chokepoint, when named.
    await expect(retireLatestRevision(f, f.newest.id, "api")).rejects.toMatchObject({
      data: { code: "sandbox.template_revision_tagged" },
    });
    await retireLatestRevision(f, f.newest.id, "api", moveLatest(f.older.id));
    expect(await f.latest()).toMatchObject({ revisionId: f.older.id });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: f.newest.id } }),
    ).toMatchObject({ retiredAt, retiredReason: "auto_prune" });
  });

  it("rolls back retirement and tag repair together on write failure, then permits retry", async () => {
    const f = await latestFixture();
    const gate = db.pauseAt("retire-failure", { before: "sandboxTemplateTag.update" });
    const failure = new Error("injected tag write failure");
    const retiring = db.run("retire-failure", () =>
      retireLatestRevision(f, f.newest.id, "browser", moveLatest(f.older.id)),
    );
    // The browser procedure masks internal causes; the rollback below is the assertion.
    const rejected = expect(retiring).rejects.toThrow();
    try {
      await gate.waitReached();
    } finally {
      gate.fail(failure);
    }
    await rejected;
    expect(await f.latest()).toMatchObject({ revisionId: f.newest.id });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: f.newest.id } }),
    ).toMatchObject({ retiredAt: null, retiredReason: null });
    await retireLatestRevision(f, f.newest.id, "browser", moveLatest(f.older.id));
    expect(await f.resolve()).toMatchObject({ id: f.older.id });
  });

  it("community-only retry, refresh and settings return not_found for a private template", async () => {
    const f = await owner();
    const input = { templateId: f.base.templateId, idempotencyKey: randomUUID() };
    await expect(
      retryCommunityTemplate(f.session, input, new Date(), index()),
    ).rejects.toMatchObject({
      data: { code: "sandbox.template_not_found" },
    });
    await expect(
      refreshCommunityTemplate(f.session, input, new Date(), index()),
    ).rejects.toMatchObject({
      data: { code: "sandbox.template_not_found" },
    });
    await expect(
      setCommunityRefresh(f.session, { templateId: f.base.templateId, refresh: false }),
    ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
  });

  it.each(["browser", "api"] as const)(
    "%s private retirement never leaves the owner's tag on a retired revision",
    async (via) => {
      const f = await latestFixture();
      const retire = (tagMoves?: { tag: string; revisionId: string | null }[]) =>
        via === "browser"
          ? retireTemplateRevision(f.session, { id: f.base.id, ...(tagMoves ? { tagMoves } : {}) })
          : retireTemplateRevisionFromApi(f.session, {
              templateId: f.base.templateId,
              revisionId: f.base.id,
              idempotencyKey: randomUUID(),
              ...(tagMoves ? { tagMoves } : {}),
            });
      const tag = () =>
        db.inspect.sandboxTemplateTag.findUnique({
          where: { templateId_tag: { templateId: f.base.templateId, tag: "latest" } },
        });
      // Unnamed tag: refused, nothing changed, the tag still launches.
      await expect(retire()).rejects.toMatchObject({
        data: { code: "sandbox.template_revision_tagged" },
      });
      expect(await tag()).toMatchObject({ revisionId: f.base.id });
      expect(
        await db.prisma.$transaction((tx) => resolveTemplateRevision(tx, f.session, f.base.slug)),
      ).toMatchObject({ id: f.base.id });
      // Named: removed in the same transaction as the retire.
      await retire([{ tag: "latest", revisionId: null }]);
      expect(await tag()).toBeNull();
      expect(
        await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: f.base.id } }),
      ).toMatchObject({ retiredAt: expect.any(Date) });
    },
  );

  it.each(["retire", "verify"] as const)(
    "serializes %s first against verify publishing latest",
    async (first) => {
      const f = await owner();
      const { created, buildId, revisionId } = await toVerify(f);
      const older = await db.inspect.sandboxTemplateRevision.create({
        data: {
          userId: f.id,
          templateId: created.template.id,
          revision: 3,
          architecture: "x86_64",
          incusFingerprint: BUILT_FP,
          manifestDigest: "d".repeat(64),
          sourceKind: "BUILD",
          buildId: randomUUID(),
          recipeDigest: "d".repeat(64),
          builtWithRoot: true,
          builtWithWsspRecipe: true,
          captureTag: "latest",
        },
      });
      await db.inspect.sandboxTemplateTag.create({
        data: {
          userId: f.id,
          templateId: created.template.id,
          tag: "latest",
          revisionId: older.id,
        },
      });
      const actions = {
        // Either order ends with latest on the verified output: retire
        // first drops latest then verify publishes; verify first moves it,
        // and the retire's stale drop is refused without changing anything.
        retire: () =>
          retireTemplateRevision(f.session, {
            id: older.id,
            tagMoves: [{ tag: "latest", revisionId: null }],
          }).catch((error: unknown) => error),
        verify: () =>
          finishVerify({ id: buildId, userId: f.id }, { pass: true, revisionId }, new Date()),
      };
      const second = first === "retire" ? "verify" : "retire";
      const commit = db.pauseAt(first, { before: "$transaction.commit" });
      const a = db.run(first, actions[first]);
      let b: Promise<unknown> | undefined;
      try {
        await commit.waitReached();
        b = db.run(second, actions[second]);
        await db.waitUntilBlocked(second, { by: first });
      } finally {
        commit.release();
        await Promise.all([a, b]);
      }
      const latest = await db.inspect.sandboxTemplateTag.findUniqueOrThrow({
        where: { templateId_tag: { templateId: created.template.id, tag: "latest" } },
        include: { Revision: true },
      });
      expect(latest).toMatchObject({
        revisionId,
        Revision: {
          retiredAt: null,
          pendingVerifyBuildId: null,
          sourceKind: "BUILD",
          builtWithWsspRecipe: true,
        },
      });
      expect(
        await db.prisma.$transaction((tx) =>
          resolveTemplateRevision(tx, f.session, created.template.slug),
        ),
      ).toMatchObject({ id: revisionId });
    },
  );
});

describe("community create (S8, criterion 1)", () => {
  it.each([
    { phase: "during overlap", legacyIndex: true, suffix: "-2" },
    { phase: "after cleanup", legacyIndex: false, suffix: "" },
  ])("recreates an archived community template $phase", async ({ legacyIndex, suffix }) => {
    // Fresh fixtures apply the contract at bootstrap. Apply the former
    // uniqueness rule to just the overlap fixture's rows.
    if (legacyIndex)
      await db.inspect.$executeRaw`CREATE UNIQUE INDEX "community_test_legacy_slug"
        ON "sandbox_logical_template" ("userId", "slug")
        WHERE "label" = 'Legacy slug fixture'`;
    const f = await owner();
    const input = {
      source: "ubuntu-26.04",
      idempotencyKey: "first",
      label: legacyIndex ? "Legacy slug fixture" : undefined,
      target: { sandboxHostId: f.host.id },
    };
    const first = await createCommunityTemplate(f.session, input, new Date(), index());
    await requestTemplateBuildCancel(f.session, first.build!.id);
    await advanceTemplateBuild({ id: first.build!.id, userId: f.id });
    await retireTemplate(f.session, { id: first.template.id });

    const second = await createCommunityTemplate(
      f.session,
      { ...input, idempotencyKey: "second" },
      new Date(),
      index(),
    );
    expect(second.existing).toBe(false);
    expect(second.template.id).not.toBe(first.template.id);
    expect(second.template.slug).toBe(`${first.template.slug}${suffix}`);
    expect(
      await db.inspect.sandboxTemplate.findUnique({
        where: { id: first.template.id },
      }),
    ).toMatchObject({ slug: first.template.slug, archivedAt: expect.any(Date) });
    const replayed = await createCommunityTemplate(f.session, input, new Date(), index());
    expect(replayed.template.id).toBe(first.template.id);
  });

  it("writes one template, one untagged UPSTREAM pin and one COMMUNITY_PREP build; idempotent", async () => {
    const f = await owner();
    const input = {
      source: "ubuntu-26.04",
      idempotencyKey: "same",
      target: { sandboxHostId: f.host.id },
    };
    const first = await createCommunityTemplate(f.session, input, new Date(), index());
    const again = await createCommunityTemplate(f.session, input, new Date(), index());
    expect(again.build?.id).toBe(first.build?.id);
    const other = await createCommunityTemplate(
      f.session,
      { ...input, idempotencyKey: "other" },
      new Date(),
      index(),
    );
    expect(other).toMatchObject({ existing: true, template: { id: first.template.id } });
    const revisions = await db.inspect.sandboxTemplateRevision.findMany({
      where: { templateId: first.template.id },
    });
    expect(revisions).toHaveLength(1);
    expect(revisions[0]).toMatchObject({
      sourceKind: "UPSTREAM",
      incusFingerprint: PIN,
      guestUid: 1000,
      guestGid: 1000,
      guestHome: "/home/user",
    });
    expect(
      await db.inspect.sandboxTemplateTag.count({ where: { templateId: first.template.id } }),
    ).toBe(0);
    const build = await row(first.build!.id);
    expect(build).toMatchObject({
      origin: "COMMUNITY_PREP",
      verifyRequired: true,
      noCache: true,
      timeoutMinutes: 40,
      reservedMinutes: 40,
      baseRevisionId: revisions[0]!.id,
      waitForCapacityMs: null,
    });
    expect(
      await db.inspect.sandboxTemplateBuild.count({ where: { templateId: first.template.id } }),
    ).toBe(1);
  });

  it("a replay of the same key with another host or label is an idempotency conflict (create and retry)", async () => {
    const f = await owner();
    const input = {
      source: "ubuntu-26.04",
      idempotencyKey: "same-key",
      target: { sandboxHostId: f.host.id },
    };
    const first = await createCommunityTemplate(f.session, input, new Date(), index());
    const conflict = { data: { code: "sandbox.idempotency_conflict" } };
    await expect(
      createCommunityTemplate(
        f.session,
        { ...input, target: { sandboxHostId: "another-host" } },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject(conflict);
    await expect(
      createCommunityTemplate(f.session, { ...input, label: "Renamed" }, new Date(), index()),
    ).rejects.toMatchObject(conflict);
    // The exact replay still returns the acceptance.
    expect((await createCommunityTemplate(f.session, input, new Date(), index())).build?.id).toBe(
      first.build?.id,
    );
    // Retry: cancel the first build, retry once, then replay its key elsewhere.
    await requestTemplateBuildCancel(f.session, first.build!.id);
    await advanceTemplateBuild({ id: first.build!.id, userId: f.id });
    const retry = { templateId: first.template.id, idempotencyKey: "retry-key" };
    const retried = await retryCommunityTemplate(f.session, retry, new Date(), index());
    expect(retried.existing).toBe(false);
    await expect(
      retryCommunityTemplate(
        f.session,
        { ...retry, target: { sandboxHostId: "another-host" } },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject(conflict);
    expect((await retryCommunityTemplate(f.session, retry, new Date(), index())).build?.id).toBe(
      retried.build?.id,
    );
  });
});

describe("bootstrap build VM (S7, I12)", () => {
  it("dispatches the upstream plan with bootstrap, guestSudo off, and nobody else can boot the pin", async () => {
    const f = await owner();
    const created = await createCommunityTemplate(
      f.session,
      { source: "ubuntu-26.04", idempotencyKey: "boot", target: { sandboxHostId: f.host.id } },
      new Date(),
      index(),
    );
    const buildId = created.build!.id;
    await advanceTemplateBuild({ id: buildId, userId: f.id });
    const vm = await db.inspect.sandbox.findUniqueOrThrow({
      where: { buildId_buildAttempt: { buildId: buildId, buildAttempt: 0 } },
    });
    expect(vm).toMatchObject({ purpose: "TEMPLATE_BUILD", guestSudo: false, guestRoot: false });
    const event = await db.inspect.outboxEvent.findFirstOrThrow({
      where: { aggregateId: vm.id, eventType: "sandbox.create_requested" },
    });
    expect(event.payload).toMatchObject({
      build: { buildId, bootstrap: true },
      image: {
        fingerprint: PIN,
        format: "split",
        source: "upstream",
        upstream: {
          metaPath: "images/ubuntu/resolute/amd64/cloud/20261106_07:42/incus.tar.xz",
          diskPath: "images/ubuntu/resolute/amd64/cloud/20261106_07:42/disk.qcow2",
          metaSize: 1208,
          diskSize: 495803904,
        },
      },
    });
    // A workload create of the pin is refused at resolution, by id.
    const upstream = await db.inspect.sandboxTemplateRevision.findFirstOrThrow({
      where: { templateId: created.template.id, sourceKind: "UPSTREAM" },
    });
    await expect(
      db.prisma.$transaction((tx) =>
        resolveTemplateRevision(tx, f.session, `revision/${upstream.id}`),
      ),
    ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
    await expect(
      createSandbox(f.session, {
        template: `revision/${upstream.id}`,
        sandboxHostId: f.host.id,
        idempotencyKey: "wl-up",
      } as never),
    ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
    // The first-create window: the slug maps to `rebuilding` after the re-proof.
    await expect(
      createSandbox(f.session, {
        template: created.template.slug,
        sandboxHostId: f.host.id,
        idempotencyKey: "wl-slug",
      } as never),
    ).rejects.toMatchObject({
      data: { code: "sandbox.template_image_unavailable", reason: "rebuilding" },
    });
  });
});

describe("verify in CAPTURING (S9, criteria 3, 4)", () => {
  it("pass: pending until the smoke passes, then latest moves, wssp recipe marked, verify VM vkilled", async () => {
    const f = await owner();
    const { buildId, vm, revisionId, advance } = await toVerify(f);
    const pending = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
      where: { id: revisionId },
    });
    expect(pending).toMatchObject({ pendingVerifyBuildId: buildId, sourceKind: "BUILD" });
    expect(await row(buildId)).toMatchObject({ state: "CAPTURING", phase: "verifying" });
    expect(await db.inspect.sandboxTemplateTag.count({ where: { revisionId } })).toBe(0);
    // Not launchable while pending.
    await expect(
      db.prisma.$transaction((tx) =>
        resolveTemplateRevision(tx, f.session, `revision/${revisionId}`),
      ),
    ).rejects.toMatchObject({ data: { code: "sandbox.template_not_found" } });
    // The build VM must die now; there is no verify VM yet.
    await runTemplateBuildCleanup();
    await daemon.killed(vm.id);

    await advance(); // vcreate
    const vvm = await db.inspect.sandbox.findUniqueOrThrow({ where: { verifyBuildId: buildId } });
    expect(vvm).toMatchObject({
      purpose: "TEMPLATE_VERIFY",
      buildId: null,
      templateRevisionId: revisionId,
      guestSudo: false,
    });
    const event = await db.inspect.outboxEvent.findFirstOrThrow({
      where: { aggregateId: vvm.id, eventType: "sandbox.create_requested" },
    });
    expect((event.payload as Record<string, unknown>).build).toBeUndefined();
    // Deny-all egress: an allowlist request with no grants.
    expect(vvm.egressRequest).toMatchObject({ mode: "allowlist", domains: [], cidrs: [] });
    await verifyVmReady(buildId);
    // U2: a live verify VM is not a cleanup candidate while its build verifies.
    await runTemplateBuildCleanup();
    expect(
      await db.inspect.sandboxOperation.count({
        where: { sandboxId: vvm.id, kind: "KILL_SANDBOX" },
      }),
    ).toBe(0);

    await advance(); // vrun
    const smoke = await db.inspect.sandboxOperation.findFirstOrThrow({
      where: { sandboxId: vvm.id, kind: "RUN_COMMAND" },
    });
    expect(smoke.idempotencyKey).toBe(buildActionKey(buildId, "vrun", 0, 0));
    await daemon.command(smoke.id, 0, "wssp-smoke-ok\n");
    await advance(); // verify_finish(pass)
    const done = await row(buildId);
    expect(done).toMatchObject({ state: "SUCCEEDED", revisionId });
    const published = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
      where: { id: revisionId },
    });
    expect(published).toMatchObject({
      pendingVerifyBuildId: null,
      builtWithRoot: true,
      builtWithWsspRecipe: true,
      capturedWithGuestRoot: false,
    });
    expect(
      await db.inspect.sandboxTemplateTag.findFirst({
        where: { templateId: published.templateId, tag: "latest" },
      }),
    ).toMatchObject({ revisionId });
    // Pass path (U9): the verify VM is cleanup-killed in its own key namespace before DONE.
    await runTemplateBuildCleanup();
    const kill = await db.inspect.sandboxOperation.findFirstOrThrow({
      where: { sandboxId: vvm.id, kind: "KILL_SANDBOX" },
    });
    expect(kill.idempotencyKey).toBe(buildActionKey(buildId, "vkill", 0, 0));
    expect((await row(buildId)).cleanupState).toBe("PENDING");
    await daemon.killed(vvm.id);
    await runTemplateBuildCleanup();
    expect((await row(buildId)).cleanupState).toBe("DONE");
  });

  it("fail: the revision retires verify_failed, latest is unchanged", async () => {
    const f = await owner();
    const { buildId, vm, revisionId, advance } = await toVerify(f);
    await runTemplateBuildCleanup();
    await daemon.killed(vm.id);
    await advance();
    const vvm = await verifyVmReady(buildId);
    await advance();
    const smoke = await db.inspect.sandboxOperation.findFirstOrThrow({
      where: { sandboxId: vvm.id, kind: "RUN_COMMAND" },
    });
    await daemon.command(smoke.id, 11, "smoke: passwordless escalation succeeded\n");
    await advance();
    expect(await row(buildId)).toMatchObject({
      state: "FAILED",
      errorCode: "build_verify_failed",
      errorDetail: "smoke_failed",
    });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }),
    ).toMatchObject({ retiredReason: "verify_failed" });
    expect(await db.inspect.sandboxTemplateTag.count({ where: { revisionId } })).toBe(0);
  });

  it("cancel during verify: the verify VM is vkilled, the revision retires, the build ends CANCELLED", async () => {
    const f = await owner();
    const { buildId, vm, revisionId, advance } = await toVerify(f);
    await runTemplateBuildCleanup();
    await daemon.killed(vm.id);
    await advance();
    const vvm = await verifyVmReady(buildId);
    await requestTemplateBuildCancel(f.session, buildId);
    await advance();
    expect((await row(buildId)).state).toBe("CANCELLING");
    await runTemplateBuildCleanup();
    expect(
      (
        await db.inspect.sandboxOperation.findFirstOrThrow({
          where: { sandboxId: vvm.id, kind: "KILL_SANDBOX" },
        })
      ).idempotencyKey,
    ).toBe(buildActionKey(buildId, "vkill", 0, 0));
    await daemon.killed(vvm.id);
    await advance();
    expect((await row(buildId)).state).toBe("CANCELLED");
    expect(
      (await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }))
        .retiredAt,
    ).not.toBeNull();
  });

  it("cancel while the S3 upload stores: no exception for a community build, so the VM dies, the upload loses authority and the capture fails without waiting for storage", async () => {
    imageMode.value = "s3";
    const f = await owner();
    const { buildId, vm, capture, advance } = await toCaptured(f);
    const killsOfVm = () =>
      db.inspect.sandboxOperation.count({ where: { sandboxId: vm.id, kind: "KILL_SANDBOX" } });
    const authority = () =>
      checkAcceptedDispatchAuthority(
        {
          ownerId: f.id,
          principal: { kind: "build", buildId, keyId: null },
          operationKind: "CAPTURE_TEMPLATE",
          context: {
            operationId: capture,
            sandboxId: vm.id,
            sandboxHostId: f.host.id,
            templateRevisionId: vm.templateRevisionId,
            originPoolId: vm.originPoolId,
          },
        },
        db.prisma,
      );
    // Before the cancel the upload stores on the build VM's authority.
    expect(await finalizeCapture(capture)).toMatchObject({ kind: "waiting" });
    await runTemplateBuildCleanup();
    expect(await killsOfVm()).toBe(0);
    expect(await authority()).toBe("active");

    // The result was recorded before the cancel, but a community build has
    // not verified, so the cancel wins (S9): nothing is kept for its upload.
    await requestTemplateBuildCancel(f.session, buildId);
    await advance();
    expect((await row(buildId)).state).toBe("CANCELLING");
    expect(
      (
        await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
          where: { operationId: capture },
        })
      ).buildCancelledAt,
    ).toBeNull();
    await runTemplateBuildCleanup();
    expect(await killsOfVm()).toBe(1);
    expect(await authority()).toBe("inactive");
    // Never stored, yet the finalizer fails it at once instead of waiting.
    expect(await finalizeCapture(capture)).toMatchObject({ kind: "failed" });
    expect(
      await db.inspect.sandboxTemplateCapture.findUniqueOrThrow({
        where: { operationId: capture },
      }),
    ).toMatchObject({ state: "FAILED", errorCode: "capture_failed" });
    await daemon.killed(vm.id);
    await advance();
    expect((await row(buildId)).state).toBe("CANCELLED");
  });

  it("a verify that stalls past its deadline fails and retires its pending revision", async () => {
    const f = await owner();
    const { buildId, vm, revisionId, advance } = await toVerify(f);
    await runTemplateBuildCleanup();
    await daemon.killed(vm.id);
    await advance(); // vcreate; the verify VM never becomes READY
    await db.inspect.sandboxTemplateBuild.update({
      where: { id: buildId },
      data: { verifyDeadlineAt: new Date(Date.now() - 1000), pendingAction: Prisma.DbNull },
    });
    await advance();
    expect(await row(buildId)).toMatchObject({
      state: "FAILED",
      errorCode: "build_verify_failed",
      errorDetail: "verify_deadline",
    });
    expect(
      await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }),
    ).toMatchObject({ retiredReason: "verify_failed", pendingVerifyBuildId: buildId });
    expect(
      (await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: revisionId } }))
        .retiredAt,
    ).not.toBeNull();
  });

  it("a manual retire during verify wins (D-L)", async () => {
    const f = await owner();
    const { buildId, vm, revisionId, advance } = await toVerify(f);
    await runTemplateBuildCleanup();
    await daemon.killed(vm.id);
    await retireTemplateRevision(f.session, { id: revisionId } as never);
    await advance();
    expect(await row(buildId)).toMatchObject({
      state: "FAILED",
      errorCode: "build_verify_failed",
      errorDetail: "revision_retired",
    });
  });
});

describe("community create with no builder (shared-pool member)", () => {
  /** The member (own builder host outside the pool) and a pool shared with it
   * whose hosts build for nobody else (the node defaults). */
  async function member() {
    const f = await owner();
    const pool = await poolFixture(db);
    await db.inspect.share.create({
      data: { poolId: pool.pool.id, ownerUserId: pool.id, granteeUserId: f.id, canUse: true },
    });
    return { f, pool };
  }
  const kept = async (userId: string) => ({
    templates: await db.inspect.sandboxTemplate.count({ where: { userId } }),
    builds: await db.inspect.sandboxTemplateBuild.count({ where: { userId } }),
  });

  it("is refused up front with template.build_no_builder and keeps no template or build", async () => {
    const { f, pool } = await member();
    const before = await kept(f.id);
    await expect(
      createCommunityTemplate(
        f.session,
        { source: "ubuntu-26.04", idempotencyKey: "shared", target: { poolId: pool.pool.id } },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject({
      data: {
        code: "template.build_no_builder",
        skipped: { builder: true, capture_policy: false, lease: false },
      },
    });
    expect(await kept(f.id)).toEqual(before);
    // Nothing half-made: a sandbox create still names no such template.
    expect(
      await db.inspect.sandboxTemplate.findFirst({
        where: { userId: f.id, communitySource: "ubuntu-26.04" },
      }),
    ).toBeNull();
  });

  it("a retry onto a pool with no builder is refused too, and the template stays as it was", async () => {
    const { f, pool } = await member();
    const created = await createCommunityTemplate(
      f.session,
      { source: "ubuntu-26.04", idempotencyKey: "own", target: { sandboxHostId: f.host.id } },
      new Date(),
      index(),
    );
    await requestTemplateBuildCancel(f.session, created.build!.id);
    await advanceTemplateBuild({ id: created.build!.id, userId: f.id });
    const before = await kept(f.id);
    await expect(
      retryCommunityTemplate(
        f.session,
        {
          templateId: created.template.id,
          idempotencyKey: "retry-shared",
          target: { poolId: pool.pool.id },
        },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject({ data: { code: "template.build_no_builder" } });
    expect(await kept(f.id)).toEqual(before);
  });

  it("a retry onto its last host, deleted since, is refused before anything is written", async () => {
    const f = await owner();
    const created = await createCommunityTemplate(
      f.session,
      { source: "ubuntu-26.04", idempotencyKey: "gone", target: { sandboxHostId: f.host.id } },
      new Date(),
      index(),
    );
    await requestTemplateBuildCancel(f.session, created.build!.id);
    await advanceTemplateBuild({ id: created.build!.id, userId: f.id });
    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { deletionRequestedAt: new Date() },
    });
    const before = await kept(f.id);
    await expect(
      retryCommunityTemplate(
        f.session,
        { templateId: created.template.id, idempotencyKey: "retry-gone" },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject({ data: { code: "sandbox.host_not_found" } });
    expect(await kept(f.id)).toEqual(before);
  });

  it("a direct target whose host does not build is refused before anything is written", async () => {
    const f = await owner();
    await db.inspect.sandboxHost.update({
      where: { id: f.host.id },
      data: { daemonFeatures: { egressPolicy: true, terminal: true } },
    });
    await expect(
      createCommunityTemplate(
        f.session,
        { source: "ubuntu-26.04", idempotencyKey: "nb", target: { sandboxHostId: f.host.id } },
        new Date(),
        index(),
      ),
    ).rejects.toMatchObject({ data: { code: "template.build_no_builder" } });
    expect(await kept(f.id)).toEqual({ templates: 1, builds: 0 });
  });
});
