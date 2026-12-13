import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  seedLaunchHost,
  seedMintSession,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../testing/resource-fixtures";

const mocks = vi.hoisted(() => ({
  deletedKeys: [] as string[],
  deleteError: null as Error | null,
  enqueueImageGc: vi.fn(async () => {}),
  wakeCount: 0,
}));

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "template-delete-pg-test-secret-long-enough",
    SANDBOX_REQUEST_HMAC_SECRET: "a".repeat(64),
    WSSP_AGENT_TOKEN_ALLOW_NO_EXPIRY: true,
    WSSP_AGENT_TOKEN_MAX_LIFETIME_DAYS: 90,
  },
  ADMIN_EMAILS: new Set(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("../budgets", () => ({
  consumeSandboxWriteBudget: async () => {},
  consumeCreateConnectBudget: async () => {},
}));
vi.mock("@wssp/queue", () => ({
  redisConnection: {},
  ensureRunnableJob: vi.fn(async () => {}),
  imageStoreMaintenanceQueue: {},
}));
vi.mock("../image-store/s3", () => ({
  imageStore: () => ({
    deleteObject: async (key: string) => {
      if (mocks.deleteError) throw mocks.deleteError;
      mocks.deletedKeys.push(key);
    },
  }),
  imageMasterKey: () => null,
  unwrapDataKey: () => Buffer.alloc(32),
}));

import { authenticateAgentTokenSecret, authenticateSdkKeySecret } from "../../lib/sdk-key-access";
import type { ServiceScope } from "../../lib/service-scopes";
import { digestContextSnapshot } from "../digest-context";
import { bindHostImageVerifier } from "../host-image-verifier";
import { requestDigestMetadata } from "../idempotency";
import { bindImageSchedulerWake, lockImageQuota } from "../image-store/config";
import { claimHostImageRelease } from "../image-store/host-release";
import { listHostImageCache } from "../image-store/settings";
import { writeRevisionDefaults } from "../revision-config";
import { SetupReceiptTaken, setupReceiptRequest } from "../setup-receipts";
import { createAgentToken } from "./agent-tokens";
import { createSdkKey } from "./sdk-keys";
import {
  createTemplate,
  deleteTemplate,
  deleteTemplateFromAgent,
  getTemplate,
  getTemplateRevision,
  listTemplateAvailability,
  listTemplateRevisions,
  listTemplates,
  retireTemplate,
  retireTemplateRevision,
} from "./templates";

const db = await pgTestDatabase();
afterAll(async () => {
  bindImageSchedulerWake(null);
  await db.close();
});

beforeEach(() => {
  mocks.deletedKeys.length = 0;
  mocks.deleteError = null;
  mocks.enqueueImageGc.mockClear();
  mocks.wakeCount = 0;
  bindImageSchedulerWake(() => {
    mocks.wakeCount++;
  });
});

const PLACEMENT_LOCK = /pg_advisory_xact_lock\(hashtextextended\(\?, 31\)\)/;
const fp = () => `sha256:${randomUUID().replaceAll("-", "").repeat(2)}`;
const session = (ownerId: string) => ({
  kind: "session" as const,
  ownerId,
  sessionId: `mint:${ownerId}`,
});

async function fixture() {
  const userId = `tdel-${randomUUID()}`;
  await db.inspect.user.create({
    data: {
      id: userId,
      name: "Owner",
      email: `${userId}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
      createdAt: new Date(0),
    },
  });
  await seedMintSession(db.inspect, { ownerId: userId });
  const host = await seedLaunchHost(db.inspect, {
    data: {
      userId,
      slug: `host-${randomUUID().slice(0, 8)}`,
      label: "Host",
      status: "CONNECTED",
      connectionEpoch: 2,
      lastHeartbeatAt: new Date(),
    },
  });
  return { userId, host, principal: session(userId) };
}

async function seedArchived(
  f: Awaited<ReturnType<typeof fixture>>,
  options: { slug?: string; fingerprint?: string; archived?: boolean } = {},
) {
  const slug = options.slug ?? `tpl-${randomUUID().slice(0, 8)}`;
  const fingerprint = options.fingerprint ?? fp();
  const revision = await seedTemplateRevision(db.inspect, {
    data: {
      userId: f.userId,
      sandboxHostId: f.host.id,
      slug,
      label: `Label ${slug}`,
      incusFingerprint: fingerprint,
    },
  });
  await db.inspect.sandboxTemplateRevision.update({
    where: { id: revision.id },
    data: {
      defaultCwd: "/workspace",
      startCmd: "echo hi",
      readyCmd: "true",
      readyTimeoutMs: 5000,
      captureTag: "nightly",
    },
  });
  await db.inspect.sandboxTemplate.update({
    where: { id: revision.templateId },
    data: {
      captureScrubPaths: ["/tmp/extra"],
      pruneAfterDays: 30,
      ...(options.archived === false ? {} : { archivedAt: new Date() }),
    },
  });
  return { revision, templateId: revision.templateId, slug, fingerprint };
}

async function seedArtifact(
  userId: string,
  fingerprint: string,
  state: "STORED" | "LOCAL" = "STORED",
) {
  const key = `images/owners/${userId}/${fingerprint.slice(7)}/sess-${randomUUID().slice(0, 8)}/image.tar`;
  return db.inspect.sandboxImageArtifact.create({
    data: {
      userId,
      fingerprint,
      architecture: "x86_64",
      sizeBytes: 1024n,
      storeKind: state === "STORED" ? "S3" : "PEER",
      state,
      ...(state === "STORED"
        ? { objectKey: key, verifiedAt: new Date(), storedAt: new Date() }
        : {}),
    },
  });
}

describe("template delete lifecycle, references, S3 grace bypass and lock races", () => {
  it("refuses deleting an active template with sandbox.template_not_archived", async () => {
    const f = await fixture();
    const t = await seedArchived(f, { archived: false });
    await expect(deleteTemplate(f.principal, { id: t.templateId })).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_not_archived" },
    });
    const row = await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: t.templateId } });
    expect(row.deletedAt).toBeNull();
  });

  it("refuses deleting an archived template while any sandbox, active op, OPEN transfer, capture or build references it", async () => {
    const f = await fixture();

    // 1. Non-DELETED sandbox
    const withSandbox = await seedArchived(f);
    await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: withSandbox.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "STOPPED",
      },
    });
    await expect(deleteTemplate(f.principal, { id: withSandbox.templateId })).rejects.toMatchObject(
      {
        code: "CONFLICT",
        data: { code: "sandbox.template_in_use" },
      },
    );

    // 2. Active mutation operation on a DELETED sandbox's placement
    const withOp = await seedArchived(f);
    const deadSbx = await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: withOp.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "DELETED",
      },
    });
    await db.inspect.sandboxOperation.create({
      data: {
        digestContext: digestContextSnapshot({ domain: "wssp-request-v1" }),
        ...requestDigestMetadata(),
        userId: f.userId,
        sandboxId: deadSbx.id,
        kind: "KILL_SANDBOX",
        state: "RUNNING",
        generation: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "hash",
      },
    });
    await expect(deleteTemplate(f.principal, { id: withOp.templateId })).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });

    // 3. OPEN image transfer for the revision's fingerprint
    const withTransfer = await seedArchived(f);
    await db.inspect.sandboxImageTransfer.create({
      data: {
        userId: f.userId,
        fingerprint: withTransfer.fingerprint,
        purpose: "FETCH",
        mode: "S3",
        state: "OPEN",
        sizeBytes: 1024n,
        partSize: 1024,
        partCount: 1,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });
    await expect(
      deleteTemplate(f.principal, { id: withTransfer.templateId }),
    ).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });

    // 4. Unfinished capture targeting the template
    const withCapture = await seedArchived(f);
    const capSbx = await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: withSandbox.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "READY",
      },
    });
    const capOp = await db.inspect.sandboxOperation.create({
      data: {
        digestContext: digestContextSnapshot({ domain: "wssp-request-v1" }),
        ...requestDigestMetadata(),
        userId: f.userId,
        sandboxId: capSbx.id,
        kind: "CAPTURE_TEMPLATE",
        state: "RUNNING",
        generation: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "hash",
      },
    });
    await db.inspect.sandboxTemplateCapture.create({
      data: {
        operationId: capOp.id,
        userId: f.userId,
        sandboxId: capSbx.id,
        templateId: withCapture.templateId,
        tag: "latest",
        hostId: f.host.id,
        hostOwnerId: f.userId,
        state: "PENDING",
      },
    });
    await expect(deleteTemplate(f.principal, { id: withCapture.templateId })).rejects.toMatchObject(
      {
        code: "CONFLICT",
        data: { code: "sandbox.template_in_use" },
      },
    );

    // 5. Unfinished build based on the template's revision
    const withBuild = await seedArchived(f);
    const target = await seedArchived(f, { archived: false });
    await db.inspect.$executeRaw`INSERT INTO sandbox_template_build
      (id, "userId", "templateId", tag, "principalKind", "idempotencyKey", "requestBodyHash",
       recipe, "recipeDigest", "buildDigest", "sourceFormat", "baseRevisionId", "baseFingerprint",
       "requestedHostId", "targetKey", "principalKey", "cpuCount", "memoryMiB", "diskGiB",
       "defaultDiskGiB", "timeoutMinutes", "reservedMinutes", "chargeMonth", state, "updatedAt")
      VALUES (${randomUUID()}, ${f.userId}, ${target.templateId}, 'latest', 'session',
        ${randomUUID()}, 'h', '{}'::jsonb, ${"a".repeat(64)}, ${"b".repeat(64)}, 'RECIPE',
        ${withBuild.revision.id}, ${withBuild.fingerprint}, ${f.host.id}, ${f.host.id}, 's',
        1, 1024, 8, 8, 10, 10, date_trunc('month', now())::date, 'QUEUED', now())`;
    await expect(deleteTemplate(f.principal, { id: withBuild.templateId })).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });

    // 6. VERIFYING artifact (multipart upload completion / worker verification in progress)
    const withVerifying = await seedArchived(f);
    await db.inspect.sandboxImageArtifact.create({
      data: {
        userId: f.userId,
        fingerprint: withVerifying.fingerprint,
        architecture: "x86_64",
        sizeBytes: 1024n,
        storeKind: "S3",
        state: "VERIFYING",
        objectKey: `images/owners/${f.userId}/${withVerifying.fingerprint.slice(7)}/s1/image.tar`,
      },
    });
    await expect(
      deleteTemplate(f.principal, { id: withVerifying.templateId }),
    ).rejects.toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
  });

  it("tombstones archived template, drops payloads, deletes unreferenced S3 artifact without grace, keeps shared artifact, hides from lists and frees slug", async () => {
    const f = await fixture();
    const sharedFp = fp();
    const soleFp = fp();
    // Active template sharing `sharedFp` protects that S3 artifact.
    const activeShared = await seedArchived(f, {
      slug: "keep-shared",
      fingerprint: sharedFp,
      archived: false,
    });
    const sharedArtifact = await seedArtifact(f.userId, sharedFp, "STORED");

    const victim = await seedArchived(f, { slug: "reusable-slug", fingerprint: soleFp });
    const victimArtifact = await seedArtifact(f.userId, soleFp, "STORED");
    // Second revision on victim sharing `sharedFp`.
    const rev2 = await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: f.userId,
        templateId: victim.templateId,
        revision: 2,
        incusFingerprint: sharedFp,
        architecture: "x86_64",
        manifestDigest: "m2",
        defaultCwd: "/app",
        startCmd: "run",
      },
    });
    await writeRevisionDefaults(db.inspect, f.userId, rev2.id, { FOO: "bar" });
    // Historical DELETED sandbox keeping Restrict FK to victim's revision.
    const deletedSbx = await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: victim.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "DELETED",
      },
    });

    const res = await deleteTemplate(f.principal, { id: victim.templateId });
    expect(res).toEqual({ id: victim.templateId, deleted: true });
    expect(mocks.wakeCount).toBeGreaterThanOrEqual(1);

    // Tombstone & minimal revision metadata retained (Restrict FK still valid).
    const tplRow = await db.inspect.sandboxTemplate.findUniqueOrThrow({
      where: { id: victim.templateId },
    });
    expect(tplRow.deletedAt).not.toBeNull();
    expect(tplRow.archivedAt).not.toBeNull();
    expect(tplRow.communitySource).toBeNull();
    expect(tplRow.captureScrubPaths).toEqual([]);
    expect(tplRow.pruneAfterDays).toBeNull();

    const sbxRow = await db.inspect.sandbox.findUniqueOrThrow({ where: { id: deletedSbx.id } });
    expect(sbxRow.templateRevisionId).toBe(victim.revision.id);

    const revs = await db.inspect.sandboxTemplateRevision.findMany({
      where: { templateId: victim.templateId },
      orderBy: { revision: "asc" },
    });
    expect(revs).toHaveLength(2);
    for (const r of revs) {
      expect(r.retiredAt).not.toBeNull();
      expect(r.defaultCwd).toBeNull();
      expect(r.startCmd).toBeNull();
      expect(r.readyCmd).toBeNull();
      expect(r.readyTimeoutMs).toBeNull();
      expect(r.captureTag).toBeNull();
    }

    // Tags, availability and revision config payloads dropped.
    expect(
      await db.inspect.sandboxTemplateTag.count({ where: { templateId: victim.templateId } }),
    ).toBe(0);
    expect(
      await db.inspect.sandboxTemplateAvailability.count({
        where: { revisionId: { in: [victim.revision.id, rev2.id] } },
      }),
    ).toBe(0);
    expect(
      await db.inspect.sandboxRevisionConfig.count({
        where: { revisionId: { in: [victim.revision.id, rev2.id] } },
      }),
    ).toBe(0);

    // Unreferenced S3 artifact deleted immediately without grace; shared artifact untouched!
    expect(mocks.deletedKeys).toEqual([victimArtifact.objectKey]);
    const deletedArtifact = await db.inspect.sandboxImageArtifact.findUniqueOrThrow({
      where: { id: victimArtifact.id },
    });
    expect(deletedArtifact.state).toBe("DELETED");
    expect(deletedArtifact.objectKey).toBeNull();

    const keptArtifact = await db.inspect.sandboxImageArtifact.findUniqueOrThrow({
      where: { id: sharedArtifact.id },
    });
    expect(keptArtifact.state).toBe("STORED");
    expect(keptArtifact.objectKey).toBe(sharedArtifact.objectKey);

    // Hidden from all lists & getters.
    for (const status of ["active", "retired", "all"] as const) {
      const page = await listTemplates(f.principal, { limit: 50, status });
      expect(page.items.map((i) => i.id)).not.toContain(victim.templateId);
    }
    await expect(getTemplate(f.principal, { id: victim.templateId })).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
    await expect(
      listTemplateRevisions(f.principal, { templateId: victim.templateId, limit: 10 }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      listTemplateAvailability(f.principal, {
        templateId: victim.templateId,
        revisionId: victim.revision.id,
        limit: 10,
      }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      getTemplateRevision(f.principal, { id: victim.revision.id }),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(retireTemplate(f.principal, { id: victim.templateId })).rejects.toMatchObject({
      code: "NOT_FOUND",
    });
    await expect(deleteTemplate(f.principal, { id: victim.templateId })).rejects.toMatchObject({
      code: "NOT_FOUND",
    });

    // Slug stays reusable for a new active template.
    const reused = await seedArchived(f, { slug: "reusable-slug", archived: false });
    expect(reused.slug).toBe("reusable-slug");
    expect(activeShared.templateId).toBeTruthy();

    // Host-cache lookup skips the deleted template's newer revision and shows the live one.
    await db.inspect.sandboxHostImageCache.create({
      data: {
        hostId: f.host.id,
        hostOwnerId: f.userId,
        imageOwnerId: f.userId,
        fingerprint: sharedFp,
        compressedBytes: 4096n,
        origin: "fetched",
        pinned: false,
        connectionEpoch: f.host.connectionEpoch,
        reportedAt: new Date(),
      },
    });
    const cache = await listHostImageCache(f.principal, { hostId: f.host.id, limit: 10 });
    expect(cache.items[0]?.revision).toEqual({ slug: "keep-shared", revision: 1 });
  });

  it("retireTemplate and retireTemplateRevision wake the image scheduler", async () => {
    const f = await fixture();
    const t = await seedArchived(f, { archived: false });
    mocks.wakeCount = 0;
    await retireTemplateRevision(f.principal, {
      id: t.revision.id,
      tagMoves: [{ tag: "latest", revisionId: null }],
    });
    expect(mocks.wakeCount).toBe(1);
    await retireTemplate(f.principal, { id: t.templateId });
    expect(mocks.wakeCount).toBe(2);
  });

  it("MCP template_delete enforces setup:write, allowlist over retired revisions, and atomic receipt replay", async () => {
    const f = await fixture();
    const t = await seedArchived(f, { archived: false });
    // Second retired revision NOT granted to restricted agent.
    await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: f.userId,
        templateId: t.templateId,
        revision: 2,
        incusFingerprint: fp(),
        architecture: "x86_64",
        manifestDigest: "m2",
        retiredAt: new Date(),
        retiredReason: "manual",
      },
    });
    const scopes: ServiceScope[] = ["templates:write", "setup:write"];
    const restrictedToken = await createAgentToken(f.principal, {
      name: "restricted-del",
      scopes,
      resourceMode: "ALLOWLIST",
      hostIds: [f.host.id],
      templateRevisionIds: [t.revision.id],
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    await retireTemplate(f.principal, { id: t.templateId });
    const restricted = (await authenticateAgentTokenSecret(restrictedToken.secret))!;
    // Missing the retired revision -> 404 (indistinguishable from nonexistent).
    await expect(deleteTemplateFromAgent(restricted, { id: t.templateId })).rejects.toMatchObject({
      code: "NOT_FOUND",
      data: { code: "sandbox.template_not_found" },
    });

    const allOwnedToken = await createAgentToken(f.principal, {
      name: "all-owned-del",
      scopes,
      resourceMode: "ALL_OWNED",
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    const allOwned = (await authenticateAgentTokenSecret(allOwnedToken.secret))!;
    const receipt = setupReceiptRequest("template_delete", {
      templateId: t.templateId,
      confirm: "DELETE",
      idempotencyKey: "del-idem-1",
    });
    await expect(
      deleteTemplateFromAgent(allOwned, { id: t.templateId }, { receipt }),
    ).resolves.toEqual({ id: t.templateId, deleted: true });
    // Second call with the same receipt sees the winner's receipt (SetupReceiptTaken) instead of 404.
    await expect(
      deleteTemplateFromAgent(allOwned, { id: t.templateId }, { receipt }),
    ).rejects.toBeInstanceOf(SetupReceiptTaken);

    // ALLOWLIST API key holding every revision of a template succeeds (200, no post-commit 404/503).
    const tAllow = await seedArchived(f, { archived: false });
    const allowKey = await createSdkKey(f.principal, {
      name: "allowlist-api-del",
      scopes: ["templates:retire"],
      resourceMode: "ALLOWLIST",
      hostIds: [f.host.id],
      templateRevisionIds: [tAllow.revision.id],
      poolIds: [],
    });
    await retireTemplate(f.principal, { id: tAllow.templateId });
    const allowPrincipal = (await authenticateSdkKeySecret(allowKey.secret))!;
    await expect(deleteTemplate(allowPrincipal, { id: tAllow.templateId })).resolves.toEqual({
      id: tAllow.templateId,
      deleted: true,
    });
  });

  it("permanent delete invalidates every other MCP credential selecting its revisions, not the deleting one", async () => {
    const { authoritySettleMark, onAuthorityCommitted } = await import("@wssp/db/authority");
    const f = await fixture();
    // Mint refuses archived revisions: select while active, then archive.
    const t = await seedArchived(f, { archived: false });
    const selected = async (name: string) =>
      (await authenticateAgentTokenSecret(
        (
          await createAgentToken(f.principal, {
            name,
            scopes: ["templates:write", "setup:write"],
            resourceMode: "ALLOWLIST",
            hostIds: [f.host.id],
            templateRevisionIds: [t.revision.id],
            expiresAt: new Date(Date.now() + 86_400_000),
          })
        ).secret,
      ))!;
    const other = await selected("other-selecting");
    const deleter = await selected("deleting");
    await retireTemplate(f.principal, { id: t.templateId });
    // The MCP delivery gate's settle marks, sampled after its durable read.
    const otherMark = authoritySettleMark({ ownerId: f.userId, credentialId: other.keyId });
    const deleterMark = authoritySettleMark({ ownerId: f.userId, credentialId: deleter.keyId });
    const committed: unknown[] = [];
    const off = onAuthorityCommitted((scope) => committed.push(scope));
    try {
      await expect(deleteTemplateFromAgent(deleter, { id: t.templateId })).resolves.toEqual({
        id: t.templateId,
        deleted: true,
      });
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    } finally {
      off();
    }
    expect(otherMark()).toBe(false);
    expect(committed).toContainEqual(
      expect.objectContaining({ ownerId: f.userId, credentialId: other.keyId }),
    );
    // The deleting credential acknowledges its own subtraction.
    expect(deleterMark()).toBe(true);
    expect(
      await db.inspect.sdkKeyRevisionAllowlist.count({ where: { sdkKeyId: other.keyId } }),
    ).toBe(0);
  });

  it("permanent delete needs each plane's archive authority: templates:retire for API keys, never templates:write alone", async () => {
    const f = await fixture();
    const t = await seedArchived(f);
    const writeOnly = await createSdkKey(f.principal, {
      name: "write-only-del",
      scopes: ["templates:read", "templates:write", "templates:build"],
      resourceMode: "ALL_OWNED",
    });
    const writer = (await authenticateSdkKeySecret(writeOnly.secret))!;
    await expect(deleteTemplate(writer, { id: t.templateId })).rejects.toMatchObject({
      code: "FORBIDDEN",
      data: { missingScopes: ["templates:retire"] },
    });
    // An API key never deletes through the MCP variant, even with templates:retire.
    const retireKey = await createSdkKey(f.principal, {
      name: "retire-del",
      scopes: ["templates:read", "templates:retire"],
      resourceMode: "ALL_OWNED",
    });
    const retirer = (await authenticateSdkKeySecret(retireKey.secret))!;
    await expect(deleteTemplateFromAgent(retirer, { id: t.templateId })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    // An MCP credential (templates:write + setup:write) never deletes through /v1.
    const agentToken = await createAgentToken(f.principal, {
      name: "agent-v1-del",
      scopes: ["templates:write", "setup:write"],
      resourceMode: "ALL_OWNED",
      expiresAt: new Date(Date.now() + 86_400_000),
    });
    const agent = (await authenticateAgentTokenSecret(agentToken.secret))!;
    await expect(deleteTemplate(agent, { id: t.templateId })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    expect(
      await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: t.templateId } }),
    ).toMatchObject({ deletedAt: null });
    await expect(deleteTemplate(retirer, { id: t.templateId })).resolves.toEqual({
      id: t.templateId,
      deleted: true,
    });
  });

  it("durably refuses registering a template while any host cache row has releaseSentAt pending (no time heuristic)", async () => {
    const f = await fixture();
    const sharedFp = fp();
    const row = await db.inspect.sandboxHostImageCache.create({
      data: {
        hostId: f.host.id,
        hostOwnerId: f.userId,
        imageOwnerId: f.userId,
        fingerprint: sharedFp,
        compressedBytes: 4096n,
        origin: "fetched",
        pinned: false,
        connectionEpoch: f.host.connectionEpoch,
        reportedAt: new Date(),
        // Even an hour-old releaseSentAt must still refuse until eviction deletes the cache row.
        releaseSentAt: new Date(Date.now() - 3_600_000),
      },
    });
    bindHostImageVerifier(async () => ({ incusFingerprint: sharedFp, architecture: "x86_64" }));
    await expect(
      createTemplate(f.principal, {
        hostId: f.host.id,
        slug: "overlap-test",
        label: "Overlap",
        imageRef: "local:overlap",
        architecture: "x86_64",
      }),
    ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "sandbox.host_unavailable" } });

    // Once eviction clears the cache row, registration succeeds.
    await db.inspect.sandboxHostImageCache.delete({ where: { id: row.id } });
    await expect(
      createTemplate(f.principal, {
        hostId: f.host.id,
        slug: "overlap-test",
        label: "Overlap",
        imageRef: "local:overlap",
        architecture: "x86_64",
      }),
    ).resolves.toMatchObject({ slug: "overlap-test" });

    // Even if eviction finishes and deletes the cache row between verification and admission
    // (same connectionEpoch, zero cache rows left), the bumped imageReleaseSeq still refuses admission.
    const evictedFp = fp();
    const row2 = await db.inspect.sandboxHostImageCache.create({
      data: {
        hostId: f.host.id,
        hostOwnerId: f.userId,
        imageOwnerId: f.userId,
        fingerprint: evictedFp,
        compressedBytes: 4096n,
        origin: "fetched",
        pinned: false,
        connectionEpoch: f.host.connectionEpoch,
        reportedAt: new Date(),
      },
    });
    bindHostImageVerifier(async () => {
      // Simulate GC claiming release + daemon evicting + handleImageEvicted removing the row
      // and bumping imageReleaseSeq while verify() is in flight on the same epoch.
      await db.inspect.sandboxHostImageCache.delete({ where: { id: row2.id } });
      await db.inspect.sandboxHost.update({
        where: { id: f.host.id },
        data: { imageReleaseSeq: { increment: 1 } },
      });
      return { incusFingerprint: evictedFp, architecture: "x86_64" };
    });
    await expect(
      createTemplate(f.principal, {
        hostId: f.host.id,
        slug: "evicted-mid-verify",
        label: "Evicted Mid Verify",
        imageRef: "local:evicted",
        architecture: "x86_64",
      }),
    ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "sandbox.host_unavailable" } });

    // Unrecorded release (no cache row at all, e.g. failed/dropped capture `gc`)
    // persists a durable fence row: even when verify() runs AFTER the counter bump
    // (seeing identical imageReleaseSeq at verify and admission), admission is refused
    // until eviction clears the fence.
    const unrecordedFp = fp();
    const claimed = await claimHostImageRelease({
      hostId: f.host.id,
      hostOwnerId: f.userId,
      imageOwnerId: f.userId,
      fingerprint: unrecordedFp,
      reason: "gc",
      checkOriginReferenced: true,
      stampCacheRow: false,
    });
    expect(claimed).not.toBeNull();
    bindHostImageVerifier(async () => ({ incusFingerprint: unrecordedFp, architecture: "x86_64" }));
    await expect(
      createTemplate(f.principal, {
        hostId: f.host.id,
        slug: "unrecorded-fenced",
        label: "Unrecorded Fenced",
        imageRef: "local:unrecorded",
        architecture: "x86_64",
      }),
    ).rejects.toMatchObject({ code: "CONFLICT", data: { code: "sandbox.host_unavailable" } });

    await db.inspect.sandboxHostImageReleaseFence.delete({
      where: {
        hostId_fingerprint_imageOwnerId: {
          hostId: f.host.id,
          fingerprint: unrecordedFp,
          imageOwnerId: f.userId,
        },
      },
    });
    await expect(
      createTemplate(f.principal, {
        hostId: f.host.id,
        slug: "unrecorded-fenced",
        label: "Unrecorded Fenced",
        imageRef: "local:unrecorded",
        architecture: "x86_64",
      }),
    ).resolves.toMatchObject({ slug: "unrecorded-fenced" });
  });

  it("race: delete vs concurrent sandbox creation serializes on placement lock", async () => {
    const f = await fixture();
    const t = await seedArchived(f);
    // Pause delete right before lockOwnerPlacement; concurrent create inserts a non-DELETED sandbox.
    const gate = db.pauseAt("delete", { before: PLACEMENT_LOCK });
    const deleting = db
      .run("delete", () => deleteTemplate(f.principal, { id: t.templateId }))
      .then(
        () => undefined,
        (e) => e,
      );
    await gate.waitReached();
    await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: t.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "READY",
      },
    });
    gate.release();
    expect(await deleting).toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
    expect(
      (await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: t.templateId } }))
        .deletedAt,
    ).toBeNull();
  });

  it("race: delete vs concurrent capture serializes on placement lock", async () => {
    const f = await fixture();
    const source = await seedArchived(f, { archived: false });
    const target = await seedArchived(f);
    const sbx = await seedSandboxInstance(db.inspect, {
      data: {
        userId: f.userId,
        templateId: source.revision.id,
        sandboxHostId: f.host.id,
        originHostId: f.host.id,
        state: "READY",
      },
    });
    const gate = db.pauseAt("delete-cap", { before: PLACEMENT_LOCK });
    const deleting = db
      .run("delete-cap", () => deleteTemplate(f.principal, { id: target.templateId }))
      .then(
        () => undefined,
        (e) => e,
      );
    await gate.waitReached();
    const op = await db.inspect.sandboxOperation.create({
      data: {
        digestContext: digestContextSnapshot({ domain: "wssp-request-v1" }),
        ...requestDigestMetadata(),
        userId: f.userId,
        sandboxId: sbx.id,
        kind: "CAPTURE_TEMPLATE",
        state: "QUEUED",
        generation: 1,
        idempotencyKey: randomUUID(),
        requestBodyHash: "hash",
      },
    });
    await db.inspect.sandboxTemplateCapture.create({
      data: {
        operationId: op.id,
        userId: f.userId,
        sandboxId: sbx.id,
        templateId: target.templateId,
        tag: "latest",
        hostId: f.host.id,
        hostOwnerId: f.userId,
        state: "PENDING",
      },
    });
    gate.release();
    expect(await deleting).toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
  });

  it("race: delete vs concurrent image fetch serializes on lock 31 (both orderings)", async () => {
    const f = await fixture();
    // Ordering A: fetch holds lock 31 (lockImageQuota) and opens an OPEN transfer; delete waits and refuses.
    const tA = await seedArchived(f);
    const artA = await seedArtifact(f.userId, tA.fingerprint, "STORED");
    const gateA = db.pauseAt("delete-fetch-a", { before: PLACEMENT_LOCK });
    const delA = db
      .run("delete-fetch-a", () => deleteTemplate(f.principal, { id: tA.templateId }))
      .then(
        () => undefined,
        (e) => e,
      );
    await gateA.waitReached();
    await db.inspect.$transaction(async (tx) => {
      await lockImageQuota(tx, f.userId);
      await tx.sandboxImageTransfer.create({
        data: {
          userId: f.userId,
          fingerprint: tA.fingerprint,
          artifactId: artA.id,
          purpose: "FETCH",
          mode: "S3",
          state: "OPEN",
          sizeBytes: 1024n,
          partSize: 1024,
          partCount: 1,
          expiresAt: new Date(Date.now() + 60_000),
        },
      });
    });
    gateA.release();
    expect(await delA).toMatchObject({
      code: "CONFLICT",
      data: { code: "sandbox.template_in_use" },
    });
    expect(
      (await db.inspect.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artA.id } })).state,
    ).toBe("STORED");

    // Ordering B: delete holds lock 31 and condemns artifact to DELETING; concurrent fetch waits on lock 31
    // and then observes artifact no longer STORED.
    const tB = await seedArchived(f);
    const artB = await seedArtifact(f.userId, tB.fingerprint, "STORED");
    mocks.deleteError = new Error("transient S3 outage");
    const gateB = db.pauseAt("delete-fetch-b", { after: PLACEMENT_LOCK });
    const delB = db.run("delete-fetch-b", () => deleteTemplate(f.principal, { id: tB.templateId }));
    await gateB.waitReached();
    const fetchCheck = db.inspect.$transaction(async (tx) => {
      await lockImageQuota(tx, f.userId);
      const row = await tx.sandboxImageArtifact.findUniqueOrThrow({ where: { id: artB.id } });
      return row.state;
    });
    gateB.release();
    expect(await delB).toEqual({ id: tB.templateId, deleted: true });
    // Fetch observed DELETING (post-commit S3 call failed transiently, so row waits in DELETING for GC retry).
    expect(await fetchCheck).toBe("DELETING");
  });
});
