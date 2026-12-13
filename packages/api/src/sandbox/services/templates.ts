import { createHash } from "node:crypto";
import { ORPCError } from "@orpc/server";
import prisma, { type Prisma } from "@wssp/db";
import { lockOwnerForAdmission } from "@wssp/db/account-deletion";
import { type AuthorityChangeHold, holdAuthorityChange } from "@wssp/db/authority";
import { TEMPLATE_REVISION_TAGS_MAX } from "@wssp/sandbox-contracts";
import { z } from "zod";
import { cursorPage, pageTake, withCursor } from "../../lib/pagination";
import { isPrismaUniqueViolation } from "../../lib/prisma-errors";
import {
  acknowledgeTargetDeletion,
  authorizeServiceAction,
  credentialValidityCheck,
  lockServiceCredential,
  lockServiceWritePolicy,
  serviceAdmissionError,
  serviceProcedure,
  serviceResourceFilter,
} from "../../lib/sdk-key-access";
import { refuseCommunityWrite } from "../../template-builds/community/managed";
import { consumeSandboxWriteBudget } from "../budgets";
import type { Principal, SandboxIdInput } from "../contracts";
import { lockOwnerPlacement } from "../direct-placement";
import {
  hostDrainingConflict,
  hostNotFound,
  hostUnavailable,
  poolNotFound,
  templateImageMissing,
  templateImageRejected,
  templateInUse,
  templateNotArchived,
  templateNotFound,
  templateRevisionExists,
} from "../errors";
import { executionEnvPairs } from "../execution-config";
import { normalizeGuestIdentity } from "../guest-identity";
import { lockAdmissionHost, lockWorkAdmissionHost } from "../host-admission";
import { publishedImageCapabilities } from "../host-capabilities";
import {
  HostImageMissing,
  HostImageRejected,
  verifyHostImageRegistration,
} from "../host-image-verifier";
import { wakeImageScheduler } from "../image-store/config";
import { artifactReferenced, templateReferenced } from "../image-store/references";
import { rethrowSlugCollision, throwIfSlugCollision } from "../image-store/template-slug";
import { isIncusImageRef, normalizeIncusFingerprint } from "../incus-image";
import { lockPoolGraph } from "../pool-locks";
import { isApiRetireActor, recordedKeyIdOf, setupActorOf } from "../principal-kinds";
import { hostDatabaseNow } from "../relay-fence";
import { writeRevisionDefaults } from "../revision-config";
import { type SetupWriteOptions, withSetupReceipt } from "../setup-receipts";
import { lockSharingPrincipals, requirePoolUse } from "../sharing-authority";
import {
  type AppendRevisionInput,
  associateAvailabilityInput,
  type CreateTemplateInput,
  type ListTemplatesInput,
  listAvailabilityInput,
  listRevisionsInput,
  type RetireRevisionInput,
  setTemplateTagInput,
  type TemplateIdInput,
} from "../template-input";
import {
  type ImageTargetInput,
  launchableRevisionWhere,
  resolveTemplateImageTarget,
  revisionPublicSelect,
  visibleLogicalTemplate,
} from "../template-resolution";
import { revisionVmSize } from "../vm-size-input";

import { retireRevisionLocked, templateSelect } from "./template-retire";
import { setTagLocked } from "./template-tags";

export const listTemplates = serviceProcedure(
  { action: "templates.list" },
  async (owner: Principal, input: ListTemplatesInput) => {
    const rows = await prisma.sandboxTemplate.findMany({
      where: withCursor(
        {
          ...serviceResourceFilter(owner, "template"),
          deletedAt: null,
          ...(input.status === "active"
            ? { archivedAt: null }
            : input.status === "retired"
              ? { archivedAt: { not: null } }
              : {}),
        },
        "createdAt",
        input.cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
      select: templateSelect,
    });
    return cursorPage(rows, input.limit, "createdAt");
  },
);
export const getTemplate = serviceProcedure(
  {
    action: "templates.list",
    target: (input: TemplateIdInput) => ({ logicalTemplateId: input.id }),
  },
  async (owner, input) => visibleLogicalTemplate(prisma, owner, input.id),
);

type ImageTarget = Awaited<ReturnType<typeof resolveTemplateImageTarget>>;
const pendingImageChecks = new Map<string, number>();
async function withImageCheck<T>(creatorId: string, hostId: string, work: () => Promise<T>) {
  const keys = [`creator:${creatorId}`, `host:${hostId}`];
  if ((pendingImageChecks.get(keys[0]!) ?? 0) >= 4 || (pendingImageChecks.get(keys[1]!) ?? 0) >= 8)
    throw hostUnavailable("Image verifier is busy.");
  for (const key of keys) pendingImageChecks.set(key, (pendingImageChecks.get(key) ?? 0) + 1);
  try {
    return await work();
  } finally {
    for (const key of keys) {
      const count = (pendingImageChecks.get(key) ?? 1) - 1;
      if (count) pendingImageChecks.set(key, count);
      else pendingImageChecks.delete(key);
    }
  }
}
async function lockImageTarget(
  tx: Prisma.TransactionClient,
  owner: Principal,
  input: ImageTargetInput,
  target: ImageTarget,
  epoch: number,
  action:
    | "templates.create"
    | "templates.registerFromAgent"
    | "templates.append"
    | "templates.associate",
  context: {
    logicalTemplateId?: string;
    templateRevisionId?: string;
    imageReleaseSeq?: bigint;
  } = {},
) {
  await lockSharingPrincipals(tx, [owner.ownerId, target.poolOwnerId, target.hostOwnerId]);
  await authorizeServiceAction(
    owner,
    action,
    {
      logicalTemplateId: context.logicalTemplateId,
      templateRevisionId: context.templateRevisionId,
      sandboxHostId: target.hostId,
      originPoolId: target.poolId,
    },
    tx,
  );
  await lockOwnerPlacement(tx, owner.ownerId);
  if (target.poolId) await lockPoolGraph(tx, [target.poolId]);
  const current = await resolveTemplateImageTarget(tx, owner, input);
  if (JSON.stringify(current) !== JSON.stringify(target))
    throw hostUnavailable("Image verification target changed.");
  await lockVerifiedHost(tx, target, epoch, context.imageReleaseSeq);
}

async function verify(
  owner: Principal,
  input: { hostId: string; imageRef: string; architecture: string },
  allowMissing = false,
  hostOwnerId = owner.ownerId,
) {
  const host = await prisma.sandboxHost.findFirst({
    where: { id: input.hostId, userId: hostOwnerId },
    select: { connectionEpoch: true, imageReleaseSeq: true, status: true, draining: true },
  });
  if (!host) throw hostNotFound();
  if (host.draining) throw hostDrainingConflict();
  if (host.status !== "CONNECTED") throw hostUnavailable("Host is unavailable.");
  const imageReleaseSeq = host.imageReleaseSeq ?? 0n;
  try {
    const image = await withImageCheck(owner.ownerId, input.hostId, () =>
      verifyHostImageRegistration({
        ownerId: hostOwnerId,
        hostId: input.hostId,
        imageRef: input.imageRef,
        expectedArchitecture: input.architecture,
      }),
    );
    const fingerprint = normalizeIncusFingerprint(image.incusFingerprint);
    if (image.architecture !== input.architecture)
      throw templateImageRejected("Image does not match the revision.");
    return {
      fingerprint,
      epoch: host.connectionEpoch,
      imageReleaseSeq,
      missing: false,
      hostId: input.hostId,
      hostOwnerId,
      imageFacts: {
        ...(image.sizeBytes ? { sizeBytes: BigInt(image.sizeBytes) } : {}),
        ...(image.format ? { imageFormat: image.format } : {}),
      },
    };
  } catch (error) {
    if (error instanceof HostImageMissing) {
      if (allowMissing)
        return {
          fingerprint: input.imageRef,
          epoch: host.connectionEpoch,
          imageReleaseSeq,
          missing: true,
          hostId: input.hostId,
          hostOwnerId,
        };
      throw templateImageMissing();
    }
    if (error instanceof HostImageRejected)
      throw templateImageRejected("Image does not match the revision.");
    if (error instanceof ORPCError) throw error;
    throw hostUnavailable("Host could not verify the image.");
  }
}

async function append(
  tx: Prisma.TransactionClient,
  owner: Principal,
  templateId: string,
  input: CreateTemplateInput | AppendRevisionInput,
  verified: Awaited<ReturnType<typeof verify>>,
) {
  await refuseCommunityWrite(tx, owner.ownerId, templateId);
  const guest = normalizeGuestIdentity(input);
  const size = revisionVmSize(input);
  await tx.$queryRaw`SELECT id FROM sandbox_template_tag WHERE "templateId" = ${templateId} AND "userId" = ${owner.ownerId} ORDER BY id FOR UPDATE`;
  const last = await tx.sandboxTemplateRevision.findFirst({
    where: { templateId, userId: owner.ownerId },
    orderBy: { revision: "desc" },
    select: { revision: true },
  });
  const manifest = {
    incusFingerprint: verified.fingerprint,
    architecture: input.architecture,
    ...guest,
    guestVersion: input.guestVersion ?? null,
  };
  // imgcap I1: a registered image is user-supplied, so it requires nothing
  // unless wssp ever published these exact bytes (a capture or build of any
  // account, retired or deleted revisions included): then it keeps their
  // requirement, so re-registering a capture never sheds it. Never an input.
  // Not an oracle: verify proved the caller's host holds this sha256 image,
  // and the answer is only this revision's requirement.
  const published = await tx.sandboxTemplateRevision.findMany({
    where: {
      incusFingerprint: verified.fingerprint,
      NOT: { requiredCapabilities: { isEmpty: true } },
    },
    select: { requiredCapabilities: true },
    take: 16,
  });
  const captured =
    published.length === 0 &&
    (await tx.sandboxTemplateCapture.findFirst({
      where: { fingerprint: verified.fingerprint },
      select: { operationId: true },
    })) != null;
  const requiredCapabilities = [
    ...new Set([
      ...published.flatMap((row) => row.requiredCapabilities),
      ...(captured ? publishedImageCapabilities() : []),
    ]),
  ];
  const revision = await tx.sandboxTemplateRevision.create({
    data: {
      userId: owner.ownerId,
      templateId,
      revision: (last?.revision ?? 0) + 1,
      ...manifest,
      ...size,
      nestedVirt: input.nestedVirt ?? false,
      requiredCapabilities,
      manifestDigest: createHash("sha256").update(JSON.stringify(manifest)).digest("hex"),
    },
    select: revisionPublicSelect,
  });
  await writeRevisionDefaults(tx, owner.ownerId, revision.id, input.envs ?? {});
  await tx.sandboxTemplateAvailability.create({
    data: {
      userId: owner.ownerId,
      revisionId: revision.id,
      hostOwnerId: verified.hostOwnerId,
      hostId: verified.hostId,
      localFingerprint: revision.incusFingerprint,
      architecture: revision.architecture,
      manifestDigest: revision.manifestDigest,
      status: "AVAILABLE",
      verifiedConnectionEpoch: verified.epoch,
      observedAt: await hostDatabaseNow(tx),
      ...("imageFacts" in verified ? verified.imageFacts : {}),
    },
  });
  await tx.sandboxTemplateTag.upsert({
    where: { templateId_tag: { templateId, tag: "latest" } },
    create: { userId: owner.ownerId, templateId, revisionId: revision.id, tag: "latest" },
    update: { revisionId: revision.id },
  });
  return revision;
}

/**
 * Durable fence against registering/appending/associating a template against a
 * physical host image copy that already has a pending release claim
 * (`releaseSentAt` or `accessLostAt`). Called under `lockOwnerPlacement` +
 * `lockVerifiedHost` (host admission lock H), locking the `(hostId, fingerprint)`
 * cache rows in lock order so no time heuristic is ever needed: once a release
 * is claimed, admission refuses until the daemon evicts or drops the entry.
 */
async function assertNoOverlappingImageRelease(
  tx: Prisma.TransactionClient,
  input: { hostId: string; fingerprint: string },
) {
  const rows = await tx.$queryRaw<{ accessLostAt?: Date | null; releaseSentAt?: Date | null }[]>`
    SELECT "accessLostAt", "releaseSentAt" FROM sandbox_host_image_cache
    WHERE "hostId" = ${input.hostId} AND fingerprint = ${input.fingerprint}
    ORDER BY id FOR UPDATE`;
  if (rows.some((row) => row.accessLostAt != null || row.releaseSentAt != null))
    throw hostUnavailable("Image copy on this host is being released; retry once cleanup settles.");
  const fences = await tx.$queryRaw<{ hostId?: string }[]>`
    SELECT "hostId" FROM sandbox_host_image_release_fence
    WHERE "hostId" = ${input.hostId} AND fingerprint = ${input.fingerprint}
    ORDER BY "imageOwnerId" FOR UPDATE`;
  if (fences.some((row) => row.hostId != null))
    throw hostUnavailable("Image copy on this host is being released; retry once cleanup settles.");
}

async function lockVerifiedHost(
  tx: Prisma.TransactionClient,
  target: ImageTarget,
  epoch: number,
  imageReleaseSeq?: bigint,
) {
  // User/K/creator-placement/G are already held by lockImageTarget.
  // Never acquire a transport owner's placement advisory from this suffix.
  const { hostId, hostOwnerId } = target;
  await lockAdmissionHost(tx, hostId, hostOwnerId);
  await lockWorkAdmissionHost(tx, hostId, hostOwnerId);
  const host = await tx.sandboxHost.findFirst({
    where: { id: hostId, userId: hostOwnerId, connectionEpoch: epoch, status: "CONNECTED" },
    select: { id: true, imageReleaseSeq: true },
  });
  if (!host || (imageReleaseSeq !== undefined && (host.imageReleaseSeq ?? 0n) !== imageReleaseSeq))
    throw hostUnavailable("Host changed during image verification.");
}

export const createTemplate = serviceProcedure(
  {
    action: "templates.create",
    intentOnly: true,
    target: (input: CreateTemplateInput) => ({ sandboxHostId: input.hostId }),
  },
  // MCP template_create passes templates.registerFromAgent (also setup:write),
  // checked before verification and again under the creating transaction's locks.
  async (
    owner,
    input,
    action: "templates.create" | "templates.registerFromAgent" = "templates.create",
  ) => {
    revisionVmSize(input);
    executionEnvPairs(input.envs ?? {});
    await throwIfSlugCollision(prisma, owner, input.slug);
    const target = await resolveTemplateImageTarget(prisma, owner, input);
    if (target.poolId && !/^sha256:[a-f0-9]{64}$/.test(input.imageRef))
      throw templateImageRejected("Pool verification requires an exact fingerprint.");
    if (!target.poolId && !isIncusImageRef(input.imageRef))
      throw templateImageRejected("Image alias is invalid.");
    await authorizeServiceAction(owner, action, {
      sandboxHostId: target.hostId,
      originPoolId: target.poolId,
    });
    const verified = await verify(
      owner,
      { ...input, hostId: target.hostId },
      false,
      target.hostOwnerId,
    );
    if (target.poolId && verified.fingerprint !== input.imageRef)
      throw templateImageRejected("Image does not match the requested fingerprint.");
    try {
      return await prisma.$transaction(async (tx) => {
        // A credential's policy snapshot (required 2FA) is read under the
        // shared governance lock, taken before any user lock.
        await lockServiceWritePolicy(owner, tx);
        await lockImageTarget(tx, owner, input, target, verified.epoch, action, {
          imageReleaseSeq: verified.imageReleaseSeq,
        });
        await authorizeServiceAction(
          owner,
          action,
          { sandboxHostId: target.hostId, originPoolId: target.poolId },
          tx,
        );
        await assertNoOverlappingImageRelease(tx, {
          hostId: target.hostId,
          fingerprint: verified.fingerprint,
        });
        await throwIfSlugCollision(tx, owner, input.slug);
        const logical = await tx.sandboxTemplate.create({
          data: { userId: owner.ownerId, slug: input.slug, label: input.label },
          select: templateSelect,
        });
        const revision = await append(tx, owner, logical.id, input, verified);
        return { ...logical, firstRevisionId: revision.id };
      });
    } catch (error) {
      await rethrowSlugCollision(error, owner, input.slug);
      if (isPrismaUniqueViolation(error)) throw templateRevisionExists();
      throw serviceAdmissionError(error);
    }
  },
);

export const appendTemplateRevision = serviceProcedure(
  {
    action: "templates.append",
    intentOnly: true,
    target: (input: AppendRevisionInput) => ({
      sandboxHostId: input.hostId,
      logicalTemplateId: input.templateId,
    }),
  },
  async (owner, input) => {
    revisionVmSize(input);
    executionEnvPairs(input.envs ?? {});
    await visibleLogicalTemplate(prisma, owner, input.templateId);
    const target = await resolveTemplateImageTarget(prisma, owner, input);
    if (target.poolId && !/^sha256:[a-f0-9]{64}$/.test(input.imageRef))
      throw templateImageRejected("Pool verification requires an exact fingerprint.");
    if (!target.poolId && !isIncusImageRef(input.imageRef))
      throw templateImageRejected("Image alias is invalid.");
    await authorizeServiceAction(owner, "templates.append", {
      sandboxHostId: target.hostId,
      originPoolId: target.poolId,
    });
    const verified = await verify(
      owner,
      { ...input, hostId: target.hostId },
      false,
      target.hostOwnerId,
    );
    if (target.poolId && verified.fingerprint !== input.imageRef)
      throw templateImageRejected("Image does not match the requested fingerprint.");
    try {
      return await prisma.$transaction(async (tx) => {
        await lockImageTarget(tx, owner, input, target, verified.epoch, "templates.append", {
          logicalTemplateId: input.templateId,
          imageReleaseSeq: verified.imageReleaseSeq,
        });
        await authorizeServiceAction(
          owner,
          "templates.append",
          {
            sandboxHostId: target.hostId,
            originPoolId: target.poolId,
            logicalTemplateId: input.templateId,
          },
          tx,
        );
        await assertNoOverlappingImageRelease(tx, {
          hostId: target.hostId,
          fingerprint: verified.fingerprint,
        });
        await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.templateId} AND "userId" = ${owner.ownerId} FOR UPDATE`;
        const logical = await visibleLogicalTemplate(tx, owner, input.templateId);
        if (logical.archivedAt) throw templateNotFound();
        return append(tx, owner, logical.id, input, verified);
      });
    } catch (error) {
      throw serviceAdmissionError(error);
    }
  },
);

export const listTemplateRevisions = serviceProcedure(
  {
    action: "templates.revisions",
    target: (input: z.infer<typeof listRevisionsInput>) => ({
      logicalTemplateId: input.templateId,
    }),
  },
  async (owner, input) => {
    await visibleLogicalTemplate(prisma, owner, input.templateId);
    const rows = await prisma.sandboxTemplateRevision.findMany({
      where: withCursor(
        { ...serviceResourceFilter(owner, "revision"), templateId: input.templateId },
        "createdAt",
        input.cursor,
        "desc",
      ),
      // Build provenance for the dashboard badges; the /v1 DTO maps fields explicitly.
      select: { ...revisionPublicSelect, buildId: true, builtWithRoot: true },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
    });
    const page = cursorPage(rows, input.limit, "createdAt");
    const items = await withRevisionImages(owner.ownerId, page.items);
    return { ...page, items: await withRevisionTags(owner.ownerId, input.templateId, items) };
  },
);
/** The tags that point at each listed revision: one lookup per page, bounded
 * per revision, so one tag-heavy revision never hides another's tags. One
 * sentinel row past TEMPLATE_REVISION_TAGS_MAX sets `tagsTruncated`: tag moves
 * never grow a revision past the bound, but a build cache hit or an older
 * server can, and such a revision must be trimmed (`tag rm`) before a retire
 * can name all its tags. */
async function withRevisionTags<T extends { id: string }>(
  ownerId: string,
  templateId: string,
  rows: T[],
): Promise<(T & { tags: string[]; tagsTruncated: boolean })[]> {
  const tags =
    rows.length === 0
      ? []
      : await prisma.$queryRaw<{ tag: string; revisionId: string }[]>`
          SELECT tag, "revisionId" FROM (
            SELECT tag, "revisionId",
              row_number() OVER (PARTITION BY "revisionId" ORDER BY tag) AS n
            FROM sandbox_template_tag
            WHERE "userId" = ${ownerId} AND "templateId" = ${templateId}
              AND "revisionId" = ANY(${rows.map((row) => row.id)}::text[])
          ) bounded
          WHERE n <= ${TEMPLATE_REVISION_TAGS_MAX + 1}
          ORDER BY tag`;
  return rows.map((row) => {
    const own = tags.filter((tag) => tag.revisionId === row.id).map((tag) => tag.tag);
    return {
      ...row,
      tags: own.slice(0, TEMPLATE_REVISION_TAGS_MAX),
      tagsTruncated: own.length > TEMPLATE_REVISION_TAGS_MAX,
    };
  });
}
/** The image-store state of each revision's image (one bounded lookup per page). */
async function withRevisionImages<T extends { incusFingerprint: string }>(
  ownerId: string,
  rows: T[],
) {
  const fingerprints = [...new Set(rows.map((row) => row.incusFingerprint))];
  // pagination:audited — `fingerprint in` one already-bounded page; unique per owner.
  const artifacts = fingerprints.length
    ? await prisma.sandboxImageArtifact.findMany({
        where: { userId: ownerId, fingerprint: { in: fingerprints } },
        select: { fingerprint: true, state: true, storeKind: true, sizeBytes: true },
      })
    : [];
  const byFingerprint = new Map(artifacts.map((a) => [a.fingerprint, a]));
  return rows.map((row) => {
    const artifact = byFingerprint.get(row.incusFingerprint);
    return {
      ...row,
      image: artifact
        ? {
            state: artifact.state,
            store: artifact.storeKind,
            sizeBytes: artifact.sizeBytes.toString(),
          }
        : null,
    };
  });
}

export const listTemplateAvailability = serviceProcedure(
  {
    action: "templates.availability",
    target: (input: z.infer<typeof listAvailabilityInput>) => ({
      logicalTemplateId: input.templateId,
      templateRevisionId: input.revisionId,
    }),
  },
  async (owner, input) => {
    const row = await prisma.sandboxTemplateRevision.findFirst({
      where: {
        ...serviceResourceFilter(owner, "revision"),
        id: input.revisionId,
        templateId: input.templateId,
        Template: { deletedAt: null },
      },
      select: { id: true },
    });
    if (!row) throw templateNotFound();
    const hosts = serviceResourceFilter(owner, "host");
    const rows = await prisma.sandboxTemplateAvailability.findMany({
      where: withCursor(
        // Owned hosts only: a fetched copy on another account's host is
        // placement evidence, never something its owner may see (no foreign host IDs).
        { userId: owner.ownerId, hostOwnerId: owner.ownerId, revisionId: row.id, Host: hosts },
        "createdAt",
        input.cursor,
        "desc",
      ),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: pageTake(input.limit),
      select: {
        id: true,
        createdAt: true,
        revisionId: true,
        hostId: true,
        Host: { select: { id: true, label: true, slug: true } },
        status: true,
        verifiedConnectionEpoch: true,
        observedAt: true,
      },
    });
    return cursorPage(
      rows.map((row) => {
        if (!row.Host) throw hostNotFound();
        return { ...row, Host: row.Host };
      }),
      input.limit,
      "createdAt",
    );
  },
);
export const associateTemplateAvailability = serviceProcedure(
  {
    action: "templates.associate",
    intentOnly: true,
    target: (input: z.infer<typeof associateAvailabilityInput>) => ({
      logicalTemplateId: input.templateId,
      templateRevisionId: input.revisionId,
      sandboxHostId: input.hostId,
    }),
  },
  async (owner, input) => {
    const revision = await prisma.sandboxTemplateRevision.findFirst({
      where: {
        ...serviceResourceFilter(owner, "revision"),
        ...launchableRevisionWhere(),
        id: input.revisionId,
        templateId: input.templateId,
        retiredAt: null,
        Template: { archivedAt: null, deletedAt: null },
      },
      select: revisionPublicSelect,
    });
    if (!revision) throw templateNotFound();
    const target = await resolveTemplateImageTarget(prisma, owner, input);
    await authorizeServiceAction(owner, "templates.associate", {
      sandboxHostId: target.hostId,
      originPoolId: target.poolId,
      templateRevisionId: revision.id,
    });
    // A verification response can arrive after a newer same-epoch census.
    // Compare database clocks, never the web process's wall clock.
    const verificationStartedAt = await hostDatabaseNow(prisma);
    const verified = await verify(
      owner,
      {
        hostId: target.hostId,
        imageRef: revision.incusFingerprint,
        architecture: revision.architecture,
      },
      true,
      target.hostOwnerId,
    );
    if (verified.fingerprint !== revision.incusFingerprint)
      throw templateImageRejected("Image does not match the revision.");
    const association = await prisma.$transaction(async (tx) => {
      await lockImageTarget(tx, owner, input, target, verified.epoch, "templates.associate", {
        logicalTemplateId: input.templateId,
        templateRevisionId: revision.id,
        ...(verified.missing ? {} : { imageReleaseSeq: verified.imageReleaseSeq }),
      });
      await authorizeServiceAction(
        owner,
        "templates.associate",
        {
          logicalTemplateId: input.templateId,
          templateRevisionId: input.revisionId,
          sandboxHostId: target.hostId,
          originPoolId: target.poolId,
        },
        tx,
      );
      await tx.$queryRaw`SELECT id FROM sandbox_template_revision WHERE id = ${revision.id} AND "userId" = ${owner.ownerId} FOR SHARE`;
      const active = await tx.sandboxTemplateRevision.findFirst({
        where: {
          id: revision.id,
          userId: owner.ownerId,
          retiredAt: null,
          Template: { archivedAt: null, deletedAt: null },
        },
        select: { id: true },
      });
      if (!active) throw templateNotFound();
      if (!verified.missing)
        await assertNoOverlappingImageRelease(tx, {
          hostId: target.hostId,
          fingerprint: verified.fingerprint,
        });
      const current = await tx.sandboxTemplateAvailability.findUnique({
        where: { revisionId_hostId: { revisionId: revision.id, hostId: target.hostId } },
        select: { id: true, verifiedConnectionEpoch: true, observedAt: true },
      });
      // H serializes every availability writer. Keep a verdict received after
      // this verification began, including ties at timestamp precision.
      if (
        current?.verifiedConnectionEpoch === verified.epoch &&
        current.observedAt &&
        current.observedAt >= verificationStartedAt
      )
        return current;
      const observedAt = await hostDatabaseNow(tx);
      return tx.sandboxTemplateAvailability.upsert({
        where: { revisionId_hostId: { revisionId: revision.id, hostId: target.hostId } },
        create: {
          userId: owner.ownerId,
          revisionId: revision.id,
          hostOwnerId: target.hostOwnerId,
          hostId: target.hostId,
          localFingerprint: revision.incusFingerprint,
          architecture: revision.architecture,
          manifestDigest: revision.manifestDigest,
          status: verified.missing ? "MISSING" : "AVAILABLE",
          verifiedConnectionEpoch: verified.epoch,
          observedAt,
          ...("imageFacts" in verified ? verified.imageFacts : {}),
        },
        update: {
          status: verified.missing ? "MISSING" : "AVAILABLE",
          verifiedConnectionEpoch: verified.epoch,
          observedAt,
          ...("imageFacts" in verified ? verified.imageFacts : {}),
        },
        select: { id: true, verifiedConnectionEpoch: true },
      });
    });
    // Persist the observation before the action receipt records the refusal.
    if (verified.missing) throw templateImageMissing();
    return association;
  },
);
export const setTemplateTag = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: z.infer<typeof setTemplateTagInput>) => {
    await consumeSandboxWriteBudget(owner.ownerId, "tag");
    await prisma.$transaction(async (tx) => {
      await lockOwnerForAdmission(tx, owner.ownerId);
      await authorizeServiceAction(owner, "templates.list", {}, tx);
      await setTagLocked(tx, owner, input, async () => {});
    });
    return { ok: true as const };
  },
);

export const retireTemplate = serviceProcedure(
  {
    action: "templates.retire",
    target: (input: SandboxIdInput) => ({ logicalTemplateId: input.id }),
  },
  async (owner: Principal, input: SandboxIdInput, options?: SetupWriteOptions) => {
    // Sessions and MCP agents with setup:write only (never a kind API key).
    if (setupActorOf(owner) === null)
      throw new ORPCError("FORBIDDEN", {
        message: "A browser session or an MCP credential with setup:write is required.",
      });
    await consumeSandboxWriteBudget(owner.ownerId, "tag");
    const result = await prisma.$transaction(async (tx) => {
      // Lock order: policy(shared) → owner → credential key (FOR SHARE,
      // revalidated) → placement(31) → logical template.
      await lockServiceWritePolicy(owner, tx);
      await lockOwnerForAdmission(tx, owner.ownerId);
      await authorizeServiceAction(owner, "templates.retire", { logicalTemplateId: input.id }, tx);
      await lockOwnerPlacement(tx, owner.ownerId);
      await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.id} AND "userId" = ${owner.ownerId} FOR UPDATE`;
      // A revision appended while this request waited (appends hold the same
      // placement and template locks) is committed and visible now: the whole
      // revision-allowlist predicate is evaluated again before archiving, so
      // a credential never retires a template holding a revision it was not
      // granted. The locks it re-takes are already held.
      await authorizeServiceAction(owner, "templates.retire", { logicalTemplateId: input.id }, tx);
      await visibleLogicalTemplate(tx, owner, input.id);
      // The receipt claim can still wait on a row lock: expiry and the owner
      // policy are checked again right before archiving.
      const stillValid = await credentialValidityCheck(owner, tx);
      return withSetupReceipt(
        tx,
        owner,
        options?.receipt,
        () => ({ templateId: input.id }),
        async () => {
          await tx.sandboxTemplate.update({
            where: { id: input.id, userId: owner.ownerId },
            data: { archivedAt: new Date() },
          });
          return { ok: true as const };
        },
        stillValid,
      );
    });
    // Release every unreferenced host copy for this archived template promptly.
    wakeImageScheduler();
    return result;
  },
);

/**
 * Permanent template delete is archive-class authority on every plane (see
 * SERVICE_ACTION_REQUIREMENTS): `templates.delete` is the browser session and
 * kind API keys (`templates:retire`, `DELETE /v1/templates/{id}`);
 * `templates.deleteFromAgent` is MCP `template_delete` (`templates:write` +
 * `setup:write`). Each plane enters through its own action, so the entry
 * check, ticket renewal and refusal all use that plane's scopes.
 */
export const deleteTemplate = serviceProcedure(
  {
    action: "templates.delete",
    intentOnly: true,
    target: (input: SandboxIdInput) => ({ logicalTemplateId: input.id }),
  },
  (owner: Principal, input: SandboxIdInput) => deleteTemplateAs(owner, input, "templates.delete"),
);

/** MCP `template_delete`; see {@link deleteTemplate}. */
export const deleteTemplateFromAgent = serviceProcedure(
  {
    action: "templates.deleteFromAgent",
    intentOnly: true,
    target: (input: SandboxIdInput) => ({ logicalTemplateId: input.id }),
  },
  (owner: Principal, input: SandboxIdInput, options?: SetupWriteOptions) =>
    deleteTemplateAs(owner, input, "templates.deleteFromAgent", options),
);

async function deleteTemplateAs(
  owner: Principal,
  input: SandboxIdInput,
  action: "templates.delete" | "templates.deleteFromAgent",
  options?: SetupWriteOptions,
) {
  // Defense in depth on top of the scopes: the /v1 route is the browser
  // session or a kind API key, MCP template_delete an MCP credential.
  if (action === "templates.delete" && !isApiRetireActor(owner))
    throw new ORPCError("FORBIDDEN", {
      message: "A browser session or an API key with templates:retire is required.",
    });
  if (action === "templates.deleteFromAgent" && setupActorOf(owner) === null)
    throw new ORPCError("FORBIDDEN", {
      message: "A browser session or an MCP credential with setup:write is required.",
    });
  // The entry (serviceProcedure) already ran this action's intent check.
  await consumeSandboxWriteBudget(owner.ownerId, "tag");
  const artifactsToDelete: { id: string; objectKey: string | null }[] = [];
  const grantHolds: AuthorityChangeHold[] = [];
  let committed = false;
  const result = await prisma
    .$transaction(async (tx) => {
      artifactsToDelete.length = 0;
      // Lock order: policy(shared) → owner → credential key (FOR SHARE,
      // revalidated) → placement(31) → logical template → revisions → artifacts.
      await lockServiceWritePolicy(owner, tx);
      await lockOwnerForAdmission(tx, owner.ownerId);
      const stillValid = await lockServiceCredential(owner, action, tx, []);
      await lockOwnerPlacement(tx, owner.ownerId);
      await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${input.id} AND "userId" = ${owner.ownerId} FOR UPDATE`;
      return withSetupReceipt(
        tx,
        owner,
        options?.receipt,
        () => ({ templateId: input.id }),
        async () => {
          await authorizeServiceAction(owner, action, { logicalTemplateId: input.id }, tx);
          const logical = await visibleLogicalTemplate(tx, owner, input.id);
          if (!logical.archivedAt) throw templateNotArchived();
          const revisions = await tx.$queryRaw<{ id: string; incusFingerprint: string }[]>`
          SELECT id, "incusFingerprint" FROM sandbox_template_revision
          WHERE "templateId" = ${input.id} AND "userId" = ${owner.ownerId}
          ORDER BY id FOR UPDATE`;
          const revisionIds = revisions.map((r) => r.id);
          const fingerprints = [...new Set(revisions.map((r) => r.incusFingerprint))];
          if (await templateReferenced(tx, owner.ownerId, input.id, revisionIds, fingerprints))
            throw templateInUse();
          const now = new Date();
          await tx.sandboxTemplate.update({
            where: { id: input.id, userId: owner.ownerId },
            data: {
              deletedAt: now,
              communitySource: null,
              captureScrubPaths: [],
              pruneAfterDays: null,
            },
          });
          await tx.sandboxTemplateTag.deleteMany({
            where: { templateId: input.id, userId: owner.ownerId },
          });
          await tx.sandboxUpstreamImage.deleteMany({
            where: { templateId: input.id, userId: owner.ownerId },
          });
          if (revisionIds.length > 0) {
            await tx.sandboxTemplateRevision.updateMany({
              where: { templateId: input.id, userId: owner.ownerId, retiredAt: null },
              data: { retiredAt: now, retiredReason: "manual" },
            });
            await tx.sandboxTemplateRevision.updateMany({
              where: { templateId: input.id, userId: owner.ownerId },
              data: {
                defaultCwd: null,
                startCmd: null,
                readyCmd: null,
                readyTimeoutMs: null,
                captureTag: null,
              },
            });
            await tx.sandboxTemplateAvailability.deleteMany({
              where: { userId: owner.ownerId, revisionId: { in: revisionIds } },
            });
            await tx.sandboxRevisionConfig.deleteMany({
              where: { userId: owner.ownerId, revisionId: { in: revisionIds } },
            });
            // The MCP credentials (agent tokens, OAuth grants) selecting these revisions lose them: hold
            // each until the transaction settles (the revision locks above make
            // the read exact). The deleting credential acknowledges its own
            // subtraction and is not held.
            // pagination:audited — the live MCP credentials of one owner selecting this template
            const ownKey = recordedKeyIdOf(owner);
            const grants = await tx.sdkKeyRevisionAllowlist.findMany({
              where: {
                userId: owner.ownerId,
                templateRevisionId: { in: revisionIds },
                SdkKey: { kind: { not: "API" }, revokedAt: null },
                ...(ownKey ? { sdkKeyId: { not: ownKey } } : {}),
              },
              distinct: ["sdkKeyId"],
              select: { sdkKeyId: true },
            });
            for (const grant of grants)
              grantHolds.push(
                holdAuthorityChange({ ownerId: owner.ownerId, credentialId: grant.sdkKeyId }),
              );
            await tx.sdkKeyRevisionAllowlist.deleteMany({
              where: { userId: owner.ownerId, templateRevisionId: { in: revisionIds } },
            });
          }
          if (fingerprints.length > 0) {
            const artifacts = await tx.$queryRaw<
              {
                id: string;
                fingerprint: string;
                state: string;
                objectKey: string | null;
                unreferencedSince: Date | null;
              }[]
            >`SELECT id, fingerprint, state::text, "objectKey", "unreferencedSince"
            FROM sandbox_image_artifact
            WHERE "userId" = ${owner.ownerId} AND fingerprint = ANY(${fingerprints}::text[])
            ORDER BY id FOR UPDATE`;
            for (const artifact of artifacts) {
              if (
                artifact.state !== "STORED" &&
                artifact.state !== "CORRUPT" &&
                artifact.state !== "FAILED" &&
                artifact.state !== "LOCAL"
              )
                continue;
              if (await artifactReferenced(tx, owner.ownerId, artifact.fingerprint)) continue;
              await tx.sandboxImageArtifact.update({
                where: { id: artifact.id },
                data: {
                  state: "DELETING",
                  unreferencedSince: artifact.unreferencedSince ?? now,
                  deleteAfter: now,
                },
              });
              artifactsToDelete.push({ id: artifact.id, objectKey: artifact.objectKey });
            }
          }
          return { id: input.id, deleted: true as const };
        },
        stillValid,
      );
    })
    .then((deleted) => {
      committed = true;
      return deleted;
    })
    .finally(() => {
      for (const hold of grantHolds) hold.settle(committed);
    });
  // Revalidate credential+scopes and renew ticket now that the target and
  // its allowlist rows were deleted, avoiding a post-commit 404/503 guard error.
  await acknowledgeTargetDeletion(owner, action);
  // Release every unreferenced host copy and remove condemned S3 objects without grace.
  wakeImageScheduler();
  if (artifactsToDelete.length > 0) {
    const [{ finishArtifactDelete, enqueueImageGc }, { imageStore }] = await Promise.all([
      import("../image-store/jobs"),
      import("../image-store/s3"),
    ]);
    const store = imageStore();
    let retryNeeded = false;
    for (const artifact of artifactsToDelete) {
      const done = await finishArtifactDelete(store, artifact.id, artifact.objectKey).catch(
        () => false,
      );
      if (!done) retryNeeded = true;
    }
    if (retryNeeded) await enqueueImageGc().catch(() => {});
  }
  return result;
}

export const listRevisionChoices = serviceProcedure(
  { sessionOnly: true },
  async (
    owner: Principal,
    input: z.infer<typeof import("../template-input").revisionChoicesInput>,
  ) => {
    if (input.poolId) await requirePoolUse(prisma, owner, input.poolId);
    const association: Prisma.SandboxTemplateAvailabilityWhereInput = {
      userId: owner.ownerId,
      ...(input.poolId ? {} : { hostId: { in: input.hostIds } }),
      Host: {
        ...(input.poolId
          ? {
              deletionRequestedAt: null,
              User: {
                deletionRequestedAt: null,
                OR: [
                  { banned: { not: true } },
                  { banned: null },
                  { banExpires: { lte: new Date() } },
                ],
              },
            }
          : { userId: owner.ownerId }),
        ...(input.poolId
          ? {
              PoolMemberships: {
                some: {
                  poolId: input.poolId,
                  enabled: true,
                  removedAt: null,
                },
              },
            }
          : {}),
      },
      status: { in: input.includePending ? ["AVAILABLE", "PENDING"] : ["AVAILABLE"] },
    };
    const rows = await prisma.sandboxTemplateRevision.findMany({
      where: withCursor(
        {
          userId: owner.ownerId,
          retiredAt: null,
          ...launchableRevisionWhere(),
          Template: { archivedAt: null, deletedAt: null },
          Availability: { some: association },
        },
        "createdAt",
        input.cursor,
        "desc",
      ),
      take: pageTake(input.limit),
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      select: {
        ...revisionPublicSelect,
        Template: { select: { slug: true, label: true } },
        Availability: { where: association, take: 200, select: { hostId: true, status: true } },
      },
    });
    const page = cursorPage(rows, input.limit, "createdAt");
    if (input.poolId) {
      await requirePoolUse(prisma, owner, input.poolId);
      const current = await prisma.sandboxTemplateRevision.count({
        where: {
          id: { in: page.items.map((row) => row.id) },
          userId: owner.ownerId,
          retiredAt: null,
          Template: { archivedAt: null, deletedAt: null },
          Availability: { some: association },
        },
      });
      if (current !== page.items.length) throw poolNotFound();
    }
    return {
      items: page.items.map(({ Template, Availability, ...row }) => ({
        ...row,
        slug: Template.slug,
        label: `${Template.label} #${row.revision}`,
        availability: Availability,
      })),
      nextCursor: page.nextCursor,
    };
  },
);
export const getTemplateRevision = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: TemplateIdInput) => {
    const row = await prisma.sandboxTemplateRevision.findFirst({
      where: { id: input.id, userId: owner.ownerId, Template: { deletedAt: null } },
      select: revisionPublicSelect,
    });
    if (!row) throw templateNotFound();
    return row;
  },
);
export const retireTemplateRevision = serviceProcedure(
  { sessionOnly: true },
  async (owner: Principal, input: RetireRevisionInput) => {
    await consumeSandboxWriteBudget(owner.ownerId, "tag");
    const result = await prisma.$transaction(async (tx) => {
      await lockOwnerForAdmission(tx, owner.ownerId);
      await authorizeServiceAction(owner, "templates.list", {}, tx);
      await lockOwnerPlacement(tx, owner.ownerId);
      await retireRevisionLocked(tx, owner, input.id, "manual", {
        tagMoves: input.tagMoves ?? [],
      });
      return { ok: true as const };
    });
    // Release every unreferenced host copy for this retired revision promptly.
    wakeImageScheduler();
    return result;
  },
);
