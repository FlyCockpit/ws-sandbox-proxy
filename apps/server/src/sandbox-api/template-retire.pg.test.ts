import {
  seedLaunchHost,
  seedMintSession,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));
vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
    BETTER_AUTH_SECRET: "template-retire-pg-fixture",
    RATE_LIMIT_RPC_POINTS: 10000,
    RATE_LIMIT_RPC_WINDOW_SECONDS: 60,
    RATE_LIMIT_SDK_IP_POINTS: 30000,
    RATE_LIMIT_SDK_KEY_POINTS: 10000,
    RATE_LIMIT_SDK_OWNER_POINTS: 30000,
    RATE_LIMIT_SDK_KEY_MAX_POINTS: 3000,
    SDK_LONG_POLL_OWNER_MAX: 16,
    SANDBOX_MAX_TIMEOUT_MS: 86400000,
    TRANSFER_MAX_BYTES: 1073741824,
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@hono/node-server/conninfo", () => ({
  getConnInfo: () => ({ remote: { address: "198.51.100.41" } }),
}));
vi.mock("rate-limiter-flexible", async (original) => {
  const actual = await original<typeof import("rate-limiter-flexible")>();
  return { ...actual, RateLimiterRedis: actual.RateLimiterMemory };
});

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import {
  sdkErrorEnvelopeSchema,
  templateRevisionSchema,
  templateSchema,
} from "@wssp/sandbox-contracts";
import { Hono } from "hono";
import { afterAll, describe, expect, it, vi } from "vitest";
import type { ServiceScope } from "../../../../packages/api/src/lib/service-scopes";
import { sessionPrincipal } from "../../../../packages/api/src/sandbox/contracts";
import { bindImageSchedulerWake } from "../../../../packages/api/src/sandbox/image-store/config";
import { createSdkKey, revokeSdkKey } from "../../../../packages/api/src/sandbox/services/sdk-keys";
import { retireTemplateFromApi } from "../../../../packages/api/src/sandbox/services/template-retire";
import { createSandboxApi } from "./middleware";

const db = await pgTestDatabase();
afterAll(() => db.close());

function buildApp() {
  return new Hono().route("/v1", createSandboxApi());
}

async function createOwner() {
  const id = `tret-${randomUUID()}`;
  await db.inspect.user.create({
    data: {
      id,
      name: "Owner",
      email: `${id}@example.test`,
      twoFactorEnabled: true,
      emailVerified: true,
    },
  });
  await seedMintSession(db.inspect, sessionPrincipal(id));
  const session = await db.inspect.session.findFirstOrThrow({ where: { userId: id } });
  const sessionId = session.id;
  const host = await seedLaunchHost(db.inspect, {
    data: {
      userId: id,
      slug: `host-${id.slice(0, 10)}`,
      label: "Host",
      status: "CONNECTED",
      connectionEpoch: 1,
      lastHeartbeatAt: new Date(),
    },
  });
  const mint = (
    scopes: ServiceScope[],
    opts: {
      resourceMode?: "ALL_OWNED" | "ALLOWLIST";
      hostIds?: string[];
      templateRevisionIds?: string[];
    } = {},
  ) =>
    createSdkKey(sessionPrincipal(id, sessionId), {
      name: `key-${randomUUID().slice(0, 8)}`,
      scopes,
      resourceMode: opts.resourceMode ?? "ALL_OWNED",
      hostIds: opts.hostIds ?? [],
      templateRevisionIds: opts.templateRevisionIds ?? [],
      expiresAt: null,
    });
  return { id, host, sessionId, mint };
}

async function seedTemplate(ownerId: string, hostId: string, slug: string, fill: string) {
  return seedTemplateRevision(db.inspect, {
    data: {
      userId: ownerId,
      sandboxHostId: hostId,
      slug,
      label: slug,
      incusFingerprint: `sha256:${fill.repeat(64)}`,
    },
  });
}

async function call(
  app: Hono,
  secret: string,
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  idempotencyKey?: string,
  body: unknown = {},
) {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${secret}`,
  };
  const withBody = method === "POST" || method === "PUT";
  if (withBody) headers["Content-Type"] = "application/json";
  if (idempotencyKey !== undefined) headers["Idempotency-Key"] = idempotencyKey;
  const res = await app.request(path, {
    method,
    headers,
    ...(withBody ? { body: JSON.stringify(body) } : {}),
  });
  return { status: res.status, json: await res.json() };
}
const dropLatest = { tagMoves: [{ tag: "latest", revisionId: null }] };

describe("/v1 template retire and revision retire (real PostgreSQL)", () => {
  it("enforces templates:retire scope, API-kind-only defense, atomic receipts and idempotent replay", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const rev1 = await seedTemplate(
      owner.id,
      owner.host.id,
      `tpl-${randomUUID().slice(0, 8)}`,
      "a",
    );
    const rev2 = await seedTemplate(
      owner.id,
      owner.host.id,
      `tpl-${randomUUID().slice(0, 8)}`,
      "b",
    );

    // templates:write + templates:build alone cannot archive or retire revisions.
    const authorOnly = await owner.mint(["templates:read", "templates:write", "templates:build"]);
    const deniedArchive = await call(
      app,
      authorOnly.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/retire`,
      `k-${randomUUID()}`,
    );
    expect(deniedArchive.status).toBe(403);
    expect(sdkErrorEnvelopeSchema.safeParse(deniedArchive.json).success).toBe(true);

    const deniedRev = await call(
      app,
      authorOnly.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/revisions/${rev1.id}/retire`,
      `k-${randomUUID()}`,
    );
    expect(deniedRev.status).toBe(403);

    // Neither refusal touched the DB or created a receipt.
    expect(
      (await db.inspect.sandboxTemplate.findUniqueOrThrow({ where: { id: rev1.templateId } }))
        .archivedAt,
    ).toBeNull();
    expect(await db.inspect.sandboxActionReceipt.count({ where: { userId: owner.id } })).toBe(0);

    // Missing Idempotency-Key is 400 BAD_REQUEST.
    const retirer = await owner.mint(["templates:retire", "operations:read"]);
    const missingKey = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/retire`,
    );
    expect(missingKey.status).toBe(400);

    // Archive succeeds, returns Template DTO, writes one atomic receipt and
    // wakes the image scheduler so unreferenced host copies are released.
    const wake = vi.fn();
    bindImageSchedulerWake(wake);
    const archiveKey = `arch-${randomUUID()}`;
    const archived = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/retire`,
      archiveKey,
    );
    expect(archived.status).toBe(200);
    expect(wake).toHaveBeenCalledTimes(1);
    const parsedArchived = templateSchema.parse(archived.json);
    expect(parsedArchived.id).toBe(rev1.templateId);
    expect(parsedArchived.archivedAt).not.toBeNull();

    const receipt = await db.inspect.sandboxActionReceipt.findUniqueOrThrow({
      where: { userId_idempotencyKey: { userId: owner.id, idempotencyKey: archiveKey } },
    });
    expect(receipt).toMatchObject({
      authorizingKeyId: retirer.key.id,
      logicalTemplateId: rev1.templateId,
      action: "templates.retireFromApi",
      state: "SUCCEEDED",
      resourceId: rev1.templateId,
    });

    // Synchronous retire receipt is not disclosed through GET /v1/operations/{id}.
    const opRead = await call(app, retirer.secret, "GET", `/v1/operations/${receipt.id}`);
    expect(opRead.status).toBe(404);

    // Same key + same template replays cleanly with identical archivedAt; still 1 receipt.
    const replay = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/retire`,
      archiveKey,
    );
    expect(replay.status).toBe(200);
    expect(templateSchema.parse(replay.json).archivedAt).toBe(parsedArchived.archivedAt);
    expect(await db.inspect.sandboxActionReceipt.count({ where: { userId: owner.id } })).toBe(1);

    // Reusing the same idempotency key for a different template is 409 idempotency_conflict.
    const conflict = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev2.templateId}/retire`,
      archiveKey,
    );
    expect(conflict.status).toBe(409);
    expect(sdkErrorEnvelopeSchema.parse(conflict.json).error.code).toBe(
      "sandbox.idempotency_conflict",
    );

    // A revision `latest` points at is never retired with the tag left on it.
    const tagged = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev2.templateId}/revisions/${rev2.id}/retire`,
      `tag-${randomUUID()}`,
    );
    expect(tagged.status).toBe(409);
    expect(sdkErrorEnvelopeSchema.parse(tagged.json).error.code).toBe(
      "sandbox.template_revision_tagged",
    );
    expect(
      (await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: rev2.id } }))
        .retiredAt,
    ).toBeNull();
    // Retiring one revision (removing its tag) succeeds and records its own atomic receipt.
    wake.mockClear();
    const revKey = `rev-${randomUUID()}`;
    const retiredRev = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev2.templateId}/revisions/${rev2.id}/retire`,
      revKey,
      dropLatest,
    );
    expect(retiredRev.status).toBe(200);
    expect(wake).toHaveBeenCalledTimes(1);
    bindImageSchedulerWake(null);
    const parsedRev = templateRevisionSchema.parse(retiredRev.json);
    expect(parsedRev.id).toBe(rev2.id);
    expect(parsedRev.templateId).toBe(rev2.templateId);
    expect(parsedRev.retiredAt).not.toBeNull();
    expect(parsedRev.retiredReason).toBe("manual");
    expect(
      await db.inspect.sandboxTemplateTag.count({ where: { templateId: rev2.templateId } }),
    ).toBe(0);
    // Same key, same moves: replay. Same key, other moves: conflict.
    const replayRev = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev2.templateId}/revisions/${rev2.id}/retire`,
      revKey,
      dropLatest,
    );
    expect(replayRev.status).toBe(200);
    const otherBody = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev2.templateId}/revisions/${rev2.id}/retire`,
      revKey,
    );
    expect(otherBody.status).toBe(409);
    expect(sdkErrorEnvelopeSchema.parse(otherBody.json).error.code).toBe(
      "sandbox.idempotency_conflict",
    );

    // Revoking the key blocks replay (401) rather than returning cached success.
    await revokeSdkKey(sessionPrincipal(owner.id, owner.sessionId), { id: retirer.key.id });
    const afterRevoke = await call(
      app,
      retirer.secret,
      "POST",
      `/v1/templates/${rev1.templateId}/retire`,
      archiveKey,
    );
    expect(afterRevoke.status).toBe(401);

    // Defense in depth: an AGENT_TOKEN principal cannot invoke native templates:retire.
    await expect(
      retireTemplateFromApi(
        {
          kind: "sdkKey",
          credentialKind: "AGENT_TOKEN",
          ownSandboxesOnly: false,
          expiresAt: null,
          keyId: "fake-agent-key",
          ownerId: owner.id,
          resourceMode: "ALL_OWNED",
          scopes: new Set(["templates:retire"]),
          allowedHostIds: "allOwned",
          allowedRevisionIds: "allOwned",
          allowedPoolIds: "allUsable",
        },
        { id: rev2.templateId, idempotencyKey: `ag-${randomUUID()}` },
      ),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("restricts ALLOWLIST keys to fully covered templates and granted revisions, hiding foreign/incomplete targets as 404", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const stranger = await createOwner();

    const held = await seedTemplate(
      owner.id,
      owner.host.id,
      `held-${randomUUID().slice(0, 8)}`,
      "1",
    );
    const partial = await seedTemplate(
      owner.id,
      owner.host.id,
      `part-${randomUUID().slice(0, 8)}`,
      "2",
    );
    // Append a second live revision to `partial` that the restricted key will NOT hold.
    const ungrantedRev = await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: owner.id,
        templateId: partial.templateId,
        revision: 2,
        incusFingerprint: `sha256:${"3".repeat(64)}`,
        architecture: "x86_64",
        manifestDigest: `digest-${randomUUID()}`,
      },
    });
    const foreign = await seedTemplate(
      stranger.id,
      stranger.host.id,
      `for-${randomUUID().slice(0, 8)}`,
      "4",
    );

    const restricted = await owner.mint(["templates:retire"], {
      resourceMode: "ALLOWLIST",
      hostIds: [owner.host.id],
      templateRevisionIds: [held.id, partial.id],
    });

    // Incomplete coverage, foreign template, and nonexistent ID all return identical 404 code.
    const incompleteRes = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${partial.templateId}/retire`,
      `inc-${randomUUID()}`,
    );
    const foreignRes = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${foreign.templateId}/retire`,
      `for-${randomUUID()}`,
    );
    const missingRes = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${randomUUID()}/retire`,
      `mis-${randomUUID()}`,
    );
    for (const res of [incompleteRes, foreignRes, missingRes]) {
      expect(res.status).toBe(404);
      expect(sdkErrorEnvelopeSchema.parse(res.json).error.code).toBe("sandbox.template_not_found");
    }

    // Cannot retire an ungranted revision, nor a revision under the wrong templateId.
    const ungrantedRevRes = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${partial.templateId}/revisions/${ungrantedRev.id}/retire`,
      `ur-${randomUUID()}`,
    );
    expect(ungrantedRevRes.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(ungrantedRevRes.json).error.code).toBe(
      "sandbox.template_not_found",
    );

    const wrongTplRes = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${held.templateId}/revisions/${partial.id}/retire`,
      `wt-${randomUUID()}`,
    );
    expect(wrongTplRes.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(wrongTplRes.json).error.code).toBe(
      "sandbox.template_not_found",
    );

    // Moving a tag is tag-write authority: a retire-only key may remove
    // `latest`, never repoint it (tagretire I6).
    const moveDenied = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${partial.templateId}/revisions/${partial.id}/retire`,
      `md-${randomUUID()}`,
      { tagMoves: [{ tag: "latest", revisionId: ungrantedRev.id }] },
    );
    expect(moveDenied.status).toBe(403);
    expect(
      await db.inspect.sandboxTemplateTag.findFirstOrThrow({
        where: { templateId: partial.templateId, tag: "latest" },
      }),
    ).toMatchObject({ revisionId: partial.id });
    // Can retire the granted revision `partial.id` and archive the fully covered `held.templateId`.
    const revOk = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${partial.templateId}/revisions/${partial.id}/retire`,
      `ro-${randomUUID()}`,
      dropLatest,
    );
    expect(revOk.status).toBe(200);
    expect(templateRevisionSchema.parse(revOk.json).retiredAt).not.toBeNull();

    const tplOk = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${held.templateId}/retire`,
      `to-${randomUUID()}`,
    );
    expect(tplOk.status).toBe(200);
    expect(templateSchema.parse(tplOk.json).archivedAt).not.toBeNull();
  });

  it("handles concurrent same-key admission, rollback on receipt conflict, append coverage recheck, and active-key replay after grant removal", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const host = owner.host;
    const target = await seedTemplate(owner.id, host.id, "conc-target", "c");
    const untouched = await seedTemplate(owner.id, host.id, "conc-untouched", "d");
    const appended = await seedTemplate(owner.id, host.id, "append-target", "e");

    const allOwned = await createSdkKey(sessionPrincipal(owner.id, owner.sessionId), {
      name: "conc-retirer",
      resourceMode: "ALL_OWNED",
      poolMode: "ALL_USABLE",
      hostIds: [],
      templateRevisionIds: [],
      scopes: ["templates:read", "templates:retire"],
    });

    // 1. Concurrent same-key admission: two parallel POSTs with the same Idempotency-Key
    //    both succeed with identical archivedAt and leave exactly one receipt.
    const sameKey = `conc-${randomUUID()}`;
    const firstGate = db.pauseAt("first-retire", { before: "sandboxActionReceipt.create" });
    const firstRetire = db.run("first-retire", () =>
      call(app, allOwned.secret, "POST", `/v1/templates/${target.templateId}/retire`, sameKey),
    );
    let secondRetire: Promise<Awaited<ReturnType<typeof call>>>;
    try {
      await firstGate.waitReached();
      secondRetire = db.run("second-retire", () =>
        call(app, allOwned.secret, "POST", `/v1/templates/${target.templateId}/retire`, sameKey),
      );
      const blocked = await db.waitUntilBlocked("second-retire", { by: "first-retire" });
      expect(blocked.query).toContain("pg_advisory_xact_lock");
    } finally {
      firstGate.release();
    }
    const [r1, r2] = await Promise.all([firstRetire, secondRetire]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r1.json).toEqual(r2.json);
    expect(templateSchema.parse(r1.json).archivedAt).not.toBeNull();
    expect(templateSchema.parse(r1.json).archivedAt).toBe(templateSchema.parse(r2.json).archivedAt);
    expect(
      await db.inspect.sandboxActionReceipt.count({
        where: { userId: owner.id, idempotencyKey: sameKey },
      }),
    ).toBe(1);

    // Insert a conflicting receipt only after the update, forcing the insert to fail.
    const conflictKey = `conf-${randomUUID()}`;
    const receiptGate = db.pauseAt("conflict-retire", { before: "sandboxActionReceipt.create" });
    const pendingConflict = db.run("conflict-retire", () =>
      call(
        app,
        allOwned.secret,
        "POST",
        `/v1/templates/${untouched.templateId}/retire`,
        conflictKey,
      ),
    );
    try {
      await receiptGate.waitReached();
      await db.inspect.$executeRaw`
        INSERT INTO sandbox_mutation_receipt
          (id, "createdAt", "updatedAt", "userId", "idempotencyKey", "authorizingKeyId",
           "requestBodyHash", "requestDigestScheme", "requestDigestKeyId", action, "hostId",
           "logicalTemplateId", state, "resourceId", "digestContext")
        SELECT ${randomUUID()}, now(), now(), "userId", ${conflictKey}, "authorizingKeyId",
           "requestBodyHash", "requestDigestScheme", "requestDigestKeyId", action, "hostId",
           "logicalTemplateId", state, "resourceId", "digestContext"
        FROM sandbox_mutation_receipt
        WHERE "userId" = ${owner.id} AND "idempotencyKey" = ${sameKey}
      `;
    } finally {
      receiptGate.release();
    }
    const conflict = await pendingConflict;
    expect(conflict.status).toBe(409);
    expect(sdkErrorEnvelopeSchema.parse(conflict.json).error.code).toBe(
      "sandbox.idempotency_conflict",
    );
    const untouchedRow = await db.inspect.sandboxTemplate.findUniqueOrThrow({
      where: { id: untouched.templateId },
      select: { archivedAt: true },
    });
    expect(untouchedRow.archivedAt).toBeNull();

    // 3. Active ALLOWLIST key: coverage recheck catches a newly appended ungranted revision,
    //    and replay after removing the allowlist grant returns 404 even while the key stays active.
    const restricted = await createSdkKey(sessionPrincipal(owner.id, owner.sessionId), {
      name: "replay-check",
      resourceMode: "ALLOWLIST",
      poolMode: "ALL_USABLE",
      hostIds: [host.id],
      templateRevisionIds: [untouched.id, appended.id],
      scopes: ["templates:read", "templates:retire"],
    });

    // Hold the exact template row until the retire has passed its first coverage check.
    const holderGate = db.pauseAt("append-holder", {
      after: /SELECT id FROM sandbox_logical_template .*FOR UPDATE/,
    });
    const holder = db.run("append-holder", () =>
      db.prisma.$transaction(async (tx) => {
        await tx.$queryRaw`SELECT id FROM sandbox_logical_template WHERE id = ${appended.templateId} FOR UPDATE`;
        await tx.sandboxTemplateRevision.create({
          data: {
            userId: owner.id,
            templateId: appended.templateId,
            revision: 2,
            incusFingerprint: `sha256:${"f".repeat(64)}`,
            architecture: "x86_64",
            manifestDigest: "f".repeat(64),
          },
        });
      }),
    );
    let pendingAppend: Promise<Awaited<ReturnType<typeof call>>>;
    try {
      await holderGate.waitReached();
      pendingAppend = db.run("append-retire", () =>
        call(
          app,
          restricted.secret,
          "POST",
          `/v1/templates/${appended.templateId}/retire`,
          `app-${randomUUID()}`,
        ),
      );
      const blocked = await db.waitUntilBlocked("append-retire", { by: "append-holder" });
      expect(blocked.query).toContain("sandbox_logical_template");
    } finally {
      holderGate.release();
    }
    await holder;
    const afterAppend = await pendingAppend;
    expect(afterAppend.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(afterAppend.json).error.code).toBe(
      "sandbox.template_not_found",
    );
    expect(
      (
        await db.inspect.sandboxTemplate.findUniqueOrThrow({
          where: { id: appended.templateId },
          select: { archivedAt: true },
        })
      ).archivedAt,
    ).toBeNull();

    // Archive `untouched` (fully covered), then remove the key's revision allowlist row while
    // keeping the key active (unrevoked). Replaying the same Idempotency-Key must reauthorize
    // and return 404 rather than returning the cached receipt.
    const replayKey = `rpl-${randomUUID()}`;
    const first = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${untouched.templateId}/retire`,
      replayKey,
    );
    expect(first.status).toBe(200);
    await db.inspect.sdkKeyRevisionAllowlist.deleteMany({
      where: { sdkKeyId: restricted.key.id, templateRevisionId: untouched.id },
    });
    const replayAfterDrop = await call(
      app,
      restricted.secret,
      "POST",
      `/v1/templates/${untouched.templateId}/retire`,
      replayKey,
    );
    expect(replayAfterDrop.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(replayAfterDrop.json).error.code).toBe(
      "sandbox.template_not_found",
    );
  });
});

describe("/v1 template tags (tagretire, real PostgreSQL)", () => {
  /** A live revision with an availability on the host (restricted keys may hold it). */
  async function addRevision(templateId: string, ownerId: string, hostId: string, n: number) {
    const revision = await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: ownerId,
        templateId,
        revision: n,
        incusFingerprint: `sha256:${String(n).repeat(64).slice(0, 64)}`,
        architecture: "x86_64",
        manifestDigest: `digest-${randomUUID()}`,
      },
    });
    const host = await db.inspect.sandboxHost.findUniqueOrThrow({ where: { id: hostId } });
    await db.inspect.sandboxTemplateAvailability.create({
      data: {
        userId: ownerId,
        revisionId: revision.id,
        hostId,
        hostOwnerId: host.userId,
        localFingerprint: revision.incusFingerprint,
        architecture: revision.architecture,
        manifestDigest: revision.manifestDigest,
        status: "AVAILABLE",
        verifiedConnectionEpoch: host.connectionEpoch,
        observedAt: new Date(),
      },
    });
    return revision;
  }
  async function twoRevisions(ownerId: string, hostId: string) {
    const first = await seedTemplate(ownerId, hostId, `tag-${randomUUID().slice(0, 8)}`, "e");
    const second = await addRevision(first.templateId, ownerId, hostId, 2);
    return { first, second };
  }
  const latestOf = (templateId: string) =>
    db.inspect.sandboxTemplateTag.findFirst({ where: { templateId, tag: "latest" } });

  it("moves latest on retire with templates:write, sets and removes tags, and refuses retired destinations", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const { first, second } = await twoRevisions(owner.id, owner.host.id);
    const key = await owner.mint(["templates:read", "templates:write", "templates:retire"]);
    const base = `/v1/templates/${first.templateId}`;

    // PUT a second tag, then move latest with the retire.
    const put = await call(app, key.secret, "PUT", `${base}/tags/stable`, undefined, {
      revisionId: first.id,
    });
    expect(put.status).toBe(200);
    expect(put.json).toEqual({ templateId: first.templateId, tag: "stable", revisionId: first.id });
    const named = await call(
      app,
      key.secret,
      "POST",
      `${base}/revisions/${first.id}/retire`,
      `mv-${randomUUID()}`,
      { tagMoves: [{ tag: "latest", revisionId: second.id }] },
    );
    // `stable` is on the revision too and was not named: refused, nothing moved.
    expect(named.status).toBe(409);
    expect(sdkErrorEnvelopeSchema.parse(named.json).error.code).toBe(
      "sandbox.template_revision_tagged",
    );
    expect(await latestOf(first.templateId)).toMatchObject({ revisionId: first.id });
    const moved = await call(
      app,
      key.secret,
      "POST",
      `${base}/revisions/${first.id}/retire`,
      `mv-${randomUUID()}`,
      {
        tagMoves: [
          { tag: "stable", revisionId: null },
          { tag: "latest", revisionId: second.id },
        ],
      },
    );
    expect(moved.status).toBe(200);
    expect(await latestOf(first.templateId)).toMatchObject({ revisionId: second.id });
    expect(
      await db.inspect.sandboxTemplateTag.count({
        where: { templateId: first.templateId, tag: "stable" },
      }),
    ).toBe(0);

    // A tag never points at a retired revision, also through PUT.
    const toRetired = await call(app, key.secret, "PUT", `${base}/tags/stable`, undefined, {
      revisionId: first.id,
    });
    expect(toRetired.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(toRetired.json).error.code).toBe(
      "sandbox.template_not_found",
    );

    // The listing reports each revision's tags.
    const listed = await call(app, key.secret, "GET", `${base}/revisions`);
    expect(listed.status).toBe(200);
    const byId = new Map(
      (listed.json as { items: { id: string; tags?: string[] }[] }).items.map((item) => [
        item.id,
        item.tags,
      ]),
    );
    expect(byId.get(second.id)).toEqual(["latest"]);
    expect(byId.get(first.id)).toEqual([]);

    // DELETE removes the tag; an absent tag answers not-found.
    const removed = await call(app, key.secret, "DELETE", `${base}/tags/latest`);
    expect(removed.status).toBe(200);
    expect(removed.json).toEqual({ templateId: first.templateId, tag: "latest", deleted: true });
    expect(await latestOf(first.templateId)).toBeNull();
    const again = await call(app, key.secret, "DELETE", `${base}/tags/latest`);
    expect(again.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(again.json).error.code).toBe("sandbox.template_not_found");
  });

  it("tag routes need templates:write and a restricted key holding both ends", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const { first, second } = await twoRevisions(owner.id, owner.host.id);
    const base = `/v1/templates/${first.templateId}`;
    const retireOnly = await owner.mint(["templates:read", "templates:retire"]);
    const denied = await call(app, retireOnly.secret, "PUT", `${base}/tags/latest`, undefined, {
      revisionId: second.id,
    });
    expect(denied.status).toBe(403);
    expect((await call(app, retireOnly.secret, "DELETE", `${base}/tags/latest`)).status).toBe(403);
    // Holds the destination but not the revision the tag leaves.
    const partial = await owner.mint(["templates:read", "templates:write"], {
      resourceMode: "ALLOWLIST",
      hostIds: [owner.host.id],
      templateRevisionIds: [second.id],
    });
    const leaves = await call(app, partial.secret, "PUT", `${base}/tags/latest`, undefined, {
      revisionId: second.id,
    });
    expect(leaves.status).toBe(404);
    expect(sdkErrorEnvelopeSchema.parse(leaves.json).error.code).toBe("sandbox.template_not_found");
    // A tag on a hidden revision answers exactly like an absent one.
    const hiddenDelete = await call(app, partial.secret, "DELETE", `${base}/tags/latest`);
    const absentDelete = await call(app, partial.secret, "DELETE", `${base}/tags/nope`);
    expect(hiddenDelete.status).toBe(404);
    expect(absentDelete.status).toBe(404);
    const codeAndMessage = (json: unknown) => {
      const { error } = sdkErrorEnvelopeSchema.parse(json);
      return [error.code, error.message];
    };
    expect(codeAndMessage(hiddenDelete.json)).toEqual(codeAndMessage(absentDelete.json));
    expect(await latestOf(first.templateId)).toMatchObject({ revisionId: first.id });
    // Holding both: allowed.
    const both = await owner.mint(["templates:read", "templates:write"], {
      resourceMode: "ALLOWLIST",
      hostIds: [owner.host.id],
      templateRevisionIds: [first.id, second.id],
    });
    const ok = await call(app, both.secret, "PUT", `${base}/tags/latest`, undefined, {
      revisionId: second.id,
    });
    expect(ok.status).toBe(200);
    expect(await latestOf(first.templateId)).toMatchObject({ revisionId: second.id });
  });

  it("retire moves authorize every named destination first, so hidden tags are never probed (I6)", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const { first, second } = await twoRevisions(owner.id, owner.host.id);
    const third = await addRevision(first.templateId, owner.id, owner.host.id, 3);
    const base = `/v1/templates/${first.templateId}`;
    const writer = await owner.mint(["templates:read", "templates:write"]);
    const stable = await call(app, writer.secret, "PUT", `${base}/tags/stable`, undefined, {
      revisionId: second.id,
    });
    expect(stable.status).toBe(200);
    // `latest` is on `first`; the key holds only `second` (tagged `stable`) and `third`.
    const restricted = await owner.mint(["templates:read", "templates:write", "templates:retire"], {
      resourceMode: "ALLOWLIST",
      hostIds: [owner.host.id],
      templateRevisionIds: [second.id, third.id],
    });
    const retireSecond = (tagMoves: { tag: string; revisionId: string | null }[]) =>
      call(
        app,
        restricted.secret,
        "POST",
        `${base}/revisions/${second.id}/retire`,
        `or-${randomUUID()}`,
        { tagMoves: [{ tag: "stable", revisionId: null }, ...tagMoves] },
      );
    // Naming the hidden holder of `latest` or another hidden revision: the
    // same refusal, decided before any tag comparison.
    const onHolder = await retireSecond([{ tag: "latest", revisionId: first.id }]);
    const elsewhere = await retireSecond([{ tag: "latest", revisionId: randomUUID() }]);
    for (const res of [onHolder, elsewhere]) {
      expect(res.status).toBe(404);
      expect(sdkErrorEnvelopeSchema.parse(res.json).error.code).toBe("sandbox.template_not_found");
    }
    // A held destination for a tag on a hidden revision: refused like any tag
    // that is not on this revision; nothing changed.
    const heldDestination = await retireSecond([{ tag: "latest", revisionId: third.id }]);
    expect(heldDestination.status).toBe(409);
    expect(await latestOf(first.templateId)).toMatchObject({ revisionId: first.id });
    // Moving a held revision's tag outside the allowlist is refused.
    const outside = call(
      app,
      restricted.secret,
      "POST",
      `${base}/revisions/${second.id}/retire`,
      `os-${randomUUID()}`,
      { tagMoves: [{ tag: "stable", revisionId: first.id }] },
    );
    expect((await outside).status).toBe(404);
    expect(
      await db.inspect.sandboxTemplateTag.findFirstOrThrow({
        where: { templateId: first.templateId, tag: "stable" },
      }),
    ).toMatchObject({ revisionId: second.id });
    expect(
      (await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({ where: { id: second.id } }))
        .retiredAt,
    ).toBeNull();
    // Both ends held: the tag moves and the revision retires.
    const inside = await call(
      app,
      restricted.secret,
      "POST",
      `${base}/revisions/${second.id}/retire`,
      `in-${randomUUID()}`,
      { tagMoves: [{ tag: "stable", revisionId: third.id }] },
    );
    expect(inside.status).toBe(200);
    expect(
      await db.inspect.sandboxTemplateTag.findFirstOrThrow({
        where: { templateId: first.templateId, tag: "stable" },
      }),
    ).toMatchObject({ revisionId: third.id });
  });

  it("lists every revision's tags even when another revision on the page holds many", async () => {
    const app = buildApp();
    const owner = await createOwner();
    const { first, second } = await twoRevisions(owner.id, owner.host.id);
    const key = await owner.mint(["templates:read", "templates:write"]);
    const base = `/v1/templates/${first.templateId}`;
    // `latest` stays on `first`; `second` takes the per-revision maximum,
    // with tag names sorting before `latest`.
    for (let i = 0; i < 32; i++) {
      const res = await call(
        app,
        key.secret,
        "PUT",
        `${base}/tags/a${String(i).padStart(3, "0")}`,
        undefined,
        { revisionId: second.id },
      );
      expect(res.status).toBe(200);
    }
    const over = await call(app, key.secret, "PUT", `${base}/tags/a999`, undefined, {
      revisionId: second.id,
    });
    expect(over.status).toBe(409);
    // A build cache hit or an older server can still add one past the bound.
    await db.inspect.sandboxTemplateTag.create({
      data: { userId: owner.id, templateId: first.templateId, tag: "a999", revisionId: second.id },
    });
    for (const limit of [1, 2]) {
      const items: { id: string; tags?: string[]; tagsTruncated?: boolean }[] = [];
      let cursor: string | undefined;
      do {
        const page = await call(
          app,
          key.secret,
          "GET",
          `${base}/revisions?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
        );
        expect(page.status).toBe(200);
        const body = page.json as {
          items: { id: string; tags?: string[]; tagsTruncated?: boolean }[];
          nextCursor: string | null;
        };
        items.push(...body.items);
        cursor = body.nextCursor ?? undefined;
      } while (cursor);
      const byId = new Map(items.map((item) => [item.id, item]));
      expect(byId.get(first.id)).toMatchObject({ tags: ["latest"], tagsTruncated: false });
      expect(byId.get(second.id)?.tags).toHaveLength(32);
      expect(byId.get(second.id)?.tagsTruncated).toBe(true);
    }
  });
});
