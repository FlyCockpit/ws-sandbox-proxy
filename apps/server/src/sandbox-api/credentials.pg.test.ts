import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedMintSession,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

const hoisted = vi.hoisted(() => {
  // A real 32-byte root, set before the vault first reads it.
  const hex = Array.from({ length: 32 }, (_, i) =>
    ((i * 53 + 7) % 256).toString(16).padStart(2, "0"),
  ).join("");
  process.env.DATA_ENCRYPTION_KEY = hex;
  process.env.CREDENTIALS_ENABLED = "true";
  return { hex };
});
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
    BETTER_AUTH_SECRET: "credential-http-fixture",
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
  getConnInfo: () => ({ remote: { address: "198.51.100.37" } }),
}));
vi.mock("rate-limiter-flexible", async (original) => {
  const actual = await original<typeof import("rate-limiter-flexible")>();
  return { ...actual, RateLimiterRedis: actual.RateLimiterMemory };
});

import { randomUUID } from "node:crypto";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import {
  credentialAccountDtoSchema,
  credentialDtoSchema,
  credentialInstanceDtoSchema,
  credentialInstancePageSchema,
  credentialLeasePageSchema,
  credentialLeaseReleasedSchema,
  credentialPageSchema,
  credentialValueWriteResultSchema,
  keyInfoSchema,
  sdkErrorEnvelopeSchema,
} from "@wssp/sandbox-contracts";
import { Hono } from "hono";
import { afterAll, describe, expect, it, vi } from "vitest";
import { transitionDeviceCode } from "../../../../packages/api/src/lib/device-code-transitions";
import {
  parseServiceScopeSet,
  SELECTED_CREDENTIALS_SCOPE_FENCE,
  type ServiceScope,
} from "../../../../packages/api/src/lib/service-scopes";
import { mintUserLoginFromApprovedDeviceCode } from "../../../../packages/api/src/lib/user-login-credential-access";
import { sessionPrincipal } from "../../../../packages/api/src/sandbox/contracts";
import { createSdkKey } from "../../../../packages/api/src/sandbox/services/sdk-keys";
import { seedSandbox } from "../../../../packages/api/src/webhooks/testing/fixtures";
import { createSandboxApi } from "./middleware";

/**
 * C4b end to end: SDK key → real `/v1` adapters → real services → PostgreSQL.
 * Scopes, the per-login allowlist, write-only values and dashboard-only
 * settings are checked through HTTP.
 */
const db = await pgTestDatabase();
afterAll(() => db.close());
const app = new Hono().route("/v1", createSandboxApi());

function call(secret: string, method: string, path: string, body?: unknown) {
  return app.request(path, {
    method,
    headers: {
      authorization: `Bearer ${secret}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

/** Status check that shows the error body when it fails (bodies stay readable after). */
async function expectStatus(response: Response, status: number) {
  if (response.status !== status)
    expect({ status: response.status, body: await response.clone().text() }).toEqual({ status });
}
async function owner() {
  const id = `user-${randomUUID()}`;
  await db.inspect.user.create({
    data: {
      id,
      name: "Owner",
      email: `${id}@example.test`,
      emailVerified: true,
      twoFactorEnabled: true,
    },
  });
  await seedMintSession(db.inspect, sessionPrincipal(id));
  return id;
}
async function mintPrincipal(ownerId: string) {
  const session = await db.inspect.session.findFirstOrThrow({ where: { userId: ownerId } });
  return sessionPrincipal(ownerId, session.id);
}
async function allOwnedKey(ownerId: string, scopes: ServiceScope[]) {
  return createSdkKey(await mintPrincipal(ownerId), {
    name: "logins",
    resourceMode: "ALL_OWNED",
    hostIds: [],
    templateRevisionIds: [],
    scopes,
  });
}

const document = {
  schemaVersion: 1,
  id: "tool",
  displayName: "Tool",
  login: { command: "tool login", method: "device-code" },
  credentials: { env: [{ name: "TOOL_TOKEN", required: true }] },
};

describe("/v1 CLI logins (real PostgreSQL)", () => {
  it("advertises credentials features when the vault key is configured", async () => {
    expect(hoisted.hex).toHaveLength(64);
    const k = await allOwnedKey(await owner(), ["credentials:read"]);
    const caps = (await (await call(k.secret, "GET", "/v1/capabilities")).json()) as {
      features: string[];
    };
    expect(caps.features).toEqual(
      expect.arrayContaining(["credentials.read", "credentials.write"]),
    );
  });

  it("create → account → instance → write-only value; reads never return it", async () => {
    const k = await allOwnedKey(await owner(), ["credentials:read", "credentials:write"]);
    const def = await call(k.secret, "POST", "/v1/credential-definitions", { document });
    expect(def.status).toBe(201);
    const definition = (await def.json()) as { id: string; version: number };
    expect(definition.version).toBe(1);
    const created = await call(k.secret, "POST", "/v1/credentials", {
      name: "tool",
      definitionId: definition.id,
    });
    expect(created.status).toBe(201);
    const login = credentialDtoSchema.parse(await created.json());
    expect(created.headers.get("location")).toBe(`/v1/credentials/${login.id}`);
    expect(login).toMatchObject({ delivery: "GUEST", mode: "EXCLUSIVE" });
    const account = credentialAccountDtoSchema.parse(
      await (
        await call(k.secret, "POST", `/v1/credentials/${login.id}/accounts`, { name: "work" })
      ).json(),
    );
    const instance = credentialInstanceDtoSchema.parse(
      await (
        await call(
          k.secret,
          "POST",
          `/v1/credentials/${login.id}/accounts/${account.id}/instances`,
          {},
        )
      ).json(),
    );
    const written = await call(
      k.secret,
      "PUT",
      `/v1/credentials/${login.id}/instances/${instance.id}/value`,
      { env: { TOOL_TOKEN: "very-secret-token" } },
    );
    expect(written.status).toBe(200);
    expect(credentialValueWriteResultSchema.parse(await written.json())).toMatchObject({
      state: "READY",
    });
    const listed = await call(
      k.secret,
      "GET",
      `/v1/credentials/${login.id}/accounts/${account.id}/instances`,
    );
    const text = await listed.text();
    expect(credentialInstancePageSchema.parse(JSON.parse(text)).items[0]?.state).toBe("READY");
    expect(text).not.toContain("very-secret-token");
    // Invalid value → typed error naming no value.
    const bad = await call(
      k.secret,
      "PUT",
      `/v1/credentials/${login.id}/instances/${instance.id}/value`,
      {
        env: { OTHER: "x" },
      },
    );
    expect(bad.status).toBe(400);
    const badBody = await bad.text();
    expect(badBody).toContain("credential.value_invalid");
    expect(badBody).not.toContain("very-secret-token");
    // E2-B-01/02: the envelope is the public contract's (what the SDK parses
    // strictly) and names the undeclared env var.
    expect(sdkErrorEnvelopeSchema.parse(JSON.parse(badBody)).error).toMatchObject({
      code: "credential.value_invalid",
      entry: "env.OTHER",
    });
  });

  it("E2-B-04 lists an instance's live leases (credentials:read) so force-release can name one", async () => {
    const ownerId = await owner();
    const k = await allOwnedKey(ownerId, ["credentials:read", "credentials:write"]);
    const def = (await (
      await call(k.secret, "POST", "/v1/credential-definitions", { document })
    ).json()) as { id: string };
    const login = credentialDtoSchema.parse(
      await (
        await call(k.secret, "POST", "/v1/credentials", { name: "held", definitionId: def.id })
      ).json(),
    );
    const account = credentialAccountDtoSchema.parse(
      await (await call(k.secret, "POST", `/v1/credentials/${login.id}/accounts`, {})).json(),
    );
    const instance = credentialInstanceDtoSchema.parse(
      await (
        await call(
          k.secret,
          "POST",
          `/v1/credentials/${login.id}/accounts/${account.id}/instances`,
          {},
        )
      ).json(),
    );
    const leasesPath = `/v1/credentials/${login.id}/instances/${instance.id}/leases`;
    expect(
      credentialLeasePageSchema.parse(await (await call(k.secret, "GET", leasesPath)).json()),
    ).toEqual({ items: [], nextCursor: null });
    const host = await db.inspect.sandboxHost.create({
      data: { userId: ownerId, slug: randomUUID(), label: "Own host", connectionEpoch: 1 },
      select: { id: true },
    });
    const sandbox = await seedSandbox(db.inspect, ownerId, "READY", {
      sandboxHostId: host.id,
      hostOwnerId: ownerId,
      originHostId: host.id,
    });
    const op = await seedAcceptedOperation(db.inspect, {
      data: {
        userId: ownerId,
        sandboxId: sandbox.id,
        kind: "CREATE_SANDBOX",
        state: "RUNNING",
        generation: 1,
        idempotencyKey: `test-${randomUUID()}`,
        requestBodyHash: "a".repeat(64),
        dispatchedHostId: host.id,
      },
    });
    const lease = await db.inspect.credentialLease.create({
      data: {
        userId: ownerId,
        credentialId: login.id,
        accountId: account.id,
        instanceId: instance.id,
        sandboxId: sandbox.id,
        operationId: op.id,
        kind: "WORKLOAD",
        exclusive: true,
        state: "ACTIVE",
        hostId: host.id,
      },
      select: { id: true },
    });
    const listed = credentialLeasePageSchema.parse(
      await (await call(k.secret, "GET", `${leasesPath}?limit=1`)).json(),
    );
    expect(listed).toMatchObject({
      items: [
        {
          id: lease.id,
          kind: "WORKLOAD",
          state: "ACTIVE",
          sandboxId: sandbox.id,
          checkpoint: null,
        },
      ],
      nextCursor: null,
    });
    // The scope gate: a write-only key cannot list; another owner sees nothing.
    const writeOnly = await allOwnedKey(ownerId, ["credentials:write"]);
    expect((await call(writeOnly.secret, "GET", leasesPath)).status).toBe(403);
    const stranger = await allOwnedKey(await owner(), ["credentials:read"]);
    expect((await call(stranger.secret, "GET", leasesPath)).status).toBe(404);
    // The listed id is what force-release takes; afterwards it is gone.
    const released = await call(
      k.secret,
      "POST",
      `/v1/credentials/${login.id}/instances/${instance.id}/leases/${listed.items[0]?.id}/force-release`,
      { promoteCheckpoint: true },
    );
    expect(released.status).toBe(200);
    expect(credentialLeaseReleasedSchema.parse(await released.json())).toMatchObject({
      leaseId: lease.id,
      released: true,
    });
    expect(
      credentialLeasePageSchema.parse(await (await call(k.secret, "GET", leasesPath)).json()).items,
    ).toEqual([]);
  });

  it("scopes: read-only keys cannot write; SDK keys cannot choose PROXY or foreign hosts", async () => {
    const ownerId = await owner();
    const reader = await allOwnedKey(ownerId, ["credentials:read"]);
    expect(
      (await call(reader.secret, "POST", "/v1/credential-definitions", { document })).status,
    ).toBe(403);
    const writer = await allOwnedKey(ownerId, ["credentials:read", "credentials:write"]);
    const def = (await (
      await call(writer.secret, "POST", "/v1/credential-definitions", { document })
    ).json()) as {
      id: string;
    };
    const proxy = await call(writer.secret, "POST", "/v1/credentials", {
      name: "p",
      definitionId: def.id,
      delivery: "PROXY",
    });
    expect(proxy.status).toBe(403);
    const foreign = await call(writer.secret, "POST", "/v1/credentials", {
      name: "f",
      definitionId: def.id,
      foreignAllowed: true,
    });
    expect(foreign.status).toBe(403);
  });

  it("allowlist keys see and act on granted logins only", async () => {
    const ownerId = await owner();
    const writer = await allOwnedKey(ownerId, ["credentials:read", "credentials:write"]);
    const def = (await (
      await call(writer.secret, "POST", "/v1/credential-definitions", { document })
    ).json()) as {
      id: string;
    };
    const a = credentialDtoSchema.parse(
      await (
        await call(writer.secret, "POST", "/v1/credentials", { name: "a", definitionId: def.id })
      ).json(),
    );
    const b = credentialDtoSchema.parse(
      await (
        await call(writer.secret, "POST", "/v1/credentials", { name: "b", definitionId: def.id })
      ).json(),
    );
    // ALLOWLIST keys still need one owned revision (existing mint rule).
    const template = await db.inspect.sandboxTemplate.create({
      data: { userId: ownerId, slug: "base", label: "Base" },
    });
    const revision = await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: ownerId,
        templateId: template.id,
        revision: 1,
        incusFingerprint: `sha256:${"b".repeat(64)}`,
        architecture: "x86_64",
        manifestDigest: "b".repeat(64),
      },
    });
    const limited = await createSdkKey(await mintPrincipal(ownerId), {
      name: "limited",
      resourceMode: "ALLOWLIST",
      poolMode: "ALL_USABLE",
      hostIds: [],
      templateRevisionIds: [revision.id],
      credentialIds: [a.id],
      scopes: ["credentials:read", "credentials:write"],
    } as never);
    const page = credentialPageSchema.parse(
      await (await call(limited.secret, "GET", "/v1/credentials")).json(),
    );
    expect(page.items.map((item) => item.id)).toEqual([a.id]);
    expect((await call(limited.secret, "GET", `/v1/credentials/${b.id}`)).status).toBe(404);
    expect(
      (await call(limited.secret, "POST", `/v1/credentials/${b.id}/accounts`, {})).status,
    ).toBe(404);
    expect(
      (await call(limited.secret, "POST", `/v1/credentials/${a.id}/accounts`, {})).status,
    ).toBe(201);
  });

  it("credentials:use: attach/free need it (403 without), allowlist keys must name a login at mint, the feature is advertised", async () => {
    const ownerId = await owner();
    const user = await allOwnedKey(ownerId, [
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
      "credentials:use",
    ]);
    const caps = (await (await call(user.secret, "GET", "/v1/capabilities")).json()) as {
      features: string[];
    };
    expect(caps.features).toContain("credentials.use");
    const plain = await allOwnedKey(ownerId, [
      "sandboxes:create",
      "sandboxes:manage",
      "sandboxes:destroy",
    ]);
    const send = (secret: string, method: string, path: string, body: unknown) =>
      app.request(path, {
        method,
        headers: {
          authorization: `Bearer ${secret}`,
          "content-type": "application/json",
          "idempotency-key": `k-${randomUUID()}`,
        },
        body: JSON.stringify(body),
      });
    expect(
      (
        await send(plain.secret, "POST", "/v1/sandboxes/sbx-missing/credentials", {
          credentialId: "cred-1",
        })
      ).status,
    ).toBe(403);
    expect(
      (await send(plain.secret, "DELETE", "/v1/sandboxes/sbx-missing/credentials/cred-1", {}))
        .status,
    ).toBe(403);
    // With the scope, a missing sandbox is a plain 404 (no existence leak).
    expect(
      (
        await send(user.secret, "POST", "/v1/sandboxes/sbx-missing/credentials", {
          credentialId: "cred-1",
        })
      ).status,
    ).toBe(404);
    const template = await db.inspect.sandboxTemplate.create({
      data: { userId: ownerId, slug: "base-use", label: "Base" },
    });
    const revision = await db.inspect.sandboxTemplateRevision.create({
      data: {
        userId: ownerId,
        templateId: template.id,
        revision: 1,
        incusFingerprint: `sha256:${"d".repeat(64)}`,
        architecture: "x86_64",
        manifestDigest: "d".repeat(64),
      },
    });
    await expect(
      createSdkKey(await mintPrincipal(ownerId), {
        name: "use-without-logins",
        resourceMode: "ALLOWLIST",
        poolMode: "ALL_USABLE",
        hostIds: [],
        templateRevisionIds: [revision.id],
        credentialIds: [],
        scopes: ["sandboxes:create", "sandboxes:manage", "sandboxes:destroy", "credentials:use"],
      } as never),
    ).rejects.toMatchObject({ data: { code: "sdk_key.credentials_use_needs_logins" } });
  });

  it("CLI login credentials:use allowlist refuses logins outside it on create and attach, reads live, and never widens when emptied", async () => {
    const ownerId = await owner();
    const session = await db.inspect.session.findFirstOrThrow({ where: { userId: ownerId } });
    const writer = await allOwnedKey(ownerId, ["credentials:read", "credentials:write"]);
    const def = (await (
      await call(writer.secret, "POST", "/v1/credential-definitions", { document })
    ).json()) as { id: string };
    const allowedLogin = credentialDtoSchema.parse(
      await (
        await call(writer.secret, "POST", "/v1/credentials", {
          name: "codex",
          definitionId: def.id,
        })
      ).json(),
    );
    const blockedLogin = credentialDtoSchema.parse(
      await (
        await call(writer.secret, "POST", "/v1/credentials", {
          name: "claude",
          definitionId: def.id,
        })
      ).json(),
    );
    const account = credentialAccountDtoSchema.parse(
      await (
        await call(writer.secret, "POST", `/v1/credentials/${allowedLogin.id}/accounts`, {})
      ).json(),
    );
    const instance = credentialInstanceDtoSchema.parse(
      await (
        await call(
          writer.secret,
          "POST",
          `/v1/credentials/${allowedLogin.id}/accounts/${account.id}/instances`,
          {},
        )
      ).json(),
    );
    const value = await call(
      writer.secret,
      "PUT",
      `/v1/credentials/${allowedLogin.id}/instances/${instance.id}/value`,
      {
        env: { TOOL_TOKEN: "fixture-token" },
      },
    );
    expect(value.status).toBe(200);
    // The blocked login is fully usable too: only the allowlist may refuse it.
    const blockedAccount = credentialAccountDtoSchema.parse(
      await (
        await call(writer.secret, "POST", `/v1/credentials/${blockedLogin.id}/accounts`, {})
      ).json(),
    );
    const blockedInstance = credentialInstanceDtoSchema.parse(
      await (
        await call(
          writer.secret,
          "POST",
          `/v1/credentials/${blockedLogin.id}/accounts/${blockedAccount.id}/instances`,
          {},
        )
      ).json(),
    );
    const blockedValue = await call(
      writer.secret,
      "PUT",
      `/v1/credentials/${blockedLogin.id}/instances/${blockedInstance.id}/value`,
      {
        env: { TOOL_TOKEN: "fixture-token" },
      },
    );
    expect(blockedValue.status).toBe(200);
    const host = await seedLaunchHost(db.inspect, {
      data: {
        userId: ownerId,
        slug: `host-${randomUUID().slice(0, 8)}`,
        label: "Host",
        status: "CONNECTED",
        daemonFeatures: {
          egressPolicy: true,
          terminal: true,
          credentials: {
            files: true,
            env: true,
            proxy: false,
            sealedReturn: true,
            checkpoint: true,
            specTransfer: true,
            maxBundleBytes: 4_823_129,
            returnKeyEpoch: 0,
          },
        },
      },
    });
    const sandbox = await seedSandbox(db.inspect, ownerId, "STOPPED", {
      originHostId: host.id,
      hostOwnerId: ownerId,
    });
    const revision = await db.inspect.sandboxTemplateRevision.findUniqueOrThrow({
      where: { id: sandbox.templateRevisionId },
    });
    await db.inspect.sandboxTemplateAvailability.create({
      data: {
        userId: ownerId,
        revisionId: revision.id,
        hostId: host.id,
        hostOwnerId: ownerId,
        localFingerprint: revision.incusFingerprint,
        architecture: revision.architecture,
        manifestDigest: revision.manifestDigest,
        status: "AVAILABLE",
        verifiedConnectionEpoch: host.connectionEpoch,
        observedAt: new Date(),
      },
    });

    const mintCliLogin = async (
      scope: string,
      grantOverride: { credentialsUse: "selected" | "all"; credentialIds: string[] },
    ) => {
      const userCode = randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();
      const deviceCode = `dev-${randomUUID()}`;
      const row = await db.inspect.deviceCode.create({
        data: {
          deviceCode,
          userCode,
          userId: ownerId,
          status: "pending",
          expiresAt: new Date(Date.now() + 600_000),
          pollingInterval: 1,
          scope,
        },
      });
      await transitionDeviceCode({
        userCode,
        deviceRequestId: row.id,
        userId: ownerId,
        sessionId: session.id,
        action: "approve",
        confirmWiden: true,
        grant: {
          access: "write",
          templates: false,
          templatesRetire: false,
          credentialsRead: true,
          credentialsWrite: false,
          credentialsUse: grantOverride.credentialsUse,
          credentialIds: grantOverride.credentialIds,
          poolMode: "ALL_USABLE",
          poolIds: [],
          ownSandboxesOnly: false,
          maxLiveSandboxes: null,
          expiresInDays: 7,
          name: "cli-test",
        },
      });
      return mintUserLoginFromApprovedDeviceCode({ deviceCode });
    };

    const sendMut = (secret: string, method: string, path: string, body: unknown) =>
      app.request(path, {
        method,
        headers: {
          authorization: `Bearer ${secret}`,
          "content-type": "application/json",
          "idempotency-key": `k-${randomUUID()}`,
        },
        body: JSON.stringify(body),
      });

    const allowlistCli = await mintCliLogin("user-login access:write credentials-use:codex", {
      credentialsUse: "selected",
      credentialIds: [allowedLogin.id],
    });
    expect(allowlistCli.credentialMode).toBe("SELECTED");
    expect(allowlistCli.credentialIds).toEqual([allowedLogin.id]);

    // GET /v1/key reports the live login allowlist.
    const selfInfo = keyInfoSchema.parse(
      await (await call(allowlistCli.secret, "GET", "/v1/key")).json(),
    );
    expect(selfInfo.credentialMode).toBe("selected");
    expect(selfInfo.credentials).toEqual([{ id: allowedLogin.id, name: "codex" }]);

    // Login outside the allowlist is refused with 404 credential.not_found on BOTH create and attach.
    const createBlocked = await sendMut(allowlistCli.secret, "POST", "/v1/sandboxes", {
      template: `revision/${sandbox.templateRevisionId}`,
      sandboxHostId: host.id,
      credentials: [{ credentialId: blockedLogin.id }],
    });
    await expectStatus(createBlocked, 404);
    expect(sdkErrorEnvelopeSchema.parse(await createBlocked.json()).error.code).toBe(
      "credential.not_found",
    );

    const attachBlocked = await sendMut(
      allowlistCli.secret,
      "POST",
      `/v1/sandboxes/${sandbox.id}/credentials`,
      { credentialId: blockedLogin.id },
    );
    await expectStatus(attachBlocked, 404);
    expect(sdkErrorEnvelopeSchema.parse(await attachBlocked.json()).error.code).toBe(
      "credential.not_found",
    );

    // Login inside the allowlist passes the login gate on create (which runs
    // before placement: the refusals above were decided there) and reaches
    // placement, which this seeded, launch-incapable host refuses with exactly
    // UNSUPPORTED_CAPABILITY. Attach below is the full positive control.
    const createAllowed = await sendMut(allowlistCli.secret, "POST", "/v1/sandboxes", {
      template: `revision/${sandbox.templateRevisionId}`,
      sandboxHostId: host.id,
      credentials: [{ credentialId: allowedLogin.id }],
    });
    await expectStatus(createAllowed, 400);
    expect(sdkErrorEnvelopeSchema.parse(await createAllowed.json()).error.code).toBe(
      "UNSUPPORTED_CAPABILITY",
    );

    const attachAllowed = await sendMut(
      allowlistCli.secret,
      "POST",
      `/v1/sandboxes/${sandbox.id}/credentials`,
      { credentialId: allowedLogin.id },
    );
    await expectStatus(attachAllowed, 202);

    // Removing the allowlist grant takes effect immediately and NEVER widens to all logins.
    await db.inspect.sdkKeyCredentialAllowlist.deleteMany({
      where: { sdkKeyId: allowlistCli.keyId },
    });
    const afterRevokeKey = keyInfoSchema.parse(
      await (await call(allowlistCli.secret, "GET", "/v1/key")).json(),
    );
    expect(afterRevokeKey.credentialMode).toBe("selected");
    expect(afterRevokeKey.credentials).toEqual([]);

    const createAfterRevoke = await sendMut(allowlistCli.secret, "POST", "/v1/sandboxes", {
      template: `revision/${sandbox.templateRevisionId}`,
      sandboxHostId: host.id,
      credentials: [{ credentialId: allowedLogin.id }],
    });
    await expectStatus(createAfterRevoke, 404);
    expect(sdkErrorEnvelopeSchema.parse(await createAfterRevoke.json()).error.code).toBe(
      "credential.not_found",
    );

    // Explicit `all` CLI login reports allOwned and reaches both logins.
    const allCli = await mintCliLogin("user-login access:write credentials-use-all", {
      credentialsUse: "all",
      credentialIds: [],
    });
    expect(allCli.credentialMode).toBe("ALL_OWNED");
    const allKeyInfo = keyInfoSchema.parse(
      await (await call(allCli.secret, "GET", "/v1/key")).json(),
    );
    expect(allKeyInfo.credentialMode).toBe("allOwned");
    expect(allKeyInfo.credentials).toEqual([]);
    const sandbox2 = await seedSandbox(db.inspect, ownerId, "STOPPED", {
      originHostId: host.id,
      hostOwnerId: ownerId,
    });
    const attachOtherWithAll = await sendMut(
      allCli.secret,
      "POST",
      `/v1/sandboxes/${sandbox2.id}/credentials`,
      { credentialId: blockedLogin.id },
    );
    await expectStatus(attachOtherWithAll, 202);
  });
});

describe("selected-credential scope fence", () => {
  it("stores the fence on selected-login CLI keys, hides it, and refuses rows whose fence and modes disagree", async () => {
    const ownerId = await owner();
    const session = await db.inspect.session.findFirstOrThrow({ where: { userId: ownerId } });
    const writer = await allOwnedKey(ownerId, ["credentials:read", "credentials:write"]);
    const def = (await (
      await call(writer.secret, "POST", "/v1/credential-definitions", { document })
    ).json()) as { id: string };
    const login = credentialDtoSchema.parse(
      await (
        await call(writer.secret, "POST", "/v1/credentials", {
          name: "codex",
          definitionId: def.id,
        })
      ).json(),
    );
    const mint = async (scope: string, credentialsUse: "none" | "selected" | "all") => {
      const userCode = randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase();
      const deviceCode = `dev-${randomUUID()}`;
      const row = await db.inspect.deviceCode.create({
        data: {
          deviceCode,
          userCode,
          userId: ownerId,
          status: "pending",
          expiresAt: new Date(Date.now() + 600_000),
          pollingInterval: 1,
          scope,
        },
      });
      await transitionDeviceCode({
        userCode,
        deviceRequestId: row.id,
        userId: ownerId,
        sessionId: session.id,
        action: "approve",
        confirmWiden: true,
        grant: {
          access: "write",
          templates: false,
          templatesRetire: false,
          credentialsRead: false,
          credentialsWrite: false,
          credentialsUse,
          credentialIds: credentialsUse === "selected" ? [login.id] : [],
          poolMode: "ALL_USABLE",
          poolIds: [],
          ownSandboxesOnly: false,
          maxLiveSandboxes: null,
          expiresInDays: 7,
          name: "fence-test",
        },
      });
      return mintUserLoginFromApprovedDeviceCode({ deviceCode });
    };

    const selected = await mint("user-login access:write credentials-use:codex", "selected");
    const all = await mint("user-login access:write credentials-use-all", "all");
    const stored = await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: selected.keyId } });
    expect(stored).toMatchObject({ resourceMode: "ALL_OWNED", credentialMode: "SELECTED" });
    expect(stored.scopes).toContain(SELECTED_CREDENTIALS_SCOPE_FENCE);
    // Releases before credentialMode parse stored scopes with this and refuse the key.
    expect(() => parseServiceScopeSet(stored.scopes)).toThrow(/Unknown service scope/);
    const allStored = await db.inspect.sdkKey.findUniqueOrThrow({ where: { id: all.keyId } });
    expect(allStored.credentialMode).toBe("ALL_OWNED");
    expect(allStored.scopes).not.toContain(SELECTED_CREDENTIALS_SCOPE_FENCE);
    expect(() => parseServiceScopeSet(allStored.scopes)).not.toThrow();

    // The fence never reaches a person or client, and the key still works.
    expect(selected.scopes).not.toContain(SELECTED_CREDENTIALS_SCOPE_FENCE);
    const selfInfo = await call(selected.secret, "GET", "/v1/key");
    expect(selfInfo.status).toBe(200);
    const selfText = await selfInfo.text();
    expect(selfText).not.toContain(SELECTED_CREDENTIALS_SCOPE_FENCE);
    expect(keyInfoSchema.parse(JSON.parse(selfText)).credentialMode).toBe("selected");

    // PostgreSQL refuses every row whose fence and modes disagree.
    const probe = (data: {
      resourceMode: "ALL_OWNED" | "ALLOWLIST";
      credentialMode: "ALL_OWNED" | "SELECTED" | null;
      scopes: string[];
    }) =>
      db.inspect.sdkKey.create({
        data: {
          userId: ownerId,
          name: "probe",
          lookupPrefix: `probe-${randomUUID()}`,
          secretDigest: `probe-${randomUUID()}`,
          ...data,
        },
      });
    const fenced = ["credentials:use", SELECTED_CREDENTIALS_SCOPE_FENCE];
    for (const bad of [
      { resourceMode: "ALL_OWNED", credentialMode: "SELECTED", scopes: ["credentials:use"] },
      { resourceMode: "ALL_OWNED", credentialMode: "ALL_OWNED", scopes: fenced },
      { resourceMode: "ALL_OWNED", credentialMode: null, scopes: fenced },
      { resourceMode: "ALLOWLIST", credentialMode: "SELECTED", scopes: fenced },
      { resourceMode: "ALLOWLIST", credentialMode: "ALL_OWNED", scopes: ["credentials:use"] },
    ] as const)
      await expect(probe({ ...bad, scopes: [...bad.scopes] })).rejects.toThrow(
        /sdk_key_credential_mode/,
      );
    for (const good of [
      { resourceMode: "ALL_OWNED", credentialMode: "SELECTED", scopes: fenced },
      { resourceMode: "ALL_OWNED", credentialMode: null, scopes: ["credentials:use"] },
      { resourceMode: "ALLOWLIST", credentialMode: null, scopes: ["credentials:use"] },
    ] as const)
      await expect(probe({ ...good, scopes: [...good.scopes] })).resolves.toBeTruthy();
  });
});
