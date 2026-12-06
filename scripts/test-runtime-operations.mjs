/** Explicit operations smoke; owns disposable services and never loads the root .env. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  canonicalApplyFixture,
  disposableDirectory,
  startDisposablePostgres,
} from "./lib/disposable-postgres.mjs";
import { testContainerPrefix } from "./lib/test-container-prefix.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const file = fileURLToPath(import.meta.url);

async function runtimeCheck(mode) {
  assert.ok(["embedded", "external"].includes(mode));
  const [{ startWorkerRuntime }, queues, { default: prisma }, health, { serverVars }] =
    await Promise.all([
      import("../apps/worker/src/runtime.ts"),
      import("../packages/queue/src/index.ts"),
      import("../packages/db/src/index.ts"),
      import("../packages/queue/src/consumer-health.ts"),
      import("../packages/env/src/vars/server.ts"),
    ]);
  assert.equal(serverVars.WORKER_MODE.parse(undefined), "embedded");
  const inventory = Object.values(queues.QUEUE_NAMES);
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, inventory), false);
  // Adjacent-release regression against actual Redis Lua: the old inventory
  // stays live while the new server needs an additional queue. Its heartbeat
  // must never admit that server, even after the old worker republishes.
  const old = health.createConsumerHeartbeat(
    queues.redisConnection,
    "external",
    ["legacy-queue"],
    () => true,
  );
  await old.start();
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, ["legacy-queue"]), true);
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, inventory), false);
  const replacement = health.createConsumerHeartbeat(
    queues.redisConnection,
    "external",
    ["legacy-queue"],
    () => true,
  );
  await replacement.start();
  await old.stop();
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, ["legacy-queue"]), true);
  await replacement.stop();
  const expiringQueue = `heartbeat-expiry-${randomUUID()}`;
  const expiring = health.createConsumerHeartbeat(
    queues.redisConnection,
    "external",
    [expiringQueue],
    () => true,
  );
  await expiring.start();
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, [expiringQueue]), true);
  const expiryKey = `wssp:consumers:v1:external:${expiringQueue}`;
  const [replicaId] = await queues.redisConnection.zrange(expiryKey, 0, -1);
  assert.ok(replicaId);
  // Model a crashed publisher's expired score without waiting fifteen seconds.
  // The actual production read Lua must use Redis TIME and reject that score.
  await queues.redisConnection.zadd(expiryKey, 0, replicaId);
  assert.equal(await health.hasExternalConsumer(queues.redisConnection, [expiringQueue]), false);
  await expiring.stop();
  const fatal = [];
  let runtime;
  try {
    runtime = await startWorkerRuntime({
      embedded: mode === "embedded",
      onFatal: (error) => fatal.push(error),
    });
    assert.equal(runtime.isReady(), true);
    assert.equal(
      await health.hasExternalConsumer(queues.redisConnection, inventory),
      mode === "external",
    );
    assert.equal(
      await health.hasExternalConsumer(queues.redisConnection, [
        ...inventory,
        "next-release-queue",
      ]),
      false,
    );
    const id = `runtime-${randomUUID()}`;
    const job = await queues.reapExpiredAuthTokensQueue.add(
      "reap-expired-auth-tokens",
      { reason: "cron" },
      { jobId: id },
    );
    const deadline = Date.now() + 15_000;
    while ((await job.getState()) !== "completed" && Date.now() < deadline) await delay(50);
    assert.equal(await job.getState(), "completed");
    const result = (await queues.reapExpiredAuthTokensQueue.getJob(id)).returnvalue;
    assert.equal(result.reason, "cron");
    assert.equal(typeof result.deleted.sessions, "number");
    assert.equal(typeof result.deleted.verifications, "number");
    assert.equal(typeof result.deleted.deviceCodes, "number");
    const stopping = runtime.stop();
    assert.equal(runtime.isReady(), false);
    assert.equal(runtime.stop(), stopping);
    await stopping;
    assert.equal(await health.hasExternalConsumer(queues.redisConnection, inventory), false);
    await assert.rejects(
      startWorkerRuntime({ embedded: mode === "embedded", onFatal: () => {} }),
      /already started/,
    );
    assert.deepEqual(fatal, []);
    console.log(`${mode}: schema-backed reap, readiness, withdrawal, drain, and re-entry passed.`);
  } finally {
    await runtime?.stop();
    await Promise.all(
      Object.values(queues)
        .filter((value) => value instanceof queues.Queue)
        .map((queue) => queue.close()),
    );
    queues.redisConnection.disconnect();
    await prisma.$disconnect();
  }
}

/**
 * A drain during a long verify, against real Valkey and BullMQ: the drain path
 * (`closeConsumers` with the runtime's shutdown controller) cancels the verify,
 * the drain ends at once, the job is back in `wait` with no attempt spent, and
 * the next consumer completes it immediately (no stall detection involved).
 * Two timings: the verify is already running, and the drain lands between the
 * fetch (`active`) and the processor's start, before BullMQ tracks the job.
 */
async function verifyCancelCheck() {
  const [
    { closeConsumers },
    handler,
    queues,
    { VerifyCancelledError },
    { default: prisma },
    { closeOperationalAlertConnection },
  ] = await Promise.all([
    import("../apps/worker/src/runtime.ts"),
    import("../apps/worker/src/handlers/image-store-maintenance.ts"),
    import("../packages/queue/src/index.ts"),
    import("../packages/api/src/sandbox/image-store/verification-errors.ts"),
    import("../packages/db/src/index.ts"),
    // Opened at import by the runtime module.
    import("../apps/worker/src/operational-alerts.ts"),
  ]);
  const connections = [];
  try {
    for (const timing of ["running", "fetched"]) {
      const name = `verify-cancel-${randomUUID()}`;
      // The image-store queue's retry policy; a counted failure would wait a minute.
      const queue = new queues.Queue(name, {
        connection: queues.redisConnection,
        defaultJobOptions: { attempts: 2, backoff: { type: "fixed", delay: 60_000 } },
      });
      const shutdown = new AbortController();
      const consumer = (run, signal) => {
        const connection = queues.createRedisConnection();
        connections.push(connection);
        return new queues.Worker(name, handler.createImageStoreMaintenanceHandler(run, signal), {
          connection,
          concurrency: 1,
        });
      };
      let verifying;
      const started = new Promise((resolve) => {
        verifying = resolve;
      });
      // A verify that would read for two minutes unless its signal fires.
      const slow = (_job, signal) =>
        new Promise((resolve, reject) => {
          verifying();
          if (signal?.aborted) return reject(new VerifyCancelledError());
          const timer = setTimeout(() => resolve("stored"), 120_000);
          signal?.addEventListener(
            "abort",
            () => {
              clearTimeout(timer);
              reject(new VerifyCancelledError());
            },
            { once: true },
          );
        });
      const first = consumer(slow, shutdown.signal);
      try {
        let drainStarted = 0;
        let drain;
        const drained = new Promise((resolve) => {
          const begin = () => {
            drainStarted = Date.now();
            drain = closeConsumers([first], () => {}, shutdown);
            resolve();
          };
          if (timing === "fetched") first.once("active", begin);
          else void started.then(begin);
        });
        const job = await queue.add("verify", { kind: "verify", artifactId: "artifact-1" });
        await drained;
        const settled = await drain;
        const drainMs = Date.now() - drainStarted;
        assert.deepEqual(
          settled.map((result) => result.status),
          ["fulfilled"],
        );
        assert.ok(drainMs < 5_000, `${timing}: drain took ${drainMs} ms`);
        const parked = await queue.getJob(job.id);
        assert.equal(await parked.getState(), "waiting", timing);
        assert.equal(parked.attemptsMade, 0, timing);
        const second = consumer(async () => "stored");
        try {
          const deadline = Date.now() + 10_000;
          while ((await job.getState()) !== "completed" && Date.now() < deadline) await delay(50);
          const done = await queue.getJob(job.id);
          assert.equal(await done.getState(), "completed", timing);
          assert.equal(done.returnvalue, "stored");
          assert.equal(done.attemptsMade, 1);
        } finally {
          await second.close();
        }
        console.log(
          `verify cancel (${timing}): drain ${drainMs} ms, job re-queued without an attempt and completed by the next consumer.`,
        );
      } finally {
        await first.close();
        await queue.obliterate({ force: true });
        await queue.close();
      }
    }
  } finally {
    for (const connection of connections) connection.disconnect();
    await Promise.all(
      Object.values(queues)
        .filter((value) => value instanceof queues.Queue)
        .map((value) => value.close()),
    );
    queues.redisConnection.disconnect();
    closeOperationalAlertConnection();
    await prisma.$disconnect();
  }
}

/**
 * Real Postgres + Valkey/Redis integration check for the boot-log `[bootstrap]`
 * token first-admin flow (`packages/api/src/lib/admin-bootstrap.ts` +
 * `packages/api/src/routers/setup.ts`):
 *   - Fresh DB issues one token, stores ONLY its SHA-256 hex digest (never
 *     plaintext), and prints `[bootstrap]` lines once.
 *   - Real Redis rate limiter (`rl:setup-bootstrap`): 5 invalid attempts return
 *     `BOOTSTRAP_TOKEN_INVALID`, 6th returns `TOO_MANY_REQUESTS`.
 *   - Concurrent valid claims create at most ONE admin under `lockAdminGovernance`;
 *     that admin signs in immediately through real Better Auth.
 *   - Replaying the spent token is refused; rebooting prints nothing.
 */
async function bootstrapTokenIntegrationCheck() {
  const apiRequire = createRequire(new URL("../packages/api/package.json", import.meta.url));
  const [
    {
      BOOTSTRAP_TOKEN_IDENTIFIER,
      SETUP_TOKEN_PREFIX,
      claimBootstrapAdmin,
      hasActiveBootstrapToken,
      issueBootstrapTokenIfNeeded,
    },
    { setupRouter },
    { createRouterClient },
    { auth, passwordPepper },
    { handlePasswordAuthRequest },
    { syncPasswordPepper },
    { default: prisma },
  ] = await Promise.all([
    import("../packages/api/src/lib/admin-bootstrap.ts"),
    import("../packages/api/src/routers/setup.ts"),
    import(apiRequire.resolve("@orpc/server")),
    import("../packages/auth/src/index.ts"),
    import("../packages/auth/src/password-auth-handler.ts"),
    import("../packages/auth/src/password-pepper-store.ts"),
    import("../packages/db/src/index.ts"),
  ]);
  const queues = await import("../packages/queue/src/index.ts");
  const adminPassword = "a-very-long-password-1234";
  const firstEmail = `first-admin-${randomUUID()}@example.test`;
  const secondEmail = `second-admin-${randomUUID()}@example.test`;
  const malloryEmail = `mallory-${randomUUID()}@example.test`;
  const replayEmail = `replay-${randomUUID()}@example.test`;
  const rateLimitIp = `198.51.100.${Math.floor(Math.random() * 200) + 10}`;
  try {
    await syncPasswordPepper(prisma, passwordPepper);
    assert.equal(await prisma.user.count(), 0);
    await prisma.verification.deleteMany({ where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER } });

    const logs = [];
    const issued = await issueBootstrapTokenIfNeeded({
      ttlSeconds: 1800,
      log: (line) => logs.push(line),
    });
    assert.equal(issued.kind, "issued");
    assert.equal(logs.length, 1);
    const token = /\[bootstrap\] {3}(\S+)/.exec(logs[0])?.[1];
    assert.ok(token && token.length === 43, "printed 43-char base64url bootstrap token");
    assert.equal(await hasActiveBootstrapToken(), true);

    const row = await prisma.verification.findFirst({
      where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER },
      select: { value: true },
    });
    assert.ok(row);
    assert.equal(row.value, createHash("sha256").update(token, "utf8").digest("hex"));
    assert.notEqual(row.value, token);

    const rpcClient = createRouterClient(setupRouter, {
      context: { session: null, clientIp: rateLimitIp },
    });
    for (let attempt = 0; attempt < 5; attempt++) {
      await assert.rejects(
        rpcClient.bootstrapFirstAdmin({
          token: "wrong-token",
          name: "Mallory",
          email: malloryEmail,
          password: adminPassword,
        }),
        (error) => error?.code === "BOOTSTRAP_TOKEN_INVALID",
        `attempt ${attempt + 1} fails with BOOTSTRAP_TOKEN_INVALID`,
      );
    }
    await assert.rejects(
      rpcClient.bootstrapFirstAdmin({
        token: "wrong-token",
        name: "Mallory",
        email: malloryEmail,
        password: adminPassword,
      }),
      (error) => error?.code === "TOO_MANY_REQUESTS",
      "6th attempt from one IP is rate-limited in Valkey/Redis",
    );
    assert.equal(await prisma.user.count(), 0);
    assert.equal(await hasActiveBootstrapToken(), true);

    const [r1, r2] = await Promise.all([
      claimBootstrapAdmin({
        token,
        name: "First Admin",
        email: firstEmail,
        password: adminPassword,
        locale: "en-US",
      }),
      claimBootstrapAdmin({
        token,
        name: "Second Admin",
        email: secondEmail,
        password: adminPassword,
        locale: "en-US",
      }),
    ]);
    assert.deepEqual([r1.kind, r2.kind].sort(), ["claimed", "invalid_token"]);
    assert.equal(await prisma.user.count({ where: { role: "admin", emailVerified: true } }), 1);
    assert.equal(await hasActiveBootstrapToken(), false);

    const winnerEmail = r1.kind === "claimed" ? firstEmail : secondEmail;
    const signInResponse = await handlePasswordAuthRequest(
      auth,
      new Request(`${process.env.BETTER_AUTH_URL}/api/auth/sign-in/email`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: process.env.BETTER_AUTH_URL,
        },
        body: JSON.stringify({ email: winnerEmail, password: adminPassword }),
      }),
    );
    assert.equal(signInResponse.status, 200, "bootstrapped admin signs in via Better Auth");
    const sessionCookies = signInResponse.headers
      .getSetCookie()
      .map((value) => value.split(";")[0])
      .join("; ");
    assert.ok(sessionCookies.includes("session_token="), "sign-in issues a session cookie");

    const replay = await claimBootstrapAdmin({
      token,
      name: "Replay Admin",
      email: replayEmail,
      password: adminPassword,
    });
    assert.equal(replay.kind, "invalid_token");

    const rebootLogs = [];
    const reboot = await issueBootstrapTokenIfNeeded({ log: (line) => rebootLogs.push(line) });
    assert.equal(reboot.kind, "admin_exists");
    assert.deepEqual(rebootLogs, []);
    assert.equal(await hasActiveBootstrapToken(), false);

    console.log(
      "bootstrap-token: digest-only storage, Valkey rate limit, concurrency lock, Better Auth sign-in, replay refusal, and post-admin silence passed on Postgres+Valkey.",
    );
  } finally {
    await prisma.user.deleteMany({
      where: { email: { in: [firstEmail, secondEmail, malloryEmail, replayEmail] } },
    });
    await prisma.verification.deleteMany({ where: { identifier: BOOTSTRAP_TOKEN_IDENTIFIER } });
    await prisma.verification.deleteMany({
      where: { identifier: { startsWith: SETUP_TOKEN_PREFIX } },
    });
    await Promise.all(
      Object.values(queues)
        .filter((value) => value instanceof queues.Queue)
        .map((queue) => queue.close()),
    );
    queues.redisConnection.disconnect();
    await prisma.$disconnect();
  }
}

async function main() {
  if (process.argv[2] === "--runtime-child") {
    assert.equal(process.env.RUNTIME_OPERATIONS_CHILD, "owned-disposable-services");
    if (process.argv[3] === "verify-cancel") await verifyCancelCheck();
    else if (process.argv[3] === "bootstrap-token") await bootstrapTokenIntegrationCheck();
    else await runtimeCheck(process.argv[3]);
    return;
  }
  if (process.argv[2] !== "--disposable-services") {
    throw new Error("Use node scripts/test-runtime-operations.mjs --disposable-services.");
  }
  const environment = { PATH: process.env.PATH };
  const docker = (...args) =>
    execFileSync("docker", args, {
      env: environment,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 30_000,
    }).trim();
  docker(
    "image",
    "inspect",
    "docker.io/valkey/valkey:9.1.3-alpine@sha256:bf09d58e96d6b4524a15396b65b242bbe18beebbcc15a04d8ee75ddac62fae0b",
    "--format",
    "{{.Id}}",
  );
  // Removed by the finally below, or by the shared signal path.
  const temporaryDirectory = disposableDirectory("wssp-runtime-operations-");
  const temporary = temporaryDirectory.path;
  const containers = [];
  let postgres;
  try {
    postgres = await startDisposablePostgres({
      owner: "runtime-pg",
      memory: "256m",
      tmpfsSize: "256m",
    });
    const redis = docker(
      "run",
      "--detach",
      "--rm",
      "--name",
      `${testContainerPrefix()}-runtime-redis-${randomUUID()}`,
      "--memory",
      "64m",
      "--publish",
      "127.0.0.1::6379",
      "docker.io/valkey/valkey:9.1.3-alpine@sha256:bf09d58e96d6b4524a15396b65b242bbe18beebbcc15a04d8ee75ddac62fae0b",
      "valkey-server",
      "--save",
      "",
      "--appendonly",
      "no",
      "--maxmemory",
      "32mb",
      "--maxmemory-policy",
      "noeviction",
    );
    containers.push(redis);
    const port = (id, mapping) => {
      const value = docker("port", id, mapping).split(":").at(-1);
      assert.match(value, /^\d+$/);
      return value;
    };
    const databaseUrl = postgres.url();
    const redisUrl = `redis://127.0.0.1:${port(redis, "6379/tcp")}`;
    // The real Prisma config and schema, copied away from root .env. Only
    // installed packages are linked; dotenv resolves a missing file there.
    const migration = canonicalApplyFixture(root, temporary, databaseUrl);
    const fixtureEnv = { ...environment, ...migration.env, REDIS_URL: redisUrl };
    for (const operation of ["empty database", "unchanged migrations"]) {
      migration.apply();
      console.log(`Canonical migration runner with real Prisma: ${operation} passed.`);
    }
    const bootstrapEnv = {
      BETTER_AUTH_SECRET: randomBytes(32).toString("hex"),
      BETTER_AUTH_URL: "https://wssp.example",
      SANDBOX_REQUEST_HMAC_SECRET: randomBytes(32).toString("hex"),
      SIGNUP_ENABLED: "false",
    };
    for (const [mode, extra] of [
      ["bootstrap-token", bootstrapEnv],
      ["embedded", {}],
      ["external", {}],
      ["verify-cancel", {}],
    ]) {
      const result = execFileSync(
        process.execPath,
        ["--import", "tsx", file, "--runtime-child", mode],
        {
          cwd: root,
          env: {
            ...fixtureEnv,
            ...extra,
            MIGRATE_ON_START: "false",
            RUNTIME_OPERATIONS_CHILD: "owned-disposable-services",
          },
          timeout: 45_000,
          stdio: ["ignore", "pipe", "pipe"],
          encoding: "utf8",
        },
      );
      process.stdout.write(result);
    }
  } finally {
    const cleanupErrors = [];
    try {
      postgres?.stop();
    } catch (error) {
      cleanupErrors.push(error);
    }
    for (const id of containers.reverse()) {
      try {
        docker("stop", "--time", "2", id);
      } catch (error) {
        cleanupErrors.push(error);
      }
    }
    try {
      temporaryDirectory.remove();
    } catch (error) {
      cleanupErrors.push(error);
    }
    if (cleanupErrors.length) {
      console.error("Disposable fixture cleanup failed; inspect this run's owned containers.");
      process.exitCode = 1;
    } else {
      console.log("Removed only this smoke run's disposable containers and temporary fixture.");
    }
  }
}

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : "Runtime operations check failed.");
  process.exitCode = 1;
}
