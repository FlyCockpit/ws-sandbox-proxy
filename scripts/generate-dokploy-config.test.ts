import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  contentDownloadRule,
  generateDokployCompose,
  generateDokployConfig,
  resolveGitUrl,
  resolveReleaseCommit,
} from "./generate-dokploy-config.js";

const defaults = {
  environment: "development" as const,
  gitRef: "main",
  topology: "app" as const,
  url: "https://dev.example.com",
};
const block = (compose: string, role: string) =>
  compose.split(`\n  ${role}:\n`)[1]?.split(/\n {2}[a-z][a-z-]*:\n/)[0] ?? "";

test("server leads, external worker waits, and all Applications build the selected ref", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    assert.equal(config.applications.length, topology === "app" ? 1 : 2);
    const server = config.applications[0]!;
    assert.equal(server.environment.MIGRATE_ON_START, "true");
    assert.equal(server.environment.WORKER_MODE, topology === "app" ? "embedded" : "external");
    assert.ok(server.environment.SANDBOX_REQUEST_HMAC_SECRET);
    assert.deepEqual(
      server.persistentStorage.map((entry) => entry.mountPath),
      ["/app/.data"],
    );
    for (const app of config.applications) {
      const order = app === server ? "stop-first" : "start-first";
      assert.equal(app.customGitBranch, "main");
      assert.equal(app.autoDeploy, true);
      assert.equal(app.updateConfigSwarm.Order, order);
      assert.equal(app.rollbackConfigSwarm.Order, order);
      assert.equal(app.updateConfigSwarm.FailureAction, "rollback");
      assert.equal(app.stopGracePeriodSwarm, 30_000_000_000);
    }
    assert.doesNotMatch(
      JSON.stringify(config),
      /APPLY_SCHEMA|WAIT_FOR_SCHEMA|schema-apply|db-applier/,
    );
    if (topology === "app-worker") {
      const worker = config.applications[1]!;
      assert.equal(worker.environment.MIGRATE_ON_START, "false");
      for (const key of [
        "DATA_ENCRYPTION_KEY",
        "DATA_ENCRYPTION_KEY_PREVIOUS",
        "CREDENTIALS_ENABLED",
        "WEBHOOK_ALLOWED_PRIVATE_CIDRS",
        "WEBHOOK_ALLOWED_PRIVATE_HOSTS",
        "WEBHOOK_TRANSLATION_PREFIXES",
        "WEBHOOK_PRIVATE_ALLOWLIST_SCOPE",
        "WEBHOOK_ALLOW_PLAINTEXT_PRIVATE",
      ])
        assert.equal(worker.environment[key], server.environment[key], key);
    }
  }
});

test("production requires an immutable release and development follows main", () => {
  for (const gitRef of ["master", "feature/test", "refs/heads/main"])
    assert.throws(() => generateDokployConfig({ ...defaults, gitRef }), /follows main/);
  assert.throws(
    () => generateDokployConfig({ ...defaults, environment: "production" }),
    /immutable/,
  );
  const commit = "a".repeat(40);
  const config = generateDokployConfig({
    ...defaults,
    environment: "production",
    gitRef: `release/${commit}`,
    topology: "app-worker",
  });
  for (const app of config.applications) {
    assert.equal(app.autoDeploy, false);
    assert.equal(app.buildArgs.BUILD_VERSION, commit);
  }
  assert.match(config.database.name, /^wssp-production-/);
  const compose = generateDokployCompose({
    ...defaults,
    environment: "production",
    gitRef: `release/${commit}`,
  });
  assert.ok(compose.includes(`BUILD_VERSION: \${BUILD_VERSION:-${commit}}`));
});

test("production takes a vX.Y.Z release tag and pins its commit", () => {
  const commit = "b".repeat(40);
  const options = {
    ...defaults,
    environment: "production" as const,
    gitRef: "v1.2.3",
    gitCommit: commit,
    gitUrl: "https://github.com/example/app.git",
    topology: "app-worker" as const,
  };
  const config = generateDokployConfig(options);
  for (const app of config.applications) {
    assert.equal(app.customGitBranch, "v1.2.3");
    assert.equal(app.autoDeploy, false);
    assert.equal(app.buildArgs.BUILD_VERSION, commit);
  }
  assert.match(config.releaseContract, /still names that commit/);
  assert.ok(config.releaseContract.includes(commit));
  const compose = generateDokployCompose(options);
  assert.ok(compose.includes(`BUILD_VERSION: \${BUILD_VERSION:-${commit}}`));
  const contexts = [...compose.matchAll(/^ {6}context: (.+)$/gm)].map((match) => match[1]);
  assert.deepEqual(contexts, Array(2).fill(JSON.stringify(`${options.gitUrl}#${commit}`)));
  assert.match(compose, /^# Generated for Git ref v1\.2\.3;/);
  // Without its commit, and for anything that is not a release tag, refuse.
  for (const gitCommit of [undefined, "abc", commit.toUpperCase()])
    assert.throws(
      () => generateDokployConfig({ ...options, gitCommit }),
      /full commit of v1\.2\.3/,
    );
  for (const gitRef of ["1.2.3", "v1.2", "v1.2.3\n", "v1.2.3+x", "latest", "release/abc"])
    assert.throws(() => generateDokployConfig({ ...options, gitRef }), /vX\.Y\.Z release tag/);
  // A resolved commit never overrides the one a release/<sha> tag names.
  const named = generateDokployConfig({ ...options, gitRef: `release/${"a".repeat(40)}` });
  assert.equal(named.applications[0]!.buildArgs.BUILD_VERSION, "a".repeat(40));

  assert.equal(
    resolveReleaseCommit("v1.2.3", () => `${commit}\n`),
    commit,
  );
  for (const gitRef of ["main", `release/${commit}`, ""])
    assert.equal(
      resolveReleaseCommit(gitRef, () => assert.fail("only release tags are looked up")),
      undefined,
    );
  for (const found of [undefined, "", "abc"])
    assert.throws(
      () => resolveReleaseCommit("v1.2.3", () => found),
      /git fetch origin tag v1\.2\.3/,
    );
});

test("both entry points validate origins, project stems, proxy networks and topology", () => {
  for (const url of [
    "http://example.com",
    "https://u:p@example.com",
    "https://example.com/path",
    "https://example.com?x=1",
    "https://example.com/#frag",
    "https://example.com:8443",
    "https://bad_host.example.com",
  ])
    for (const generate of [generateDokployConfig, generateDokployCompose])
      assert.throws(() => generate({ ...defaults, url }));
  for (const project of ["", "UPPER", "-leading", "bad_name", "a".repeat(33), "bad\ninjected"])
    for (const generate of [generateDokployConfig, generateDokployCompose])
      assert.throws(() => generate({ ...defaults, project }), /Project/);
  for (const proxyNetwork of ["", "bad network", "bad\ninjected", "-leading", "a".repeat(129)])
    assert.throws(() => generateDokployCompose({ ...defaults, proxyNetwork }), /Proxy network/);
  for (const topology of ["app-applier", "full"])
    assert.throws(
      () => generateDokployCompose({ ...defaults, topology: topology as "app" }),
      /Choose app/,
    );
});

test("writer keys reach startup/backup, monitor keys reach only the selected runtime", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    const server = config.applications[0]!;
    const monitor = config.applications[topology === "app" ? 0 : 1]!;
    assert.equal(
      server.environment.BACKUP_S3_ACCESS_KEY_ID,
      `\${{environment.BACKUP_S3_ACCESS_KEY_ID}}`,
    );
    assert.ok(server.environment.BACKUP_HEARTBEAT_URL);
    assert.match(
      server.environment.BACKUP_S3_PREFIX!,
      /^wssp\/development\/wssp-development\/dev.example.com-[a-f0-9]{10}\/database$/,
    );
    assert.equal(monitor.environment.BACKUP_S3_PREFIX, server.environment.BACKUP_S3_PREFIX);
    assert.ok(monitor.environment.BACKUP_MONITOR_S3_ACCESS_KEY_ID);
    if (topology === "app-worker") {
      // The ID alone, for the entrypoint's reuse check; never the secret.
      assert.equal(
        server.environment.BACKUP_MONITOR_S3_ACCESS_KEY_ID,
        `\${{environment.BACKUP_MONITOR_S3_ACCESS_KEY_ID}}`,
      );
      assert.equal(server.environment.BACKUP_MONITOR_S3_SECRET_ACCESS_KEY, undefined);
      assert.deepEqual(
        Object.keys(server.environment).filter((key) => key.startsWith("BACKUP_MONITOR_")),
        ["BACKUP_MONITOR_S3_ACCESS_KEY_ID"],
      );
      assert.equal(monitor.environment.BACKUP_S3_ACCESS_KEY_ID, undefined);
      assert.equal(monitor.environment.BETTER_AUTH_SECRET, undefined);
    }
    assert.equal(config.environmentVariablesToSetOnce.BACKUP_ENABLED, undefined);
    assert.ok(config.environmentVariablesOptional.BACKUP_ENABLED);
    assert.equal(config.backupSetupRequired, false);
    assert.match(config.backupSetup, /Backups default off/);
    assert.equal(
      Object.keys(config.environmentVariablesToSetOnce).some((key) => key.startsWith("BACKUP_")),
      false,
    );
    for (const optional of Object.values(config.optionalEnvironmentKeys))
      assert.equal(
        optional.some((key) => /^(BACKUP_|RESTORE_|MIGRATE_|WSSP_INSTANCE_ID)/.test(key)),
        false,
      );
  }
});

test("Compose preserves spool/drain, pins PG18/Valkey9, and wires the opt-in scheduler", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const compose = generateDokployCompose({ ...defaults, topology, backups: true });
    assert.doesNotMatch(
      compose,
      /schema-apply|db-applier|APPLY_SCHEMA|WAIT_FOR_SCHEMA|service_completed_successfully/,
    );
    assert.doesNotMatch(compose, /^\s+(ports|container_name):/m);
    assert.match(compose, /image: docker.io\/library\/postgres:18\.7-trixie@sha256:/);
    assert.match(compose, /image: docker.io\/valkey\/valkey:9\.2\.2-alpine@sha256:/);
    assert.match(compose, /postgres-data:\/var\/lib\/postgresql/);
    assert.match(compose, /--maxmemory-policy", "noeviction"/);
    const server = block(compose, "server");
    assert.equal(server.match(/^ {6}BACKUP_ENABLED:/gm)?.length, 1);
    assert.match(server, /BACKUP_ENABLED: "\$\{BACKUP_ENABLED:-true\}"/);
    assert.match(server, /MIGRATE_ON_START: "true"/);
    assert.match(server, /stop_grace_period: 30s/);
    assert.match(server, /order: stop-first/);
    assert.match(server, /server-data:\/app\/\.data/);
    assert.match(server, /backups:\/backups/);
    assert.match(server, /compress\.encodings=zstd,br,gzip/);
    assert.match(server, /rule=Host\(`dev.example.com`\)/);
    assert.doesNotMatch(server, /healthcheck:/);
    const backup = block(compose, "backup");
    assert.match(backup, /BACKUP_ENABLED: "\$\{BACKUP_ENABLED:-true\}"/);
    assert.match(backup, /profiles: \[backup\]/);
    assert.match(backup, /dockerfile: Dockerfile\n/);
    assert.match(backup, /command: backup-schedule/);
    assert.match(backup, /BACKUP_SCHEDULE: "\$\{BACKUP_SCHEDULE:-daily\}"/);
    assert.match(backup, /backups:\/backups/);
    assert.match(
      backup,
      /test: \["CMD", "node", "\/app\/scripts\/backup\/schedule\.mjs", "health"\]/,
    );
    assert.doesNotMatch(backup, /disable: true/);
    assert.doesNotMatch(backup, /BETTER_AUTH_SECRET|REDIS_URL|BACKUP_MONITOR_/);
    const prefix = (value: string) => value.match(/BACKUP_S3_PREFIX: "([^"]+)"/)?.[1];
    assert.equal(prefix(backup), prefix(server));
    if (topology === "app-worker") {
      const worker = block(compose, "worker");
      assert.match(worker, /MIGRATE_ON_START: "false"/);
      assert.match(worker, /order: start-first/);
      assert.doesNotMatch(worker, /BACKUP_S3_ACCESS_KEY_ID|BACKUP_S3_SECRET_ACCESS_KEY|networks:/);
      assert.deepEqual(
        [...server.matchAll(/^\s+(BACKUP_MONITOR_[A-Z0-9_]+):/gm)].map((match) => match[1]),
        ["BACKUP_MONITOR_S3_ACCESS_KEY_ID"],
      );
      assert.equal(prefix(worker), prefix(server));
    } else assert.equal(block(compose, "worker"), "");
    for (const match of compose.matchAll(
      /\$\{([A-Z0-9_]*(?:SECRET|PASSWORD|PASS)[A-Z0-9_]*):-([^}]*)\}/g,
    ))
      assert.equal(match[2], "", `${match[1]} has a secret default`);
  }
});

test("two project stems, origins and environments have disjoint physical identities", () => {
  for (const environment of ["development", "production"] as const)
    for (const topology of ["app", "app-worker"] as const) {
      const options = {
        ...defaults,
        environment,
        topology,
        gitRef: environment === "development" ? "main" : `release/${"b".repeat(40)}`,
      };
      const first = generateDokployConfig({ ...options, project: "wssp-one" });
      const second = generateDokployConfig({ ...options, project: "wssp-two" });
      assert.notEqual(first.project, second.project);
      assert.notEqual(first.database.name, second.database.name);
      assert.notEqual(first.redis.name, second.redis.name);
      for (let i = 0; i < first.applications.length; i++) {
        assert.notEqual(first.applications[i]?.name, second.applications[i]?.name);
        assert.notEqual(
          first.applications[i]?.environment.BACKUP_S3_PREFIX,
          second.applications[i]?.environment.BACKUP_S3_PREFIX,
        );
      }
      assert.notDeepEqual(
        first.applications[0]?.persistentStorage,
        second.applications[0]?.persistentStorage,
      );
      for (const [config, project] of [
        [first, "wssp-one"],
        [second, "wssp-two"],
      ] as const) {
        const compose = generateDokployCompose({ ...options, project });
        assert.match(compose, new RegExp(`^name: ${config.project}$`, "m"));
        assert.match(
          compose,
          new RegExp(`routers\\.${config.project}-server\\.service=${config.project}-server`),
        );
      }
    }
  const development = generateDokployConfig({ ...defaults, project: "wssp-shared" });
  const production = generateDokployConfig({
    ...defaults,
    project: "wssp-shared",
    environment: "production",
    gitRef: `release/${"c".repeat(40)}`,
  });
  assert.notEqual(development.project, production.project);
  assert.ok(
    generateDokployConfig({ ...defaults, project: "a".repeat(32) }).applications[0]!.name.length <=
      63,
  );
  const a = generateDokployConfig({ ...defaults, url: "https://a-b.example.com" });
  const b = generateDokployConfig({ ...defaults, url: "https://a.b.example.com" });
  assert.notEqual(a.project, b.project);
  assert.notEqual(
    a.applications[0]?.environment.BACKUP_S3_PREFIX,
    b.applications[0]?.environment.BACKUP_S3_PREFIX,
  );
});

test("only the server joins the configurable shared ingress, with explicit Traefik selection", () => {
  const compose = generateDokployCompose({
    ...defaults,
    topology: "app-worker",
    proxyNetwork: "custom_ingress",
  });
  assert.match(compose, /name: custom_ingress\n\s+external: true/);
  assert.match(block(compose, "server"), /traefik.docker.network=custom_ingress/);
  assert.match(block(compose, "server"), /- default\n\s+- dokploy/);
  for (const role of ["postgres", "redis", "worker", "backup"])
    assert.doesNotMatch(block(compose, role), /networks:|traefik\./);
});

test("only the server trusts exactly one proxy hop (Traefik) for client IPs", () => {
  const config = generateDokployConfig({ ...defaults, topology: "app-worker" });
  assert.equal(config.applications[0]!.environment.TRUST_PROXY_HOPS, "1");
  assert.equal(config.applications[1]!.environment.TRUST_PROXY_HOPS, undefined);
  assert.ok(!config.optionalEnvironmentKeys.server.includes("TRUST_PROXY_HOPS"));
  const compose = generateDokployCompose({ ...defaults, topology: "app-worker" });
  assert.match(block(compose, "server"), /\n\s+TRUST_PROXY_HOPS: "1"\n/);
  for (const role of ["postgres", "redis", "worker", "backup"])
    assert.doesNotMatch(block(compose, role), /TRUST_PROXY_HOPS/);
});

test("--trust-proxy-hops counts a proxy in front of Traefik (cloudflared at home)", () => {
  const options = { ...defaults, topology: "app-worker" as const, trustProxyHops: 2 };
  assert.equal(generateDokployConfig(options).applications[0]!.environment.TRUST_PROXY_HOPS, "2");
  const compose = generateDokployCompose(options);
  assert.match(block(compose, "server"), /\n\s+TRUST_PROXY_HOPS: "2"\n/);
  assert.doesNotMatch(block(compose, "worker"), /TRUST_PROXY_HOPS/);
  for (const trustProxyHops of [0, -1, 1.5, 9, Number.NaN])
    assert.throws(
      () => generateDokployCompose({ ...defaults, trustProxyHops }),
      /--trust-proxy-hops must be a whole number from 1 to 8/,
    );
});

test("checklist reflects the actual roles and explicit backup configuration", () => {
  const config = generateDokployConfig(defaults);
  assert.equal(config.compose.file, "docker-compose.dokploy.yml");
  assert.deepEqual(config.compose.environmentVariables.postgres, ["POSTGRES_PASSWORD"]);
  assert.ok(config.compose.environmentVariables.server?.includes("BETTER_AUTH_SECRET"));
  assert.ok(config.compose.optionalEnvironmentVariables.server?.BACKUP_S3_ACCESS_KEY_ID);
  assert.match(config.compose.manualMigration, /server migrate/);
  assert.equal(config.environmentVariablesToSetOnce.DATA_ENCRYPTION_KEY_PREVIOUS, undefined);
  assert.equal(config.environmentVariablesToSetOnce.CREDENTIALS_ENABLED, undefined);
  assert.ok(config.environmentVariablesOptional.CREDENTIALS_ENABLED);
  assert.ok(config.compose.optionalEnvironmentVariables.server?.DATA_ENCRYPTION_KEY_PREVIOUS);
  assert.ok(!config.compose.environmentVariables.server?.includes("DATA_ENCRYPTION_KEY_PREVIOUS"));
});

test("default Compose needs no backup settings, service or volume", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    const compose = generateDokployCompose({ ...defaults, topology });
    assert.equal(block(compose, "backup"), "");
    assert.doesNotMatch(compose, /backups:|backups:\/backups|BACKUP_SCHEDULE:/);
    assert.match(block(compose, "server"), /BACKUP_ENABLED: "\$\{BACKUP_ENABLED:-false\}"/);
    for (const required of Object.values(config.compose.environmentVariables))
      assert.equal(
        required.some((key) => key.startsWith("BACKUP_")),
        false,
      );
    assert.equal(config.compose.environmentVariables.backup, undefined);
    const optedIn = generateDokployConfig({ ...defaults, topology, backups: true });
    for (const checklist of [optedIn.backupSetup, optedIn.compose.backups]) {
      assert.match(checklist, /defaults BACKUP_ENABLED=true and BACKUP_SCHEDULE=daily/);
      assert.match(checklist, /[Ee]nable the backup profile/);
      assert.doesNotMatch(checklist, /regenerate|[Ss]et BACKUP_ENABLED/);
    }
    assert.ok(
      optedIn.applications[0]!.persistentStorage.some((entry) => entry.mountPath === "/backups"),
    );
  }
});

const release = `release/${"a".repeat(40)}`;

test("--git-url pins every build context to <url>#<git-ref>, so a pasted Compose builds without a source tree", () => {
  for (const [options, contexts] of [
    [{ ...defaults }, 1],
    [
      {
        ...defaults,
        environment: "production" as const,
        gitRef: release,
        topology: "app-worker" as const,
        backups: true,
      },
      3,
    ],
  ] as const) {
    const withUrl = { ...options, gitUrl: "https://github.com/example/app.git" };
    const compose = generateDokployCompose(withUrl);
    const found = [...compose.matchAll(/^ {6}context: (.+)$/gm)].map((match) => match[1]);
    assert.equal(found.length, contexts, compose);
    for (const context of found)
      assert.equal(context, JSON.stringify(`https://github.com/example/app.git#${withUrl.gitRef}`));
    assert.doesNotMatch(compose, /context: \.$/m);
    const config = generateDokployConfig(withUrl);
    assert.ok(
      config.compose.buildContext.startsWith(
        `https://github.com/example/app.git#${withUrl.gitRef}: `,
      ),
    );
    for (const app of config.applications)
      assert.equal(app.customGitUrl, "https://github.com/example/app.git");
  }
  // --project, --proxy-network and the backup profile keep working with it.
  const compose = generateDokployCompose({
    ...defaults,
    gitUrl: "git@github.com:example/app.git",
    project: "wssp",
    proxyNetwork: "edge-net",
    backups: true,
  });
  assert.match(compose, /context: "git@github\.com:example\/app\.git#main"/);
  assert.match(compose, /name: edge-net/);
  assert.match(compose, /profiles: \[backup\]/);
});

test("without a Git URL the context stays local and the checklist says it is not for Dokploy", () => {
  const compose = generateDokployCompose(defaults);
  assert.match(compose, /^ {6}context: \.$/m);
  assert.match(compose, /--git-url local/);
  assert.match(generateDokployConfig(defaults).compose.buildContext, /^local/);
});

test("--git-url refuses credentials, fragments and characters that could break the YAML", () => {
  for (const gitUrl of [
    "https://user:token@github.com/example/app.git",
    "https://token@github.com/example/app.git",
    "ssh://git:secret@example.com/app.git",
    "https://github.com/example/app.git#main",
    "https://github.com/example/app.git?x=1",
    "http://github.com/example/app.git",
    "file:///srv/app.git",
    'https://github.com/example/"app',
    "https://github.com/example/app.git $(id)",
    "",
  ])
    assert.throws(() => generateDokployConfig({ ...defaults, gitUrl }), /--git-url/, gitUrl);
});

test("resolveGitUrl: the flag, else the origin remote; local means context .; neither is an error", () => {
  assert.equal(
    resolveGitUrl("https://x.example/a.git", () => "ignored"),
    "https://x.example/a.git",
  );
  assert.equal(
    resolveGitUrl(undefined, () => "git@github.com:o/r.git\n"),
    "git@github.com:o/r.git",
  );
  assert.equal(
    resolveGitUrl("local", () => "ignored"),
    undefined,
  );
  assert.throws(() => resolveGitUrl(undefined, () => undefined), /--git-url/);
  assert.throws(() => resolveGitUrl(undefined, () => "  "), /--git-url/);
});

test("MCP_ENABLED is an optional server-only key: empty keeps the app default (on), false turns MCP off", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    assert.equal(config.applications[0]!.environment.MCP_ENABLED, `\${{environment.MCP_ENABLED}}`);
    if (topology === "app-worker")
      assert.equal(config.applications[1]!.environment.MCP_ENABLED, undefined);
    assert.equal(config.environmentVariablesToSetOnce.MCP_ENABLED, undefined);
    assert.match(
      config.environmentVariablesOptional.MCP_ENABLED ?? "",
      /set false to turn MCP off/,
    );
    assert.ok(config.compose.optionalEnvironmentVariables.server?.MCP_ENABLED);
    assert.ok(!config.compose.environmentVariables.server?.includes("MCP_ENABLED"));
    const compose = generateDokployCompose({ ...defaults, topology });
    // Empty is unset for the app's env parser (emptyStringAsUndefined): default true.
    assert.match(block(compose, "server"), /MCP_ENABLED: "\$\{MCP_ENABLED:-\}"/);
    if (topology === "app-worker") assert.doesNotMatch(block(compose, "worker"), /MCP_ENABLED/);
  }
});

test("SETUP_KEY is an optional server-only key: empty (unset) means the first-admin setup route does not exist", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    assert.equal(config.applications[0]!.environment.SETUP_KEY, `\${{environment.SETUP_KEY}}`);
    if (topology === "app-worker")
      assert.equal(config.applications[1]!.environment.SETUP_KEY, undefined);
    // Never on the fill-in checklist: empty is its correct production value.
    assert.equal(config.environmentVariablesToSetOnce.SETUP_KEY, undefined);
    assert.match(config.environmentVariablesOptional.SETUP_KEY ?? "", /deploy:generate-admin/);
    assert.ok(config.compose.optionalEnvironmentVariables.server?.SETUP_KEY);
    assert.ok(!config.compose.environmentVariables.server?.includes("SETUP_KEY"));
    const compose = generateDokployCompose({ ...defaults, topology });
    assert.match(block(compose, "server"), /SETUP_KEY: "\$\{SETUP_KEY:-\}"/);
    if (topology === "app-worker") assert.doesNotMatch(block(compose, "worker"), /SETUP_KEY/);
  }
});

test("--env forwards optional runtime keys with an empty default: every key to the server, shared keys to the worker", () => {
  const env = ["RATE_LIMIT_RPC_POINTS", "IMAGE_S3_BUCKET", "SANDBOX_OFFLOAD"];
  for (const topology of ["app", "app-worker"] as const) {
    const options = { ...defaults, topology, env };
    const compose = generateDokployCompose(options);
    for (const key of env)
      assert.match(block(compose, "server"), new RegExp(`\\n\\s+${key}: "\\$\\{${key}:-\\}"\\n`));
    if (topology === "app-worker") {
      // RATE_LIMIT_* is server-only; the image store and offload are shared.
      assert.doesNotMatch(block(compose, "worker"), /RATE_LIMIT_RPC_POINTS/);
      assert.match(block(compose, "worker"), /IMAGE_S3_BUCKET: "\$\{IMAGE_S3_BUCKET:-\}"/);
      assert.match(block(compose, "worker"), /SANDBOX_OFFLOAD: "\$\{SANDBOX_OFFLOAD:-\}"/);
    }
    for (const role of ["postgres", "redis", "backup"])
      assert.doesNotMatch(block(compose, role), /RATE_LIMIT|IMAGE_S3|SANDBOX_OFFLOAD/);
    const config = generateDokployConfig(options);
    assert.equal(
      config.applications[0]!.environment.RATE_LIMIT_RPC_POINTS,
      `\${{environment.RATE_LIMIT_RPC_POINTS}}`,
    );
    for (const key of env) {
      // Optional everywhere: never "set once", always explained as optional.
      assert.equal(config.environmentVariablesToSetOnce[key], undefined, key);
      assert.match(config.environmentVariablesOptional[key] ?? "", /Forwarded by --env/);
      assert.match(config.compose.optionalEnvironmentVariables.server?.[key] ?? "", /--env/);
      assert.ok(!config.compose.environmentVariables.server?.includes(key), key);
      assert.ok(!config.optionalEnvironmentKeys.server.includes(key), key);
    }
  }
  // Without --env nothing extra is forwarded.
  assert.doesNotMatch(generateDokployCompose(defaults), /RATE_LIMIT_RPC_POINTS|IMAGE_S3_BUCKET/);
});

test("--env refuses unknown, web-only, generator-owned, already forwarded, repeated and malformed keys", () => {
  const refuse = (env: string[], pattern: RegExp) => {
    assert.throws(() => generateDokployConfig({ ...defaults, env }), pattern);
    assert.throws(() => generateDokployCompose({ ...defaults, env }), pattern);
  };
  refuse(["NOT_A_REAL_VARIABLE"], /not a server or worker variable/);
  refuse(["VITE_SERVER_URL"], /not a server or worker variable/);
  refuse(["WSSP_INSTANCE_ID"], /set by the generator itself/);
  refuse(["BACKUP_ENABLED"], /set by the generator itself/);
  refuse(["MIGRATE_ON_START"], /set by the generator itself/);
  refuse(["SERVER_PORT"], /set by the generator itself/);
  refuse(["PORT"], /set by the generator itself/);
  refuse(["DATA_ENCRYPTION_KEY"], /already forwarded/);
  refuse(["BETTER_AUTH_URL"], /already forwarded/);
  refuse(["RATE_LIMIT_RPC_POINTS", "RATE_LIMIT_RPC_POINTS"], /twice/);
  refuse(["rate_limit_rpc_points"], /not a variable name/);
});

test("operation content downloads have their own uncompressed router above the compressed one", () => {
  const compose = generateDokployCompose(defaults);
  const server = block(compose, "server");
  const router = /traefik\.http\.routers\.([a-z0-9-]+-server)\.rule=/.exec(server)?.[1];
  assert.ok(router);
  assert.match(server, new RegExp(`routers\\.${router}\\.middlewares=${router}-compress`));
  assert.match(server, new RegExp(`routers\\.${router}-content\\.service=${router}"`));
  assert.match(server, new RegExp(`routers\\.${router}-content\\.priority=1000"`));
  assert.match(server, new RegExp(`routers\\.${router}-content\\.entrypoints=websecure"`));
  assert.match(server, new RegExp(`routers\\.${router}-content\\.tls\\.certresolver=letsencrypt"`));
  // No middleware at all on the download router: nothing compresses it.
  assert.doesNotMatch(server, new RegExp(`routers\\.${router}-content\\.middlewares`));
  // Compose turns `$$` into `$`: the regexp is anchored at both ends.
  const rule = new RegExp(`routers\\.${router}-content\\.rule=(.*)"`).exec(server)?.[1] ?? "";
  assert.equal(
    rule,
    "Host(`dev.example.com`) && PathRegexp(`^/(v1|api/dashboard)/operations/[^/]+/content$$`)",
  );
  const path = /^\/(v1|api\/dashboard)\/operations\/[^/]+\/content$/;
  for (const ok of ["/v1/operations/op_1/content", "/api/dashboard/operations/op_1/content"])
    assert.match(ok, path);
  for (const no of [
    "/v1/operations/op_1/output",
    "/v1/operations/op_1/content/x",
    "/v1/operations/a/b/content",
    "/en-US/v1/operations/op_1/content",
  ])
    assert.doesNotMatch(no, path);
});

test("password pepper previous key is optional and server-only", () => {
  for (const topology of ["app", "app-worker"] as const) {
    const config = generateDokployConfig({ ...defaults, topology });
    assert.equal(
      config.applications[0]!.environment.BETTER_AUTH_SECRET_PREVIOUS,
      `\${{environment.BETTER_AUTH_SECRET_PREVIOUS}}`,
    );
    assert.ok(Object.hasOwn(config.environmentVariablesOptional, "BETTER_AUTH_SECRET_PREVIOUS"));
    if (topology === "app-worker")
      assert.equal(config.applications[1]!.environment.BETTER_AUTH_SECRET_PREVIOUS, undefined);
    const compose = generateDokployCompose({ ...defaults, topology });
    assert.match(
      block(compose, "server"),
      /BETTER_AUTH_SECRET_PREVIOUS: "\$\{BETTER_AUTH_SECRET_PREVIOUS:-\}"/,
    );
    if (topology === "app-worker")
      assert.doesNotMatch(block(compose, "worker"), /BETTER_AUTH_SECRET_PREVIOUS/);
  }
});

test("docker-compose.selfhost.yml runs the published images and publishes only the TLS proxy", () => {
  const selfhost = readFileSync(new URL("../docker-compose.selfhost.yml", import.meta.url), "utf8");
  const services = selfhost.split("\nservices:\n")[1]?.split("\nconfigs:\n")[0] ?? "";
  const service = (role: string) =>
    `\n${services}`.split(`\n  ${role}:\n`)[1]?.split(/\n {2}[a-z][a-z-]*:\n/)[0] ?? "";
  // Released images at a version the operator must name; nothing is built.
  for (const name of ["ws-sandbox-proxy", "ws-sandbox-proxy-worker"])
    assert.ok(selfhost.includes(` ghcr.io/flycockpit/${name}:\${WSSP_VERSION:?`), name);
  assert.doesNotMatch(selfhost, /^ +build:|:latest/m);
  for (const [role, image] of [
    ["server", "app"],
    ["worker", "worker"],
    ["backup", "app"],
  ] as const)
    assert.match(service(role), new RegExp(`^ {4}image: \\*${image}$`, "m"));
  // The same pinned datastores as the generated Compose.
  const compose = generateDokployCompose(defaults);
  for (const role of ["postgres", "redis"]) {
    const image = /^ {4}image: .+$/m.exec(block(compose, role))?.[0] ?? "";
    assert.ok(image && service(role).includes(image), role);
  }
  assert.equal(services.match(/^ {4}ports:/gm)?.length, 1);
  assert.match(service("caddy"), /^ {4}ports:/m);
  // Required secrets refuse to start empty and never have a default.
  for (const key of [
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "BETTER_AUTH_SECRET",
    "SANDBOX_REQUEST_HMAC_SECRET",
    "DATA_ENCRYPTION_KEY",
  ])
    assert.doesNotMatch(selfhost, new RegExp(`\\$\\{${key}(?::-|-|\\})`), key);
  // The worker and the scheduler never hold server-only secrets.
  for (const role of ["worker", "backup"])
    assert.doesNotMatch(service(role), /BETTER_AUTH|HMAC|SETUP_KEY|ADMIN_EMAILS/, role);
  assert.match(service("server"), /TRUST_PROXY_HOPS: "1"/);
  assert.match(service("server"), /- server-data:\/app\/\.data/);
  assert.match(service("redis"), /- noeviction/);
  // Operation downloads stay uncompressed, with the generator's own path rule.
  const path = /PathRegexp\(`(.+)`\)/.exec(contentDownloadRule("x.example.com"))?.[1] ?? "";
  assert.ok(path && selfhost.includes(`not path_regexp ${path}\n`));
});
