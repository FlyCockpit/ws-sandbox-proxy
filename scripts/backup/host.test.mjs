import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { linuxOnlyTest } from "./linux-only.mjs";

// host.sh is Linux-only (the Dokploy server): see linux-only.mjs.
const test = linuxOnlyTest(import.meta.url);

const host = resolve("scripts/backup/host.sh");

/** Real bash functions, inert Docker boundary; only disposable fake credentials. */
function run(
  body,
  {
    projects = "alpha\n",
    restoreExit = "0",
    volume = "alpha-backups",
    stopExit = "0",
    stopFailOn = "",
    restoreSignal = "",
    imageGone = false,
    workingDir = "",
    configFiles = "",
    markOnStop = false,
    input = "",
    stopSignal = "",
    gone = false,
    backupPresent = true,
    dockerVersion = "29.1.3",
    postgresPresent = true,
    backupNetworks = "alpha_default dokploy-network",
    serverNetworks = "alpha_default server-network",
    postgresIp = "172.20.0.2",
    drillIp = "172.30.0.2",
    postgresIpv6 = "",
    drillIpv6 = "",
    databaseUrl = "postgresql://fake:fake@postgres:5432/app?sslmode=disable",
  } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), "backup-host-test-"));
  const log = join(dir, "calls.jsonl");
  writeFileSync(
    join(dir, "docker"),
    `#!/usr/bin/env bash
for ((index=1; index<=$#; index++)); do
  if [ "\${!index}" = --env-file ]; then
    next=$((index + 1))
    export HOST_TEST_CAPTURED_ENV="$(cat "\${!next}")"
  fi
done
exec node "$(dirname "$0")/docker-stub.cjs" "$@"
`,
  );
  writeFileSync(
    join(dir, "docker-stub.cjs"),
    `
const fs = require("node:fs");
const args = process.argv.slice(2);
const call = { args };
const index = args.indexOf("--env-file");
if (index !== -1) {
  call.envPath = args[index + 1];
  call.env = process.env.HOST_TEST_CAPTURED_ENV;
}
fs.appendFileSync(process.env.HOST_TEST_LOG, JSON.stringify(call) + "\\n");
const text = args.join(" ");
if (args[0] === "ps") {
  if (args.includes("--format")) process.stdout.write(process.env.HOST_TEST_PROJECTS);
  else if (text.includes("service=server")) console.log("app-server");
  else if (text.includes("service=postgres")) { if (process.env.HOST_TEST_POSTGRES_PRESENT === "1") console.log("app-postgres"); }
  else if (text.includes("service=backup")) { if (process.env.HOST_TEST_BACKUP_PRESENT === "1") console.log("app-backup"); }
  else console.log("app-server\\napp-worker\\napp-backup\\napp-postgres\\napp-redis");
} else if (args[0] === "version") {
  console.log(process.env.HOST_TEST_DOCKER_VERSION || "29.1.3");
} else if (args[0] === "inspect") {
  const format = args[2];
  const id = args[3];
  if (format === "{{.Image}}") console.log("app-image");
  else if (format === "{{.Config.Image}}") console.log("postgres:18");
  else if (format.includes(".Mounts")) console.log(process.env.HOST_TEST_VOLUME);
  else if (format.includes(".IPAddress")) console.log(id === "app-postgres" ? process.env.HOST_TEST_POSTGRES_IP : process.env.HOST_TEST_DRILL_IP);
  else if (format.includes(".GlobalIPv6Address")) console.log(id === "app-postgres" ? process.env.HOST_TEST_POSTGRES_IPV6 : process.env.HOST_TEST_DRILL_IPV6);
  else if (format.includes(".NetworkSettings")) console.log(id === "app-postgres" ? "dokploy-network alpha_default" : id === "app-backup" ? process.env.HOST_TEST_BACKUP_NETWORKS : process.env.HOST_TEST_SERVER_NETWORKS);
  else if (format.includes("working_dir")) console.log(process.env.HOST_TEST_WORKING_DIR || "<no value>");
  else if (format.includes("config_files")) console.log(process.env.HOST_TEST_CONFIG_FILES || "<no value>");
  else if (format.includes(".Config.Labels")) console.log(id.replace("app-", ""));
  else if (format.includes(".State.Running")) console.log("true");
  else if (format.includes(".Config.Env")) fs.writeSync(1, "DATABASE_URL=" + process.env.HOST_TEST_DATABASE_URL + "\\nBACKUP_S3_BUCKET=fake-backups\\nBACKUP_S3_SECRET_ACCESS_KEY=fake-secret\\nS3_ACCESS_KEY_ID=fake-upload-key\\nBACKUP_HEARTBEAT_URL=https://heartbeat.invalid/ping\\nUNRELATED_SECRET=must-not-pass\\n");
} else if (args[0] === "image" && args[1] === "inspect") {
  if (process.env.HOST_TEST_IMAGE_GONE) {
    console.error("Error response from daemon: No such image: " + args.at(-1));
    process.exitCode = 1;
  }
} else if (args[0] === "stop") {
  // Once: the first stop (after the stop prompt) is interrupted by a signal.
  const signalled = process.env.HOST_TEST_LOG + ".signalled";
  if (process.env.HOST_TEST_STOP_SIGNAL && !fs.existsSync(signalled)) {
    fs.writeFileSync(signalled, "");
    process.kill(process.ppid, process.env.HOST_TEST_STOP_SIGNAL);
  }
  if (process.env.HOST_TEST_MARK) fs.writeFileSync(process.env.HOST_TEST_MARK, "");
  process.exitCode = !process.env.HOST_TEST_STOP_FAIL_ON || args.at(-1) === process.env.HOST_TEST_STOP_FAIL_ON ? Number(process.env.HOST_TEST_STOP_EXIT) : 0;
} else if (args[0] === "run" && args.includes("restore") && args.includes("--guided")) {
  if (process.env.HOST_TEST_RESTORE_SIGNAL) process.kill(process.ppid, process.env.HOST_TEST_RESTORE_SIGNAL);
  process.exitCode = Number(process.env.HOST_TEST_RESTORE_EXIT);
}
`,
  );
  chmodSync(join(dir, "docker"), 0o755);
  // Node starts children with SIGPIPE ignored; a terminal shell has it at the
  // default (fatal), so restore that before bash starts (GNU env, Linux-only).
  const result = spawnSync(
    "env",
    ["--default-signal=PIPE", "bash", "-c", 'source "$1"\n' + body, "host-test", host],
    {
      env: {
        ...process.env,
        PATH: `${dir}:${process.env.PATH}`,
        HOST_TEST_LOG: log,
        HOST_TEST_PROJECTS: projects,
        HOST_TEST_RESTORE_EXIT: restoreExit,
        HOST_TEST_VOLUME: volume,
        HOST_TEST_STOP_EXIT: stopExit,
        HOST_TEST_STOP_SIGNAL: stopSignal,
        HOST_TEST_STOP_FAIL_ON: stopFailOn,
        HOST_TEST_RESTORE_SIGNAL: restoreSignal,
        ...(imageGone ? { HOST_TEST_IMAGE_GONE: "1" } : {}),
        HOST_TEST_WORKING_DIR: workingDir,
        HOST_TEST_CONFIG_FILES: configFiles,
        HOST_TEST_BACKUP_PRESENT: backupPresent ? "1" : "0",
        HOST_TEST_DOCKER_VERSION: dockerVersion,
        HOST_TEST_POSTGRES_PRESENT: postgresPresent ? "1" : "0",
        HOST_TEST_BACKUP_NETWORKS: backupNetworks,
        HOST_TEST_SERVER_NETWORKS: serverNetworks,
        HOST_TEST_POSTGRES_IP: postgresIp,
        HOST_TEST_DRILL_IP: drillIp,
        HOST_TEST_POSTGRES_IPV6: postgresIpv6,
        HOST_TEST_DRILL_IPV6: drillIpv6,
        HOST_TEST_DATABASE_URL: databaseUrl,
        ...(markOnStop ? { HOST_TEST_MARK: join(dir, "stopped") } : {}),
        ...(gone ? { HOST_TEST_GONE: join(dir, "reader-gone") } : {}),
      },
      input,
      encoding: "utf8",
      timeout: 10_000,
      // A hung run's traps may hold a SIGTERM pending: never leave it behind.
      killSignal: "SIGKILL",
    },
  );
  const calls = (() => {
    try {
      return readFileSync(log, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    } catch {
      return [];
    }
  })();
  const files = readdirSync(dir);
  rmSync(dir, { recursive: true, force: true });
  return { ...result, calls, files };
}

test("host can be sourced without discovering or changing anything", () => {
  const result = run(":");
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls, []);
});

test("host rejects an unknown command and an incomplete --project before Docker", () => {
  for (const [args, message] of [
    ["unknown", /unknown command/],
    ["list --project", /needs a name/],
  ]) {
    const result = run(`main ${args}`);
    assert.equal(result.status, 1);
    assert.match(result.stderr, message);
    assert.deepEqual(result.calls, []);
  }
});

test("host refuses Docker results missing compose project labels", () => {
  const result = run("main list", { projects: "\n<no value>\n" });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /no app found/);
});

test("host offers matching projects and discovers the selected container, volume and private network", () => {
  const result = run("choose_project() { pick=2; }\nmain list", {
    projects: "beta\nalpha\nalpha\n",
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /1\) alpha[\s\S]*2\) beta/);
  const runCall = result.calls.find((call) => call.args[0] === "run");
  assert.ok(
    result.calls.some((call) => call.args.includes("label=com.docker.compose.project=beta")),
  );
  assert.ok(runCall.args.includes("alpha_default"));
  assert.ok(runCall.args.includes("alpha-backups:/backups"));
  assert.ok(runCall.args.includes("app-image"));
  assert.deepEqual(runCall.args.slice(-2), ["restore", "--list"]);
});

test("host forwards only backup settings through an --env-file process substitution", () => {
  const result = run("main backup --project alpha");
  assert.equal(result.status, 0, result.stderr);
  const call = result.calls.find((item) => item.envPath);
  assert.match(call.envPath, /^\/(dev\/fd|proc\/self\/fd)\/\d+$/);
  assert.match(call.env, /DATABASE_URL=postgresql:\/\/fake/);
  assert.match(call.env, /BACKUP_S3_SECRET_ACCESS_KEY=fake-secret/);
  assert.match(call.env, /^BACKUP_HEARTBEAT_URL=https:\/\/heartbeat\.invalid\/ping$/m);
  // The app upload key is not a backup setting: never forwarded.
  assert.doesNotMatch(call.env, /^S3_ACCESS_KEY_ID=/m);
  assert.doesNotMatch(call.env, /UNRELATED_SECRET/);
  assert.deepEqual(result.files.sort(), ["calls.jsonl", "docker", "docker-stub.cjs"]);
  assert.doesNotMatch(result.stdout + result.stderr, /fake-secret|postgresql:/);
});

test("host attaches backup networks and pins the database host without exposing credentials", () => {
  const result = run("main backup --project alpha");
  assert.equal(result.status, 0, result.stderr);
  const args = result.calls.find((call) => call.args[0] === "run").args;
  assert.deepEqual(args.slice(args.indexOf("--network"), args.indexOf("--add-host") + 2), [
    "--network",
    "alpha_default",
    "--network",
    "dokploy-network",
    "--add-host",
    "postgres:172.20.0.2",
  ]);
  assert.match(result.stdout, /network alpha_default dokploy-network/);
  assert.doesNotMatch(result.stdout + result.stderr, /fake-secret|postgresql:|fake:fake/);
});

test("host pins an IPv6-only database and attaches extra networks", () => {
  const result = run("main backup --project alpha", { postgresIp: "", postgresIpv6: "fd00::2" });
  assert.equal(result.status, 0, result.stderr);
  const args = result.calls.find((call) => call.args[0] === "run").args;
  assert.deepEqual(args.slice(args.indexOf("--network"), args.indexOf("--add-host") + 2), [
    "--network",
    "alpha_default",
    "--network",
    "dokploy-network",
    "--add-host",
    "postgres:fd00::2",
  ]);
});

test("host stops with a clear message on Docker older than 25 when extra networks are needed", () => {
  for (const version of ["24.0.7", ""]) {
    const result = run("main backup --project alpha", {
      dockerVersion: version || "not-a-version",
    });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr + result.stdout, /Docker 25 or newer/);
    assert.match(result.stderr + result.stdout, /dokploy-network/);
    assert.ok(!result.calls.some((call) => call.args[0] === "run"));
    assert.doesNotMatch(result.stdout + result.stderr, /fake-secret|postgresql:|fake:fake/);
  }
});

test("host uses server networks when the backup container is absent", () => {
  const result = run("main backup --project alpha", { backupPresent: false });
  assert.equal(result.status, 0, result.stderr);
  const args = result.calls.find((call) => call.args[0] === "run").args;
  assert.deepEqual(args.slice(args.indexOf("--network"), args.indexOf("--add-host") + 2), [
    "--network",
    "alpha_default",
    "--network",
    "server-network",
    "--add-host",
    "postgres:172.20.0.2",
  ]);
});

test("host keeps only the primary network when the database pin cannot be established", () => {
  for (const options of [
    { postgresPresent: false },
    { postgresIp: "" },
    { postgresIp: "", postgresIpv6: "fd00:2" },
    { postgresIp: "", postgresIpv6: "fd00::2%eth0" },
    { databaseUrl: "invalid" },
  ]) {
    const result = run("main backup --project alpha", options);
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call.args[0] === "run").args;
    assert.equal(args.filter((arg) => arg === "--network").length, 1);
    assert.ok(!args.includes("--add-host"));
    assert.match(result.stdout, /S3 endpoint must be reachable from network alpha_default/);
  }
});

test("host accepts IP literals without adding a host mapping", () => {
  for (const databaseUrl of [
    "postgres://127.0.0.1/db",
    "postgresql://user:pass@[::1]:5432/db?sslmode=disable",
  ]) {
    const result = run("main backup --project alpha", { databaseUrl });
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call.args[0] === "run").args;
    assert.equal(args.filter((arg) => arg === "--network").length, 2);
    assert.ok(!args.includes("--add-host"));
    assert.doesNotMatch(result.stdout + result.stderr, /user:pass|postgresql?:\/\//);
  }
});

test("host starts the app again after a successful restore (stop, restore, then stop-then-start)", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
  );
  assert.equal(result.status, 0, result.stderr);
  const actions = result.calls.filter((call) => ["stop", "start", "run"].includes(call.args[0]));
  assert.deepEqual(
    actions.map((call) => call.args[0]),
    ["stop", "stop", "stop", "run", "stop", "start", "stop", "start", "stop", "start"],
  );
  assert.deepEqual(
    actions
      .filter((call) => call.args[0] === "stop")
      .slice(0, 3)
      .map((call) => call.args.at(-1)),
    ["app-server", "app-worker", "app-backup"],
  );
  const restore = actions.find((call) => call.args[0] === "run");
  assert.deepEqual(restore.args.slice(-3), ["restore", "/backups/daily.dump", "--guided"]);
  // The outcome is reported on stderr (a `| tee` reader may be gone).
  assert.match(result.stderr, /Restore done/);
  assert.match(result.stderr, /pending migrations/);
  assert.doesNotMatch(result.stderr, /uncertain|nothing was changed/i);
});

test("host leaves all writers stopped after an ambiguous failed restore", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
    { restoreExit: "7" },
  );
  assert.equal(result.status, 7, result.stderr);
  const actions = result.calls.filter((call) => ["stop", "start", "run"].includes(call.args[0]));
  assert.deepEqual(
    actions.map((call) => call.args[0]),
    ["stop", "stop", "stop", "run"],
  );
  assert.match(
    result.stderr,
    /Restore failed and its outcome is uncertain, or it committed and a later step failed \(exit 7\): the restore output above says which\. The app stays stopped/,
  );
  assert.match(result.stderr, /docker start app-server app-worker app-backup/);
  assert.doesNotMatch(
    result.stderr,
    /Nothing was restored|database is as it was|nothing was changed|Restore done/i,
  );
});

test("host restarts every stopped writer when the restore is cancelled or refused (exit 3)", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
    { restoreExit: "3" },
  );
  assert.equal(result.status, 3, result.stderr);
  const actions = result.calls.filter((call) => ["stop", "start", "run"].includes(call.args[0]));
  assert.deepEqual(
    actions.map((call) => call.args[0]),
    // The restart waits for each writer's stop (idempotent) before starting it.
    ["stop", "stop", "stop", "run", "stop", "start", "stop", "start", "stop", "start"],
  );
  assert.deepEqual(
    actions.filter((call) => call.args[0] === "start").map((call) => call.args[1]),
    ["app-server", "app-worker", "app-backup"],
  );
  assert.match(result.stderr, /Cancelled or refused; nothing was changed/);
  assert.doesNotMatch(result.stderr, /uncertain|Restore done/);
});

test("host restarts every stopped writer after a restore that rolled back (exit 4, database unchanged)", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
    { restoreExit: "4" },
  );
  assert.equal(result.status, 4, result.stderr);
  const actions = result.calls.filter((call) => ["stop", "start", "run"].includes(call.args[0]));
  assert.deepEqual(
    actions.map((call) => call.args[0]),
    ["stop", "stop", "stop", "run", "stop", "start", "stop", "start", "stop", "start"],
  );
  assert.deepEqual(
    actions.filter((call) => call.args[0] === "start").map((call) => call.args[1]),
    ["app-server", "app-worker", "app-backup"],
  );
  assert.match(
    result.stderr,
    /Restore failed and was rolled back; the database is unchanged[\s\S]*Started the app again/,
  );
  assert.doesNotMatch(result.stderr, /outcome is uncertain, or|Restore done|nothing was changed/);
});

test("host keeps writers stopped on docker run exit 125 (a wait failure can follow a started restore)", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
    { restoreExit: "125" },
  );
  assert.equal(result.status, 125, result.stderr);
  assert.deepEqual(
    result.calls.filter((call) => call.args[0] === "start"),
    [],
  );
  assert.match(
    result.stderr,
    /Restore failed and its outcome is uncertain, or it committed and a later step failed \(exit 125\): the restore output above says which\. The app stays stopped/,
  );
});

test("host keeps writers stopped when restore is interrupted", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore --project alpha",
    { restoreSignal: "SIGTERM" },
  );
  assert.ok(result.signal === "SIGTERM" || result.status === 143);
  assert.ok(result.calls.some((call) => call.args.includes("--guided")));
  assert.ok(!result.calls.some((call) => call.args[0] === "start"));
  assert.match(
    result.stderr,
    /Restore failed and its outcome is uncertain, or it committed and a later step failed \(exit 143\): the restore output above says which\. The app stays stopped/,
  );
  assert.doesNotMatch(result.stdout + result.stderr, /Nothing was restored|database is as it was/);
});

// The stop prompt's answer arrives on stdin here instead of /dev/tty; ask()'s
// own y/yes check, EOF handling and the cancel path are the real ones.
const answerFromStdin = 'read_answer() { read -r -p "$1 [y/N] " answer; }';
const declinedRestore = `require_terminal() { return 0; }\n${answerFromStdin}\nmain restore daily.dump --project alpha`;

test("host restore: declining the stop prompt (n, Enter, other text, EOF) exits 3 with the app untouched", () => {
  for (const [label, input] of [
    ["n", "n\n"],
    ["no", "no\n"],
    ["empty input", "\n"],
    ["other text", "sure\n"],
    ["EOF", ""],
  ]) {
    const result = run(declinedRestore, { input });
    assert.equal(result.status, 3, `${label}: ${result.stderr}`);
    assert.ok(
      !result.calls.some((call) =>
        ["stop", "start", "run", "restart", "kill"].includes(call.args[0]),
      ),
      `${label}: ${JSON.stringify(result.calls.map((call) => call.args[0]))}`,
    );
    // The cancel is the last word, and no EXIT-trap outcome note (stderr) follows.
    assert.ok(
      result.stdout.endsWith("[app-db] Cancelled. Nothing was changed; the app was not stopped.\n"),
      `${label}: ${result.stdout}`,
    );
    assert.doesNotMatch(result.stderr, /\[app-db\]/, label);
  }
});

test("host restore: a declined stop prompt still exits 3 through `| tee` (pipefail / PIPESTATUS)", () => {
  for (const [label, input] of [
    ["n", "n\n"],
    ["EOF", ""],
  ]) {
    const result = run(
      `require_terminal() { return 0; }\n${answerFromStdin}\nset -o pipefail\nmain restore daily.dump --project alpha | cat\nexit $?`,
      { input },
    );
    assert.equal(result.status, 3, `${label}: ${result.stderr}`);
    assert.match(result.stdout, /Cancelled\. Nothing was changed/, label);
    assert.ok(!result.calls.some((call) => ["stop", "start", "run"].includes(call.args[0])), label);
    const piped = run(
      `require_terminal() { return 0; }\n${answerFromStdin}\nset +o pipefail\nmain restore daily.dump --project alpha | cat\nexit "\${PIPESTATUS[0]}"`,
      { input },
    );
    assert.equal(piped.status, 3, `${label} (PIPESTATUS): ${piped.stderr}`);
  }
});

test("host restore: a declined stop prompt exits 3 even when the `| tee` reader left while it waited", () => {
  // The reader leaves after the banner and closes its end of the pipe; only
  // then is the answer read, so the cancel message hits a broken pipe.
  const result = run(
    `require_terminal() { return 0; }
read_answer() { until [ -f "$HOST_TEST_GONE" ]; do sleep 0.05; done; read -r answer; }
main restore daily.dump --project alpha | { while read -r line; do [[ "$line" != *"asked once more"* ]] || break; done; exec 0<&-; touch "$HOST_TEST_GONE"; }
exit "\${PIPESTATUS[0]}"`,
    { input: "n\n", gone: true },
  );
  assert.equal(result.status, 3, result.stderr);
  assert.ok(!result.calls.some((call) => ["stop", "start", "run"].includes(call.args[0])));
});

const promptSignals = [
  ["SIGINT", "INT"],
  ["SIGTERM", "TERM"],
  ["SIGHUP", "HUP"],
];
// The stop prompt waits on a reader that never answers and never reaches EOF
// while this shell lives (an EOF would cancel with 3 too, hiding an ignored
// signal: the run would time out instead). The signal reaches this shell (the
// pipeline's subshell under `| cat`) while `read` blocks.
const waitForever = 'read -r answer < <(exec tail -f /dev/null --pid="$pid" 2>/dev/null)';
const signalAtPrompt = (signal) =>
  `require_terminal() { return 0; }
read_answer() { local pid=$BASHPID; ( sleep 0.2; kill -${signal} "$pid" ) & ${waitForever}; }`;

test("host restore: Ctrl-C (INT), TERM or HUP while the stop prompt waits exits 3 with the app untouched", () => {
  for (const [name, signal] of promptSignals) {
    const result = run(`${signalAtPrompt(signal)}\nmain restore daily.dump --project alpha`);
    assert.equal(result.status, 3, `${name}: ${result.signal ?? ""} ${result.stderr}`);
    assert.deepEqual(
      result.calls
        .map((call) => call.args[0])
        .filter((verb) => !["ps", "inspect", "image", "info", "network", "version"].includes(verb)),
      [],
      name,
    );
    assert.ok(
      result.stdout.endsWith("[app-db] Cancelled. Nothing was changed; the app was not stopped.\n"),
      `${name}: ${result.stdout}`,
    );
    assert.doesNotMatch(result.stderr, /\[app-db\]/, name);
  }
});

test("host restore: a signal at the stop prompt still exits 3 through `| tee` (pipefail / PIPESTATUS)", () => {
  for (const [name, signal] of promptSignals) {
    for (const [mode, tail] of [
      ["pipefail", "set -o pipefail\nmain restore daily.dump --project alpha | cat\nexit $?"],
      [
        "PIPESTATUS",
        `set +o pipefail\nmain restore daily.dump --project alpha | cat\nexit "\${PIPESTATUS[0]}"`,
      ],
    ]) {
      const result = run(`${signalAtPrompt(signal)}\n${tail}`);
      assert.equal(result.status, 3, `${name} (${mode}): ${result.stderr}`);
      assert.match(result.stdout, /Cancelled\. Nothing was changed/, `${name} (${mode})`);
      assert.ok(
        !result.calls.some((call) =>
          ["stop", "start", "run", "restart", "kill"].includes(call.args[0]),
        ),
        `${name} (${mode})`,
      );
    }
  }
});

test("host restore: a signal at the stop prompt exits 3 even when a `2>&1 | tee` reader is gone", () => {
  // The reader leaves after the banner; only then does the signal arrive, so
  // both the newline (stderr) and the cancel message (stdout) hit a broken pipe.
  for (const [name, signal] of promptSignals) {
    const result = run(
      `require_terminal() { return 0; }
read_answer() { local pid=$BASHPID; until [ -f "$HOST_TEST_GONE" ]; do sleep 0.05; done; ( sleep 0.2; kill -${signal} "$pid" ) & ${waitForever}; }
main restore daily.dump --project alpha 2>&1 | { while read -r line; do [[ "$line" != *"asked once more"* ]] || break; done; exec 0<&-; touch "$HOST_TEST_GONE"; }
exit "\${PIPESTATUS[0]}"`,
      { gone: true },
    );
    assert.equal(result.status, 3, `${name}: ${result.signal ?? ""} ${result.stderr}`);
    assert.ok(!result.calls.some((call) => ["stop", "start", "run"].includes(call.args[0])), name);
  }
});

test("host restore: the stop prompt's signal traps are gone after it (the previous ones are back)", () => {
  const result = run(
    `${answerFromStdin}
trap 'echo previous-int' INT
trap - TERM
confirm_stop
trap -p INT TERM HUP`,
    { input: "y\n" },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "trap -- 'echo previous-int' SIGINT\n");
});

test("host restore: a signal after the stop prompt keeps its own handling (128+n, writers started again)", () => {
  for (const [name, status] of [
    ["SIGINT", 130],
    ["SIGTERM", 143],
    ["SIGHUP", 129],
  ]) {
    const result = run(declinedRestore, { input: "y\n", stopSignal: name });
    assert.equal(result.status, status, `${name}: ${result.signal ?? ""} ${result.stderr}`);
    assert.ok(!result.calls.some((call) => call.args[0] === "run"), name);
    const stopped = new Set(
      result.calls.filter((call) => call.args[0] === "stop").map((call) => call.args.at(-1)),
    );
    const started = result.calls
      .filter((call) => call.args[0] === "start")
      .map((call) => call.args.at(-1));
    assert.ok(started.length > 0, name);
    assert.deepEqual(new Set(started), stopped, name);
    assert.match(result.stderr, /Restore was not invoked; nothing was changed/, name);
    assert.doesNotMatch(result.stdout, /the app was not stopped/, name);
  }
});

test("host restore: only y / yes at the stop prompt stops the app", () => {
  for (const input of ["y\n", "Y\n", "yes\n", "YES\n"]) {
    const result = run(declinedRestore, { input });
    assert.equal(result.status, 0, `${JSON.stringify(input)}: ${result.stderr}`);
    assert.ok(
      result.calls.some((call) => call.args[0] === "stop"),
      JSON.stringify(input),
    );
    assert.ok(
      result.calls.some((call) => call.args[0] === "run" && call.args.includes("--guided")),
    );
  }
});

test("host restore refuses before stopping anything when stdin is not a terminal", () => {
  // spawnSync gives the script a pipe for stdin: the real require_terminal.
  const result = run("ask() { return 0; }\nmain restore --project alpha");
  assert.equal(result.status, 1);
  assert.match(result.stderr, /run it in a terminal/);
  assert.ok(!result.calls.some((call) => ["stop", "run", "start"].includes(call.args[0])));
});

test("host restore | tee: a terminal on stdin alone gets docker run -it", () => {
  // stdout is a pipe here (as with `| tee log`); stdin is reported as a terminal.
  const result = run(
    "stdin_is_terminal() { return 0; }\nrequire_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha",
  );
  assert.equal(result.status, 0, result.stderr);
  const restore = result.calls.find((call) => call.args[0] === "run");
  assert.ok(restore.args.includes("-it"), restore.args.join(" "));
});

test("host starts the app again when its stdout reader dies before the restore runs (`restore | tee`, Ctrl-C)", () => {
  // The reader leaves once the first writer is stopped, like `tee` killed by
  // Ctrl-C; every later write hits a broken pipe, so the restore never runs.
  const result = run(
    'require_terminal() { return 0; }\nask() { return 0; }\nmain restore daily.dump --project alpha | { while read -r _; do [ ! -f "$HOST_TEST_MARK" ] || break; done; }',
    { markOnStop: true },
  );
  assert.ok(!result.calls.some((call) => call.args[0] === "run"), result.stderr);
  assert.deepEqual(
    result.calls.filter((call) => call.args[0] === "start").map((call) => call.args[1]),
    ["app-server", "app-worker", "app-backup"],
    result.stderr,
  );
});

test("host keeps the cancelled-restore restart when its stdout reader is gone (exit 3 under a dead pipe)", () => {
  const result = run(
    'require_terminal() { return 0; }\nask() { return 0; }\nsay() { :; }\nmain restore daily.dump --project alpha | { while read -r _; do [ ! -f "$HOST_TEST_MARK" ] || break; done; }',
    { markOnStop: true, restoreExit: "3" },
  );
  assert.deepEqual(
    result.calls.filter((call) => call.args[0] === "start").map((call) => call.args[1]),
    ["app-server", "app-worker", "app-backup"],
    result.stderr,
  );
});

test("host supports S3-only backups without a backups volume", () => {
  const result = run("main backup --project alpha", { volume: "" });
  assert.equal(result.status, 0, result.stderr);
  const call = result.calls.find((item) => item.args[0] === "run");
  assert.ok(!call.args.includes("-v"));
});

test("host restarts app writers even when stopping one fails", () => {
  const result = run(
    "require_terminal() { return 0; }\nask() { return 0; }\nmain restore --project alpha",
    { stopExit: "8", stopFailOn: "app-worker" },
  );
  assert.equal(result.status, 8, result.stderr);
  assert.deepEqual(
    result.calls.filter((call) => call.args[0] === "start").map((call) => call.args[1]),
    ["app-server", "app-worker", "app-backup"],
  );
  assert.ok(!result.calls.some((call) => call.args[0] === "run"));
});

test("host drill uses a throwaway private network and removes its database without an env file", () => {
  const result = run(
    "main drill s3://fake-backups/database/daily.dump --etag pinned --project alpha",
  );
  assert.equal(result.status, 0, result.stderr);
  const call = result.calls.find((item) => item.args.includes("restore-drill"));
  const drillNetwork = call.args[call.args.indexOf("--network") + 1];
  assert.match(drillNetwork, /^wssp-drill-/);
  assert.deepEqual(call.args.slice(2, 8), [
    "--network",
    drillNetwork,
    "--network",
    "dokploy-network",
    "--add-host",
    "drill-db:172.30.0.2",
  ]);
  assert.ok(!call.args.includes("alpha_default"));
  assert.deepEqual(call.args.slice(-4), [
    "restore-drill",
    "s3://fake-backups/database/daily.dump",
    "--etag",
    "pinned",
  ]);
  const assignment = call.env.split("\n").filter((line) => line.startsWith("DATABASE_URL="));
  assert.equal(assignment.length, 1);
  const target = new URL(assignment[0].slice("DATABASE_URL=".length));
  assert.equal(target.hostname, "drill-db");
  assert.equal(target.pathname, "/restore_drill");
  assert.doesNotMatch(call.env, /UNRELATED_SECRET/);
  assert.deepEqual(
    result.calls.slice(-2).map((item) => item.args.slice(0, 2)),
    [
      ["rm", "-f"],
      ["network", "rm"],
    ],
  );
  assert.deepEqual(result.files.sort(), ["calls.jsonl", "docker", "docker-stub.cjs"]);
  assert.doesNotMatch(result.stdout + result.stderr, /fake-secret|postgresql:/);
});

test("host drill stays on its private network when no extra network or drill IP is available", () => {
  for (const options of [
    { backupNetworks: "alpha_default" },
    { drillIp: "" },
    { drillIp: "", drillIpv6: "fd00::3%eth0" },
    { postgresIp: "" },
  ]) {
    const result = run("main drill --project alpha", options);
    assert.equal(result.status, 0, result.stderr);
    const args = result.calls.find((call) => call.args.includes("restore-drill")).args;
    assert.equal(args.filter((arg) => arg === "--network").length, 1);
    assert.ok(!args.includes("--add-host"));
    assert.ok(!args.includes("alpha_default"));
    if (options.drillIp === "")
      assert.match(result.stdout, /throwaway database host could not be pinned/);
  }
});

test("host pins an IPv6-only drill database and attaches extra networks", () => {
  const result = run("main drill --project alpha", { drillIp: "", drillIpv6: "fd00:1::3" });
  assert.equal(result.status, 0, result.stderr);
  const args = result.calls.find((call) => call.args.includes("restore-drill")).args;
  const network = args[args.indexOf("--network") + 1];
  assert.deepEqual(args.slice(2, 8), [
    "--network",
    network,
    "--network",
    "dokploy-network",
    "--add-host",
    "drill-db:fd00:1::3",
  ]);
  assert.match(network, /^wssp-drill-/);
});

test("host prints usage with no arguments, from a file and piped into bash -s, exit 2", () => {
  const file = spawnSync("bash", [host], { encoding: "utf8" });
  assert.equal(file.status, 2, file.stderr);
  assert.match(file.stdout, /restore/);
  assert.equal(file.stderr, "");
  const piped = spawnSync("bash", ["-s"], { input: readFileSync(host, "utf8"), encoding: "utf8" });
  assert.equal(piped.status, 2, piped.stderr);
  assert.match(piped.stderr, /^Usage: bash <this script> list \| backup \| restore/);
  assert.doesNotMatch(piped.stderr, /sed:|No such file/);
});

test("host stops with the recreate command when the server's image ID is gone, and never runs the tag", () => {
  const overlays =
    "/srv/app/docker-compose.yml,/srv/app/docker-compose.vps.yml,/srv/my app/docker-compose.backup.yml";
  for (const [command, workingDir, dir, configFiles, files] of [
    [
      "list",
      "/etc/dokploy/compose/wssp-prod/code",
      "/etc/dokploy/compose/wssp-prod/code",
      "/etc/dokploy/compose/wssp-prod/code/docker-compose.yml",
      " -f /etc/dokploy/compose/wssp-prod/code/docker-compose.yml",
    ],
    // printf %q quotes a real directory and file; overlays are kept in order.
    [
      "backup",
      "/srv/my app",
      "/srv/my\\ app",
      overlays,
      " -f /srv/app/docker-compose.yml -f /srv/app/docker-compose.vps.yml -f /srv/my\\ app/docker-compose.backup.yml",
    ],
    // Unknown labels: the placeholders are printed verbatim.
    ["drill", "", "<the compose's directory>", "", " -f <each compose file the deploy uses>"],
    [
      "restore daily.dump",
      "",
      "<the compose's directory>",
      "",
      " -f <each compose file the deploy uses>",
    ],
  ]) {
    const result = run(
      `require_terminal() { return 0; }\nask() { return 0; }\nmain ${command} --project alpha`,
      { imageGone: true, workingDir, configFiles },
    );
    assert.equal(result.status, 1, `${command}: ${result.stderr}`);
    assert.match(
      result.stderr,
      /the server container's image \(app-image\) is no longer on this machine/,
    );
    assert.ok(
      result.stderr.includes(
        `cd ${dir} && docker compose -p alpha${files} up -d --no-build --force-recreate server`,
      ),
      `${command}: ${result.stderr}`,
    );
    assert.match(result.stderr, /--profile backup/);
    // Nothing was run, stopped or started: no fallback to the image's tag.
    assert.deepEqual(
      result.calls.filter((call) => ["run", "stop", "start"].includes(call.args[0])),
      [],
      command,
    );
  }
});
