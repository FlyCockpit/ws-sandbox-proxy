import { execFileSync, spawnSync } from "node:child_process";
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import wireCases from "../packages/config/src/released-daemon/wire-cases.json" with {
  type: "json",
};
import { ensureReleasedTagCommit, finalReleaseVersion } from "./lib/released-source.mjs";

// Selectors and their exact case identities share one record; validate the executed JSON report.
export const RELEASED_CASES = wireCases.pattern;

const root = fileURLToPath(new URL("..", import.meta.url));
const recordPath = "packages/config/src/released-daemon/released-daemon.json";

/** Final semver tags only; order numerically, without network state or Number overflow. */
export function newestFinalTag(tags) {
  return (
    [...new Set(tags)]
      .filter((tag) => tag.startsWith("v") && finalReleaseVersion.test(tag.slice(1)))
      .sort((left, right) => {
        const a = left.slice(1).split(".").map(BigInt);
        const b = right.slice(1).split(".").map(BigInt);
        for (let index = 0; index < 3; index++) {
          if (a[index] !== b[index]) return a[index] > b[index] ? -1 : 1;
        }
        return 0;
      })[0] ?? null
  );
}

/**
 * `current` must be the newest final release reachable from HEAD. A release
 * tagged at HEAD itself may or may not be counted yet: a rerun of that release
 * commit keeps the old record (the tag excluded), and preparing the bump on the
 * tagged commit already names it (the tag included). Any descendant commit
 * sees the tag either way, so it must carry the bumped record.
 */
export function freshness(record, reachableTags, headTags) {
  if (reachableTags.length === 0 && headTags.length === 0) {
    return {
      status: "missing",
      message: "No v* tags visible; GitHub Actions checkout must use fetch-depth: 0 and tags.",
    };
  }
  const atHead = new Set(headTags);
  const before = newestFinalTag(reachableTags.filter((tag) => !atHead.has(tag)));
  const including = newestFinalTag([...reachableTags, ...headTags]);
  return record.current.tag === before || record.current.tag === including
    ? { status: "ok" }
    : {
        status: "stale",
        message:
          `Newest final tag reachable from HEAD is ${including ?? "missing"}; ` +
          `bump ${recordPath} (docs/testing.md#released-daemon-compatibility)`,
      };
}

export function wireSelection(role) {
  const pattern = role === "current" ? RELEASED_CASES : wireCases.helloPattern;
  const names = wireCases.names.filter((name) => new RegExp(pattern).test(name));
  if (names.length === 0 || (role !== "current" && names.length !== 1)) {
    throw new Error(`Invalid wire selector for ${role}`);
  }
  return { pattern, names };
}

/** Vitest exit 0 alone also permits empty selections and skipped cases. */
export function validateWireReport(report, role) {
  const { pattern, names } = wireSelection(role);
  const selected = report.testResults
    .flatMap((file) => file.assertionResults)
    .filter((test) => new RegExp(pattern).test(test.title));
  const actual = selected.map((test) => test.title).sort();
  if (
    selected.some((test) => test.status !== "passed") ||
    JSON.stringify(actual) !== JSON.stringify([...names].sort())
  ) {
    throw new Error(
      `${role}: expected exactly ${names.length} passed wire cases and zero selected skips; ` +
        `got ${JSON.stringify(selected.map(({ title, status }) => ({ title, status })))}`,
    );
  }
}

function git(args) {
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${result.stderr.trim()}`);
  }
  return result.stdout.trim();
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit", ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${command} failed (${result.signal ?? result.status})`);
}

async function sourceText(dir) {
  const parts = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) parts.push(await sourceText(path));
    else if (entry.name.endsWith(".rs")) parts.push(await readFile(path, "utf8"));
  }
  return parts.join("\n");
}

async function main(args) {
  let role = "current";
  let recordHello = false;
  for (let index = 0; index < args.length; index++) {
    if (args[index] === "--record") recordHello = true;
    else if (
      args[index] === "--role" &&
      ["current", "previous", "main"].includes(args[index + 1])
    ) {
      role = args[++index];
    } else {
      throw new Error(
        "Usage: node scripts/released-daemon.mjs [--record] [--role current|previous|main]",
      );
    }
  }
  if (recordHello && process.env.CI) throw new Error("--record is forbidden in CI");
  const record = JSON.parse(await readFile(join(root, recordPath), "utf8"));
  for (const release of [record.current, record.previous]) {
    if (
      !finalReleaseVersion.test(release.version) ||
      release.tag !== `v${release.version}` ||
      !/^[a-f0-9]{40}$/.test(release.commit)
    ) {
      throw new Error(`Invalid ${recordPath}`);
    }
  }
  const tags = (args) => git(args).split("\n").filter(Boolean);
  const visible = tags(["tag", "--list", "v*"]);
  const reachable = tags(["tag", "--merged", "HEAD", "--list", "v*"]);
  const atHead = tags(["tag", "--points-at", "HEAD", "--list", "v*"]);
  const check = freshness(record, reachable, atHead);
  if (visible.length === 0) {
    if (process.env.GITHUB_ACTIONS) throw new Error(check.message);
    console.warn(check.message + " Continuing outside GitHub Actions.");
  } else if (check.status !== "ok") {
    throw new Error(check.message);
  }

  const release = role === "main" ? null : record[role];
  let src = root;
  let target = join(root, "target");
  if (release) {
    ensureReleasedTagCommit(root, release, { allowUntaggedCommit: !process.env.GITHUB_ACTIONS });
    const manifest = git(["show", `${release.commit}:apps/cli/Cargo.toml`]);
    const version = /^version\s*=\s*"([^"]+)"\s*$/m.exec(manifest)?.[1];
    if (version !== release.version) {
      throw new Error(`Tag manifest version ${version} != ${release.version}`);
    }
    const work = join(root, "target", "released-daemon", release.version);
    src = join(work, "src");
    target = join(work, "target");
    await rm(src, { recursive: true, force: true });
    await mkdir(src, { recursive: true });
    const tarball = join(work, "src.tar");
    run("git", ["archive", "--format=tar", "-o", tarball, release.commit]);
    run("tar", ["-xf", tarball, "-C", src]);
    await rm(tarball, { force: true });
  }

  const harness = await readFile(
    join(root, "apps/server/src/sandbox-relay/cancel-wire-fixtures.ts"),
    "utf8",
  );
  const start = harness.indexOf("export async function spawnWireHost");
  const end = harness.indexOf("const WIRE_RUNTIME_TIMING", start);
  if (start < 0 || end < start) throw new Error("Cannot locate spawnWireHost's environment");
  const spawnBody = harness.slice(start, end);
  const knobs = new Set(spawnBody.match(/\bWSSP_(?:TEST|INCUS)_[A-Z0-9_]+\b/g));
  if (knobs.size === 0) throw new Error("No wire harness knobs found");
  const source = (
    await Promise.all([sourceText(join(src, "apps/cli")), sourceText(join(src, "crates"))])
  ).join("\n");
  for (const knob of knobs) {
    if (!source.includes(knob)) {
      throw new Error(`${release?.tag ?? "main"} does not support harness knob ${knob}`);
    }
  }
  for (const literal of wireCases.rejectionLiterals) {
    if (!source.includes(literal)) {
      throw new Error(`${release?.tag ?? "main"} changed control rejection wording: ${literal}`);
    }
  }
  const cargoOptions = {
    cwd: src,
    env: { ...process.env, CARGO_TARGET_DIR: target },
  };
  if (role === "current") {
    // Use the release's own parser. Only the integration test and its data
    // come from this tree.
    for (const file of ["tests/released_corpus.rs", "fixtures/server_frame_corpus.json"]) {
      const path = join("crates", "sandbox-protocol", file);
      await copyFile(join(root, path), join(src, path));
    }
    run(
      "cargo",
      ["test", "-p", "sandbox-protocol", "--locked", "--test", "released_corpus"],
      cargoOptions,
    );
  }
  run("cargo", ["build", "-p", "wssp", "--bin", "wssp", "--locked"], cargoOptions);
  const bin = resolve(target, "debug", "wssp");
  const banner = execFileSync(bin, ["--version"], { encoding: "utf8" }).trim();
  if (release && banner !== `wssp ${release.version}`) {
    throw new Error(`Unexpected daemon version: ${banner}`);
  }
  const selection = wireSelection(role);
  const reportDir = await mkdtemp(join(tmpdir(), "wssp-released-report-"));
  const reportPath = join(reportDir, "vitest.json");
  try {
    const result = spawnSync(
      "pnpm",
      [
        "exec",
        "vitest",
        "run",
        "--config",
        "scripts/vitest-cancel-wire.config.ts",
        "-t",
        selection.pattern,
        "--reporter=default",
        "--reporter=json",
        `--outputFile.json=${reportPath}`,
      ],
      {
        cwd: root,
        stdio: "inherit",
        env: {
          ...process.env,
          WSSP_WIRE_DAEMON_BIN: bin,
          WSSP_RELEASED_DAEMON_ROLE: role,
          WSSP_RECORD_HELLO: recordHello ? "1" : "0",
        },
      },
    );
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`vitest failed (${result.signal ?? result.status})`);
    validateWireReport(JSON.parse(await readFile(reportPath, "utf8")), role);
  } finally {
    await rm(reportDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
