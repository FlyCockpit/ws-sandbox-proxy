#!/usr/bin/env node
// `pnpm test:released-server`: each released server <- this tree's daemon.
//
// Invariant: a newer daemon never locks itself out of an older server. A
// released server cannot be patched, so the daemon adapts: it offers the
// `ws-sandbox-proxy.relay.v1.hello2` subprotocol first and, when the server
// selects the plain relay token instead, sends only the capability keys that
// server knows (`DaemonCapabilities::for_strict_server`).
//
// For every release in `packages/config/src/released-server.json` this builds
// that server's own code (git archive of the recorded commit, `pnpm install`
// from ITS lockfile, no install scripts) and, inside that tree, runs one test
// that asks the released server:
//   1. which relay subprotocol it selects for this daemon's offer;
//   2. whether it accepts, as a full hello, every hello this daemon sends in
//      that dialect.
// The offer and the hellos (the most complete ones the daemon can send, both
// dialects) come from `crates/sandbox-protocol/fixtures/released_server_hello.json`,
// which `crates/sandbox-protocol/tests/released_server_hello.rs` keeps equal to
// what the daemon code produces. The released code is never edited; only
// db/queue/env and the terminal/session collaborators are mocked, as its own
// unit tests do. Each run must report exactly one passing test.
//
// After a release is published, add it to the record in a follow-up commit
// (apps/cli/docs/releasing.md). Build output: target/released-server/<version>.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import process from "node:process";

const ROOT = resolve(import.meta.dirname, "..");
const RECORD = "packages/config/src/released-server.json";
const HELLOS = join(ROOT, "crates/sandbox-protocol/fixtures/released_server_hello.json");
const TEST_FILE = "src/sandbox-relay/released-server-hello.contract.test.ts";

const fail = (message) => {
  console.error(`released-server: ${message}`);
  process.exit(1);
};

const { source, releases } = JSON.parse(readFileSync(join(ROOT, RECORD), "utf8"));
if (typeof source !== "string" || !source.startsWith("https://"))
  fail(`${RECORD}: source must be the public https repository URL`);
if (!Array.isArray(releases) || releases.length === 0) fail(`${RECORD}: no releases`);
const golden = JSON.parse(readFileSync(HELLOS, "utf8"));
const offer = String(golden.offer ?? "")
  .split(",")
  .map((token) => token.trim());
if (offer.length !== 2 || !offer.every(Boolean)) fail(`${HELLOS}: offer must list two tokens`);
const [hello2Token, plainToken] = offer;

for (const release of releases) check(release);

function check(record) {
  if (!/^\d+\.\d+\.\d+$/.test(record.version) || record.tag !== `v${record.version}`)
    fail(`${RECORD}: version and tag must name one release (v<version>)`);
  if (!/^[0-9a-f]{40}$/.test(record.commit)) fail(`${RECORD}: commit must be a full SHA`);

  // The commit is an ancestor of every later main, but a shallow or synthetic
  // checkout (CI, gate runners) may not have it: fetch just that commit, from
  // origin, then from the public repository (git checks the object id, so the
  // source cannot substitute other code). A local tag must agree too.
  const hasCommit = () =>
    spawnSync("git", ["cat-file", "-e", `${record.commit}^{commit}`], { cwd: ROOT }).status === 0;
  for (const remote of ["origin", source]) {
    if (hasCommit()) break;
    console.log(`released-server: fetching ${record.commit} from ${remote}`);
    spawnSync("git", ["fetch", "--quiet", "--no-tags", "--depth=1", remote, record.commit], {
      cwd: ROOT,
      stdio: "inherit",
      timeout: 5 * 60_000,
    });
  }
  if (!hasCommit()) fail(`commit ${record.commit} (${record.tag}) is not available`);
  const tagged = spawnSync("git", ["rev-parse", "--verify", "--quiet", `${record.tag}^{commit}`], {
    cwd: ROOT,
    encoding: "utf8",
  });
  if (tagged.status === 0 && tagged.stdout.trim() !== record.commit)
    fail(`${record.tag} is ${tagged.stdout.trim()}, but ${RECORD} records ${record.commit}`);

  const dir = join(ROOT, "target/released-server", record.version);
  const marker = join(dir, ".released-server-commit");
  if (!existsSync(marker) || readFileSync(marker, "utf8").trim() !== record.commit) {
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    console.log(`released-server: extracting ${record.tag} (${record.commit.slice(0, 12)})`);
    const archive = execFileSync("git", ["archive", "--format=tar", record.commit], {
      cwd: ROOT,
      maxBuffer: 1 << 30,
    });
    const untar = spawnSync("tar", ["-x", "-C", dir], { input: archive });
    if (untar.status !== 0) fail("extracting the archive failed");
    // Its own lockfile, no lifecycle scripts: nothing is built or generated
    // (the parser under test is plain TypeScript).
    const install = spawnSync(
      "pnpm",
      ["install", "--frozen-lockfile", "--ignore-scripts", "--prefer-offline"],
      // Bounded: a cold store downloads the release's packages once.
      { cwd: dir, stdio: "inherit", env: { ...process.env, CI: "true" }, timeout: 15 * 60_000 },
    );
    if (install.status !== 0)
      fail(
        `pnpm install of ${record.tag} failed (${install.error?.message ?? `exit ${install.status}`})`,
      );
    writeFileSync(marker, `${record.commit}\n`);
  }

  // The test runs inside the released tree, so every import (the released
  // server's protocol.ts, its contracts and its locked zod) is the release's.
  const server = join(dir, "apps/server");
  writeFileSync(join(server, TEST_FILE), contractTest(record.tag));
  // Its own config: the release's default one skips `*.contract.test.ts` and
  // passes with no tests. This one runs exactly this file, and the JSON report
  // must show one passing test, so a test that was not found cannot pass.
  const config = join(server, "vitest.released-server.config.mjs");
  writeFileSync(
    config,
    `import { defineConfig } from "vitest/config";
export default defineConfig({
  test: { environment: "node", include: [${JSON.stringify(TEST_FILE)}], passWithNoTests: false },
});
`,
  );
  const report = join(dir, "released-server-report.json");
  rmSync(report, { force: true });
  const run = spawnSync(
    "pnpm",
    [
      "exec",
      "vitest",
      "run",
      "--config",
      config,
      "--reporter=default",
      "--reporter=json",
      `--outputFile.json=${report}`,
    ],
    {
      cwd: server,
      stdio: "inherit",
      env: { ...process.env, RELEASED_SERVER_HELLOS: HELLOS },
      timeout: 5 * 60_000,
    },
  );
  if (run.status !== 0) fail(`${record.tag} refused this daemon (vitest exit ${run.status})`);
  const results = existsSync(report) ? JSON.parse(readFileSync(report, "utf8")) : undefined;
  if (results?.numTotalTests !== 1 || results?.numPassedTests !== 1)
    fail(
      `${record.tag}: expected exactly one passing test, got ${JSON.stringify(
        results && { total: results.numTotalTests, passed: results.numPassedTests },
      )}`,
    );
  console.log(`released-server: ${record.tag} accepts this daemon`);
}

function contractTest(tag) {
  return `// Generated by scripts/released-server-hello.mjs; not part of ${tag}.
import { readFileSync } from "node:fs";
import { expect, it, vi } from "vitest";

vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: (await import("vitest-mock-extended")).mockDeep<typeof import("@wssp/db").default>(),
}));
vi.mock("@wssp/env/server", () => ({ env: {} }));
vi.mock("@wssp/api/sandbox/host-terminal-tickets", () => ({ consumeHostTerminalTicket: vi.fn() }));
vi.mock("@wssp/api/sandbox/terminal-tickets", () => ({
  consumeTerminalTicket: vi.fn(),
  isHostTerminalBinding: () => false,
}));
vi.mock("./browser-terminal.js", () => ({ browserTerminalService: { shuttingDown: false } }));
vi.mock("../rate-limit.js", () => ({
  terminalUpgradeLimiter: {},
  createRateLimiterMiddleware: () => async (_c: unknown, next: () => Promise<void>) => next(),
}));
vi.mock("../request-origin.js", () => ({ isAllowedBrowserOrigin: () => false }));
vi.mock("../session-middleware.js", () => ({
  sessionMiddleware: async (_c: unknown, next: () => Promise<void>) => next(),
}));

const { classifyRelayHello, parseSandboxRelaySubprotocolHeader, SANDBOX_RELAY_PROTOCOL_VERSION } =
  await import("./protocol.js");
const { selectWebSocketSubprotocol } = await import("./browser-terminal-upgrade.js");
const golden = JSON.parse(readFileSync(process.env.RELEASED_SERVER_HELLOS!, "utf8"));
const hello2 = ${JSON.stringify(hello2Token)};
const plain = ${JSON.stringify(plainToken)};

it("${tag} accepts this daemon's upgrade and every hello it then sends", () => {
  // The upgrade middleware's check, then the ws handleProtocols choice.
  expect(parseSandboxRelaySubprotocolHeader(golden.offer).supported).toBe(true);
  const selected = selectWebSocketSubprotocol(
    new Set(golden.offer.split(",").map((token: string) => token.trim())),
    "/ws/sandbox-host",
  );
  expect([hello2, plain]).toContain(selected);
  const sent = selected === hello2 ? golden.hello2 : golden.strict;
  expect(sent.length).toBeGreaterThan(0);
  for (const hello of sent) {
    const verdict = classifyRelayHello(hello, SANDBOX_RELAY_PROTOCOL_VERSION);
    expect(verdict.kind, JSON.stringify(verdict)).toBe("full");
  }
  console.log(\`${tag} selected \${selected}; \${sent.length} hellos accepted\`);
});
`;
}
