import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { beforeAll, expect, it } from "vitest";

/** Uses installed Chrome/Chromium (including Playwright's existing cache), never downloads. */
function chromium() {
  const cache = join(homedir(), ".cache/ms-playwright");
  const candidates = [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  if (existsSync(cache))
    for (const dir of readdirSync(cache).sort().reverse()) {
      candidates.push(join(cache, dir, "chrome-headless-shell-linux64/chrome-headless-shell"));
      candidates.push(join(cache, dir, "chrome-linux64/chrome"));
    }
  const found = candidates.find(existsSync);
  if (!found) throw new Error("DevicePage DOM test requires an installed Chrome/Chromium browser.");
  return found;
}

/** How one Chromium process ended. */
interface ChromiumRun {
  stdout: string;
  stderr: string;
  code: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  ms: number;
  error?: Error;
}

/**
 * Wall-clock budget of one warm launch. A warm `--dump-dom` of one mode takes
 * about 2 s on a 4-vCPU CI runner and under 1 s locally.
 */
const LAUNCH_TIMEOUT_MS = 20_000;
/**
 * Budget of the single warm-up launch. Chrome's first start on a fresh VM reads
 * about 370 MB of its install from a cold disk and builds the user font cache:
 * 3 s on a fast disk, 46 s at 8 MB/s. That one-time cost is paid here, once,
 * instead of inside the first modes' 20 s budgets.
 */
const WARM_UP_TIMEOUT_MS = 90_000;
/**
 * At most two Chromium processes at once. Full Chrome is several processes;
 * five warm launches at once on a 4-vCPU runner that is also running the rest
 * of `pnpm test` took up to 6 s each, two at once about 3 s.
 */
const CHROMIUM_SLOTS = 2;
/** After a timeout, SIGTERM; if Chromium is still alive this much later, SIGKILL. */
const KILL_GRACE_MS = 5_000;
/** How long to wait for the output pipes to close after the browser process exited. */
const PIPE_DRAIN_MS = 5_000;

/**
 * Whether any process is still in process group `pgid` (Linux /proc). Wrapped
 * in try/catch so an unavailable or unlistable /proc never leaves a timed-out
 * run unsettled.
 */
function groupHasMembers(pgid: number): boolean {
  try {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      try {
        const stat = readFileSync(`/proc/${entry}/stat`, "utf8");
        // After "pid (comm) ": state, ppid, pgrp, ...
        const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
        if (Number(fields[2]) === pgid) return true;
      } catch {
        // The process exited while we looked.
      }
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Process-group supervisor run under `node -e`. It becomes the leader of its
 * own process group (`detached: true`), ignores SIGTERM so it keeps holding
 * the PGID while Chromium and its helpers receive SIGTERM, forwards Chromium's
 * stdout/stderr pipes, reports exit/close over IPC, and exits only when stdin
 * closes (clean exit) or the parent sends SIGKILL to `-pgid`. Holding the
 * group leader until after signalling eliminates the OS PGID-reuse window.
 */
const SUPERVISOR_SCRIPT = `
const { spawn } = require("node:child_process");
process.on("SIGTERM", () => {});
const [bin, ...args] = process.argv.slice(1);
let child;
try {
  child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
} catch (err) {
  process.send?.({ type: "error", message: err?.message ?? String(err) });
  process.exit(1);
}
child.stdout?.pipe(process.stdout, { end: false });
child.stderr?.pipe(process.stderr, { end: false });
child.on("error", (err) => {
  process.send?.({ type: "error", message: err?.message ?? String(err) });
});
child.on("exit", (code, signal) => {
  process.send?.({ type: "exit", code, signal });
});
child.on("close", (code, signal) => {
  process.send?.({ type: "close", code, signal });
});
const finishStream = (stream) =>
  new Promise((resolve) => {
    if (stream.writableFinished) return resolve();
    stream.once("finish", resolve);
    stream.once("error", resolve);
    stream.end();
  });
process.stdin.resume();
process.stdin.on("end", () => {
  const timer = setTimeout(() => process.exit(0), 2000);
  timer.unref?.();
  Promise.all([finishStream(process.stdout), finishStream(process.stderr)]).finally(() => {
    clearTimeout(timer);
    process.exit(0);
  });
});
`;

type SupervisorMessage =
  | { type: "error"; message: string }
  | { type: "exit"; code: number | null; signal: NodeJS.Signals | null }
  | { type: "close"; code: number | null; signal: NodeJS.Signals | null };

/**
 * Runs Chromium once and reports how it ended; never rejects, a spawn failure
 * is reported in `error`. A timeout is reported as such: Chrome exits 0 on
 * SIGTERM once it is up, so an exit code alone cannot tell a killed run from a
 * finished one.
 */
function runChromium(args: string[], timeoutMs: number): Promise<ChromiumRun> {
  const start = Date.now();
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let error: Error | undefined;
    let settled = false;
    let supervisorExited = false;
    let browserCode: number | null = null;
    let browserSignal: NodeJS.Signals | null = null;
    let browserReported = false;
    let browserClosed = false;
    const timers: NodeJS.Timeout[] = [];
    let supervisor: ChildProcess;
    try {
      // Detached supervisor: Chromium and its helpers share `supervisor.pid`
      // as their PGID, and the supervisor holds that PGID until we release or
      // SIGKILL the group, preventing OS PGID reuse before cleanup finishes.
      supervisor = spawn(process.execPath, ["-e", SUPERVISOR_SCRIPT, chromium(), ...args], {
        detached: true,
        stdio: ["pipe", "pipe", "pipe", "ipc"],
      });
    } catch (spawnError) {
      error = spawnError instanceof Error ? spawnError : new Error(String(spawnError));
      resolve({
        stdout,
        stderr,
        code: null,
        signal: null,
        timedOut,
        ms: Date.now() - start,
        error,
      });
      return;
    }
    const killGroup = (signal: NodeJS.Signals) => {
      if (supervisor.pid === undefined) return;
      if (supervisorExited && !groupHasMembers(supervisor.pid)) return;
      try {
        process.kill(-supervisor.pid, signal);
      } catch {
        // The whole group has already exited.
      }
    };
    const finish = (code: number | null, signal: NodeJS.Signals | null, drained: boolean) => {
      if (settled) return;
      settled = true;
      for (const timer of timers) clearTimeout(timer);
      // A timed-out run, unexpected supervisor exit, or helper holding pipes:
      // stop the entire group atomically while the supervisor still holds the
      // PGID (or via /proc fallback if it already exited), then stop reading.
      if (timedOut || !drained) {
        killGroup("SIGKILL");
      } else {
        try {
          supervisor.stdin?.end();
        } catch {
          // Supervisor already closed stdin.
        }
      }
      if (!drained) {
        supervisor.stdout?.destroy();
        supervisor.stderr?.destroy();
      }
      resolve({
        stdout,
        stderr,
        code: browserReported ? browserCode : code,
        signal: browserReported ? browserSignal : signal,
        timedOut,
        ms: Date.now() - start,
        error,
      });
    };
    supervisor.stdout?.setEncoding("utf8").on("data", (chunk: string) => {
      stdout += chunk;
    });
    supervisor.stderr?.setEncoding("utf8").on("data", (chunk: string) => {
      stderr += chunk;
    });
    timers.push(
      setTimeout(() => {
        timedOut = true;
        killGroup("SIGTERM");
        timers.push(setTimeout(() => finish(browserCode, browserSignal, false), KILL_GRACE_MS));
      }, timeoutMs),
    );
    supervisor.on("message", (msg: SupervisorMessage) => {
      if (msg.type === "error") {
        error = new Error(msg.message);
      } else if (msg.type === "exit") {
        browserReported = true;
        browserCode = msg.code;
        browserSignal = msg.signal;
        if (timedOut) {
          finish(msg.code, msg.signal, false);
        } else {
          // A helper process that outlives Chromium can hold stdio open; bound the wait.
          timers.push(setTimeout(() => finish(msg.code, msg.signal, false), PIPE_DRAIN_MS));
        }
      } else if (msg.type === "close") {
        browserReported = true;
        browserClosed = true;
        browserCode = msg.code;
        browserSignal = msg.signal;
        if (!timedOut) {
          try {
            supervisor.stdin?.end();
          } catch {
            // Already closed.
          }
        }
      }
    });
    // "close" follows every "error", a failed spawn included.
    supervisor.on("error", (spawnError) => {
      error = spawnError;
    });
    supervisor.on("exit", () => {
      supervisorExited = true;
    });
    supervisor.on("close", (code, signal) => {
      if (!browserClosed && !timedOut) {
        error ??= new Error(
          `Chromium supervisor exited unexpectedly (code ${code}, signal ${signal})`,
        );
        finish(code, signal, false);
        return;
      }
      finish(code, signal, !timedOut && !error);
    });
  });
}

/** Everything a failed assertion needs: how Chromium ended and what it printed. */
function describeRun(run: ChromiumRun): string {
  const ending = run.timedOut
    ? `timed out after ${run.ms} ms (killed; exit code ${run.code}, signal ${run.signal})`
    : `exited after ${run.ms} ms with code ${run.code}, signal ${run.signal}`;
  return [
    `Chromium ${ending}${run.error ? `; process error: ${run.error.message}` : ""}`,
    `stdout (${run.stdout.length} chars, last 2000): ${run.stdout.slice(-2000)}`,
    `stderr (${run.stderr.length} chars, last 4000): ${run.stderr.slice(-4000)}`,
  ].join("\n");
}

/** Hands out CHROMIUM_SLOTS slots in FIFO order. */
const waiting: Array<() => void> = [];
let freeSlots = CHROMIUM_SLOTS;
async function withChromiumSlot<T>(task: () => Promise<T>): Promise<T> {
  if (freeSlots > 0) freeSlots--;
  else await new Promise<void>((resolve) => waiting.push(resolve));
  try {
    return await task();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else freeSlots++;
  }
}

function chromiumArgs(directory: string, html: string): string[] {
  return [
    "--headless",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-background-networking",
    "--disable-dev-shm-usage",
    `--user-data-dir=${join(directory, "profile")}`,
    "--virtual-time-budget=5000",
    "--dump-dom",
    `file://${html}`,
  ];
}

/**
 * The bundle is the same for every mode (the mode is set in the page), so it is
 * built once, before any case starts, and shared by every case.
 */
let deviceBundle = "";

beforeAll(async () => {
  deviceBundle = await buildDeviceBundle();
  // Warm-up: one launch, alone, pays Chrome's one-time cold start (see
  // WARM_UP_TIMEOUT_MS). Its page runs a script that changes the DOM, so the
  // browser, renderer, V8 and font files are read before the cases start.
  const directory = mkdtempSync(join(tmpdir(), "wssp-device-dom-warm-"));
  try {
    const html = join(directory, "index.html");
    // The marker is assembled by the script, so it is in the dump only if the script ran.
    writeFileSync(
      html,
      '<html><body><p id="out">warming</p><script>document.getElementById("out").textContent = ["DEVICE", "DOM", "WARM"].join("_");</script></body></html>',
    );
    const run = await runChromium(chromiumArgs(directory, html), WARM_UP_TIMEOUT_MS);
    expect(run.error, describeRun(run)).toBeUndefined();
    expect(run.timedOut, describeRun(run)).toBe(false);
    expect(run.code, describeRun(run)).toBe(0);
    expect(run.stdout, describeRun(run)).toContain('<p id="out">DEVICE_DOM_WARM</p>');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}, WARM_UP_TIMEOUT_MS + 60_000);

async function buildDeviceBundle(): Promise<string> {
  const stubs: Record<string, string> = {
    "@wssp/env/web": 'export const env = { VITE_SERVER_URL: "https://api.example.test" };',
    "@/utils/orpc": `export const orpc = { hostCredentials: { deviceLoginRequest: { queryOptions: ({input}) => ({ queryKey: ["device-login-request", "owner-1", globalThis.deviceTestSummary?.requestId ?? "pending", { userCode: input.userCode }], queryFn: async () => { globalThis.deviceTestQueries++; if (globalThis.deviceTestSummaryDelayMs) await new Promise((resolve) => setTimeout(resolve, globalThis.deviceTestSummaryDelayMs)); if (globalThis.deviceTestSummaryError) throw globalThis.deviceTestSummaryError; return globalThis.deviceTestSummary; } }) } }, sandboxHosts: { key: () => ["hosts"] }, sdkKeys: { list: { key: () => ["sdk-keys"] } }, sandboxPools: { listUsable: { key: () => ["pools"], infiniteOptions: ({ input, initialPageParam, getNextPageParam }) => ({ queryKey: ["pools", "infinite"], initialPageParam, getNextPageParam, queryFn: async ({ pageParam }) => { input(pageParam); globalThis.deviceTestPoolQueries++; if (globalThis.deviceTestPoolError) throw globalThis.deviceTestPoolError; return { items: globalThis.deviceTestPools ?? [], nextCursor: null }; } }) } }, logins: { listLogins: { key: () => ["logins"], infiniteOptions: ({ initialPageParam, getNextPageParam }) => ({ queryKey: ["logins", "infinite"], initialPageParam, getNextPageParam, queryFn: async () => ({ items: globalThis.deviceTestLogins ?? [], nextCursor: null }) }) } } };`,
    "@/utils/friendly-error": "export const friendly = (_error, fallback) => fallback;",
    "@wssp/ui/components/sileo":
      "export const toast = { success() { globalThis.deviceTestToasts = (globalThis.deviceTestToasts ?? 0) + 1; }, error(message) { globalThis.deviceTestToasts = (globalThis.deviceTestToasts ?? 0) + 1; (globalThis.deviceTestToastErrors ??= []).push(message); } };",
    "@tanstack/react-router":
      'import { createElement } from "react"; export const Link = ({ children, to, params, className }) => createElement("a", { "data-to": to, "data-params": JSON.stringify(params), className }, children); export const useNavigate = () => (options) => { (globalThis.deviceTestNavigations ??= []).push(options); };',
  };
  const bundle = await build({
    root: fileURLToPath(new URL("../../", import.meta.url)),
    configFile: false,
    logLevel: "silent",
    resolve: {
      alias: [
        ...Object.keys(stubs).map((id) => ({ find: id, replacement: `\0device-test:${id}` })),
        { find: "@", replacement: fileURLToPath(new URL("../", import.meta.url)) },
      ],
    },
    plugins: [
      {
        name: "device-test-boundaries",
        enforce: "pre",
        resolveId(id) {
          return id in stubs ? `\0device-test:${id}` : null;
        },
        load(id) {
          return id.startsWith("\0device-test:") ? stubs[id.slice(13)] : null;
        },
      },
    ],
    define: { "process.env.NODE_ENV": '"development"' },
    build: {
      write: false,
      minify: false,
      lib: {
        entry: fileURLToPath(new URL("./device-page.browser.tsx", import.meta.url)),
        name: "DeviceDOM",
        formats: ["iife"],
      },
    },
  });
  const outputs = Array.isArray(bundle) ? bundle : [bundle];
  return outputs
    .flatMap((result) => ("output" in result ? result.output : []))
    .filter((output) => output.type === "chunk")
    .map((output) => output.code)
    .join("\n");
}

// Each case has its own temp directory and Chrome profile, so cases run
// concurrently; withChromiumSlot caps how many Chromium processes run at once.
it.concurrent.for([
  "empty",
  "create",
  "replace",
  "claim-failure",
  "deny",
  "reentry-approved",
  "reentry-denied",
  "late-approve",
  "late-deny",
  "late-error",
  "recycled-user-code",
  "host-limit",
  "user-default",
  "user-selected",
  "user-invalid",
  "user-deny",
  "user-refetch-error",
  "user-requested",
  "user-widen",
  "user-narrow",
  "user-enter",
  "user-refocus",
  // The vitest timeout also covers waiting for a Chromium slot; each launch has
  // its own LAUNCH_TIMEOUT_MS.
])("DevicePage DOM: %s", { timeout: 120_000 }, async (mode, { expect }) => {
  const directory = mkdtempSync(join(tmpdir(), "wssp-device-dom-"));
  try {
    const html = join(directory, "index.html");
    writeFileSync(
      html,
      `<html><body><script>globalThis.deviceTestMode = ${JSON.stringify(mode)};${deviceBundle.replaceAll("</script", "<\\/script")}</script></body></html>`,
    );
    const run = await withChromiumSlot(() =>
      runChromium(chromiumArgs(directory, html), LAUNCH_TIMEOUT_MS),
    );
    expect(run.error, describeRun(run)).toBeUndefined();
    expect(run.timedOut, describeRun(run)).toBe(false);
    expect(run.code, describeRun(run)).toBe(0);
    expect(run.stdout, describeRun(run)).toContain(`DEVICE_DOM_PASS:${mode}`);
    expect(run.stdout, describeRun(run)).not.toContain("DEVICE_DOM_FAIL:");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
