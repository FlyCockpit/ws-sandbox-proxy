/**
 * `/install.sh` rendering and behaviour. The rendered script runs under `sh` (and dash, busybox
 * where installed) with stub `curl`, `uname` and `id` commands against a local fixture release,
 * so nothing touches the network.
 */

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Hono } from "hono";
import { afterAll, describe, expect, it, vi } from "vitest";

vi.mock("@wssp/env/server", () => ({
  env: { BETTER_AUTH_URL: "https://wssp.example.com/ignored-path" },
}));

const {
  CLI_MIN_RUST,
  CLI_RELEASE_TARGETS,
  CLI_REPOSITORY,
  CLI_WINDOWS_TARGET,
  cliReleaseBaseUrl,
  defaultCliReleaseBaseUrl,
  installCommand,
  installScript,
  registerInstallRoutes,
  windowsInstallCommand,
  windowsInstallScript,
} = await import("./install-script.js");
const { SERVER_VERSION } = await import("./version.js");

const ORIGIN = "https://wssp.example.com";
const RELEASE = "https://mirror.example.com/wssp/v1";
const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const repoRoot = join(import.meta.dirname, "../../..");

function has(command: string): boolean {
  return spawnSync("sh", ["-c", `command -v ${command}`]).status === 0;
}

describe("install.sh rendering", () => {
  it("defaults to this version's GitHub Release and strips a trailing slash", () => {
    expect(defaultCliReleaseBaseUrl()).toBe(
      `${CLI_REPOSITORY}/releases/download/v${SERVER_VERSION}`,
    );
    expect(cliReleaseBaseUrl(undefined)).toBe(defaultCliReleaseBaseUrl());
    expect(cliReleaseBaseUrl(`${RELEASE}//`)).toBe(RELEASE);
    const text = installScript(ORIGIN, `${RELEASE}/`);
    expect(text).toContain(`WSSP_RELEASE_URL='${RELEASE}'`);
    expect(text).toContain(`WSSP_VERSION='${SERVER_VERSION}'`);
    expect(text).toContain(`WSSP_ORIGIN='${ORIGIN}'`);
  });

  it("embeds the server's commit only when it is a full hash", () => {
    expect(installScript(ORIGIN, RELEASE, COMMIT)).toContain(`WSSP_SOURCE_REV='${COMMIT}'`);
    for (const commit of [null, "abc123", `${COMMIT}0`, COMMIT.toUpperCase()]) {
      expect(installScript(ORIGIN, RELEASE, commit)).toContain("WSSP_SOURCE_REV=''");
    }
  });

  it("refuses to embed a value that could leave its quotes", () => {
    for (const bad of ["https://x.example/'; id; '", "https://x.example/$(id)", "a b", "`id`"]) {
      expect(() => installScript(ORIGIN, bad)).toThrow(/refusing/);
      expect(() => installScript(bad, RELEASE)).toThrow(/refusing/);
    }
    // An IPv6 origin stays inside its quotes.
    expect(installScript("http://[::1]:3000", RELEASE)).toContain(
      "WSSP_ORIGIN='http://[::1]:3000'",
    );
  });

  it("parses as POSIX sh", () => {
    for (const [shell, ...args] of [["sh"], ["dash"], ["bash", "--posix"], ["busybox", "sh"]]) {
      if (shell && has(shell)) {
        execFileSync(shell, [...args, "-n"], { input: installScript(ORIGIN, RELEASE, COMMIT) });
      }
    }
  });

  it("matches the CLI version, Rust version and the targets cargo-dist builds", () => {
    const cargo = readFileSync(join(repoRoot, "apps/cli/Cargo.toml"), "utf8");
    expect(cargo).toMatch(
      new RegExp(`^version = "${SERVER_VERSION.replaceAll(".", "\\.")}"$`, "m"),
    );
    expect(cargo).toMatch(
      new RegExp(`^rust-version = "${CLI_MIN_RUST.replace(".", "\\.")}"$`, "m"),
    );
    const dist = readFileSync(join(repoRoot, "apps/cli/dist-workspace.toml"), "utf8");
    const targets = /^targets = \[(.*)\]$/m.exec(dist)?.[1] ?? "";
    expect(
      targets
        .split(",")
        .map((t) => t.trim().replaceAll('"', ""))
        .sort(),
    ).toEqual([...CLI_RELEASE_TARGETS, CLI_WINDOWS_TARGET].sort());
    expect(dist).not.toMatch(/unix-archive/); // the installer expects the default .tar.xz
    expect(dist).not.toMatch(/windows-archive/); // and /install.ps1 the default .zip
    // The server's installers, plus cargo-dist's PowerShell one; no cargo-dist shell or
    // Homebrew installer (the formula comes from scripts/release/homebrew-formula.sh).
    expect(dist).toMatch(/^installers = \["powershell"\]$/m);
    expect(dist).toMatch(/^source-tarball = false$/m); // it would hold only apps/cli
  });

  it("is gated by the release workflow: version, archive check and attestation", () => {
    const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
    expect(release).toContain("apps/server/src/version.ts");
    expect(release).toContain("scripts/release/check-cli-artifacts.sh");
    expect(release).toMatch(/uses: actions\/attest@[0-9a-f]{40} # v\d/);
    expect(release).toContain("apps/cli/artifacts/wssp-*.tar.xz");
    expect(release).toContain("apps/cli/artifacts/sha256.sum");
    // Every published CLI file is attested: the whole staged directory the draft uploads
    // (archives and their .sha256 files, sha256.sum, both installers' inputs, the manifest).
    const attestCli = release.match(/- name: Attest CLI build provenance\n[\s\S]*?(?=\n\n)/)?.[0];
    expect(attestCli).toMatch(/subject-path: apps\/cli\/artifacts\/\*$/m);
    expect(release).toMatch(/id-token: write/);
    expect(release).toMatch(/attestations: write/);
    // The workflow is hand-maintained: dist refuses to plan or build without --allow-dirty.
    const distCalls = release.match(/^\s*dist (?:host|build) .*$/gm) ?? [];
    expect(distCalls.length).toBe(5);
    for (const call of distCalls) expect(call).toContain("--allow-dirty");
    // Cargo-dist emits absolute upload paths; handle both absolute and relative paths, fail on missing/empty, and require if-no-files-found: error on every upload step.
    expect(release).not.toContain("sed 's#^#apps/cli/#'");
    expect(release).not.toMatch(/\$\{\{\s*matrix\.packages_install\s*\}\}/);
    expect(release).toMatch(
      /build-containers:[\s\S]*?platform: linux\/arm64[\s\S]*?runner: ubuntu-24\.04-arm/,
    );
    expect(release).toMatch(
      /build-containers:[\s\S]*?push-by-digest=true[^\n]*oci-mediatypes=true/,
    );
    expect(release).toMatch(/stage-containers:[\s\S]*?docker buildx imagetools create/);
    // Image attestations: provenance on the multi-arch index, an SBOM on each platform image.
    const step = (name: RegExp) =>
      release.match(new RegExp(`- name: ${name.source}\\n[\\s\\S]*?(?=\\n\\n)`))?.[0] ?? "";
    const provenance = ["app", "worker"].map((name) =>
      step(new RegExp(`Attest ${name} image build provenance`)),
    );
    const sbom = step(/Attest \S+ matrix\.name \S+ \S+ matrix\.arch \S+ SBOM/);
    for (const attest of [...provenance, sbom])
      expect(attest).toContain("uses: ./.github/actions/attest-container");
    const containerAction = readFileSync(
      join(repoRoot, ".github/actions/attest-container/action.yml"),
      "utf8",
    );
    const attempts = containerAction.match(/^ {4}- name: [\s\S]*?(?=\n {4}- |(?![\s\S]))/gm) ?? [];
    expect(attempts).toHaveLength(3);
    for (const attest of attempts) {
      expect(attest).toMatch(/uses: actions\/attest@[0-9a-f]{40} # v\d/);
      expect(attest).toContain("push-to-registry: true");
      expect(attest).toContain("create-storage-record: false");
    }
    expect(attempts[0]).toContain("continue-on-error: true");
    expect(attempts[1]).toContain("continue-on-error: true");
    expect(attempts[1]).toContain("if: steps.first.outcome == 'failure'");
    expect(attempts[2]).toContain("if: steps.second.outcome == 'failure'");
    expect(attempts[2]).not.toContain("continue-on-error");
    expect(containerAction).toContain("run: sleep 5");
    expect(containerAction).toContain("run: sleep 10");
    expect(provenance[0]).toMatch(/subject-digest: \S+ steps\.index\.outputs\.app-digest /);
    expect(provenance[1]).toMatch(/subject-digest: \S+ steps\.index\.outputs\.worker-digest /);
    for (const attest of provenance) expect(attest).not.toContain("sbom-path");
    expect(sbom).toMatch(/subject-digest: \S+ steps\.build\.outputs\.digest /);
    expect(sbom).toContain("sbom-path: sbom-");
    expect(release).toContain("cp ../../CHANGELOG.md CHANGELOG.md");
    for (const jobName of ["build-cli-local-artifacts", "build-cli-global-artifacts"]) {
      const jobBlock = release.match(
        new RegExp(`^ {2}${jobName}:\\n([\\s\\S]*?)(?=^ {2}[a-z0-9-]+:|(?![\\s\\S]))`, "m"),
      )?.[1];
      expect(jobBlock, `${jobName} job block`).toBeDefined();
      expect(jobBlock).toContain('if [ ! -f "$file" ]; then');
      expect(jobBlock).toMatch(/\/\*(?: \| \[A-Za-z\]:\[\\\\\/\]\*)?\) paths\+=\("\$file"\) ;;/);
      expect(jobBlock).toContain('*) paths+=("apps/cli/$file") ;;');
      expect(jobBlock).toMatch(/if \[ "\$\{#paths\[@\]\}" -eq 0 \]; then/);
    }
    const uploadBlocks = [
      ...release.matchAll(
        /^\s*- (?:name: [^\n]+\n\s+)?uses: actions\/upload-artifact@[0-9a-f]{40}[^\n]*\n([\s\S]*?)(?=^\s*- |^ {2}[a-z0-9-]+:|(?![\s\S]))/gm,
      ),
    ];
    expect(uploadBlocks.length).toBeGreaterThanOrEqual(6);
    for (const [, block] of uploadBlocks) {
      expect(block).toContain("if-no-files-found: error");
    }
    const check = readFileSync(join(repoRoot, "scripts/release/check-cli-artifacts.sh"), "utf8");
    for (const target of [...CLI_RELEASE_TARGETS, CLI_WINDOWS_TARGET]) {
      expect(check).toContain(target);
    }
    // The macOS and Windows builds are checked on their runners, Windows with its tests.
    expect(release).toMatch(/- name: Verify macOS binaries\n\s+if: runner\.os == 'macOS'/);
    expect(release).toMatch(/- name: Verify Windows binary\n\s+if: runner\.os == 'Windows'/);
    expect(release).toMatch(/- name: Verify static musl binaries\n\s+if: runner\.os == 'Linux'/);
    expect(release).toMatch(/- name: Test the CLI on Windows\n[\s\S]*?cargo test -p wssp --locked/);
    expect(release.match(/sh \.\.\/\.\.\/scripts\/release\/smoke-user-cli\.sh/g)).toHaveLength(2);
    // The formula is generated from the checked sha256.sum and checked wherever it moves on.
    expect(release).toContain(
      'sh scripts/release/homebrew-formula.sh "$version" apps/cli/target/distrib/sha256.sum > apps/cli/target/distrib/wssp.rb',
    );
    expect(release.match(/sh scripts\/release\/check-homebrew-formula\.sh /g)).toHaveLength(4);
    expect(release.match(/REQUIRE_RUBY: "1"/g)).toHaveLength(4);
  });

  it("publishes the Homebrew formula to the tap from the release environment only", () => {
    const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
    const job =
      release.match(/^ {2}publish-homebrew-formula:\n([\s\S]*?)(?=^ {2}[a-z0-9-]+:)/m)?.[1] ?? "";
    expect(job).not.toBe("");
    expect(job).toMatch(/^ {4}environment: release$/m);
    expect(job).toMatch(/^ {4}permissions:\n {6}contents: read\n/m);
    expect(job).toMatch(/needs:\n\s+- validate\n\s+- publish-cli-release\n/);
    expect(job).toContain("!inputs.dry_run");
    expect(job).toContain("needs.publish-cli-release.result == 'success'");
    // Fails clearly without the token; the token is never written into a URL or git config.
    expect(job).toMatch(/if \[ -z "\$HOMEBREW_TAP_TOKEN" \]; then\n\s+echo "::error::/);
    expect(job).toContain("persist-credentials: false");
    expect(job).not.toMatch(/https:\/\/[^\s"]*\$\{?HOMEBREW_TAP_TOKEN/);
    expect(job).not.toMatch(
      /git (?:clone|config|remote)[^\n]*-c[^\n]*extraheader|git clone[^\n]* -c /,
    );
    expect(job).toContain('git -c "http.https://github.com/.extraheader=$auth" clone');
    // From the published release, checked again; committed as the bot only when changed,
    // fast-forward pushes with a bounded retry.
    expect(job).toContain('gh release download "$TAG"');
    expect(job).toContain("--pattern wssp.rb --pattern sha256.sum");
    expect(job).toContain("sh scripts/release/check-homebrew-formula.sh");
    expect(job).toContain('git -C "$tap" config user.name "github-actions[bot]"');
    expect(job).toContain('git -C "$tap" diff --cached --quiet -- Formula/wssp.rb');
    expect(job).toContain('commit --quiet -m "wssp $TAG"');
    expect(job).toContain("tapgit push --quiet origin HEAD:main");
    expect(job).not.toMatch(/push[^\n]*(?:--force|-f\b|\+HEAD)/);
    expect(job).toMatch(/for attempt in 1 2 3 4 5; do/);
  });

  it("supports a no-publish dry_run mode with least-privilege scoping", () => {
    const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
    const header = release.slice(0, release.indexOf("\njobs:\n"));
    expect(header).toMatch(
      /dry_run:\n(?:\s+description: .+\n)\s+required: false\n\s+default: false\n\s+type: boolean/,
    );

    const parsePermissions = (yamlBlock: string, keyIndent: number): Record<string, string> => {
      const lines = yamlBlock.split("\n");
      const keyPattern = new RegExp(`^ {${keyIndent}}["']?permissions["']?:([ \\t]*[^\\n#]*)`);
      const validAccess = new Set(["read", "write", "none"]);
      const matchingIndices = lines
        .map((line, i) => (keyPattern.test(line) ? i : -1))
        .filter((i) => i !== -1);
      if (matchingIndices.length === 0) return {};
      if (matchingIndices.length > 1) {
        throw new Error(`Duplicate permissions blocks at indent ${keyIndent}`);
      }
      const idx = matchingIndices[0] ?? 0;
      const inline = (lines[idx]?.match(keyPattern)?.[1] ?? "").trim();
      if (inline) {
        if (inline.startsWith("{") && inline.endsWith("}")) {
          const inner = inline.slice(1, -1).trim();
          if (!inner) return {};
          const perms: Record<string, string> = {};
          for (const part of inner.split(",")) {
            const entry = part.trim().match(/^["']?([a-z-]+)["']?\s*:\s*["']?([^"'\s,]+)["']?$/);
            if (!entry?.[1] || !entry[2] || !validAccess.has(entry[2])) {
              throw new Error(`Unsupported permissions flow entry: ${part}`);
            }
            perms[entry[1]] = entry[2];
          }
          return perms;
        }
        const scalar = inline.replace(/^["']|["']$/g, "");
        if (scalar !== "read-all" && scalar !== "write-all") {
          throw new Error(`Unsupported permissions scalar: ${inline}`);
        }
        return { "*": scalar };
      }
      const perms: Record<string, string> = {};
      for (let i = idx + 1; i < lines.length; i++) {
        const rawLine = lines[i] ?? "";
        const trimmed = rawLine.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const indent = rawLine.length - rawLine.trimStart().length;
        if (indent <= keyIndent) break;
        const entry = trimmed.match(/^["']?([a-z-]+)["']?:\s*["']?([^"'\s#]+)["']?(?:\s+#.*)?$/);
        if (!entry?.[1] || !entry[2] || !validAccess.has(entry[2])) {
          throw new Error(`Unsupported permissions line: ${rawLine}`);
        }
        perms[entry[1]] = entry[2];
      }
      if (Object.keys(perms).length === 0) {
        throw new Error(`Empty or malformed permissions block at indent ${keyIndent}`);
      }
      return perms;
    };

    const hasWritePermission = (perms: Record<string, string>): boolean =>
      Object.values(perms).some((v) => v === "write" || v === "write-all");

    expect(
      hasWritePermission(
        parsePermissions("    permissions:\n      contents: read\n\n      packages: write\n", 4),
      ),
    ).toBe(true);
    expect(
      hasWritePermission(parsePermissions('    permissions:\n      "contents": "write"\n', 4)),
    ).toBe(true);
    expect(
      hasWritePermission(
        parsePermissions("    permissions: {contents: read, packages: write}\n", 4),
      ),
    ).toBe(true);
    expect(hasWritePermission(parsePermissions("    permissions: write-all\n", 4))).toBe(true);
    expect(() => parsePermissions("    permissions: invalid\n", 4)).toThrow();

    const extractJobIf = (jobBody: string): string => {
      const folded = jobBody.match(/^ {4}if:\s*>-?\n((?: {6}[^\n]+\n?)+)/m);
      if (folded?.[1]) return folded[1].replace(/\s+/g, " ").trim();
      const inline = jobBody.match(/^ {4}if:\s*([^\n]+)/m);
      const raw = inline?.[1]?.trim() ?? "";
      return raw.replace(/^\$\{\{\s*([\s\S]*?)\s*\}\}$/, "$1");
    };

    const evalJobIf = (
      expr: string,
      ctx: { dryRun: boolean; cancelled?: boolean; needs: Record<string, string> },
    ): boolean => {
      const tokens =
        expr.match(/&&|\|\||==|!=|[!()]|'[^']*'|[A-Za-z_][A-Za-z0-9_.-]*(?:\(\))?/g) ?? [];
      expect(tokens.join("").replace(/\s+/g, ""), `unparsed tokens in: ${expr}`).toBe(
        expr.replace(/\s+/g, ""),
      );
      let pos = 0;
      const peek = () => tokens[pos];
      const next = () => tokens[pos++];

      const parseOr = (): unknown => {
        let left = parseAnd();
        while (peek() === "||") {
          next();
          const right = parseAnd();
          left = Boolean(left) || Boolean(right);
        }
        return left;
      };
      const parseAnd = (): unknown => {
        let left = parseEq();
        while (peek() === "&&") {
          next();
          const right = parseEq();
          left = Boolean(left) && Boolean(right);
        }
        return left;
      };
      const parseEq = (): unknown => {
        let left = parseUnary();
        while (peek() === "==" || peek() === "!=") {
          const op = next();
          const right = parseUnary();
          left = op === "==" ? left === right : left !== right;
        }
        return left;
      };
      const parseUnary = (): unknown => {
        if (peek() === "!") {
          next();
          return !parseUnary();
        }
        if (peek() === "(") {
          next();
          const value = parseOr();
          expect(next()).toBe(")");
          return value;
        }
        const tok = next();
        if (!tok) throw new Error(`Unexpected end of expression: ${expr}`);
        if (tok.startsWith("'") && tok.endsWith("'")) return tok.slice(1, -1);
        if (tok === "true") return true;
        if (tok === "false") return false;
        if (tok === "cancelled()") return Boolean(ctx.cancelled);
        if (tok === "inputs.dry_run") return ctx.dryRun;
        const needMatch = tok.match(/^needs\.([a-z0-9-]+)\.result$/);
        if (needMatch?.[1]) return ctx.needs[needMatch[1]] ?? "skipped";
        throw new Error(`Unsupported token '${tok}' in expression: ${expr}`);
      };

      const result = Boolean(parseOr());
      expect(pos, `trailing tokens in: ${expr}`).toBe(tokens.length);
      return result;
    };

    const topPerms = parsePermissions(header, 0);
    expect(topPerms).toEqual({ contents: "read" });
    expect(hasWritePermission(topPerms)).toBe(false);

    const jobsSection = release.slice(release.indexOf("\njobs:\n") + "\njobs:\n".length);
    const jobs = new Map<string, string>();
    for (const match of jobsSection.matchAll(
      /^ {2}([a-z0-9-]+):\n([\s\S]*?)(?=^ {2}[a-z0-9-]+:|(?![\s\S]))/gm,
    )) {
      const [, name, body] = match;
      if (name && body) jobs.set(name, body);
    }

    const publishJobs = [
      "build-containers",
      "stage-containers",
      "draft-cli-release",
      "publish-cli-release",
      "publish-containers",
    ];
    const writePermissionJobs = [...jobs.entries()]
      .filter(([, body]) => hasWritePermission(parsePermissions(body, 4)))
      .map(([name]) => name)
      .sort();
    expect(writePermissionJobs).toEqual([...publishJobs].sort());

    const allSuccess: Record<string, string> = Object.fromEntries(
      [...jobs.keys()].map((name) => [name, "success"]),
    );

    // The tap job publishes with its own token (environment `release`), not this repo's.
    const gatedJobs = [...publishJobs, "publish-homebrew-formula"];
    for (const jobName of gatedJobs) {
      const body = jobs.get(jobName);
      expect(body, `${jobName} job`).toBeDefined();
      const ifExpr = extractJobIf(body ?? "");
      for (const cancelled of [false, true]) {
        expect(
          evalJobIf(ifExpr, { dryRun: true, cancelled, needs: allSuccess }),
          `${jobName} dry_run=true cancelled=${cancelled} allSuccess`,
        ).toBe(false);
        for (const badState of ["failure", "skipped", "cancelled"] as const) {
          const allBad = Object.fromEntries([...jobs.keys()].map((name) => [name, badState]));
          expect(
            evalJobIf(ifExpr, { dryRun: true, cancelled, needs: allBad }),
            `${jobName} dry_run=true cancelled=${cancelled} all=${badState}`,
          ).toBe(false);
          for (const dep of jobs.keys()) {
            expect(
              evalJobIf(ifExpr, {
                dryRun: true,
                cancelled,
                needs: { ...allSuccess, [dep]: badState },
              }),
              `${jobName} dry_run=true cancelled=${cancelled} ${dep}=${badState}`,
            ).toBe(false);
          }
        }
      }
      expect(
        evalJobIf(ifExpr, { dryRun: false, needs: allSuccess }),
        `${jobName} dry_run=false`,
      ).toBe(true);
      expect(
        evalJobIf(ifExpr, { dryRun: false, cancelled: true, needs: allSuccess }),
        `${jobName} cancelled`,
      ).toBe(false);
      for (const badState of ["failure", "skipped"] as const) {
        expect(
          evalJobIf(ifExpr, {
            dryRun: false,
            needs: { ...allSuccess, validate: badState },
          }),
          `${jobName} validate=${badState}`,
        ).toBe(false);
      }
    }

    for (const jobName of ["build-containers", "stage-containers"]) {
      expect(parsePermissions(jobs.get(jobName) ?? "", 4), `${jobName} permissions`).toEqual({
        contents: "read",
        packages: "write",
        "id-token": "write",
        attestations: "write",
      });
    }
    expect(parsePermissions(jobs.get("draft-cli-release") ?? "", 4)).toEqual({
      contents: "write",
      "id-token": "write",
      attestations: "write",
    });
    // The commit point and the retag job sign nothing.
    expect(parsePermissions(jobs.get("publish-cli-release") ?? "", 4)).toEqual({
      contents: "write",
    });
    expect(parsePermissions(jobs.get("publish-containers") ?? "", 4)).toEqual({
      contents: "read",
      packages: "write",
    });

    for (const [jobName, body] of jobs) {
      if (gatedJobs.includes(jobName)) continue;
      expect(hasWritePermission(parsePermissions(body, 4)), `${jobName} write perms`).toBe(false);
      expect(body, `${jobName} must not log in to GHCR`).not.toContain("docker login");
      expect(body, `${jobName} must not push images`).not.toMatch(/push=true|push:\s*true/);
      expect(body, `${jobName} must not create manifests`).not.toContain("imagetools create");
      expect(body, `${jobName} must not attest`).not.toContain("actions/attest");
      expect(body, `${jobName} must not create releases`).not.toContain("gh release create");
      expect(body, `${jobName} must not push git tags`).not.toContain("git push");
    }

    const dryContainers = jobs.get("build-containers-dry-run") ?? "";
    expect(dryContainers).not.toBe("");
    const dryContainersIf = extractJobIf(dryContainers);
    expect(evalJobIf(dryContainersIf, { dryRun: false, needs: allSuccess })).toBe(false);
    expect(evalJobIf(dryContainersIf, { dryRun: true, needs: allSuccess })).toBe(true);
    expect(evalJobIf(dryContainersIf, { dryRun: true, cancelled: true, needs: allSuccess })).toBe(
      false,
    );
    expect(
      evalJobIf(dryContainersIf, {
        dryRun: true,
        needs: { ...allSuccess, "release-preflight": "failure" },
      }),
    ).toBe(false);
    expect(parsePermissions(dryContainers, 4)).toEqual({ contents: "read" });
    expect(dryContainers).toContain("push: false");
    expect(dryContainers).toContain("load: true");
    expect(dryContainers).toContain("cache-from:");
    expect(dryContainers).not.toContain("cache-to:");
    expect(dryContainers).toMatch(/platform: linux\/amd64[\s\S]*?runner: ubuntu-latest/);
    expect(dryContainers).toMatch(/platform: linux\/arm64[\s\S]*?runner: ubuntu-24\.04-arm/);
    expect(dryContainers).toContain("dockerfile: ./Dockerfile");
    expect(dryContainers).toContain("dockerfile: ./Dockerfile.worker");
    expect(dryContainers).toMatch(
      /tags: wssp-dry-run-\$\{\{ matrix\.name \}\}-\$\{\{ matrix\.arch \}\}:\$\{\{ github\.sha \}\}/,
    );
    expect(dryContainers).toMatch(
      /image-ref: wssp-dry-run-\$\{\{ matrix\.name \}\}-\$\{\{ matrix\.arch \}\}:\$\{\{ github\.sha \}\}/,
    );

    const dryCli = jobs.get("stage-cli-dry-run") ?? "";
    expect(dryCli).not.toBe("");
    const dryCliIf = extractJobIf(dryCli);
    expect(evalJobIf(dryCliIf, { dryRun: false, needs: allSuccess })).toBe(false);
    expect(evalJobIf(dryCliIf, { dryRun: true, needs: allSuccess })).toBe(true);
    expect(evalJobIf(dryCliIf, { dryRun: true, cancelled: true, needs: allSuccess })).toBe(false);
    expect(
      evalJobIf(dryCliIf, {
        dryRun: true,
        needs: { ...allSuccess, "build-containers-dry-run": "failure" },
      }),
    ).toBe(false);
    expect(parsePermissions(dryCli, 4)).toEqual({ contents: "read" });
    expect(dryCli).not.toContain("GH_TOKEN");
    expect(dryCli).toContain("--steps=check");
    expect(dryCli).not.toContain("--steps=upload");
    expect(dryCli).not.toContain("--steps=release");
    expect(dryCli).toContain("sh scripts/release/check-cli-artifacts.sh apps/cli/artifacts");
    expect(dryCli).toContain("apps/cli/artifacts/wssp-*.tar.xz");
    expect(dryCli).toContain("apps/cli/artifacts/wssp-*.zip");
    expect(dryCli).toContain("apps/cli/artifacts/wssp-installer.ps1");
    expect(dryCli).toContain("apps/cli/artifacts/wssp.rb");
    expect(dryCli).toContain("apps/cli/artifacts/sha256.sum");
    expect(dryCli).toContain("apps/cli/artifacts/dist-manifest.json");
    expect(dryCli).toContain(
      "sh scripts/release/check-homebrew-formula.sh apps/cli/artifacts/wssp.rb",
    );
    expect(dryCli).toMatch(/retention-days:\s*7\b/);

    for (const sharedCliJob of [
      "plan-cli-release",
      "build-cli-local-artifacts",
      "build-cli-global-artifacts",
    ]) {
      const body = jobs.get(sharedCliJob) ?? "";
      const uploads = [
        ...body.matchAll(
          /^\s*- (?:name: [^\n]+\n\s+)?uses: actions\/upload-artifact@[0-9a-f]{40}[^\n]*\n([\s\S]*?)(?=^\s*- |(?![\s\S]))/gm,
        ),
      ];
      expect(uploads.length, `${sharedCliJob} upload steps`).toBeGreaterThan(0);
      for (const [, block] of uploads) {
        expect(block, `${sharedCliJob} dry-run retention`).toMatch(
          /retention-days:\s*\$\{\{\s*inputs\.dry_run && 7 \|\| 0\s*\}\}/,
        );
      }
    }

    const summary = jobs.get("release-summary") ?? "";
    expect(summary).not.toBe("");
    const summaryIf = extractJobIf(summary);
    const realOk = {
      validate: "success",
      "build-containers-dry-run": "skipped",
      "stage-cli-dry-run": "skipped",
      "draft-cli-release": "success",
      "stage-containers": "success",
      "publish-containers": "success",
      "publish-cli-release": "success",
      "publish-homebrew-formula": "success",
    };
    const dryOk = {
      validate: "success",
      "build-containers-dry-run": "success",
      "stage-cli-dry-run": "success",
      "draft-cli-release": "skipped",
      "stage-containers": "skipped",
      "publish-containers": "skipped",
      "publish-cli-release": "skipped",
      "publish-homebrew-formula": "skipped",
    };
    expect(evalJobIf(summaryIf, { dryRun: false, needs: realOk })).toBe(true);
    expect(evalJobIf(summaryIf, { dryRun: false, cancelled: true, needs: realOk })).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: false,
        needs: { ...realOk, "publish-cli-release": "failure" },
      }),
    ).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: false,
        needs: { ...realOk, "build-containers-dry-run": "success" },
      }),
    ).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: false,
        needs: { ...realOk, "publish-homebrew-formula": "failure" },
      }),
    ).toBe(false);
    expect(evalJobIf(summaryIf, { dryRun: true, needs: dryOk })).toBe(true);
    expect(evalJobIf(summaryIf, { dryRun: true, cancelled: true, needs: dryOk })).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: true,
        needs: { ...dryOk, "stage-cli-dry-run": "failure" },
      }),
    ).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: true,
        needs: { ...dryOk, "publish-containers": "success" },
      }),
    ).toBe(false);
    expect(
      evalJobIf(summaryIf, {
        dryRun: true,
        needs: { ...dryOk, "publish-homebrew-formula": "success" },
      }),
    ).toBe(false);
    expect(summary).toContain("DRY RUN");
  });

  it("gives the install command for https and plain-http (loopback) origins", () => {
    expect(installCommand(`${ORIGIN}/`)).toBe(
      `curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 ${ORIGIN}/install.sh | sh`,
    );
    expect(installCommand("http://localhost:3000")).toBe(
      "curl -fsSL --max-time 120 http://localhost:3000/install.sh | sh",
    );
  });

  it("gives the Windows install command", () => {
    expect(windowsInstallCommand(`${ORIGIN}/`)).toBe(`irm ${ORIGIN}/install.ps1 | iex`);
  });

  it("serves a Windows installer that verifies this version's zip before using it", () => {
    const text = windowsInstallScript(`${ORIGIN}`, `${RELEASE}/`, COMMIT);
    expect(text).toContain(`$WsspVersion = '${SERVER_VERSION}'`);
    expect(text).toContain(`$WsspReleaseUrl = '${RELEASE}'`);
    expect(text).toContain(`$WsspOrigin = '${ORIGIN}'`);
    expect(text).toContain(`$WsspSourceRev = '${COMMIT}'`);
    expect(text).toContain(`$WsspTarget = '${CLI_WINDOWS_TARGET}'`);
    expect(text).toContain(`irm ${ORIGIN}/install.ps1 | iex`);
    // One script block: a download cut short does not parse and runs nothing. Failures throw.
    const lines = text.trimEnd().split("\n");
    expect(lines.filter((l) => !l.startsWith("#"))[0]).toBe("& {");
    expect(lines.at(-1)).toBe("}");
    expect(text).not.toMatch(/^\s*exit\b/m);
    // https only, redirects followed by hand, bounded downloads.
    expect(text).toContain("$request.AllowAutoRedirect = $false");
    expect(text).toContain("StartsWith('https://'");
    expect(text).toContain("268435456");
    const code = lines.filter((l) => !l.trimStart().startsWith("#")).join("\n");
    expect(code).not.toMatch(/Invoke-WebRequest|Invoke-RestMethod|iwr |Start-BitsTransfer/);
    // The checksum is compared before the zip is opened, the layout before it is expanded,
    // and the version before the binary is installed.
    const order = [
      "Get-FileHash -Algorithm SHA256",
      "if ($actual -ne $expected)",
      "[IO.Compression.ZipFile]::OpenRead($zip)",
      "Expand-Archive -LiteralPath $zip",
      "& $binary --version",
      `if ($version -cne "wssp $WsspVersion")`,
      "Move-Item -LiteralPath $binary -Destination $installed",
    ].map((needle) => text.indexOf(needle));
    // The previous wssp.exe is moved aside, restored if the new one cannot be moved in, and
    // removed only after it is in place.
    const replace = [
      "Move-Item -LiteralPath $installed -Destination $old",
      "Move-Item -LiteralPath $binary -Destination $installed",
      "Move-Item -LiteralPath $old -Destination $installed",
      "The previous wssp.exe was kept.",
      "if ($old) { Remove-Item -LiteralPath $old -Force",
    ].map((needle) => text.indexOf(needle));
    expect(replace.every((i) => i > 0)).toBe(true);
    expect([...replace].sort((a, b) => a - b)).toEqual(replace);
    // One absolute deadline per download: every request gets only the rest of the budget, and
    // it is checked after the response, per read and at the end.
    expect(text).toContain("$deadline = [DateTime]::UtcNow.AddMinutes(15)");
    expect(text.match(/if \(\$left -le 0\) \{ throw \$late \}/g)).toHaveLength(2);
    expect(text).toContain(
      "if ($body.CanTimeout) { $body.ReadTimeout = [int][Math]::Min(60000, $left) }",
    );
    expect(text).toContain("$request.Timeout = [int]$left");
    expect(text).toContain("$request.ReadWriteTimeout = [int][Math]::Min(60000, $left)");
    expect(
      text.match(/if \(\[DateTime\]::UtcNow -gt \$deadline\) \{ throw \$late \}/g),
    ).toHaveLength(3);
    // Installs are serialized; old copies are cleaned only while a wssp.exe is in place; a
    // failed rollback names where the previous wssp.exe is.
    expect(text).toContain("[IO.FileShare]::None");
    expect(text).toContain("another wssp install is running");
    expect(text).toMatch(
      /if \(Test-Path -LiteralPath \(Join-Path \$dir 'wssp\.exe'\) -PathType Leaf\) \{\n\s+Get-ChildItem -LiteralPath \$dir -Filter '\.wssp-old\.\*'/,
    );
    expect(text).toContain("Your previous wssp.exe is kept as $($old): rename it to wssp.exe.");
    expect(text.indexOf("$lock.Dispose()")).toBeGreaterThan(
      text.indexOf("Move-Item -LiteralPath $binary"),
    );
    expect(order.every((i) => i > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(text).toContain("if ($seen -ne 1 -or $found -ne 1)");
    expect(text).toContain("^[0-9a-fA-F]{64}$");
    expect(text).toContain("$_ -match '^[\\\\/]'");
    expect(text).toContain("'(^|[\\\\/])\\.\\.([\\\\/]|$)'");
    expect(text).toContain("-split '\\s+'");
    // The next step is the user login; hosts are Linux-only.
    expect(text).toContain(`login --server '$WsspOrigin'`);
    expect(text).toContain("Hosts (machines that run sandboxes) need Linux in this version.");
    expect(text).not.toContain("host enroll");
  });

  it.skipIf(!has("pwsh"))("parses as PowerShell", () => {
    const file = join(mkdtempSync(join(tmpdir(), "wssp-ps1-")), "install.ps1");
    writeFileSync(file, windowsInstallScript(ORIGIN, RELEASE, COMMIT));
    const parse = spawnSync(
      "pwsh",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        // -Command takes the rest of the line as script text: the path travels in the environment.
        "$ErrorActionPreference = 'Stop'; $e = $null; $t = $null; [Management.Automation.Language.Parser]::ParseFile($env:WSSP_PS1, [ref]$t, [ref]$e) | Out-Null; if ($e.Count) { $e | ForEach-Object { $_.Message }; exit 1 }; 'parsed'",
      ],
      { encoding: "utf8", env: { ...process.env, WSSP_PS1: file } },
    );
    expect(parse.stdout).toContain("parsed");
    expect(parse.status, `${parse.stdout}${parse.stderr}`).toBe(0);
  });

  it("refuses to embed a value that could leave the PowerShell quotes", () => {
    for (const bad of [
      "https://x.example/'; Remove-Item",
      "https://x.example/$(calc)",
      "https://x.example/`n",
    ]) {
      expect(() => windowsInstallScript(bad, RELEASE)).toThrow(/refusing to embed/);
      expect(() => windowsInstallScript(ORIGIN, bad)).toThrow(/refusing to embed/);
    }
    expect(windowsInstallScript(ORIGIN, RELEASE, "not-a-commit")).toContain("$WsspSourceRev = ''");
  });
});

describe("install routes", () => {
  it("serves the script from the canonical origin, not request headers, uncached", async () => {
    const app = new Hono();
    registerInstallRoutes(app, { releaseBaseUrl: RELEASE, commit: COMMIT });
    const response = await app.request("/install.sh", {
      headers: { host: "evil.example", "x-forwarded-host": "evil.example" },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/x-shellscript; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("no-store");
    const text = await response.text();
    expect(text).toBe(installScript(ORIGIN, RELEASE, COMMIT));
    expect(text).not.toContain("evil.example");

    const ps1 = await app.request("/install.ps1", { headers: { host: "evil.example" } });
    expect(ps1.status).toBe(200);
    expect(ps1.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const windows = await ps1.text();
    expect(windows).toBe(windowsInstallScript(ORIGIN, RELEASE, COMMIT));
    expect(windows).not.toContain("evil.example");
  });

  it("defaults to this version's GitHub Release", async () => {
    const app = new Hono();
    registerInstallRoutes(app);
    const text = await (await app.request("/install.sh")).text();
    expect(text).toContain(`WSSP_RELEASE_URL='${defaultCliReleaseBaseUrl()}'`);
    expect(text).toContain("WSSP_SOURCE_REV=''");
  });
});

// ── Behaviour ────────────────────────────────────────────────────────────────

type Fixture = {
  /** Rewrite sha256.sum (null: no sha256.sum). */
  sums?: (lines: string[], digest: string, archive: string) => string | null;
  /** Replace the archive after its checksum was taken. */
  corrupt?: boolean;
  /** Build the archive's tree in `root` (default: wssp-<target>/wssp + README). */
  tree?: (root: string, target: string) => void;
  /** What the binary prints for --version (default "wssp <SERVER_VERSION>"). */
  version?: string;
  /** Exit status of the binary (default 0). */
  binaryStatus?: number;
};
/** `rootOwns`: with `uid: 0`, a stub `ls` reports root as the owner of the real user's files. */
type Machine = { os?: string; arch?: string; uid?: number; rootOwns?: boolean };
type Run = {
  machine?: Machine;
  fixture?: Fixture;
  shell?: string[];
  args?: string[];
  /** Directories on PATH before the stubs and the system (e.g. a stale wssp). */
  pathBefore?: (dir: string) => string[];
  /** Prepare HOME (e.g. an existing install). */
  prepare?: (home: string) => void;
  /** Replace the default PATH tail (/usr/bin:/bin), e.g. to hide tools. */
  systemPath?: (dir: string) => string;
  script?: string;
  env?: Record<string, string>;
  /** Run with no USER in the environment at all. */
  unsetUser?: boolean;
};

const work = mkdtempSync(join(tmpdir(), "wssp-install-test-"));
afterAll(() => {
  execFileSync("rm", ["-rf", work]);
});

function binaryScript(version: string, status = 0) {
  return `#!/bin/sh\necho '${version}'\nexit ${status}\n`;
}

let runs = 0;
function run(opts: Run = {}) {
  const { machine = {}, fixture = {} } = opts;
  const dir = join(work, `run-${++runs}`);
  const home = join(dir, "home");
  const stubs = join(dir, "stubs");
  const release = join(dir, "release");
  const log = join(dir, "log");
  for (const d of [home, stubs, release]) mkdirSync(d, { recursive: true });
  // Node's umask may leave these group-writable, which the installer refuses for any parent.
  for (const d of [dir, home]) chmodSync(d, 0o755);
  writeFileSync(log, "");
  opts.prepare?.(home);

  const arch = machine.arch ?? "x86_64";
  const suffix = machine.os === "Darwin" ? "apple-darwin" : "unknown-linux-musl";
  const target = /^(aarch64|arm64)$/.test(arch) ? `aarch64-${suffix}` : `x86_64-${suffix}`;
  const archive = `wssp-${target}.tar.xz`;
  const tree = join(release, "tree");
  mkdirSync(tree);
  const build =
    fixture.tree ??
    ((root: string, t: string) => {
      mkdirSync(join(root, `wssp-${t}`));
      writeFileSync(
        join(root, `wssp-${t}/wssp`),
        binaryScript(fixture.version ?? `wssp ${SERVER_VERSION}`, fixture.binaryStatus),
        { mode: 0o755 },
      );
      writeFileSync(join(root, `wssp-${t}/README.md`), "readme\n");
    });
  build(tree, target);
  const members = readdirSync(tree);
  execFileSync("tar", ["-cJf", join(release, archive), ...members], { cwd: tree });
  const digest = createHash("sha256")
    .update(readFileSync(join(release, archive)))
    .digest("hex");
  if (fixture.corrupt) writeFileSync(join(release, archive), "tampered");
  const lines = [`${"1".repeat(64)}  source.tar.gz`, `${digest}  ${archive}`];
  const sums = fixture.sums ? fixture.sums(lines, digest, archive) : `${lines.join("\n")}\n`;
  if (sums !== null) writeFileSync(join(release, "sha256.sum"), sums);

  const stub = (name: string, body: string) =>
    writeFileSync(join(stubs, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  // curl ... -o DEST URL: serve RELEASE/<name> from the fixture directory, 22 when missing.
  stub(
    "curl",
    `echo "curl $*" >> '${log}'
dest=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in -o) dest=$2; shift ;; *) url=$1 ;; esac
  shift
done
case "$url" in '${RELEASE}/'*) ;; *) exit 22 ;; esac
src='${release}'/\${url##*/}
[ -f "$src" ] || exit 22
cp "$src" "$dest"`,
  );
  stub("uname", `case "$1" in -s) echo '${machine.os ?? "Linux"}' ;; -m) echo '${arch}' ;; esac`);
  if (machine.uid !== undefined) {
    const real = execFileSync("sh", ["-c", "command -v id"], { encoding: "utf8" }).trim();
    stub("id", `if [ "$1" = -u ]; then echo ${machine.uid}; else exec '${real}' "$@"; fi`);
  }
  if (machine.rootOwns) {
    const ls = execFileSync("sh", ["-c", "command -v ls"], { encoding: "utf8" }).trim();
    const uid = execFileSync("id", ["-u"], { encoding: "utf8" }).trim();
    stub("ls", `'${ls}' "$@" | awk '$3 == "${uid}" { $3 = 0 } { print }'`);
  }

  const before = opts.pathBefore?.(dir) ?? [];
  const tail = opts.systemPath?.(dir) ?? "/usr/bin:/bin";
  const result = spawnSync(
    opts.shell?.[0] ?? "sh",
    [...(opts.shell?.slice(1) ?? []), "-s", "--", ...(opts.args ?? [])],
    {
      input: opts.script ?? installScript(ORIGIN, RELEASE),
      encoding: "utf8",
      env: Object.fromEntries(
        Object.entries({
          HOME: home,
          PATH: [...before, stubs, tail].join(":"),
          USER: "tester",
          ...opts.env,
        }).filter(([k]) => !(opts.unsetUser && k === "USER")),
      ),
    },
  );
  const installed = join(home, ".local/bin/wssp");
  const binDir = join(home, ".local/bin");
  return {
    home,
    status: result.status,
    stdout: result.stdout,
    output: `${result.stdout}${result.stderr}`,
    calls: readFileSync(log, "utf8"),
    installed: existsSync(installed) ? installed : null,
    leftovers: existsSync(binDir) ? readdirSync(binDir).filter((f) => f.startsWith(".wssp-")) : [],
  };
}

function refused(out: ReturnType<typeof run>, message: RegExp) {
  expect(out.status).not.toBe(0);
  expect(out.output).toMatch(message);
  expect(out.installed).toBeNull();
  expect(out.leftovers).toEqual([]);
}

const canRun = has("xz") && has("tar") && has("awk") && has("sha256sum");

describe.skipIf(!canRun)("install.sh behaviour", () => {
  it("installs the verified binary into ~/.local/bin and prints the next steps", () => {
    for (const shell of [["sh"], ["dash"], ["busybox", "sh"]].filter(([s]) => s && has(s))) {
      const out = run({ shell });
      expect(out.output).toContain("checksum verified");
      expect(out.status).toBe(0);
      expect(out.installed).not.toBeNull();
      expect(execFileSync(out.installed ?? "", ["--version"], { encoding: "utf8" })).toBe(
        `wssp ${SERVER_VERSION}\n`,
      );
      expect(out.leftovers).toEqual([]);
      expect(out.calls).toContain(`${RELEASE}/sha256.sum`);
      expect(out.calls).toContain("curl --proto =https --tlsv1.2 ");
      // Every download is bounded: a stalled mirror fails instead of hanging the install.
      for (const flag of [
        "--connect-timeout 30",
        "--speed-limit 1024 --speed-time 60",
        "--max-time 900",
      ])
        expect(out.calls).toContain(flag);
      // Not on PATH: the steps say how to add it and use the full path.
      const bin = join(out.home, ".local/bin");
      expect(out.stdout).toContain(`export PATH='${bin}':"$PATH"`);
      expect(out.stdout).toContain(`'${bin}/wssp' login --server '${ORIGIN}'`);
      expect(out.stdout).toContain(`'${bin}/wssp' host enroll --slug my-host --server '${ORIGIN}'`);
      expect(out.stdout).toMatch(
        new RegExp(`sudo '${bin}/wssp' host guard install --daemon-user '[^']+'`),
      );
      expect(out.stdout).toContain(`'${bin}/wssp' host run`);
    }
  });

  it("picks the archive for the machine's architecture", () => {
    for (const [arch, target] of [
      ["x86_64", "x86_64-unknown-linux-musl"],
      ["amd64", "x86_64-unknown-linux-musl"],
      ["aarch64", "aarch64-unknown-linux-musl"],
      ["arm64", "aarch64-unknown-linux-musl"],
    ]) {
      const out = run({ machine: { arch } });
      expect(out.status).toBe(0);
      expect(out.calls).toContain(`${RELEASE}/wssp-${target}.tar.xz`);
    }
  });

  it("installs the macOS build on a Mac and offers only the user login (hosts are Linux-only)", () => {
    for (const [arch, target] of [
      ["arm64", "aarch64-apple-darwin"],
      ["x86_64", "x86_64-apple-darwin"],
    ]) {
      const out = run({ machine: { os: "Darwin", arch } });
      expect(out.status, out.output).toBe(0);
      expect(out.output).toContain("checksum verified");
      expect(out.calls).toContain(`${RELEASE}/wssp-${target}.tar.xz`);
      expect(out.calls).not.toContain("linux-musl");
      expect(out.installed).not.toBeNull();
      const bin = join(out.home, ".local/bin");
      expect(out.stdout).toContain(`'${bin}/wssp' login --server '${ORIGIN}'`);
      expect(out.stdout).toContain("Hosts (machines that run sandboxes) need Linux");
      expect(out.stdout).not.toContain("host enroll");
      expect(out.stdout).not.toContain("guard install");
      expect(out.stdout).not.toContain("host run");
    }
  });

  it("uses bare wssp when the install directory is on PATH, and replaces an old binary", () => {
    const out = run({
      prepare: (home) => {
        mkdirSync(join(home, ".local/bin"), { recursive: true, mode: 0o755 });
        writeFileSync(join(home, ".local/bin/wssp"), binaryScript("wssp 0.0.1"), { mode: 0o755 });
      },
      pathBefore: (dir) => [join(dir, "home/.local/bin")],
    });
    expect(out.status).toBe(0);
    expect(execFileSync(out.installed ?? "", ["--version"], { encoding: "utf8" })).toBe(
      `wssp ${SERVER_VERSION}\n`,
    );
    expect(out.stdout).not.toContain("export PATH");
    expect(out.stdout).toContain(`  wssp login --server '${ORIGIN}'`);
  });

  it("warns about another wssp earlier on PATH", () => {
    const out = run({
      pathBefore: (dir) => {
        mkdirSync(join(dir, "old"));
        writeFileSync(join(dir, "old/wssp"), binaryScript("wssp 0.0.1"), { mode: 0o755 });
        return [join(dir, "old"), join(dir, "home/.local/bin")];
      },
    });
    expect(out.status).toBe(0);
    expect(out.output).toMatch(/warning: .*\/old\/wssp comes first on your PATH/);
    expect(out.stdout).toContain(`'${join(out.home, ".local/bin/wssp")}' login`);
  });

  it("replaces a symlink at the install path with the binary itself", () => {
    const out = run({
      prepare: (home) => {
        mkdirSync(join(home, ".local/bin"), { recursive: true, mode: 0o755 });
        writeFileSync(join(home, "elsewhere"), "keep\n");
        symlinkSync(join(home, "elsewhere"), join(home, ".local/bin/wssp"));
      },
    });
    expect(out.status).toBe(0);
    expect(readFileSync(join(out.home, "elsewhere"), "utf8")).toBe("keep\n");
    expect(execFileSync(out.installed ?? "", ["--version"], { encoding: "utf8" })).toContain(
      SERVER_VERSION,
    );
  });

  it("refuses root without --install-dir, and installs for root into an explicit one", () => {
    refused(run({ machine: { uid: 0 } }), /not as root/);
    const out = run({ machine: { uid: 0 }, args: ["--install-dir", join(work, `root-${runs}`)] });
    // The guard refuses --daemon-user root: a root install names the daemon's user instead.
    const rootDir = join(work, `rootok-${runs}`);
    const rootOk = run({ machine: { uid: 0, rootOwns: true }, args: ["--install-dir", rootDir] });
    expect(rootOk.status).toBe(0);
    expect(existsSync(join(rootDir, "wssp"))).toBe(true);
    expect(rootOk.stdout).toContain(
      `sudo '${rootDir}/wssp' host guard install --daemon-user "$USER"`,
    );
    expect(rootOk.stdout).toContain("not root");
    // Minimal containers run as root without USER: the hint still prints, under `set -u`.
    const noUserDir = join(work, `rootnouser-${runs}`);
    const noUser = run({
      machine: { uid: 0, rootOwns: true },
      args: ["--install-dir", noUserDir],
      env: { USER: "" },
      unsetUser: true,
    });
    expect(noUser.status).toBe(0);
    expect(noUser.stdout).toContain("the shell fills in $USER");
    expect(noUser.stdout).toContain("host run");
    // The stub says uid 0, but the directory belongs to the real user: the owner check refuses.
    expect(out.status).not.toBe(0);
    const realOwner = execFileSync("id", ["-un"], { encoding: "utf8" }).trim();
    const realUid = execFileSync("id", ["-u"], { encoding: "utf8" }).trim();
    expect(out.output).toContain(
      `belongs to another user (owner ${realOwner}, uid ${realUid}); pass --install-dir with a directory you own.`,
    );
    const dir = join(work, `own-${runs}`);
    const ok = run({ args: [`--install-dir=${dir}`] });
    expect(ok.status).toBe(0);
    expect(existsSync(join(dir, "wssp"))).toBe(true);
    expect(ok.stdout).toContain(`sudo '${dir}/wssp' host guard install`);
  });

  it("refuses an install directory under a parent other users can change, not under sticky /tmp", () => {
    // `work` is a private directory in the sticky, world-writable /tmp: allowed.
    const fine = join(work, `fine-${runs}/bin`);
    expect(run({ args: ["--install-dir", fine] }).status).toBe(0);
    const open = join(work, `open-${runs}`);
    mkdirSync(join(open, "bin"), { recursive: true });
    chmodSync(open, 0o777);
    chmodSync(join(open, "bin"), 0o755);
    const out = run({ args: ["--install-dir", join(open, "bin")] });
    expect(out.status).not.toBe(0);
    expect(out.output).toMatch(/other users can write to .*open-/);
    expect(existsSync(join(open, "bin/wssp"))).toBe(false);
  });

  it("installs into a directory whose name holds a backslash or spaces", () => {
    const odd = join(work, `odd-${runs}/a\\b c`);
    const out = run({ args: ["--install-dir", odd] });
    expect(out.output).toContain("checksum verified");
    expect(out.status).toBe(0);
    expect(existsSync(join(odd, "wssp"))).toBe(true);
    expect(out.stdout).toContain(`sudo '${odd}/wssp' host guard install`);
  });

  it("refuses an install directory that is relative, quoted or writable by others", () => {
    refused(run({ args: ["--install-dir", "relative/bin"] }), /must be an absolute path/);
    refused(run({ args: ["--install-dir", join(work, "it's")] }), /must not contain quotes/);
    for (const [mode, lsMode] of [
      [0o775, "drwxrwxr-x"],
      [0o757, "drwxr-xrwx"],
    ] as const) {
      const shared = join(work, `shared-${runs}`);
      mkdirSync(shared);
      chmodSync(shared, mode);
      const out = run({ args: ["--install-dir", shared] });
      expect(out.status).not.toBe(0);
      expect(out.output).toContain(
        `'${shared}' is writable by other users (mode ${lsMode}), so another user could swap the wssp binary while it is installed. Fix it with: chmod go-w '${shared}'  (or pass --install-dir <a directory only you can write>)`,
      );
      expect(execFileSync("ls", ["-ld", shared], { encoding: "utf8" })).toMatch(
        new RegExp(`^${lsMode}`),
      );
      expect(existsSync(join(shared, "wssp"))).toBe(false);
    }
    refused(run({ args: ["--bogus"] }), /unknown option --bogus/);
    refused(run({ env: { HOME: "" } }), /set HOME/);
  });

  it("refuses a checksum mismatch, and leaves nothing behind", () => {
    refused(run({ fixture: { corrupt: true } }), /checksum mismatch/);
  });

  it("refuses a missing, ambiguous or malformed sha256.sum entry", () => {
    refused(run({ fixture: { sums: () => null } }), /could not download .*sha256\.sum.*published/);
    refused(run({ fixture: { sums: (lines) => `${lines[0]}\n` } }), /no single valid checksum/);
    refused(
      run({ fixture: { sums: (lines) => `${lines.join("\n")}\n${lines[1]}\n` } }),
      /no single valid checksum/,
    );
    refused(
      run({ fixture: { sums: (_l, d, a) => `${d.slice(0, 63)}g  ${a}\n` } }),
      /no single valid checksum/,
    );
    refused(
      run({ fixture: { sums: (_l, d, a) => `${d.slice(0, 60)}  ${a}\n` } }),
      /no single valid checksum/,
    );
    refused(
      run({ fixture: { sums: (_l, d, a) => `${d}  ${a} extra\n` } }),
      /no single valid checksum/,
    );
  });

  it("accepts binary-mode, CRLF and upper-case entries", () => {
    expect(run({ fixture: { sums: (_l, d, a) => `${d} *${a}\n` } }).status).toBe(0);
    expect(run({ fixture: { sums: (_l, d, a) => `${d.toUpperCase()}  ${a}\r\n` } }).status).toBe(0);
  });

  it("refuses an archive with the wrong layout, links or a wrong version", () => {
    refused(
      run({
        fixture: {
          tree: (root, t) => {
            mkdirSync(join(root, `wssp-${t}`));
            writeFileSync(join(root, `wssp-${t}/README.md`), "no binary\n");
          },
        },
      }),
      /layout of a wssp release/,
    );
    refused(
      run({
        fixture: {
          tree: (root, t) => {
            mkdirSync(join(root, `wssp-${t}`));
            writeFileSync(join(root, `wssp-${t}/wssp`), binaryScript(`wssp ${SERVER_VERSION}`), {
              mode: 0o755,
            });
            writeFileSync(join(root, "evil"), "outside\n");
          },
        },
      }),
      /layout of a wssp release/,
    );
    refused(
      run({
        fixture: {
          tree: (root, t) => {
            mkdirSync(join(root, `wssp-${t}`));
            writeFileSync(join(root, "real"), binaryScript(`wssp ${SERVER_VERSION}`), {
              mode: 0o755,
            });
            symlinkSync("../real", join(root, `wssp-${t}/wssp`));
          },
        },
      }),
      /layout of a wssp release|does not contain the wssp binary/,
    );
    refused(run({ fixture: { version: "wssp 0.0.1" } }), /reports "wssp 0\.0\.1", not wssp/);
    refused(run({ fixture: { binaryStatus: 1 } }), /does not run on this machine/);
    // A binary that never stops printing is cut off by the output bound, not waited on.
    refused(
      run({
        fixture: {
          tree: (root, t) => {
            mkdirSync(join(root, `wssp-${t}`));
            writeFileSync(
              join(root, `wssp-${t}/wssp`),
              `#!/bin/sh\nwhile :; do echo "wssp ${SERVER_VERSION}"; done\n`,
              { mode: 0o755 },
            );
          },
        },
      }),
      /does not run on this machine/,
    );
  });

  it("refuses non-Linux systems and unknown architectures, naming the source build", () => {
    refused(run({ machine: { os: "FreeBSD" } }), /runs on Linux, macOS and Windows/);
    refused(
      run({ machine: { os: "MINGW64_NT-10.0" } }),
      new RegExp(`On Windows, run in PowerShell: irm ${ORIGIN}/install\\.ps1 \\| iex`),
    );
    refused(run({ machine: { arch: "riscv64" } }), /no wssp release binary for riscv64.*apps\/cli/);
    const pinned = run({
      machine: { arch: "riscv64" },
      script: installScript(ORIGIN, RELEASE, COMMIT),
    });
    refused(
      pinned,
      new RegExp(`cargo install --git ${CLI_REPOSITORY} --rev ${COMMIT} --locked wssp`),
    );
  });

  it("refuses a directory at the install path", () => {
    const out = run({
      prepare: (home) => mkdirSync(join(home, ".local/bin/wssp"), { recursive: true, mode: 0o755 }),
    });
    expect(out.status).not.toBe(0);
    expect(out.output).toMatch(/is a directory/);
    expect(readdirSync(join(out.home, ".local/bin/wssp"))).toEqual([]);
    expect(out.leftovers).toEqual([]);
  });

  it("refuses to run without a SHA-256 tool or xz, before downloading", () => {
    const minimal = (missing: string[]) => (dir: string) => {
      const bin = join(dir, "minbin");
      mkdirSync(bin, { recursive: true });
      for (const tool of [
        "awk",
        "cat",
        "chmod",
        "cp",
        "cut",
        "id",
        "ls",
        "mkdir",
        "mktemp",
        "mv",
        "rm",
        "sed",
        "tar",
        "xz",
        "sha256sum",
        "env",
      ]) {
        if (missing.includes(tool)) continue;
        const real = execFileSync("sh", ["-c", `command -v ${tool}`], { encoding: "utf8" }).trim();
        symlinkSync(real, join(bin, tool));
      }
      return bin;
    };
    const noHash = run({ systemPath: minimal(["sha256sum"]), shell: ["/bin/sh"] });
    refused(noHash, /no SHA-256 tool/);
    expect(noHash.calls).toBe("");
    const noXz = run({ systemPath: minimal(["xz"]), shell: ["/bin/sh"] });
    refused(noXz, /xz is needed/);
    expect(noXz.calls).toBe("");
    // macOS's tar reads xz itself: no xz needed there (this test's GNU tar still needs one
    // to unpack, so only the up-front check is shown to pass).
    const macNoXz = run({
      machine: { os: "Darwin", arch: "arm64" },
      systemPath: minimal(["xz"]),
      shell: ["/bin/sh"],
    });
    expect(macNoXz.output).not.toMatch(/xz is needed/);
    expect(macNoXz.calls).toContain("wssp-aarch64-apple-darwin.tar.xz");
  });

  it("runs nothing when the download is cut short", () => {
    const full = installScript(ORIGIN, RELEASE);
    const cuts = [0.3, 0.6, 0.9].map((f) => Math.floor(full.length * f));
    cuts.push(full.lastIndexOf('main "$@"') + 'main "$@"'.length, full.lastIndexOf("}"));
    for (const cut of cuts) {
      const out = run({ script: full.slice(0, cut) });
      expect(out.status).not.toBe(0);
      expect(out.calls).toBe("");
      expect(out.installed).toBeNull();
    }
  });
});

// ── The release gate (scripts/release/check-cli-artifacts.sh) ───────────────

describe.skipIf(!canRun || !has("zip") || !has("unzip"))("check-cli-artifacts.sh", () => {
  const checker = join(repoRoot, "scripts/release/check-cli-artifacts.sh");
  let n = 0;
  function release(
    edit: (lines: string[], dir: string) => string | null = (l) => `${l.join("\n")}\n\n`,
    extra = false,
    windowsMembers: string[] | null = null,
    installer = true,
  ) {
    const dir = join(work, `gate-${++n}`);
    mkdirSync(dir, { recursive: true });
    const lines: string[] = [];
    for (const target of CLI_RELEASE_TARGETS) {
      const tree = join(dir, `tree-${target}`);
      mkdirSync(join(tree, `wssp-${target}`), { recursive: true });
      writeFileSync(join(tree, `wssp-${target}/wssp`), binaryScript(`wssp ${SERVER_VERSION}`), {
        mode: 0o755,
      });
      const archive = `wssp-${target}.tar.xz`;
      const members = [`wssp-${target}`];
      if (extra) {
        writeFileSync(join(tree, "outside"), "x\n");
        members.push("outside");
      }
      execFileSync("tar", ["-cJf", join(dir, archive), ...members], { cwd: tree });
      execFileSync("rm", ["-rf", tree]);
      const digest = createHash("sha256")
        .update(readFileSync(join(dir, archive)))
        .digest("hex");
      const line = `${digest}  ${archive}`;
      lines.push(line);
      // Mirror cargo-dist's per-archive .sha256 files with trailing blank lines.
      writeFileSync(join(dir, `${archive}.sha256`), `${line}\n\n`);
    }
    // Windows: cargo-dist's flat zip, and its PowerShell installer.
    const winTree = join(dir, "tree-windows");
    mkdirSync(winTree);
    writeFileSync(join(winTree, "wssp.exe"), "MZ\n");
    writeFileSync(join(winTree, "README.md"), "wssp\n");
    const zip = `wssp-${CLI_WINDOWS_TARGET}.zip`;
    execFileSync("zip", ["-q", join(dir, zip), ...(windowsMembers ?? ["wssp.exe", "README.md"])], {
      cwd: winTree,
    });
    execFileSync("rm", ["-rf", winTree]);
    const zipLine = `${createHash("sha256")
      .update(readFileSync(join(dir, zip)))
      .digest("hex")}  ${zip}`;
    lines.push(zipLine);
    writeFileSync(join(dir, `${zip}.sha256`), `${zipLine}\n\n`);
    if (installer) writeFileSync(join(dir, "wssp-installer.ps1"), "# installer\n");
    const sums = edit(lines, dir);
    if (sums !== null) writeFileSync(join(dir, "sha256.sum"), sums);
    const result = spawnSync("sh", [checker, dir], { encoding: "utf8" });
    return { dir, status: result.status, output: `${result.stdout}${result.stderr}` };
  }

  it("passes a complete release and strips cargo-dist's trailing blank line", () => {
    const out = release();
    expect(out.status).toBe(0);
    expect(readFileSync(join(out.dir, "sha256.sum"), "utf8")).not.toMatch(/\n\n/);
    for (const target of CLI_RELEASE_TARGETS) {
      const content = readFileSync(join(out.dir, `wssp-${target}.tar.xz.sha256`), "utf8");
      expect(content).not.toMatch(/\n\n/);
      expect(content.trimEnd().split("\n")).toHaveLength(1);
    }
    const zipSum = readFileSync(join(out.dir, `wssp-${CLI_WINDOWS_TARGET}.zip.sha256`), "utf8");
    expect(zipSum).not.toMatch(/\n\n/);
    expect(zipSum.trimEnd().split("\n")).toHaveLength(1);
  });

  it("refuses a missing, duplicated, malformed or wrong checksum, or a missing archive", () => {
    expect(release(() => null).output).toMatch(/sha256\.sum is missing/);
    expect(release((l) => `${l[0]}\n`).output).toMatch(/exactly one/);
    expect(release((l) => `${l.join("\n")}\n${l[0]}\n`).output).toMatch(/exactly one/);
    expect(release((l) => `${l[0]}\n${l[1]?.replace(/^./, "z")}\n`).output).toMatch(/exactly one/);
    const wrong = release((l) => `${l[0]}\n${"0".repeat(64)}  ${l[1]?.split("  ")[1]}\n`);
    expect(wrong.status).not.toBe(0);
    const missing = release((l, dir) => {
      execFileSync("rm", [join(dir, `wssp-${CLI_RELEASE_TARGETS[1]}.tar.xz`)]);
      return `${l.join("\n")}\n`;
    });
    expect(missing.output).toMatch(/is missing from the release artifacts/);
    expect(release(undefined, true).output).toMatch(/must hold only wssp-/);
    const tarball = release((l, dir) => {
      writeFileSync(join(dir, "source.tar.gz"), "x\n");
      return `${l.join("\n")}\n`;
    });
    expect(tarball.status).not.toBe(0);
    expect(tarball.output).toMatch(/source\.tar\.gz must not be released/);
    const missingPerArchiveSum = release((l, dir) => {
      execFileSync("rm", [join(dir, `wssp-${CLI_RELEASE_TARGETS[0]}.tar.xz.sha256`)]);
      return `${l.join("\n")}\n`;
    });
    expect(missingPerArchiveSum.status).not.toBe(0);
    expect(missingPerArchiveSum.output).toMatch(/\.sha256 is missing from the release artifacts/);
  });

  it("checks the Windows zip and cargo-dist's PowerShell installer", () => {
    const noZipSum = release((l) => `${l.filter((x) => !x.endsWith(".zip")).join("\n")}\n`);
    expect(noZipSum.output).toMatch(/must name wssp-x86_64-pc-windows-msvc\.zip on exactly one/);
    const nested = release(undefined, false, ["README.md"]);
    expect(nested.output).toMatch(/must hold wssp\.exe once at its root/);
    expect(release(undefined, false, null, false).output).toMatch(/wssp-installer\.ps1 is missing/);
  });
});

// ── The Homebrew formula (scripts/release/homebrew-formula.sh, check-homebrew-formula.sh) ──

describe.skipIf(!canRun)("Homebrew formula", () => {
  const generator = join(repoRoot, "scripts/release/homebrew-formula.sh");
  const checker = join(repoRoot, "scripts/release/check-homebrew-formula.sh");
  const brewTargets = CLI_RELEASE_TARGETS; // the four .tar.xz archives: macOS + Linux
  const VERSION = "1.0.1";

  // Real archives and the sha256.sum a release carries (Windows zip line included).
  function sums() {
    const dir = mkdtempSync(join(work, "brew-"));
    const lines: string[] = [];
    for (const target of brewTargets) {
      const tree = join(dir, `tree-${target}`);
      mkdirSync(join(tree, `wssp-${target}`), { recursive: true });
      writeFileSync(join(tree, `wssp-${target}/wssp`), `wssp ${target}\n`);
      execFileSync("tar", ["-cJf", join(dir, `wssp-${target}.tar.xz`), `wssp-${target}`], {
        cwd: tree,
      });
      const digest = createHash("sha256")
        .update(readFileSync(join(dir, `wssp-${target}.tar.xz`)))
        .digest("hex");
      lines.push(`${digest}  wssp-${target}.tar.xz`);
    }
    lines.push(`${"a".repeat(64)}  wssp-${CLI_WINDOWS_TARGET}.zip`);
    writeFileSync(join(dir, "sha256.sum"), `${lines.join("\n")}\n\n`);
    return { dir, lines };
  }
  const generate = (dir: string, version = VERSION, sumsFile = "sha256.sum") =>
    spawnSync("sh", [generator, version, join(dir, sumsFile)], { encoding: "utf8" });
  const check = (dir: string, formula: string, version = VERSION) =>
    spawnSync("sh", [checker, join(dir, formula), join(dir, "sha256.sum"), version], {
      encoding: "utf8",
    });

  it("pins each macOS and Linux archive of this release by its sha256.sum entry", () => {
    const { dir, lines } = sums();
    const out = generate(dir);
    expect(out.status, out.stderr).toBe(0);
    const formula = out.stdout;
    writeFileSync(join(dir, "wssp.rb"), formula);
    const base = `${CLI_REPOSITORY}/releases/download/v${VERSION}`;
    for (const [i, target] of brewTargets.entries()) {
      const digest = lines[i]?.split("  ")[0] ?? "";
      expect(formula).toContain(`url "${base}/wssp-${target}.tar.xz"\n      sha256 "${digest}"`);
    }
    expect(formula).not.toContain("windows");
    expect(formula).toMatch(/on_macos do\n\s+on_arm do\n\s+url "[^"]+aarch64-apple-darwin/);
    expect(formula).toMatch(/on_linux do\n\s+on_arm do\n\s+url "[^"]+aarch64-unknown-linux-musl/);
    expect(formula).toContain(`version "${VERSION}"`);
    expect(formula).toContain('bin.install "wssp"');
    expect(formula).toContain("wssp login --server");
    expect(formula).toContain("need Linux in this");
    expect(formula).toContain('shell_output("#{bin}/wssp --version")');
    const ok = check(dir, "wssp.rb");
    expect(ok.status, ok.stderr).toBe(0);
    if (has("ruby")) {
      expect(spawnSync("ruby", ["-c", join(dir, "wssp.rb")]).status).toBe(0);
    }
  });

  it("refuses a missing or ambiguous checksum, and a non-SemVer or v-prefixed version", () => {
    const { dir, lines } = sums();
    writeFileSync(join(dir, "short.sum"), `${lines.slice(1).join("\n")}\n`);
    const missing = generate(dir, VERSION, "short.sum");
    expect(missing.status).not.toBe(0);
    expect(missing.stdout).toBe("");
    expect(missing.stderr).toMatch(/no single checksum for wssp-x86_64-unknown-linux-musl/);
    writeFileSync(join(dir, "dup.sum"), `${lines.join("\n")}\n${lines[2]}\n`);
    expect(generate(dir, VERSION, "dup.sum").status).not.toBe(0);
    expect(generate(dir, `v${VERSION}`).stderr).toMatch(/without the v/);
    expect(generate(dir, "1.0").stderr).toMatch(/not a SemVer version/);
  });

  it("refuses a formula with another version, a tampered checksum or an extra URL", () => {
    const { dir } = sums();
    const formula = generate(dir).stdout;
    writeFileSync(join(dir, "wssp.rb"), formula);
    expect(check(dir, "wssp.rb", "1.0.2").stderr).toMatch(/must declare version "1\.0\.2"/);
    writeFileSync(join(dir, "tampered.rb"), formula.replace(/sha256 "[0-9a-f]/, 'sha256 "z'));
    expect(check(dir, "tampered.rb").stderr).toMatch(/but sha256\.sum lists/);
    writeFileSync(
      join(dir, "extra.rb"),
      formula.replace(
        "  def install",
        '  resource "x" do\n    url "https://evil.example/x"\n  end\n\n  def install',
      ),
    );
    expect(check(dir, "extra.rb").stderr).toMatch(/exactly four archive URLs/);
    writeFileSync(join(dir, "empty.rb"), "");
    expect(check(dir, "empty.rb").stderr).toMatch(/missing or empty/);
  });

  it.skipIf(has("ruby"))("requires ruby when REQUIRE_RUBY=1", () => {
    const { dir } = sums();
    writeFileSync(join(dir, "wssp.rb"), generate(dir).stdout);
    const out = spawnSync("sh", [checker, join(dir, "wssp.rb"), join(dir, "sha256.sum"), VERSION], {
      encoding: "utf8",
      env: { ...process.env, REQUIRE_RUBY: "1" },
    });
    expect(out.status).not.toBe(0);
    expect(out.stderr).toMatch(/ruby is needed/);
  });
});

describe("cargo-dist install in the release workflow", () => {
  const installer = join(repoRoot, "scripts/release/install-cargo-dist.sh");
  const script = readFileSync(installer, "utf8");

  it("installs the pinned archive with retries and a sha256 check at every install site", () => {
    const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
    // No piped installer script and no dist-generated install command.
    expect(release).not.toContain("cargo-dist-installer.sh");
    expect(release).not.toMatch(/\$\{\{\s*matrix\.install_dist/);
    expect(release).not.toMatch(/(?:cargo-dist|axodotdev)[^\n]*\|\s*sh\b/);
    const installSteps = release.match(/- name: Install dist\n[\s\S]*?(?=\n\s*- |\n {2}[a-z])/g);
    expect(installSteps).toHaveLength(2);
    for (const step of installSteps ?? []) {
      expect(step).toContain('sh scripts/release/install-cargo-dist.sh "$HOME/.cargo/bin"');
    }
    for (const jobName of ["plan-cli-release", "build-cli-local-artifacts"]) {
      const jobBlock = release.match(
        new RegExp(`^ {2}${jobName}:\\n([\\s\\S]*?)(?=^ {2}[a-z0-9-]+:|(?![\\s\\S]))`, "m"),
      )?.[1];
      expect(jobBlock, `${jobName} job block`).toContain(
        "sh scripts/release/install-cargo-dist.sh",
      );
    }
    // The plan job caches the installed binary for the jobs that download it.
    expect(release).toMatch(
      /Install dist[\s\S]*?name: cargo-dist-cache\n\s+path: ~\/\.cargo\/bin\/dist\n/,
    );

    const dist = readFileSync(join(repoRoot, "apps/cli/dist-workspace.toml"), "utf8");
    const version = /^cargo-dist-version = "(.+)"$/m.exec(dist)?.[1];
    expect(script).toMatch(new RegExp(`^DIST_VERSION=${version?.replaceAll(".", "\\.")}$`, "m"));
    for (const flag of [
      "--proto '=https'",
      "--fail",
      "--retry 5",
      "--retry-all-errors",
      "--retry-delay 5",
    ]) {
      expect(script).toContain(flag);
    }
    const pins = [...script.matchAll(/^\s+sha256=([0-9a-f]{64})$/gm)].map((m) => m[1]);
    expect(pins).toHaveLength(4);
    expect(new Set(pins).size).toBe(4);
    expect(script).toContain("target=x86_64-unknown-linux-gnu");
    expect(script).toContain("target=aarch64-unknown-linux-gnu");
    // The macOS release runners (Apple Silicon) build the darwin archives with dist too.
    expect(script).toContain("target=aarch64-apple-darwin");
    // The Windows release runner (Git Bash) builds the Windows archive with dist.exe.
    expect(script).toContain("target=x86_64-pc-windows-msvc");
  });

  function install(arch: string, curlBody: string, os = "Linux") {
    const dir = mkdtempSync(join(work, "dist-"));
    const stubs = join(dir, "stubs");
    const dest = join(dir, "bin");
    const log = join(dir, "log");
    mkdirSync(stubs);
    writeFileSync(log, "");
    const stub = (name: string, body: string) =>
      writeFileSync(join(stubs, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    // curl ... --output DEST URL: record the call, then run the case's body.
    stub(
      "curl",
      `echo "curl $*" >> '${log}'
dest=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in --output) dest=$2; shift ;; *) url=$1 ;; esac
  shift
done
${curlBody}`,
    );
    stub("uname", `case "$1" in -s) echo '${os}' ;; -m) echo '${arch}' ;; esac`);
    const result = spawnSync("sh", [installer, dest], {
      encoding: "utf8",
      env: { HOME: dir, PATH: `${stubs}:/usr/bin:/bin` },
    });
    return {
      status: result.status,
      output: `${result.stdout}${result.stderr}`,
      calls: readFileSync(log, "utf8"),
      installed: existsSync(join(dest, "dist")),
    };
  }

  it.skipIf(!has("sha256sum"))("refuses an archive that does not match the pinned sha256", () => {
    for (const [arch, target, os] of [
      ["x86_64", "x86_64-unknown-linux-gnu", "Linux"],
      ["aarch64", "aarch64-unknown-linux-gnu", "Linux"],
      ["arm64", "aarch64-apple-darwin", "Darwin"],
      ["x86_64", "x86_64-pc-windows-msvc", "MINGW64_NT-10.0-20348"],
    ] as const) {
      const out = install(arch, `printf 'not cargo-dist' > "$dest"`, os);
      expect(out.status).not.toBe(0);
      expect(out.output).toMatch(/refusing to install it/);
      expect(out.installed).toBe(false);
      const ext = target.includes("windows") ? "zip" : "tar.xz";
      expect(out.calls).toContain(
        `https://github.com/axodotdev/cargo-dist/releases/download/v0.34.0/cargo-dist-${target}.${ext}`,
      );
      expect(out.calls).toContain("--retry 5 --retry-all-errors --retry-delay 5");
    }
  });

  it("fails clearly when the download fails or the platform has no pin", () => {
    const failed = install("x86_64", "exit 22");
    expect(failed.status).not.toBe(0);
    expect(failed.output).toMatch(/Could not download https:\/\/github\.com\/axodotdev/);
    expect(failed.installed).toBe(false);

    const unknown = install("riscv64", "exit 0");
    expect(unknown.status).not.toBe(0);
    expect(unknown.output).toMatch(/No pinned cargo-dist 0\.34\.0 archive for Linux riscv64/);
    expect(unknown.calls).toBe("");

    const intelMac = install("x86_64", "exit 0", "Darwin");
    expect(intelMac.output).toMatch(/No pinned cargo-dist 0\.34\.0 archive for Darwin x86_64/);
    expect(intelMac.calls).toBe("");
  });
});
