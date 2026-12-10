// The release workflow's job graph and its publish scripts: nothing of a version is visible
// before one commit point (publishing the draft GitHub Release), no job downloads an artifact
// it uploaded, and re-running any part converges (.github/workflows/release.yml,
// scripts/release/{stage-cli-release,github-release,publish-image-tags}.sh).
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const repoRoot = join(import.meta.dirname, "../../..");
const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
const work = mkdtempSync(join(tmpdir(), "wssp-release-workflow-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

// ── Job graph ───────────────────────────────────────────────────────────────────────────────

const jobs = new Map<string, string>();
const jobsSection = release.slice(release.indexOf("\njobs:\n") + "\njobs:\n".length);
for (const match of jobsSection.matchAll(
  /^ {2}([a-z0-9-]+):\n([\s\S]*?)(?=^ {2}[a-z0-9-]+:|^ {2}# |(?![\s\S]))/gm,
)) {
  const [, name, body] = match;
  if (name && body) jobs.set(name, body);
}

function job(name: string): string {
  const body = jobs.get(name);
  if (!body) throw new Error(`release.yml has no job ${name}`);
  return body;
}

function needsOf(name: string): string[] {
  const body = job(name);
  const scalar = body.match(/^ {4}needs: ([a-z0-9-]+)$/m)?.[1];
  if (scalar) return [scalar];
  const list = body.match(/^ {4}needs:\n((?: {6}- [a-z0-9-]+\n)+)/m)?.[1] ?? "";
  return [...list.matchAll(/- ([a-z0-9-]+)/g)].map((m) => m[1] ?? "");
}

function ancestors(name: string, seen = new Set<string>()): Set<string> {
  for (const dep of needsOf(name)) {
    if (!seen.has(dep)) {
      seen.add(dep);
      ancestors(dep, seen);
    }
  }
  return seen;
}

/** The job's steps in order, each as its YAML text. */
function steps(name: string): string[] {
  const body = job(name);
  const start = body.indexOf("\n    steps:\n");
  if (start < 0) return [];
  return body
    .slice(start + "\n    steps:\n".length)
    .split(/^(?= {6}- )/m)
    .filter((step) => step.trim().startsWith("- "));
}

/** A GitHub Actions expression as it appears in the workflow: gha("x") is "${{ x }}". */
const gha = (expression: string) => `\${{ ${expression} }}`;

const usesAction = (step: string, action: string) =>
  new RegExp(`uses: actions/${action}@[0-9a-f]{40}`).test(step);

describe("release workflow job graph", () => {
  it("orders draft, staged images, the commit point and the roll-forward jobs", () => {
    const testsAndBuilds = [
      "validate",
      "node-static-and-unit",
      "node-pg-checks",
      "node-cancel-wire",
      "node-relay-chaos",
      "release-preflight",
      "plan-cli-release",
      "build-cli-local-artifacts",
      "build-cli-global-artifacts",
    ];
    for (const dep of testsAndBuilds) expect(ancestors("draft-cli-release")).toContain(dep);
    expect(ancestors("draft-cli-release")).not.toContain("build-containers");
    for (const dep of ["build-containers", "draft-cli-release", ...testsAndBuilds]) {
      expect(ancestors("stage-containers"), `stage-containers needs ${dep}`).toContain(dep);
    }
    expect(needsOf("publish-cli-release")).toEqual(
      expect.arrayContaining(["draft-cli-release", "stage-containers"]),
    );
    // Everything user-visible besides the release itself comes after the commit point.
    for (const after of ["publish-containers", "publish-homebrew-formula"]) {
      expect(needsOf(after), after).toContain("publish-cli-release");
    }
    expect(needsOf("publish-containers")).toContain("stage-containers");
    expect(ancestors("publish-cli-release")).not.toContain("publish-containers");
    expect(ancestors("publish-cli-release")).not.toContain("publish-homebrew-formula");
    // Images are pushed by digest, without waiting for the CLI builds.
    expect(ancestors("build-containers")).not.toContain("build-cli-global-artifacts");
  });

  it("writes each kind of user-visible state in exactly one job", () => {
    const writers = (pattern: RegExp) =>
      [...jobs.entries()].filter(([, body]) => pattern.test(body)).map(([name]) => name);
    expect(writers(/github-release\.sh draft /)).toEqual(["draft-cli-release"]);
    expect(writers(/github-release\.sh check /)).toEqual(["draft-cli-release"]);
    expect(writers(/github-release\.sh publish /)).toEqual(["publish-cli-release"]);
    expect(writers(/gh release (?:create|edit|upload)/)).toEqual([]);
    expect(writers(/publish-image-tags\.sh publish /)).toEqual(["publish-containers"]);
    expect(writers(/publish-image-tags\.sh check /)).toEqual(["stage-containers"]);
    expect(writers(/imagetools create/)).toEqual(["stage-containers"]);
    expect(writers(/tapgit push/)).toEqual(["publish-homebrew-formula"]);
    // Before the commit point an image index carries only the commit tag; image version tags
    // of another commit are refused first, and the digest-keeping copy is proven on the index.
    const stage = job("stage-containers");
    const stageSteps = steps("stage-containers").map((t) => t.match(/name: ([^\n]+)/)?.[1] ?? "");
    expect(stageSteps.indexOf("Refuse image version tags of another commit")).toBeLessThan(
      stageSteps.indexOf("Create multi-arch indexes under the commit tag only"),
    );
    const create =
      steps("stage-containers").find((t) => t.includes("name: Create multi-arch indexes")) ?? "";
    const tags = new Set([...create.matchAll(/--tag "([^"]+)"/g)].map((m) => m[1]));
    expect([...tags]).toEqual(["$image:sha-$GITHUB_SHA"]);
    expect(create).not.toMatch(/RELEASE_TAG|PUBLISH_LATEST|:latest/);
    expect(create).toContain(
      'docker buildx imagetools create --tag "$image:sha-$GITHUB_SHA" "$image@$digest"',
    );
    // latest and the tap follow GitHub's Latest release.
    expect(writers(/github-release\.sh latest /).sort()).toEqual([
      "publish-containers",
      "publish-homebrew-formula",
    ]);
    expect(job("publish-containers")).toContain(
      `MOVE_LATEST: ${gha("inputs.publish_latest && steps.latest.outputs.latest == 'true'")}`,
    );
    for (const name of ["Download the published formula", "Commit the formula to the tap"]) {
      const step = steps("publish-homebrew-formula").find((t) => t.includes(`name: ${name}`)) ?? "";
      expect(step, name).toContain("if: steps.latest.outputs.latest == 'true'");
    }
    // The commit point re-checks the draft's assets against the fingerprint the draft verified.
    expect(job("draft-cli-release")).toContain(`assets: ${gha("steps.draft.outputs.assets")}`);
    expect(job("publish-cli-release")).toContain(
      'github-release.sh publish "$RELEASE_ID" "$TAG" "$RELEASE_COMMIT" "$ASSETS"',
    );
    const build = job("build-containers");
    expect(build).toMatch(/push-by-digest=true[^\n]*push=true/);
    expect(build).not.toMatch(/^\s+tags:/m);
    // The draft stays hidden until publish-cli-release; a re-run reuses a published release.
    const draft = job("draft-cli-release");
    expect(draft).toContain(
      `release-id: ${gha("steps.state.outputs.release-id || steps.draft.outputs.release-id")}`,
    );
    for (const name of ["Attest CLI build provenance", "Create the hidden draft release"]) {
      const step = steps("draft-cli-release").find((s) => s.includes(`name: ${name}`)) ?? "";
      expect(step, name).toContain("if: steps.state.outputs.state == 'new'");
    }
    const order = steps("draft-cli-release").map((s) => s.match(/name: ([^\n]+)/)?.[1] ?? "");
    const at = (name: string) => order.indexOf(name);
    expect(at("Check CLI archives and checksums")).toBeGreaterThan(at("Stage CLI release assets"));
    expect(at("Check for a published release of this tag")).toBeLessThan(
      at("Attest CLI build provenance"),
    );
    expect(at("Attest CLI build provenance")).toBeLessThan(at("Create the hidden draft release"));
    // Two images, two distinct digest outputs: never a matrix job's (overwritten) outputs.
    expect(stage).not.toContain("strategy:");
    expect(stage).toContain(`app-digest: ${gha("steps.index.outputs.app-digest")}`);
    expect(stage).toContain(`worker-digest: ${gha("steps.index.outputs.worker-digest")}`);
    expect(job("publish-containers")).not.toContain("strategy:");
  });

  it("never downloads an artifact after uploading one in the same job", () => {
    let downloads = 0;
    for (const name of jobs.keys()) {
      let uploaded = false;
      for (const step of steps(name)) {
        if (usesAction(step, "upload-artifact")) uploaded = true;
        if (usesAction(step, "download-artifact")) {
          downloads++;
          expect(uploaded, `${name} downloads after an upload:\n${step}`).toBe(false);
        }
      }
    }
    expect(downloads).toBeGreaterThanOrEqual(8);
    // Only the CLI build jobs upload artifacts-*, so a pattern download never meets a manifest
    // a release job uploaded; the matrix build legs fetch the plan by exact name, since a sibling
    // leg uploads artifacts-build-local-* meanwhile.
    for (const [name, body] of jobs) {
      const uploadsArtifacts = /^\s+name: artifacts-/m.test(
        steps(name)
          .filter((s) => usesAction(s, "upload-artifact"))
          .join("\n"),
      );
      if (uploadsArtifacts) {
        expect([
          "plan-cli-release",
          "build-cli-local-artifacts",
          "build-cli-global-artifacts",
        ]).toContain(name);
      }
      expect(body, name).not.toContain("name: artifacts-dist-manifest");
    }
    const local = steps("build-cli-local-artifacts").filter((s) =>
      usesAction(s, "download-artifact"),
    );
    expect(local).toHaveLength(1);
    expect(local[0]).toContain("name: artifacts-plan-dist-manifest");
    expect(local[0]).not.toContain("pattern:");
    // Every pattern download: once, plus one bounded retry (defense in depth).
    for (const name of ["build-cli-global-artifacts", "draft-cli-release", "stage-cli-dry-run"]) {
      const fetches = steps(name).filter((s) => /pattern: artifacts-\*/.test(s));
      expect(fetches, name).toHaveLength(2);
      expect(fetches[0]).toContain("continue-on-error: true");
      expect(fetches[1]).toContain("if: steps.fetch.outcome == 'failure'");
    }
    // The release jobs stage locally.
    for (const name of ["draft-cli-release", "stage-cli-dry-run"]) {
      expect(job(name)).toContain(
        "sh scripts/release/stage-cli-release.sh apps/cli/target/distrib apps/cli/artifacts",
      );
      expect(job(name)).toContain("cp dist-manifest.json artifacts/dist-manifest.json");
    }
  });

  it("refuses a tag that cannot be an image tag or already names another commit", () => {
    const validate = job("validate");
    const pattern = validate.match(/\[\[ ! "\$tag" =~ (\S+) \]\]/)?.[1] ?? "";
    const accepts = (tag: string) => new RegExp(pattern).test(tag);
    expect(accepts("v1.5.0")).toBe(true);
    expect(accepts("v1.6.0-rc.1")).toBe(true);
    expect(accepts("v1.5.0+build.7")).toBe(false);
    expect(accepts("1.5.0")).toBe(false);
    expect(validate).toContain('git ls-remote --tags origin "refs/tags/$tag" "refs/tags/$tag^{}"');
    expect(validate).toMatch(/\[ "\$tag_commit" != "\$GITHUB_SHA" \]/);
    // A dry run publishes nothing, so rehearsing an already released version only warns.
    expect(validate).toMatch(
      /if \[ "\$DRY_RUN" = "true" \]; then\n\s+# [^\n]+\n\s+echo "::warning::Tag \$tag already exists/,
    );
  });

  it("serializes real releases across versions", () => {
    expect(release).toContain(
      `group: release${gha("inputs.dry_run && format('-{0}-dry-run', inputs.version) || ''")}`,
    );
    expect(release).toMatch(/cancel-in-progress: false/);
  });
});

// ── Script fixtures ─────────────────────────────────────────────────────────────────────────

let seq = 0;
function tmp(prefix: string) {
  seq++;
  const dir = join(work, `${prefix}-${seq}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

// ── stage-cli-release.sh ────────────────────────────────────────────────────────────────────

describe("stage-cli-release.sh", () => {
  const script = join(repoRoot, "scripts/release/stage-cli-release.sh");
  const assets = [
    "wssp-x86_64-unknown-linux-musl.tar.xz",
    "wssp-x86_64-unknown-linux-musl.tar.xz.sha256",
    "wssp-x86_64-pc-windows-msvc.zip",
    "wssp-x86_64-pc-windows-msvc.zip.sha256",
    "wssp-installer.ps1",
    "wssp.rb",
    "sha256.sum",
  ];
  function distrib(extra: string[] = []) {
    const dir = tmp("distrib");
    for (const name of [
      ...assets,
      "plan-dist-manifest.json",
      "global-dist-manifest.json",
      ...extra,
    ]) {
      writeFileSync(join(dir, name), `${name}\n`);
    }
    return dir;
  }
  const run = (src: string, out: string) =>
    spawnSync("sh", [script, src, out], { encoding: "utf8" });

  it("copies exactly the release assets and leaves the build manifests behind", () => {
    const out = join(tmp("out"), "artifacts");
    const res = run(distrib(), out);
    expect(res.status, res.stderr).toBe(0);
    expect(
      spawnSync("ls", ["-A", out], { encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort(),
    ).toEqual([...assets].sort());
    expect(readFileSync(join(out, "wssp.rb"), "utf8")).toBe("wssp.rb\n");
  });

  it.each([
    ["an unknown file", ["source.tar.gz"], /source\.tar\.gz is not a known CLI release asset/],
    ["a dist-manifest.json", ["dist-manifest.json"], /must not hold a dist-manifest\.json/],
    ["a hidden file", [".stray"], /\.stray is not a known CLI release asset/],
  ])("refuses a download with %s", (_label, extra, message) => {
    const res = run(distrib(extra), join(tmp("out"), "artifacts"));
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(message);
  });

  it("refuses a non-empty output directory and an empty download", () => {
    const out = tmp("out");
    writeFileSync(join(out, "old"), "x");
    expect(run(distrib(), out).stderr).toMatch(/must be empty/);
    expect(run(tmp("empty"), join(tmp("out"), "a")).stderr).toMatch(/holds no CLI release assets/);
  });
});

// ── github-release.sh against a fake gh ─────────────────────────────────────────────────────

interface FakeRelease {
  id: number;
  tag_name: string;
  target_commitish: string;
  name?: string;
  body?: string;
  draft: boolean;
  prerelease: boolean;
  make_latest?: string;
  published_at?: string;
  assets: { id: number; name: string; size: number; state: string; digest: string | null }[];
}
interface FakeGhState {
  refs: Record<string, { type: "commit" | "tag"; sha: string }>;
  annotated: Record<string, string>;
  releases: FakeRelease[];
  nextId: number;
  failUploads: Record<string, number>;
  corrupt: string[];
  noDigest?: boolean;
  immutable?: boolean;
  /** Endpoint substrings whose GETs fail with a 502 (count, or -1 for always). */
  failReads: Record<string, number>;
  /** Release ids whose DELETE answers 500 (after deleting when "lost", else without). */
  failDeletes: Record<string, "lost" | "refused">;
  /** Tag the next PATCH also creates at another commit (a race with a person). */
  raceTag?: string;
  latestId?: number;
  clock: number;
  calls: string[];
}

// A stateful stand-in for `gh api`: just the endpoints github-release.sh uses.
const FAKE_GH = String.raw`#!/usr/bin/env node
const fs = require("node:fs");
const crypto = require("node:crypto");
const file = process.env.FAKE_GH_STATE;
const state = JSON.parse(fs.readFileSync(file, "utf8"));
const args = process.argv.slice(2);
if (args[0] !== "api") { console.error("fake gh: only api"); process.exit(2); }
let method = "GET", input = null, jq = null, endpoint = null; const fields = {};
for (let i = 1; i < args.length; i++) {
  const a = args[i];
  if (a === "--method" || a === "-X") method = args[++i];
  else if (a === "--input") input = args[++i];
  else if (a === "--jq") jq = args[++i];
  else if (a === "-H") i++;
  else if (a === "-F" || a === "-f") { const [k, ...v] = args[++i].split("="); fields[k] = v.join("="); }
  else if (a === "--paginate") {}
  else endpoint = a;
}
endpoint = endpoint.replace(/^https:\/\/uploads\.github\.com\//, "");
state.calls.push(method + " " + endpoint + (Object.keys(fields).length ? " " + JSON.stringify(fields) : ""));
const save = () => fs.writeFileSync(file, JSON.stringify(state));
const out = (v) => { save(); process.stdout.write(jq === ".id" ? String(v.id) : JSON.stringify(v)); process.exit(0); };
// Like gh api: an HTTP error prints the JSON error body to stdout and exits 1.
const fail = (code, msg) => { save(); process.stdout.write(JSON.stringify({ message: msg, status: String(code) })); console.error("gh: " + msg + " (HTTP " + code + ")"); process.exit(1); };
for (const [part, n] of Object.entries(state.failReads)) {
  if (method === "GET" && endpoint.includes(part) && n !== 0) { state.failReads[part] = n - 1; fail(502, "Bad Gateway"); }
}
const repo = "repos/o/r/";
if (!endpoint.startsWith(repo)) fail(404, "wrong repo " + endpoint);
const path = endpoint.slice(repo.length);
const rel = (id) => state.releases.find((r) => r.id === Number(id));
let m;
if (method === "GET" && (m = path.match(/^git\/matching-refs\/tags\/(.+)$/))) {
  out(Object.entries(state.refs).filter(([t]) => t.startsWith(m[1])).map(([t, o]) => ({ ref: "refs/tags/" + t, object: o })));
} else if (method === "GET" && (m = path.match(/^git\/tags\/([0-9a-f]+)$/))) {
  out({ object: { type: "commit", sha: state.annotated[m[1]] } });
} else if (method === "GET" && path === "releases?per_page=100") {
  out(state.releases);
} else if (method === "GET" && path === "releases/latest") {
  const r = state.releases.find((x) => x.id === state.latestId);
  r ? out(r) : fail(404, "Not Found");
} else if (method === "GET" && (m = path.match(/^releases\/tags\/(.+)$/))) {
  const r = state.releases.find((x) => x.tag_name === m[1] && !x.draft);
  r ? out(r) : fail(404, "Not Found");
} else if (method === "GET" && (m = path.match(/^releases\/(\d+)\/assets\?per_page=100$/))) {
  rel(m[1]) ? out(rel(m[1]).assets) : fail(404, "Not Found");
} else if (method === "GET" && (m = path.match(/^releases\/(\d+)$/))) {
  rel(m[1]) ? out(rel(m[1])) : fail(404, "Not Found");
} else if (method === "POST" && path === "releases") {
  const body = JSON.parse(fs.readFileSync(0, "utf8"));
  const r = { id: state.nextId++, assets: [], ...body };
  state.releases.push(r); out(r);
} else if (method === "POST" && (m = path.match(/^releases\/(\d+)\/assets\?name=(.+)$/))) {
  const r = rel(m[1]); if (!r) fail(404, "Not Found");
  const name = m[2];
  if (state.failUploads[name] > 0) {
    state.failUploads[name]--;
    r.assets.push({ id: state.nextId++, name, size: 0, state: "starter", digest: null });
    fail(502, "Bad Gateway");
  }
  if (r.assets.some((a) => a.name === name)) fail(422, "already_exists");
  const data = fs.readFileSync(input);
  const digest = state.corrupt.includes(name) ? "sha256:" + "0".repeat(64) : "sha256:" + crypto.createHash("sha256").update(data).digest("hex");
  r.assets.push({ id: state.nextId++, name, size: data.length, state: "uploaded", digest: state.noDigest ? null : digest });
  out({ id: r.assets.at(-1).id });
} else if (method === "DELETE" && (m = path.match(/^releases\/assets\/(\d+)$/))) {
  for (const r of state.releases) r.assets = r.assets.filter((a) => a.id !== Number(m[1]));
  save(); process.exit(0);
} else if (method === "DELETE" && (m = path.match(/^releases\/(\d+)$/))) {
  const how = state.failDeletes[m[1]];
  if (how !== "refused") state.releases = state.releases.filter((r) => r.id !== Number(m[1]));
  if (how) fail(500, "Server Error");
  save(); process.exit(0);
} else if (method === "PATCH" && (m = path.match(/^releases\/(\d+)$/))) {
  const r = rel(m[1]); if (!r) fail(404, "Not Found");
  if (state.immutable && !r.draft) fail(422, "immutable release");
  if (state.raceTag) { state.refs[r.tag_name] = { type: "commit", sha: state.raceTag }; delete state.raceTag; }
  if (fields.draft === "false") {
    r.draft = false;
    r.published_at = new Date(Date.UTC(2026, 11, 10, 12, 0, state.clock++)).toISOString();
    if (!state.refs[r.tag_name]) state.refs[r.tag_name] = { type: "commit", sha: r.target_commitish };
    if (fields.make_latest === "true") state.latestId = r.id;
  } else if (fields.draft === "true") r.draft = true;
  if (fields.make_latest) r.make_latest = fields.make_latest;
  out(r);
} else fail(404, "fake gh: no route " + method + " " + path);
`;

const COMMIT = "a".repeat(40);
const OTHER = "b".repeat(40);
const TAG = "v1.6.0";

function ghFixture(initial: Partial<FakeGhState> = {}) {
  const dir = tmp("gh");
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), FAKE_GH, { mode: 0o755 });
  const stateFile = join(dir, "state.json");
  const state: FakeGhState = {
    refs: {},
    annotated: {},
    releases: [],
    nextId: 100,
    failUploads: {},
    corrupt: [],
    failReads: {},
    failDeletes: {},
    clock: 0,
    calls: [],
    ...initial,
  };
  writeFileSync(stateFile, JSON.stringify(state));
  const assets = join(dir, "artifacts");
  mkdirSync(assets);
  for (const name of ["wssp-x86_64-unknown-linux-musl.tar.xz", "sha256.sum", "wssp.rb"]) {
    writeFileSync(join(assets, name), `${name} contents\n`);
  }
  const notes = join(dir, "notes.txt");
  writeFileSync(notes, '## Changes\n- quoted "notes" with $dollar and `ticks`\n');
  const output = join(dir, "output");
  const run = (...args: string[]) => {
    writeFileSync(output, "");
    const res = spawnSync("bash", [join(repoRoot, "scripts/release/github-release.sh"), ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        GITHUB_REPOSITORY: "o/r",
        GITHUB_OUTPUT: output,
        GITHUB_RELEASE_ATTEMPTS: "2",
        GITHUB_RELEASE_RETRY_DELAY: "0",
        FAKE_GH_STATE: stateFile,
      },
    });
    return { ...res, output: readFileSync(output, "utf8") };
  };
  const read = (): FakeGhState => JSON.parse(readFileSync(stateFile, "utf8"));
  const mutate = (change: (state: FakeGhState) => void) => {
    const next = read();
    change(next);
    writeFileSync(stateFile, JSON.stringify(next));
  };
  const writes = () => read().calls.filter((c) => !c.startsWith("GET "));
  const draft = (prerelease = "false") =>
    run("draft", TAG, COMMIT, "1.6.0 - 2026-12-10", notes, prerelease, assets);
  /** The draft's release id and assets fingerprint, from a draft run's outputs. */
  const drafted = (output: string) => ({
    id: output.match(/^release-id=(\d+)$/m)?.[1] ?? "",
    assets: output.match(/^assets=(.*)$/m)?.[1] ?? "",
  });
  return { run, read, mutate, writes, draft, drafted, assets };
}

describe("github-release.sh", () => {
  it("creates a hidden draft holding exactly the staged files, then publishes it once", () => {
    const gh = ghFixture();
    expect(gh.run("check", TAG, COMMIT).output).toBe("state=new\n");
    const res = gh.draft();
    expect(res.status, res.stderr).toBe(0);
    const { id, assets } = gh.drafted(res.output);
    expect(id).toBe("100");
    expect(res.output).toMatch(/^state=draft$/m);
    expect(assets).toMatch(/^[0-9a-f]{64}$/);
    const [created] = gh.read().releases;
    expect(created).toMatchObject({
      tag_name: TAG,
      target_commitish: COMMIT,
      draft: true,
      prerelease: false,
      name: "1.6.0 - 2026-12-10",
    });
    expect(created?.body).toBe('## Changes\n- quoted "notes" with $dollar and `ticks`\n');
    expect(created?.assets.map((a) => a.name).sort()).toEqual(
      ["sha256.sum", "wssp-x86_64-unknown-linux-musl.tar.xz", "wssp.rb"].sort(),
    );
    // A draft makes no git tag; only the commit point does.
    expect(gh.read().refs).toEqual({});

    const pub = gh.run("publish", id, TAG, COMMIT, assets);
    expect(pub.status, pub.stderr).toBe(0);
    expect(gh.read().releases[0]).toMatchObject({ draft: false, make_latest: "true" });
    expect(gh.read().refs[TAG]).toEqual({ type: "commit", sha: COMMIT });
    expect(gh.writes().filter((c) => c.startsWith("PATCH "))).toHaveLength(1);

    // Re-running the commit point only verifies (an immutable release refuses any update).
    gh.mutate((state) => {
      state.immutable = true;
    });
    const before = gh.writes().length;
    const again = gh.run("publish", id, TAG, COMMIT, assets);
    expect(again.status, again.stderr).toBe(0);
    expect(gh.writes()).toHaveLength(before);
  });

  it("replaces drafts left by earlier attempts, checking they are gone", () => {
    const stale = (id: number): FakeRelease => ({
      id,
      tag_name: TAG,
      target_commitish: COMMIT,
      draft: true,
      prerelease: false,
      assets: [{ id: id + 1, name: "wssp.rb", size: 1, state: "uploaded", digest: null }],
    });
    const other = { ...stale(7), tag_name: "v1.5.0" };
    // Draft 3's delete answers 500 although it happened: the re-read proves it gone.
    const gh = ghFixture({ releases: [stale(3), stale(5), other], failDeletes: { "3": "lost" } });
    const res = gh.draft();
    expect(res.status, res.stderr).toBe(0);
    expect(
      gh
        .read()
        .releases.map((r) => r.id)
        .sort(),
    ).toEqual([100, 7]);
    expect(gh.writes()).toEqual(
      expect.arrayContaining(["DELETE repos/o/r/releases/3", "DELETE repos/o/r/releases/5"]),
    );
  });

  it("fails before creating a draft when an old draft cannot be deleted", () => {
    const gh = ghFixture({
      releases: [
        {
          id: 3,
          tag_name: TAG,
          target_commitish: COMMIT,
          draft: true,
          prerelease: false,
          assets: [],
        },
      ],
      failDeletes: { "3": "refused" },
    });
    const res = gh.draft();
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/Could not delete draft release 3/);
    expect(gh.writes().some((c) => c.startsWith("POST "))).toBe(false);
  });

  it("reuses a release already published at this commit without writing anything", () => {
    const gh = ghFixture({
      refs: { [TAG]: { type: "commit", sha: COMMIT } },
      releases: [
        {
          id: 42,
          tag_name: TAG,
          target_commitish: COMMIT,
          draft: false,
          prerelease: false,
          assets: [],
        },
      ],
    });
    const check = gh.run("check", TAG, COMMIT);
    expect(check.status, check.stderr).toBe(0);
    expect(check.output).toBe("state=published\nrelease-id=42\n");
    expect(gh.draft().output).toBe("release-id=42\nstate=published\nassets=\n");
    expect(gh.run("publish", "42", TAG, COMMIT, "").status).toBe(0);
    expect(gh.writes()).toEqual([]);
  });

  it.each([
    ["the git tags", "git/matching-refs/tags/"],
    ["the release list", "releases?per_page=100"],
  ])("fails, never reading as absent, when %s cannot be read", (_label, part) => {
    const gh = ghFixture({
      refs: { [TAG]: { type: "commit", sha: COMMIT } },
      releases: [
        {
          id: 42,
          tag_name: TAG,
          target_commitish: COMMIT,
          draft: false,
          prerelease: false,
          assets: [],
        },
      ],
      failReads: { [part]: -1 },
    });
    for (const res of [gh.run("check", TAG, COMMIT), gh.draft()]) {
      expect(res.status).not.toBe(0);
      expect(res.output).not.toContain("state=new");
      expect(res.stderr).toMatch(/Could not read/);
    }
    expect(gh.writes()).toEqual([]);
  });

  it("rides out a read that fails once", () => {
    const gh = ghFixture({ failReads: { "releases?per_page=100": 1 } });
    expect(gh.run("check", TAG, COMMIT).output).toBe("state=new\n");
  });

  it.each([
    ["a lightweight tag", { [TAG]: { type: "commit" as const, sha: OTHER } }, {}],
    [
      "an annotated tag",
      { [TAG]: { type: "tag" as const, sha: "c".repeat(40) } },
      { ["c".repeat(40)]: OTHER },
    ],
  ])("refuses %s at another commit before writing anything", (_label, refs, annotated) => {
    const gh = ghFixture({ refs, annotated });
    for (const res of [gh.run("check", TAG, COMMIT), gh.draft()]) {
      expect(res.status).not.toBe(0);
      expect(res.stderr).toMatch(new RegExp(`Tag ${TAG} already exists at ${OTHER}`));
    }
    expect(gh.writes()).toEqual([]);
  });

  it("matches the exact tag, not a prerelease that shares its prefix", () => {
    const gh = ghFixture({ refs: { [`${TAG}-rc.1`]: { type: "commit", sha: OTHER } } });
    expect(gh.run("check", TAG, COMMIT).output).toBe("state=new\n");
  });

  it("does not publish a draft whose tag appeared at another commit meanwhile", () => {
    const gh = ghFixture();
    const { id, assets } = gh.drafted(gh.draft().output);
    gh.mutate((state) => {
      state.refs[TAG] = { type: "commit", sha: OTHER };
    });
    const res = gh.run("publish", id, TAG, COMMIT, assets);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/stays an unpublished draft/);
    expect(gh.read().releases[0]?.draft).toBe(true);
    expect(gh.writes().some((c) => c.startsWith("PATCH "))).toBe(false);
  });

  it("never hides a published release, even when its tag turns out to be elsewhere", () => {
    const gh = ghFixture();
    const { id, assets } = gh.drafted(gh.draft().output);
    gh.mutate((state) => {
      state.raceTag = OTHER;
    });
    const res = gh.run("publish", id, TAG, COMMIT, assets);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/is public but its tag resolves to b+, not a+\. Resolve it by hand/);
    expect(gh.read().releases[0]?.draft).toBe(false);
    expect(gh.writes().filter((c) => c.startsWith("PATCH "))).toEqual([
      `PATCH repos/o/r/releases/${id} {"draft":"false","make_latest":"true"}`,
    ]);
  });

  it.each([
    ["one removed", { noDigest: false }, (a: FakeRelease["assets"]) => void a.pop()],
    [
      "one replaced by other bytes of the same size",
      { noDigest: false },
      (a: FakeRelease["assets"]) => {
        const first = a[0];
        if (first) Object.assign(first, { id: 999, digest: `sha256:${"9".repeat(64)}` });
      },
    ],
    [
      "one replaced where GitHub reports no digest",
      { noDigest: true },
      (a: FakeRelease["assets"]) => {
        const first = a[0];
        if (first) first.id = 999;
      },
    ],
  ])("does not publish a draft with %s after verification", (_label, initial, change) => {
    const gh = ghFixture(initial);
    const { id, assets } = gh.drafted(gh.draft().output);
    gh.mutate((state) => {
      change(state.releases[0]?.assets ?? []);
    });
    const res = gh.run("publish", id, TAG, COMMIT, assets);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/no longer holds the assets/);
    expect(gh.writes().some((c) => c.startsWith("PATCH "))).toBe(false);
  });

  it("never makes a prerelease the Latest release", () => {
    const gh = ghFixture();
    const { id, assets } = gh.drafted(gh.draft("true").output);
    expect(gh.read().releases[0]?.prerelease).toBe(true);
    expect(gh.run("publish", id, TAG, COMMIT, assets).status).toBe(0);
    expect(gh.read().releases[0]).toMatchObject({ draft: false, make_latest: "false" });
    expect(gh.run("latest", TAG).output).toBe("latest=false\n");
  });

  it("retries a failed upload after deleting its partial asset", () => {
    const gh = ghFixture({ failUploads: { "wssp.rb": 1 } });
    const res = gh.draft();
    expect(res.status, res.stderr).toBe(0);
    const assets = gh.read().releases[0]?.assets ?? [];
    expect(assets.filter((a) => a.name === "wssp.rb")).toHaveLength(1);
    expect(assets.every((a) => a.state === "uploaded")).toBe(true);
  });

  it("fails, leaving the draft hidden, when the draft does not hold exactly the staged bytes", () => {
    const gh = ghFixture({ corrupt: ["sha256.sum"] });
    const res = gh.draft();
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/does not hold exactly the staged assets/);
    expect(gh.read().releases[0]?.draft).toBe(true);
    expect(gh.writes().some((c) => c.startsWith("PATCH "))).toBe(false);
  });

  it("compares names and sizes where GitHub reports no digest", () => {
    const gh = ghFixture({ noDigest: true });
    expect(gh.draft().status).toBe(0);
  });

  it("refuses to publish a release for another tag or commit", () => {
    const gh = ghFixture({
      releases: [
        {
          id: 9,
          tag_name: "v0.1.0",
          target_commitish: COMMIT,
          draft: true,
          prerelease: false,
          assets: [],
        },
        {
          id: 10,
          tag_name: TAG,
          target_commitish: OTHER,
          draft: true,
          prerelease: false,
          assets: [],
        },
      ],
    });
    expect(gh.run("publish", "9", TAG, COMMIT, "x").stderr).toMatch(/is not for v1\.6\.0/);
    expect(gh.run("publish", "10", TAG, COMMIT, "x").stderr).toMatch(/targets b+, not a+/);
    expect(gh.writes()).toEqual([]);
  });

  it("keeps shared channels with a newer release when an older one is retried", () => {
    const gh = ghFixture();
    const older = gh.drafted(gh.draft().output);
    expect(gh.run("publish", older.id, TAG, COMMIT, older.assets).status).toBe(0);
    expect(gh.run("latest", TAG).output).toBe("latest=true\n");
    // v1.7.0 ships while v1.6.0's later jobs wait for a retry.
    gh.mutate((state) => {
      state.releases.push({
        id: 300,
        tag_name: "v1.7.0",
        target_commitish: OTHER,
        draft: false,
        prerelease: false,
        published_at: "2026-12-11T00:00:00.000Z",
        assets: [],
      });
      state.latestId = 300;
    });
    const res = gh.run("latest", TAG);
    expect(res.status, res.stderr).toBe(0);
    expect(res.output).toBe("latest=false\n");
    expect(res.stdout).toMatch(/v1\.7\.0 was published after v1\.6\.0/);
  });

  it("fails rather than guess while GitHub has not marked the release Latest yet", () => {
    const gh = ghFixture();
    const { id, assets } = gh.drafted(gh.draft().output);
    expect(gh.run("publish", id, TAG, COMMIT, assets).status).toBe(0);
    gh.mutate((state) => {
      state.releases.push({
        id: 200,
        tag_name: "v1.5.0",
        target_commitish: OTHER,
        draft: false,
        prerelease: false,
        published_at: "2026-12-01T00:00:00.000Z",
        assets: [],
      });
      state.latestId = 200;
    });
    const res = gh.run("latest", TAG);
    expect(res.status).not.toBe(0);
    expect(res.output).toBe("");
    expect(res.stderr).toMatch(/does not show v1\.6\.0 as the Latest release yet/);
  });
});

// ── publish-image-tags.sh against a fake docker ─────────────────────────────────────────────

// buildx imagetools as publish-image-tags.sh uses it: inspect (--raw index or --format
// descriptor; "<ref>: not found" like containerd) and create (copy one index to new tags).
const FAKE_DOCKER = String.raw`#!/usr/bin/env node
const fs = require("node:fs");
const file = process.env.FAKE_DOCKER_STATE;
const state = JSON.parse(fs.readFileSync(file, "utf8"));
const args = process.argv.slice(2);
state.calls.push(args.join(" "));
const save = () => fs.writeFileSync(file, JSON.stringify(state));
if (args[0] !== "buildx" || args[1] !== "imagetools") { save(); process.exit(2); }
if (args[2] === "inspect") {
  const ref = args[3];
  state.inspects = (state.inspects || 0) + 1;
  // -1: every read fails; N > 0: every read from the Nth on fails.
  if (state.inspectErrorAt === -1 || (state.inspectErrorAt > 0 && state.inspects >= state.inspectErrorAt)) {
    save(); console.error("ERROR: failed to do request: Head \"https://ghcr.io/v2/x/manifests/y\": 502 Bad Gateway"); process.exit(1);
  }
  save();
  // name:tag, or name@digest for an index any tag (or a known revision) names.
  const digest = ref.includes("@") ? ref.split("@")[1] : state.tags[ref];
  const known = ref.includes("@") ? Object.values(state.tags).includes(digest) || digest in state.revisions : ref in state.tags;
  if (!known) { console.error("ERROR: " + ref + ": not found"); process.exit(1); }
  if (args.includes("--raw")) {
    // The revision must come from the index the digest names, not a re-read of a mutable tag.
    if (!ref.includes("@")) { console.error("fake docker: --raw by tag"); process.exit(2); }
    const revision = state.revisions[digest];
    process.stdout.write(JSON.stringify({ mediaType: "application/vnd.oci.image.index.v1+json", annotations: revision ? { "org.opencontainers.image.revision": revision } : {} }));
  } else {
    process.stdout.write(JSON.stringify({ digest }));
  }
  process.exit(0);
}
if (args[2] === "create") {
  const tags = []; let src = null;
  for (let i = 3; i < args.length; i++) {
    if (args[i] === "--tag") tags.push(args[++i]);
    else if (args[i].startsWith("--")) { console.error("unexpected flag " + args[i]); process.exit(2); }
    else src = args[i];
  }
  const digest = src.split("@")[1];
  for (const t of tags) state.tags[t] = digest;
  save(); process.exit(0);
}
save(); process.exit(2);
`;

const IMG = "ghcr.io/flycockpit/ws-sandbox-proxy";
const STAGED = `sha256:${"1".repeat(64)}`;
const PUBLISHED = `sha256:${"2".repeat(64)}`;
const FOREIGN = `sha256:${"3".repeat(64)}`;

function dockerFixture(
  tags: Record<string, string> = {},
  options: { inspectErrorAt?: number; revisions?: Record<string, string> } = {},
) {
  const dir = tmp("docker");
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "docker"), FAKE_DOCKER, { mode: 0o755 });
  const stateFile = join(dir, "state.json");
  const revisions = {
    [STAGED]: COMMIT,
    [PUBLISHED]: COMMIT,
    [FOREIGN]: OTHER,
    ...options.revisions,
  };
  writeFileSync(
    stateFile,
    JSON.stringify({ tags, revisions, calls: [], inspectErrorAt: options.inspectErrorAt ?? 0 }),
  );
  const read = (): { tags: Record<string, string>; calls: string[] } =>
    JSON.parse(readFileSync(stateFile, "utf8"));
  const script = (...args: string[]) =>
    spawnSync("bash", [join(repoRoot, "scripts/release/publish-image-tags.sh"), ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        FAKE_DOCKER_STATE: stateFile,
        IMAGE_TAG_ATTEMPTS: "2",
        IMAGE_TAG_RETRY_DELAY: "0",
      },
    });
  const publish = (latest: string) =>
    script("publish", IMG, COMMIT, STAGED, latest, "v1.6.0", "1.6.0");
  const check = () => script("check", IMG, COMMIT, "v1.6.0", "1.6.0");
  const creates = () => read().calls.filter((c) => c.includes(" create "));
  return { script, publish, check, read, creates };
}

describe("publish-image-tags.sh", () => {
  it("points the version, commit and latest tags at the staged digest, in one create", () => {
    const docker = dockerFixture();
    expect(docker.check().status).toBe(0);
    const res = docker.publish("true");
    expect(res.status, res.stderr).toBe(0);
    expect(docker.read().tags).toEqual({
      [`${IMG}:v1.6.0`]: STAGED,
      [`${IMG}:1.6.0`]: STAGED,
      [`${IMG}:sha-${COMMIT}`]: STAGED,
      [`${IMG}:latest`]: STAGED,
    });
    expect(docker.creates()).toEqual([
      `buildx imagetools create --tag ${IMG}:v1.6.0 --tag ${IMG}:1.6.0 --tag ${IMG}:sha-${COMMIT} --tag ${IMG}:latest ${IMG}@${STAGED}`,
    ]);
    // Re-running converges without another write.
    expect(docker.publish("true").status).toBe(0);
    expect(docker.creates()).toHaveLength(1);
  });

  it("leaves latest alone unless asked", () => {
    const docker = dockerFixture({ [`${IMG}:latest`]: FOREIGN });
    expect(docker.publish("false").status).toBe(0);
    expect(docker.read().tags[`${IMG}:latest`]).toBe(FOREIGN);
  });

  it("never moves a version tag an earlier attempt of this release published", () => {
    // Re-run all jobs after the commit point: the rebuilt index was staged under sha-<commit>.
    const docker = dockerFixture({
      [`${IMG}:v1.6.0`]: PUBLISHED,
      [`${IMG}:sha-${COMMIT}`]: STAGED,
    });
    expect(docker.check().status).toBe(0);
    const res = docker.publish("true");
    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toMatch(/already published as sha256:2+; it stays/);
    expect(docker.read().tags).toEqual({
      [`${IMG}:v1.6.0`]: PUBLISHED,
      [`${IMG}:1.6.0`]: PUBLISHED,
      [`${IMG}:sha-${COMMIT}`]: PUBLISHED,
      [`${IMG}:latest`]: PUBLISHED,
    });
  });

  it.each([
    ["built from another commit", FOREIGN, {}, /built from 'b+', not a+/],
    ["without a revision", PUBLISHED, { [PUBLISHED]: "" }, /built from 'an unknown commit'/],
  ])(
    "refuses a version tag %s, before and after the commit point",
    (_label, digest, revisions, message) => {
      const docker = dockerFixture({ [`${IMG}:1.6.0`]: digest }, { revisions });
      for (const res of [docker.check(), docker.publish("true")]) {
        expect(res.status).not.toBe(0);
        expect(res.stderr).toMatch(message);
      }
      expect(docker.creates()).toEqual([]);
    },
  );

  it("refuses version tags that disagree before the commit point, not only after", () => {
    // Both indexes come from the release commit, yet publish could never reconcile them.
    const docker = dockerFixture({ [`${IMG}:v1.6.0`]: PUBLISHED, [`${IMG}:1.6.0`]: STAGED });
    for (const res of [docker.check(), docker.publish("true")]) {
      expect(res.status).not.toBe(0);
      expect(res.stderr).toMatch(/version tags disagree/);
    }
    expect(docker.creates()).toEqual([]);
  });

  it.each([
    ["every read", -1],
    ["a later read", 5],
  ])("never reads a registry error as a missing tag (%s)", (_label, inspectErrorAt) => {
    const docker = dockerFixture({ [`${IMG}:v1.6.0`]: PUBLISHED }, { inspectErrorAt });
    const res = docker.publish("true");
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/Could not read/);
    expect(docker.creates()).toEqual([]);
  });

  it("refuses a malformed staged digest or commit", () => {
    const docker = dockerFixture();
    expect(docker.script("publish", IMG, COMMIT, "latest", "true", "v1.6.0").stderr).toMatch(
      /Unexpected staged digest/,
    );
    expect(docker.script("check", IMG, "main", "v1.6.0").stderr).toMatch(/Unexpected commit/);
  });
});
