import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ensureReleasedTagCommit } from "./lib/released-source.mjs";
import {
  freshness,
  newestFinalTag,
  validateWireReport,
  wireSelection,
} from "./released-daemon.mjs";

const record = { current: { tag: "v1.5.0" } };

test("freshness: no newer reachable final tag", () => {
  assert.deepEqual(freshness(record, ["v1.4.1", "v1.5.0"], []), { status: "ok" });
});

test("freshness: a release rerun excludes its new tag at HEAD", () => {
  assert.deepEqual(freshness(record, ["v1.4.1", "v1.5.0", "v1.6.0"], ["v1.6.0"]), {
    status: "ok",
  });
});

test("freshness: the bump is prepared on the tagged release commit and kept by descendants", () => {
  const bumped = { current: { tag: "v1.6.0" } };
  // Preparation: HEAD is the v1.6.0 release commit and the record already names it.
  assert.deepEqual(freshness(bumped, ["v1.4.1", "v1.5.0", "v1.6.0"], ["v1.6.0"]), {
    status: "ok",
  });
  // The bump commit (a descendant) and every later commit.
  assert.deepEqual(freshness(bumped, ["v1.4.1", "v1.5.0", "v1.6.0"], []), { status: "ok" });
  // A descendant that still carries the old record must bump.
  assert.equal(freshness(record, ["v1.4.1", "v1.5.0", "v1.6.0"], []).status, "stale");
  // A record naming a release newer than anything reachable is never fresh.
  assert.equal(
    freshness({ current: { tag: "v1.7.0" } }, ["v1.5.0", "v1.6.0"], ["v1.6.0"]).status,
    "stale",
  );
});

test("freshness: retrying an older release depends only on that branch's history", () => {
  // v1.7.0 may exist on another branch; it is not in git tag --merged HEAD.
  const olderRecord = { current: { tag: "v1.4.1" } };
  assert.deepEqual(freshness(olderRecord, ["v1.4.1", "v1.5.0"], ["v1.5.0"]), {
    status: "ok",
  });
});

test("freshness: prerelease/build tags are ignored and final versions sort numerically", () => {
  assert.equal(newestFinalTag(["v1.9.0", "v1.10.0", "v2.0.0-rc.1", "v3.0.0+build"]), "v1.10.0");
  assert.deepEqual(freshness(record, ["v1.5.0", "v2.0.0-rc.1"], []), { status: "ok" });
});

test("freshness: a newer reachable release requires the record bump", () => {
  const result = freshness(record, ["v1.5.0", "v1.6.0"], []);
  assert.equal(result.status, "stale");
  assert.match(result.message, /v1\.6\.0; bump packages\/config\/src\/released-daemon/);
});

test("freshness: no visible tags reports the required GitHub checkout configuration", () => {
  assert.equal(newestFinalTag([]), null);
  const result = freshness(record, [], []);
  assert.equal(result.status, "missing");
  assert.match(result.message, /fetch-depth: 0 and tags/);
});

test("release source: a tagless checkout fetches the named tag and verifies its commit", (t) => {
  const scratch = mkdtempSync(join(tmpdir(), "wssp-release-source-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const source = join(scratch, "source");
  const checkout = join(scratch, "checkout");
  function git(cwd, ...args) {
    return execFileSync(
      "git",
      ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", ...args],
      { cwd, encoding: "utf8" },
    ).trim();
  }
  for (const directory of [source, checkout]) {
    mkdirSync(directory);
    git(directory, "init", "--quiet");
    git(directory, "commit", "--quiet", "--allow-empty", "-m", directory);
  }
  git(source, "tag", "--annotate", "-m", "release", "v1.5.0");
  const release = { version: "1.5.0", tag: "v1.5.0", commit: git(source, "rev-parse", "HEAD") };
  const wrongPin = { ...release, commit: git(checkout, "rev-parse", "HEAD") };

  const options = { allowUntaggedCommit: false, source: `file://${source}` };
  assert.throws(
    () => ensureReleasedTagCommit(checkout, wrongPin, options),
    /resolves to.*expected/,
  );
  ensureReleasedTagCommit(checkout, release, options);
  assert.equal(git(checkout, "rev-parse", "refs/wssp-compat/v1.5.0^{commit}"), release.commit);
  assert.equal(git(checkout, "tag", "--list"), "");
  ensureReleasedTagCommit(checkout, release, { allowUntaggedCommit: true, source: "/missing" });
  git(checkout, "tag", "v1.5.0");
  assert.throws(() => ensureReleasedTagCommit(checkout, release, options), /resolves to.*expected/);
});

function report(names, status = "passed") {
  return { testResults: [{ assertionResults: names.map((title) => ({ title, status })) }] };
}

test("wire selectors: all roles require their exact passed identities", () => {
  for (const role of ["current", "previous", "main"]) {
    const { names } = wireSelection(role);
    assert.equal(names.length, role === "current" ? 7 : 1);
    validateWireReport(report(names), role);
    assert.throws(() => validateWireReport(report([]), role), /expected exactly/);
    assert.throws(() => validateWireReport(report(names, "pending"), role), /zero selected skips/);
    assert.throws(() => validateWireReport(report([...names, names[0]]), role), /expected exactly/);
  }
});
