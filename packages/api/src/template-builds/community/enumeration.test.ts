/**
 * Enumeration tests (community-base §8.1, §8.6; guest-sudo-plan review4 U3). A new
 * revision loader, tag writer or COMMUNITY_PREP writer fails here until it is
 * reviewed: it either applies the launchable predicate or is listed with the
 * reason it may read an UPSTREAM pin or a pending revision.
 */
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const ROOT = new URL("../../../../../", import.meta.url);
const TREES = ["packages/api/src/", "apps/server/src/", "apps/worker/src/"];

function sources(): { path: string; lines: string[] }[] {
  const out: { path: string; lines: string[] }[] = [];
  const walk = (dir: URL, rel: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (entry.name === "testing" || entry.name === "node_modules") continue;
        walk(new URL(`${entry.name}/`, dir), `${rel}${entry.name}/`);
      } else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts"))
        out.push({
          path: `${rel}${entry.name}`,
          lines: readFileSync(new URL(entry.name, dir), "utf8").split("\n"),
        });
    }
  };
  for (const tree of TREES) walk(new URL(tree, ROOT), tree);
  return out;
}

const LOADER =
  /sandboxTemplateRevision\.(find\w*|update\w*|count)\(|FROM sandbox_template_revision/;
const GUARDED = /launchableRevisionWhere|resolvableRevisionWhere|pendingVerifyBuildId/;

/** Unguarded loaders per file, each reviewed. */
const REVIEWED_LOADERS: Record<string, { count: number; reason: string }> = {
  "packages/api/src/template-builds/rebuild.ts": {
    count: 2,
    reason: "rebuild source/base by stored id; community templates branch out before",
  },
  "packages/api/src/template-builds/exec-plan.ts": {
    count: 1,
    reason: "a stored build's base identity (by its own baseRevisionId)",
  },
  "packages/api/src/template-builds/community/service.ts": {
    count: 4,
    reason: "the dedicated UPSTREAM writer: revive/number its pins, read latest, supersede",
  },
  "packages/api/src/sandbox/pool-placement.ts": {
    count: 2,
    reason:
      "startup read of an already-resolved revision; build acceptance reads the build's own base (an UPSTREAM pin for community builds) only as a placement-SQL parameter, never to launch",
  },
  "packages/api/src/sandbox/capacity-queue.ts": {
    count: 3,
    reason: "the waiting head by its stored id (resolved at entry), rebuild follow, end code",
  },
  "packages/api/src/sandbox/placement-materialize.ts": {
    count: 1,
    reason: "root-taint facts of the resolved revision",
  },
  "packages/api/src/sandbox/disk-offload/restore-admit.ts": {
    count: 1,
    reason: "the restored sandbox's own revision, for pool ranking only (never a launch selection)",
  },
  "packages/api/src/sandbox/disk-offload/detach.ts": {
    count: 1,
    reason: "base fingerprint of a stale copy's own revision (identity, never a launch)",
  },
  "packages/api/src/sandbox/direct-placement.ts": {
    count: 1,
    reason: "FOR SHARE lock of the resolved revision",
  },
  "packages/api/src/sandbox/template-resolution.ts": {
    count: 2,
    reason: "the resolver itself (its predicate is `launchable`, computed above the query)",
  },
  "packages/api/src/sandbox/image-store/settings.ts": {
    count: 2,
    reason: "prune keep-window subquery (the outer row is guarded); image label read (slug)",
  },
  "packages/api/src/sandbox/services/template-retire.ts": {
    count: 5,
    reason:
      "retire (archive/retire revision): owner-scoped receipt replay and locked re-reads of the revision being retired; never a launch",
  },
  "packages/api/src/sandbox/services/operation-views.ts": {
    count: 1,
    reason: "display label of a capture's revision (slug, number)",
  },
  "packages/api/src/template-builds/views.ts": {
    count: 2,
    reason: "owner-scoped build revision metadata (display number and published disk sizes)",
  },
  "packages/api/src/sandbox/image-store/jobs.ts": {
    count: 1,
    reason: "prune keep-window subquery (the outer row is guarded)",
  },
  "packages/api/src/sandbox/image-store/captures.ts": {
    count: 3,
    reason: "retention keep-window subquery; the finalizer's parent and revision number",
  },
  "packages/api/src/sandbox/image-store/references.ts": {
    count: 2,
    reason: "image reference census and cross-account physical-host reference check (metadata)",
  },
  "packages/api/src/sandbox/image-store/access.ts": {
    count: 2,
    reason: "foreign-copy access rule scoped to live revisions (metadata)",
  },
  "packages/api/src/sandbox/services/templates.ts": {
    count: 11,
    reason:
      "owner metadata views (DTO shows source and pendingVerify), registration numbering, associate in-tx re-read, retire and delete (D-L), registration's capability inheritance by fingerprint (reads requirements only)",
  },
  "packages/api/src/lib/sdk-key-access.ts": {
    count: 2,
    reason: "ownership checks of an already-resolved revision id",
  },
  "apps/server/src/sandbox-relay/outbox-processor.ts": {
    count: 1,
    reason: "I12 dispatch gate input (sourceKind)",
  },
  "apps/server/src/sandbox-relay/dispatch-gates.ts": {
    count: 2,
    reason:
      "dispatch reads of an already-resolved revision (image host capabilities of the launch's own revision)",
  },
  "apps/server/src/sandbox-relay/image-handlers.ts": {
    count: 2,
    reason: "census evidence (marks UPSTREAM split) and upload architecture",
  },
};

describe("revision loaders (§8.1)", () => {
  it("every loader applies the launchable predicate or is reviewed", () => {
    const unguarded: Record<string, number> = {};
    for (const { path, lines } of sources())
      lines.forEach((line, i) => {
        if (!LOADER.test(line)) return;
        if (GUARDED.test(lines.slice(i, i + 14).join("\n"))) return;
        unguarded[path] = (unguarded[path] ?? 0) + 1;
      });
    expect(unguarded).toEqual(
      Object.fromEntries(Object.entries(REVIEWED_LOADERS).map(([path, v]) => [path, v.count])),
    );
  });
});

describe("tag writers (§8.6, I1t)", () => {
  it("only the reviewed writers move a tag, and none can target UPSTREAM or pending", () => {
    const writers: string[] = [];
    for (const { path, lines } of sources())
      lines.forEach((line) => {
        if (/sandboxTemplateTag\.(upsert|update|create|delete|deleteMany)\(/.test(line))
          writers.push(path);
      });
    expect(writers.sort()).toEqual(
      [
        // Registration: a MANUAL revision it just created (never used for UPSTREAM, M1).
        "packages/api/src/sandbox/services/templates.ts",
        // Template deletion: drops tags only after archiving and reference checks.
        "packages/api/src/sandbox/services/templates.ts",
        // Community reconciliation: repair invalid latest to prepared, or remove it.
        "packages/api/src/template-builds/community/latest.ts",
        "packages/api/src/template-builds/community/latest.ts",
        // setTag (session and /v1): `requireTagTargetLocked` on the target revision.
        "packages/api/src/sandbox/services/template-tags.ts",
        // /v1 tag removal: deletes only; no destination.
        "packages/api/src/sandbox/services/template-tags.ts",
        // Manual retire (tagretire I1/I2): removes or moves each tag on the
        // revision, destinations through `requireTagTargetLocked`.
        "packages/api/src/sandbox/services/template-tags.ts",
        "packages/api/src/sandbox/services/template-tags.ts",
        // Cache hit: a SUCCEEDED build's revision (never pending).
        "packages/api/src/template-builds/service.ts",
        // Capture finalizer: skipped when the build is verifyRequired.
        "packages/api/src/sandbox/image-store/captures.ts",
        // Verify pass: clears pendingVerifyBuildId first, in the same transaction.
        "packages/api/src/template-builds/orchestrator.ts",
      ].sort(),
    );
    const read = (path: string) => readFileSync(new URL(path, ROOT), "utf8");
    const captures = read("packages/api/src/sandbox/image-store/captures.ts");
    expect(captures).toMatch(/if \(!pendingVerify\) \{\s+await tx\.sandboxTemplateTag\.upsert/);
    const tags = read("packages/api/src/sandbox/services/template-tags.ts");
    expect(tags).toMatch(
      /await requireTagTargetLocked\(tx, \{[^}]*\}\);\s+await tx\.sandboxTemplateTag\.upsert/,
    );
    expect(tags).toMatch(/retiredAt: null,[\s\S]*launchableRevisionWhere\(\)/);
    expect(tags).toMatch(
      /await requireTagTargetLocked\(tx, \{[^}]*\}\);\s+await tx\.sandboxTemplateTag\.update/,
    );
    const orchestrator = read("packages/api/src/template-builds/orchestrator.ts");
    expect(orchestrator).toMatch(
      /data: \{ pendingVerifyBuildId: null \},[\s\S]*await findCommunityLatestEligibleRevision\(tx,[\s\S]*sandboxTemplateTag\.upsert/,
    );
    const service = read("packages/api/src/template-builds/community/service.ts");
    expect(service).not.toMatch(/sandboxTemplateTag\.(upsert|update|create|delete|deleteMany)/);
    const latest = read("packages/api/src/template-builds/community/latest.ts");
    expect(latest).toMatch(/retiredAt: null,[\s\S]*launchableRevisionWhere\(\)/);
    expect(latest).toMatch(/sourceKind: "BUILD",[\s\S]*buildId: \{ not: null \}/);
    expect(latest).toContain('origin: "COMMUNITY_PREP"');
    expect(latest).not.toContain("builtWithWsspRecipe:");
    expect(latest.match(/await findCommunityLatestEligibleRevision\(tx,/g)).toHaveLength(2);
    expect(latest).toContain('orderBy: { revision: "desc" }');
  });

  it("both manual retirement entries settle every tag through the one chokepoint before retiring", () => {
    const read = (path: string) => readFileSync(new URL(path, ROOT), "utf8");
    const browser = read("packages/api/src/sandbox/services/templates.ts");
    const native = read("packages/api/src/sandbox/services/template-retire.ts");
    expect(browser).toContain('await retireRevisionLocked(tx, owner, input.id, "manual", {');
    expect(native).toContain('await retireRevisionLocked(tx, owner, input.revisionId, "manual", {');
    expect(native).toMatch(
      /await settleTagsForRetireLocked\(tx, \{[\s\S]*?\}\);\s+const updated = await tx\.sandboxTemplateRevision\.update\(/,
    );
    // A manual retire never moves a tag the caller did not name (I2).
    expect(native).not.toContain("reconcileCommunityLatestLocked");
    // Refresh still repairs a legacy latest left on a retired revision.
    const refresh = read("packages/api/src/template-builds/community/service.ts");
    expect(refresh).toContain("await reconcileCommunityLatestLocked(tx,");
  });
});

/**
 * tagretire I1: no path retires a revision a tag points at while the tag stays.
 * Every writer that retires revisions is listed with the guard that keeps the
 * invariant; a new writer fails here until it is reviewed.
 */
describe("revision retirement writers (tagretire I1)", () => {
  it("every writer settles tags, skips tagged revisions, or touches only revisions no tag may point at", () => {
    const writers: string[] = [];
    for (const { path, lines } of sources())
      lines.forEach((line, i) => {
        const sets =
          /SET "retiredAt"/.test(line) ||
          (/\bretiredAt:(?!\s*(null|true|false)\b)(?!\s*\{)/.test(line) &&
            /data:/.test(lines.slice(Math.max(0, i - 3), i + 1).join("\n")));
        if (sets) writers.push(path);
      });
    expect(writers.sort()).toEqual(
      [
        // Manual retire: settleTagsForRetireLocked runs first (asserted above).
        "packages/api/src/sandbox/services/template-retire.ts",
        // Template delete: every tag row is deleted first, in the same transaction.
        "packages/api/src/sandbox/services/templates.ts",
        // Capture retention, prune now, auto-prune: NOT EXISTS any tag row.
        "packages/api/src/sandbox/image-store/captures.ts",
        "packages/api/src/sandbox/image-store/settings.ts",
        "packages/api/src/sandbox/image-store/jobs.ts",
        // Verify failure (x2) and build cancel: only the build's pending
        // output, which no tag may point at (I1t).
        "packages/api/src/template-builds/orchestrator.ts",
        "packages/api/src/template-builds/orchestrator.ts",
        "packages/api/src/template-builds/orchestrator.ts",
        // Community refresh: only superseded UPSTREAM pins, never tagged (I1t).
        "packages/api/src/template-builds/community/service.ts",
        // Return-key rotation: another model (credential keys), not revisions.
        "packages/api/src/credentials/return-keys.ts",
      ].sort(),
    );
    const read = (path: string) => readFileSync(new URL(path, ROOT), "utf8");
    const anyTag =
      'AND NOT EXISTS (SELECT 1 FROM sandbox_template_tag g WHERE g."revisionId" = c.id)';
    for (const path of [
      "packages/api/src/sandbox/image-store/captures.ts",
      "packages/api/src/sandbox/image-store/settings.ts",
      "packages/api/src/sandbox/image-store/jobs.ts",
    ])
      expect(read(path), path).toContain(anyTag);
    const orchestrator = read("packages/api/src/template-builds/orchestrator.ts");
    expect(
      orchestrator.match(/pendingVerifyBuildId: build\.id[^}]*\},\s+data: \{ retiredAt: now/g),
    ).toHaveLength(3);
    const community = read("packages/api/src/template-builds/community/service.ts");
    expect(community).toMatch(
      /sourceKind: "UPSTREAM",\s+retiredAt: null,[\s\S]{0,120}data: \{ retiredAt: input\.now, retiredReason: "superseded" \}/,
    );
    const templates = read("packages/api/src/sandbox/services/templates.ts");
    expect(templates).toMatch(
      /sandboxTemplateTag\.deleteMany\([\s\S]{0,400}sandboxTemplateRevision\.updateMany\(\{[^}]*retiredAt: null \},\s+data: \{ retiredAt: now/,
    );
  });
});

describe("COMMUNITY_PREP writers (guest-sudo-plan review4 U3)", () => {
  it("only the community service writes the origin; the public input has none", () => {
    const writes: string[] = [];
    for (const { path, lines } of sources())
      lines.forEach((line) => {
        if (/origin:\s*"COMMUNITY_PREP"/.test(line)) writes.push(path);
      });
    expect([...new Set(writes)].sort()).toEqual([
      "packages/api/src/template-builds/community/latest.ts",
      "packages/api/src/template-builds/community/service.ts",
    ]);
    // The shared eligibility lookup reads origin; only the service inserts it.
    const latest = readFileSync(
      new URL("packages/api/src/template-builds/community/latest.ts", ROOT),
      "utf8",
    );
    expect(latest).toMatch(
      /sandboxTemplateBuild\.findFirst\(\{\s+where: \{[\s\S]*origin: "COMMUNITY_PREP"/,
    );
    expect(latest).not.toMatch(/sandboxTemplateBuild\.(create|update|upsert)/);
    const service = readFileSync(
      new URL("packages/api/src/template-builds/community/service.ts", ROOT),
      "utf8",
    );
    // The one write is the community build insert; every other mention is a
    // read filter (`where`).
    const insert = service.slice(
      service.indexOf("async function insertCommunityBuild("),
      service.indexOf("export type CommunityTemplateResult"),
    );
    expect(insert.match(/origin: "COMMUNITY_PREP"/g)).toHaveLength(1);
    const outside = service.replace(insert, "");
    for (const match of outside.matchAll(/origin: "COMMUNITY_PREP"/g))
      expect(outside.slice(Math.max(0, (match.index ?? 0) - 200), match.index)).toMatch(/where:/);
    const contracts = readFileSync(
      new URL("packages/sandbox-contracts/src/template-builds.ts", ROOT),
      "utf8",
    );
    expect(contracts).not.toMatch(/COMMUNITY_PREP|origin/);
  });
});

/** §8.2: every build-identity site, each with its role note (§10.1). */
const BUILD_ID_SITES: Record<string, { count: number; note: string }> = {
  "packages/api/src/sandbox/capacity-queue.ts": {
    count: 1,
    note: "the waiting insert: role build only, verify refused (T4)",
  },
  "packages/api/src/sandbox/image-store/captures.ts": {
    count: 1,
    note: "capture: not in the verify table",
  },
  "packages/api/src/sandbox/managed-sandbox.ts": {
    count: 2,
    note: "TEMPLATE_BUILD keyed on buildId, TEMPLATE_VERIFY on verifyBuildId",
  },
  "packages/api/src/sandbox/placement-materialize.ts": {
    count: 5,
    note: "role-keyed fields, queued guard, build binding on the build VM only",
  },
  "packages/api/src/sandbox/services/sandboxes.ts": {
    count: 5,
    note: "create role assert, L3 build command fields, reserved key namespace; stored command provenance and request-only lease validation do not grant build authority",
  },
  "packages/api/src/sandbox/template-resolution.ts": {
    count: 1,
    note: "the resolver's own-build exemptions (I1, I12)",
  },
  "packages/api/src/template-builds/community/service.ts": {
    count: 1,
    note: "a build principal never accepts a community build",
  },
  "packages/api/src/template-builds/rebuild.ts": { count: 2, note: "unchanged" },
  "packages/api/src/template-builds/service.ts": { count: 1, note: "unchanged" },
  "packages/api/src/template-builds/visibility.ts": { count: 1, note: "unchanged" },
};

describe("build identity sites (§8.2)", () => {
  it("every buildIdOf / buildSandboxFields call site is reviewed", () => {
    const sites: Record<string, number> = {};
    for (const { path, lines } of sources())
      for (const line of lines)
        if (
          /buildIdOf\(|buildSandboxFields\(/.test(line) &&
          !/export (?:async )?function/.test(line)
        )
          sites[path] = (sites[path] ?? 0) + 1;
    expect(sites).toEqual(
      Object.fromEntries(Object.entries(BUILD_ID_SITES).map(([path, v]) => [path, v.count])),
    );
  });
});
