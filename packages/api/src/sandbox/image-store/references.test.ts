import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

const database = vi.hoisted(() => ({
  query: vi.fn<(...args: [TemplateStringsArray, ...unknown[]]) => Promise<{ present: number }[]>>(),
  transaction: vi.fn(),
}));
vi.mock("@wssp/db", () => ({ default: { $transaction: database.transaction } }));
vi.mock("../relay-fence", () => ({
  hostDatabaseNow: vi.fn(),
  lockCurrentHostEpoch: vi.fn(),
  relayTransaction: vi.fn(),
}));
vi.mock("./config", () => ({ lockImageQuota: vi.fn() }));

const { artifactReferencedSql, liveRevisionSql } = await import("./references");
const { sendClaimedHostImageRelease } = await import("./host-release");
const { Prisma } = await import("@wssp/db/client");

const ROOT = resolve(import.meta.dirname, "../../../../..");
const read = (path: string) => readFileSync(resolve(ROOT, path), "utf8");
/** The body of the exported function `name` in `source` (up to the next export). */
const body = (source: string, name: string) => {
  const start = source.indexOf(`export async function ${name}(`);
  expect(start, `${name} is exported`).toBeGreaterThanOrEqual(0);
  const end = source.indexOf("\nexport ", start + 1);
  return source.slice(start, end < 0 ? undefined : end);
};

/**
 * The churn loop came from two queries each spelling out "live revision":
 * GC checked retired and archived, the publish backfill only retired. Every
 * image-lifecycle query now uses the shared fragments, and none spells out
 * the template's archived check itself.
 */
describe("one definition of a referenced image", () => {
  const callers = {
    gc: "packages/api/src/sandbox/image-store/jobs.ts",
    backfill: "apps/server/src/sandbox-image-relay/scheduler.ts",
    access: "packages/api/src/sandbox/image-store/access.ts",
  };

  it("a live revision is unretired and of an unarchived, undeleted template", () => {
    expect(liveRevisionSql().sql).toBe(
      'r."retiredAt" IS NULL AND t."archivedAt" IS NULL AND t."deletedAt" IS NULL',
    );
    const referenced = artifactReferencedSql(Prisma.sql`${"o"}`, Prisma.sql`${"f"}`).sql;
    expect(referenced).toContain(
      'r."retiredAt" IS NULL AND t."archivedAt" IS NULL AND t."deletedAt" IS NULL',
    );
  });

  it("GC deletes by artifactReferenced; host release uses originImageReferenced; backfill uses both", () => {
    const gc = body(read(callers.gc), "gcImageArtifacts");
    expect(gc.match(/artifactReferenced\(/g)).toHaveLength(2);
    const hostRelease = body(
      read("packages/api/src/sandbox/image-store/host-release.ts"),
      "unreferencedHostImagesToRelease",
    );
    expect(hostRelease).toMatch(/claimHostImageRelease\(/);
    expect(hostRelease).toMatch(/checkOriginReferenced:\s*true/);
    const claim = body(
      read("packages/api/src/sandbox/image-store/host-release.ts"),
      "claimHostImageRelease",
    );
    expect(claim).toMatch(/originImageReferenced\(/);
    const backfill = body(read(callers.backfill), "publishBackfill");
    expect(backfill).toMatch(/\$\{liveRevisionSql\(\)\}/);
    expect(backfill).toMatch(
      /\$\{artifactReferencedSql\(Prisma\.raw\('a\."userId"'\), Prisma\.raw\('a\."localFingerprint"'\)\)\}/,
    );
    expect(read(callers.access)).toMatch(/\$\{liveRevisionSql\(\)\}/);
  });

  it.each(Object.entries(callers))(
    "%s spells out no archived or retired revision check of its own",
    (_, path) => {
      const source = read(path);
      expect(source).not.toMatch(/t\."archivedAt" IS NULL/);
      expect(source).not.toMatch(/r\."retiredAt" IS NULL/);
    },
  );
});

describe("sending a claimed host image release", () => {
  it("matches the claim and holds the fence lock while the synchronous send runs", async () => {
    let locked = false;
    database.query.mockResolvedValueOnce([{ present: 1 }]).mockResolvedValueOnce([]);
    database.transaction.mockImplementation(
      async (run: (tx: { $queryRaw: typeof database.query }) => Promise<boolean>) => {
        locked = true;
        try {
          return await run({ $queryRaw: database.query });
        } finally {
          locked = false;
        }
      },
    );
    const send = vi.fn(() => expect(locked).toBe(true));
    const input = {
      hostId: "host",
      fingerprint: "fp",
      imageOwnerId: "owner",
      claimId: "claim",
      send,
    };
    expect(await sendClaimedHostImageRelease(input)).toBe(true);
    expect(send).toHaveBeenCalledOnce();
    const [parts, ...values] = database.query.mock.calls[0]!;
    expect(parts.join("?")).toContain('"claimId" = ?');
    expect(parts.join("?")).toContain("FOR UPDATE");
    expect(values).toEqual(["host", "fp", "owner", "claim"]);
    send.mockClear();
    expect(await sendClaimedHostImageRelease(input)).toBe(false);
    expect(send).not.toHaveBeenCalled();
  });
});
