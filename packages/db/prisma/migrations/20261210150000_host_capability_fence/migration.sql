-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- AlterTable
ALTER TABLE "sandbox_template_revision" ADD COLUMN     "requiredCapabilities" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- Existing revisions require nothing (they keep working on every host). Every
-- new capture/build revision requires `image.bootIdentity`.
ALTER TABLE "sandbox_template_revision" ADD CONSTRAINT "sandbox_revision_capabilities_ck6aca3b69" CHECK ("requiredCapabilities" IS NOT NULL AND "requiredCapabilities" <@ ARRAY['image.bootIdentity']::text[]);

-- wssp:backfill-boot-identity:start
-- Narrow the 1.5.x gap from recorded data only (never from image contents):
-- a capture/build revision whose capture result was recorded on a host whose
-- latest confirmed dashboard update before that moment installed 1.5.0 or
-- later was published by a daemon that writes images without Incus templates
-- or cloud-init. Hosts updated by hand and pre-release builds are not recorded
-- and stay uncovered (release note).
UPDATE "sandbox_template_revision" AS r
SET "requiredCapabilities" = ARRAY['image.bootIdentity']::text[]
FROM "sandbox_template_capture" AS c
WHERE c."revisionId" = r."id"
  AND c."userId" = r."userId"
  AND r."sourceKind"::text IN ('CAPTURE', 'BUILD')
  AND cardinality(r."requiredCapabilities") = 0
  AND c."capturedAt" IS NOT NULL
  AND (
    SELECT CASE WHEN u."toVersion" ~ '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}([-+].*)?$'
      THEN string_to_array(split_part(split_part(u."toVersion", '+', 1), '-', 1), '.')::int[]
        >= ARRAY[1, 5, 0]
      ELSE false END
    FROM "sandbox_host_update" AS u
    WHERE u."hostId" = c."hostId"
      AND u."phase"::text = 'CONFIRMED'
      AND u."endedAt" IS NOT NULL
      AND u."endedAt" <= c."capturedAt"
    ORDER BY u."endedAt" DESC, u."id" DESC
    LIMIT 1
  ) IS TRUE;
-- wssp:backfill-boot-identity:end

-- CreateIndex
CREATE INDEX "sandbox_template_capture_fingerprint_idx" ON "sandbox_template_capture"("fingerprint");

-- CreateIndex
CREATE INDEX "sandbox_template_revision_incusFingerprint_idx" ON "sandbox_template_revision"("incusFingerprint");

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
