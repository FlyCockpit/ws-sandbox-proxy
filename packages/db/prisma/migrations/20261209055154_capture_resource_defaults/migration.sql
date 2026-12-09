-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- AlterTable
ALTER TABLE "sandbox_template_capture" ADD COLUMN     "defaultCpu" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "defaultMemoryMiB" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "shrinkWarning" TEXT;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "shrunkDiskGiB" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD CONSTRAINT "sandbox_template_capture_resource_defaults_ck07dc71ca" CHECK (("defaultCpu" IS NULL OR "defaultCpu" BETWEEN 1 AND 32) AND ("defaultMemoryMiB" IS NULL OR ("defaultMemoryMiB" BETWEEN 512 AND 65536 AND "defaultMemoryMiB" % 256 = 0)) AND ("shrunkDiskGiB" IS NULL OR "shrunkDiskGiB" BETWEEN 1 AND 2048) AND ("shrinkWarning" IS NULL OR "shrinkWarning" = 'published_unshrunk') AND ("shrinkWarning" IS NULL OR "shrunkDiskGiB" IS NULL));

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
