-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- Release migration: 2 migration(s) added since v1.2.1, concatenated in order by `pnpm db:release-squash` Never edit; replaces.json lists what it replaces (docs/schema-migrations.md § Releases).

-- wssp:from 20261208055317_host_incus_version
-- AlterTable
ALTER TABLE "sandbox_host" ADD COLUMN     "daemonIncusVersion" TEXT;

-- wssp:from 20261208062455_template_build_host_retry
-- DropIndex
DROP INDEX "sandbox_instance_buildId_key";

-- AlterTable
-- Older releases insert attempt 0 via the default.
ALTER TABLE "sandbox_instance" ADD COLUMN "buildAttempt" INTEGER NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "sandbox_template_build" ADD COLUMN     "placementAttempt" INTEGER NOT NULL DEFAULT 0;

ALTER TABLE "sandbox_template_build" ADD COLUMN     "placementFailures" JSONB NOT NULL DEFAULT '[]';

-- CreateIndex
CREATE UNIQUE INDEX "sandbox_instance_buildId_buildAttempt_key" ON "sandbox_instance"("buildId", "buildAttempt");

-- Documentary CHECKs (// @check in the schema).
ALTER TABLE "sandbox_template_build" ADD CONSTRAINT "template_build_placement_attempt_ck4f0b2965" CHECK ("placementAttempt" BETWEEN 0 AND 2 AND jsonb_typeof("placementFailures") = 'array' AND jsonb_array_length("placementFailures") <= 3);

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
