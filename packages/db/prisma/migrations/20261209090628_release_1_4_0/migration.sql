-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- Release migration: 3 migration(s) added since v1.3.1, concatenated in order by `pnpm db:release-squash` Never edit; replaces.json lists what it replaces (docs/schema-migrations.md § Releases).

-- wssp:from 20261209025408_add_nested_virtualization
-- AlterTable
ALTER TABLE "sandbox_instance" ADD COLUMN     "nestedVirt" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "sandbox_template_revision" ADD COLUMN     "nestedVirt" BOOLEAN NOT NULL DEFAULT false;

-- Managed builds and helpers always keep nesting disabled.
ALTER TABLE "sandbox_instance" ADD CONSTRAINT "sandbox_instance_nested_virt_ckc8259b29" CHECK (NOT "nestedVirt" OR "purpose"::text = 'WORKLOAD');

-- wssp:from 20261209041003_active_template_slugs
-- CreateIndex
CREATE UNIQUE INDEX "sandbox_logical_template_active_slug" ON "sandbox_logical_template"("userId", "slug") WHERE ("archivedAt" IS NULL);

-- wssp:from 20261209055154_capture_resource_defaults
-- AlterTable
ALTER TABLE "sandbox_template_capture" ADD COLUMN     "defaultCpu" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "defaultMemoryMiB" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "shrinkWarning" TEXT;

ALTER TABLE "sandbox_template_capture" ADD COLUMN     "shrunkDiskGiB" INTEGER;

ALTER TABLE "sandbox_template_capture" ADD CONSTRAINT "sandbox_template_capture_resource_defaults_ck07dc71ca" CHECK (("defaultCpu" IS NULL OR "defaultCpu" BETWEEN 1 AND 32) AND ("defaultMemoryMiB" IS NULL OR ("defaultMemoryMiB" BETWEEN 512 AND 65536 AND "defaultMemoryMiB" % 256 = 0)) AND ("shrunkDiskGiB" IS NULL OR "shrunkDiskGiB" BETWEEN 1 AND 2048) AND ("shrinkWarning" IS NULL OR "shrinkWarning" = 'published_unshrunk') AND ("shrinkWarning" IS NULL OR "shrunkDiskGiB" IS NULL));

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
