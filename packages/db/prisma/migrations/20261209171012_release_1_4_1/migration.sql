-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- Release migration: 1 migration(s) added since v1.4.0, concatenated in order by `pnpm db:release-squash` Never edit; replaces.json lists what it replaces (docs/schema-migrations.md § Releases).

-- wssp:from 20261209145813_add_shrinking_progress_phase
-- Allow host-reported capture shrink progress ("shrinking") in sandbox_operation_progress.
ALTER TABLE "sandbox_mutation_operation" DROP CONSTRAINT "sandbox_operation_progress_ckb9dcf07b";
ALTER TABLE "sandbox_mutation_operation" ADD CONSTRAINT "sandbox_operation_progress_ckbb65f62e" CHECK (("progressPhase" IS NULL OR "progressPhase" IN ('fetching_image', 'importing_image', 'freezing', 'snapshotting', 'copying', 'scrubbing', 'shrinking', 'publishing', 'uploading', 'finalizing', 'exporting_disk', 'uploading_disk', 'fetching_disk', 'importing_disk')) AND ("progressBytesDone" IS NULL OR "progressBytesDone" >= 0) AND ("progressBytesTotal" IS NULL OR "progressBytesTotal" >= 0));

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
