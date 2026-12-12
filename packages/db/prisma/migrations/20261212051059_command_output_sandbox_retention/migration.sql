-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- AlterTable
ALTER TABLE "sandbox_command_stream" ADD COLUMN     "evictedAt" TIMESTAMP(3);

ALTER TABLE "sandbox_command_stream" ADD COLUMN     "sandboxId" TEXT;

-- AlterTable
ALTER TABLE "sandbox_instance" ADD COLUMN     "retainedOutputBytes" BIGINT NOT NULL DEFAULT 0;

-- Drain older output writers and the age sweeper before this cutover.
UPDATE "sandbox_command_stream" h
SET "sandboxId" = o."sandboxId"
FROM "sandbox_mutation_operation" o
WHERE h.id = o.id;

UPDATE "sandbox_instance" s
SET "retainedOutputBytes" = retained.bytes
FROM (
  SELECT h."sandboxId", SUM(h."headBytes"::bigint + h."tailBytes") AS bytes
  FROM "sandbox_command_stream" h
  GROUP BY h."sandboxId"
) retained
WHERE s.id = retained."sandboxId";

-- CreateIndex
CREATE INDEX "sandbox_command_stream_charged_idx" ON "sandbox_command_stream"("sandboxId", "createdAt", "id") WHERE (("evictedAt" IS NULL) AND (("headBytes" + "tailBytes") > 0));

-- CreateIndex
CREATE INDEX "sandbox_instance_output_pressure_idx" ON "sandbox_instance"("id") WHERE ("retainedOutputBytes" > 67108864);

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
