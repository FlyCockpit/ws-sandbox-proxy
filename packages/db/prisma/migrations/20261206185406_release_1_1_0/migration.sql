-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- Release migration: 1 migration(s) added since v1.0.1, concatenated in order by `pnpm db:release-squash` Never edit; replaces.json lists what it replaces (docs/schema-migrations.md § Releases).

-- wssp:from 20261204000000_host_remote_updates
CREATE TYPE "HostRemoteUpdatePolicy" AS ENUM ('ALLOWED', 'OFF');
CREATE TYPE "HostUpdatePhase" AS ENUM ('REQUESTED', 'DOWNLOADING', 'VERIFYING', 'QUIESCING', 'ARMED', 'SWAPPED', 'RESTARTING', 'CONFIRMED', 'ROLLED_BACK', 'FAILED', 'REFUSED', 'TIMED_OUT');
CREATE TYPE "HostUpdateBatchState" AS ENUM ('RUNNING', 'DONE', 'STOPPED');
CREATE TYPE "HostUpdateBatchStepState" AS ENUM ('PENDING', 'AWAITING_UPDATE', 'RETRYING_BUSY', 'DONE', 'STOPPED');
ALTER TYPE "HostAuditKind" ADD VALUE 'HOST_UPDATE_START';
ALTER TYPE "HostAuditKind" ADD VALUE 'HOST_UPDATE_RESULT';
ALTER TABLE "sandbox_host" ADD COLUMN "remoteUpdatePolicy" "HostRemoteUpdatePolicy" NOT NULL DEFAULT 'ALLOWED', ADD COLUMN "daemonUpdate" JSONB, ADD COLUMN "relayUpdateOnly" BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE "sandbox_host_update_batch" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "sessionId" TEXT,
  "unavailableSince" TIMESTAMP(3),
  "hostIds" TEXT[],
  "position" INTEGER NOT NULL DEFAULT 0,
  "targetVersion" TEXT NOT NULL,
  "targetSha256Digest" TEXT NOT NULL,
  "state" "HostUpdateBatchState" NOT NULL DEFAULT 'RUNNING',
  "stopReason" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "endedAt" TIMESTAMP(3),
  CONSTRAINT "sandbox_host_update_batch_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE "sandbox_host_update" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "hostId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "fromVersion" TEXT,
  "toVersion" TEXT NOT NULL,
  "artifactSha256" TEXT NOT NULL,
  "rollbackAfterSecs" INTEGER NOT NULL,
  "phase" "HostUpdatePhase" NOT NULL DEFAULT 'REQUESTED',
  "reason" TEXT,
  "detail" TEXT,
  "deadlineAt" TIMESTAMP(3),
  "endedAt" TIMESTAMP(3),
  "batchId" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "sandbox_host_update_hostId_userId_fkey" FOREIGN KEY ("hostId", "userId") REFERENCES "sandbox_host"("id", "userId") ON DELETE CASCADE ON UPDATE RESTRICT,
  CONSTRAINT "sandbox_host_update_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "sandbox_host_update_batchId_fkey" FOREIGN KEY ("batchId") REFERENCES "sandbox_host_update_batch"("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE TABLE "sandbox_host_update_batch_step" (
  "batchId" TEXT NOT NULL,
  "position" INTEGER NOT NULL,
  "hostId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "state" "HostUpdateBatchStepState" NOT NULL DEFAULT 'PENDING',
  "updateId" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "sandbox_host_update_batch_step_pkey" PRIMARY KEY ("batchId", "position"),
  CONSTRAINT "sandbox_host_update_batch_step_batchId_fkey" FOREIGN KEY ("batchId") REFERENCES "sandbox_host_update_batch"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "sandbox_host_update_batch_step_userId_fkey" FOREIGN KEY ("userId") REFERENCES "user"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "sandbox_host_update_batch_step_updateId_fkey" FOREIGN KEY ("updateId") REFERENCES "sandbox_host_update"("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE INDEX "sandbox_host_update_userId_hostId_createdAt_idx" ON "sandbox_host_update"("userId", "hostId", "createdAt");
CREATE INDEX "sandbox_host_update_endedAt_deadlineAt_idx" ON "sandbox_host_update"("endedAt", "deadlineAt");
CREATE INDEX "sandbox_host_update_batchId_idx" ON "sandbox_host_update"("batchId");
CREATE UNIQUE INDEX "sandbox_host_update_one_active" ON "sandbox_host_update"("hostId") WHERE "endedAt" IS NULL;
CREATE INDEX "sandbox_host_update_batch_userId_state_idx" ON "sandbox_host_update_batch"("userId", "state");
CREATE INDEX "sandbox_host_update_batch_endedAt_idx" ON "sandbox_host_update_batch"("endedAt");
CREATE UNIQUE INDEX "sandbox_host_update_batch_one_running" ON "sandbox_host_update_batch"("userId") WHERE "state" = 'RUNNING';
CREATE UNIQUE INDEX "sandbox_host_update_batch_step_batchId_hostId_key" ON "sandbox_host_update_batch_step"("batchId", "hostId");
CREATE INDEX "sandbox_host_update_batch_step_userId_hostId_state_idx" ON "sandbox_host_update_batch_step"("userId", "hostId", "state");
CREATE INDEX "sandbox_host_update_batch_step_updateId_idx" ON "sandbox_host_update_batch_step"("updateId");

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
