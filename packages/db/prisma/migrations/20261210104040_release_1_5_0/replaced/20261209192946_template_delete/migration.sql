-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- AlterTable
ALTER TABLE "sandbox_host" ADD COLUMN     "imageReleaseSeq" BIGINT NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "sandbox_logical_template" ADD COLUMN     "deletedAt" TIMESTAMP(3);

-- AlterTable
ALTER TABLE "sandbox_host_image_cache" ADD COLUMN     "releaseCheckedAt" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "sandbox_host_image_release_fence" (
    "hostId" TEXT NOT NULL,
    "hostOwnerId" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "imageOwnerId" TEXT NOT NULL,
    "reason" TEXT NOT NULL DEFAULT 'gc',
    "claimedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "claimedEpoch" INTEGER NOT NULL DEFAULT 0,
    "claimId" TEXT NOT NULL,
    "checkedAt" TIMESTAMP(3),

    CONSTRAINT "sandbox_host_image_release_fence_pkey" PRIMARY KEY ("hostId","fingerprint","imageOwnerId")
);

-- CreateIndex
CREATE INDEX "sandbox_host_image_release_fence_hostId_fingerprint_idx" ON "sandbox_host_image_release_fence"("hostId", "fingerprint");

-- AddForeignKey
ALTER TABLE "sandbox_host_image_release_fence" ADD CONSTRAINT "sandbox_host_image_release_fence_hostId_hostOwnerId_fkey" FOREIGN KEY ("hostId", "hostOwnerId") REFERENCES "sandbox_host"("id", "userId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- CreateIndex
CREATE INDEX "sandbox_logical_template_userId_deletedAt_createdAt_idx" ON "sandbox_logical_template"("userId", "deletedAt", "createdAt");

ALTER TABLE "sandbox_logical_template" ADD CONSTRAINT "sandbox_template_deleted_archived_ck77af8630" CHECK ("deletedAt" IS NULL OR "archivedAt" IS NOT NULL);

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
