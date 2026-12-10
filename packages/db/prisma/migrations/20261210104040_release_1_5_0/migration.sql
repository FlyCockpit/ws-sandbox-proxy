-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- Release migration: 3 migration(s) added since v1.4.1, concatenated in order by `pnpm db:release-squash` Never edit; replaces.json lists what it replaces (docs/schema-migrations.md § Releases).

-- wssp:from 20261209192946_template_delete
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

-- wssp:from 20261209210000_sdk_key_credential_mode
-- CreateEnum
CREATE TYPE "SdkKeyCredentialMode" AS ENUM ('ALL_OWNED', 'SELECTED');

-- AlterTable
ALTER TABLE "sdk_key" ADD COLUMN     "credentialMode" "SdkKeyCredentialMode";

-- ALLOWLIST keys never hold ALL_OWNED credential visibility, and an
-- ALL_OWNED key with a login allowlist (credentialMode SELECTED) carries the
-- stored-only scope fence 'credentials:selected-fence' (and no other key does).
-- Releases that predate credentialMode refuse a key with an unknown stored
-- scope on every authentication and revalidation, so they can never serve such
-- a key with all-owned login visibility, whether they are still running or
-- rolled back to.
ALTER TABLE "sdk_key" ADD CONSTRAINT "sdk_key_credential_mode_cka82fedba" CHECK (("resourceMode"::text <> 'ALLOWLIST' OR "credentialMode" IS NULL OR "credentialMode"::text = 'SELECTED') AND COALESCE("resourceMode"::text = 'ALL_OWNED' AND "credentialMode"::text = 'SELECTED', false) = COALESCE('credentials:selected-fence' = ANY("scopes"), false));

-- wssp:from 20261210060000_capture_created_template
-- AlterTable
ALTER TABLE "sandbox_template_capture" ADD COLUMN "createdTemplate" BOOLEAN NOT NULL DEFAULT false;

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
