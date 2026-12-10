-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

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

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
