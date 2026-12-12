-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- AlterTable
ALTER TABLE "sdk_key" ADD COLUMN     "requestsPerMinute" INTEGER;
ALTER TABLE "sdk_key" ADD CONSTRAINT "sdk_key_requests_per_minute_ckb0a7219c" CHECK ("requestsPerMinute" IS NULL OR "requestsPerMinute" BETWEEN 1 AND 100000);

-- wssp:webhook-sandbox-facts v1
CREATE OR REPLACE FUNCTION public.wssp_webhook_sandbox_event() RETURNS trigger LANGUAGE plpgsql AS $wssp$
DECLARE
  from_state text := CASE WHEN TG_OP = 'UPDATE' THEN OLD.state::text END;
  to_state text := NEW.state::text;
  t text;
  types text[] := '{}';
BEGIN
  IF to_regclass('public.webhook_endpoint') IS NULL OR to_regclass('public.webhook_event') IS NULL THEN RETURN NULL; END IF;
  IF from_state IS NOT DISTINCT FROM to_state THEN RETURN NULL; END IF;
  -- Managed sandboxes (CREDENTIAL_LOGIN, TEMPLATE_BUILD, TEMPLATE_VERIFY) emit no webhooks (MS0).
  IF NEW.purpose::text <> 'WORKLOAD' THEN RETURN NULL; END IF;
  -- Queue placement and idempotent replay preserve the original sandbox row.
  IF TG_OP = 'INSERT' THEN types := types || 'sandbox.created'::text; END IF;
  IF to_state = 'READY' THEN types := types || 'sandbox.ready'::text; END IF;
  IF to_state = 'STOPPED' THEN types := types || 'sandbox.stopped'::text; END IF;
  IF NEW."readyAt" IS NULL AND from_state = ANY(public.wssp_webhook_pre_ready_states())
     AND (to_state = 'ERROR' OR (to_state = 'DELETED' AND NEW."lastErrorCode" IS NOT NULL)) THEN
    types := types || 'sandbox.create_failed'::text;
  END IF;
  IF to_state = 'DELETED' THEN types := types || 'sandbox.destroyed'::text; END IF;
  -- Every entry into OFFLOADED closes compute allocation, including recovery detaches.
  IF to_state = 'OFFLOADED' THEN types := types || 'sandbox.offloaded'::text; END IF;
  FOREACH t IN ARRAY types LOOP
    IF EXISTS (SELECT 1 FROM webhook_endpoint e WHERE e."userId" = NEW."userId" AND e."disabledAt" IS NULL AND t = ANY(e.events)) THEN
      INSERT INTO webhook_event (id, "userId", type, "sandboxId", "occurredAt", facts)
      VALUES ('evt_' || replace(gen_random_uuid()::text, '-', ''), NEW."userId", t, NEW.id, clock_timestamp() AT TIME ZONE 'UTC',
        jsonb_build_object('from', from_state, 'to', to_state, 'generation', NEW.generation, 'errorCode', NEW."lastErrorCode",
          'cpuCount', NEW."cpuCount", 'memoryMiB', NEW."memoryMiB", 'diskGiB', NEW."diskGiB",
          'templateRevisionId', NEW."templateRevisionId", 'metadata', NEW.metadata));
    END IF;
  END LOOP;
  RETURN NULL;
END $wssp$;
-- end wssp:webhook-sandbox-facts

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
