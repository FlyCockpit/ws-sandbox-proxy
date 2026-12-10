-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- tagretire I1: a template tag always names a live, launchable revision of its
-- template; the database refuses any new write that would break it (generated
-- block, see tagLivenessV1 in scripts/db/lib/sql.mjs).
-- wssp:tag-liveness v1
CREATE OR REPLACE FUNCTION public.wssp_template_tag_live() RETURNS trigger LANGUAGE plpgsql AS $wssp$
BEGIN
  -- An update that keeps the row's identity and target is not checked:
  -- a tag an older release left on a retired revision stays repairable.
  IF TG_OP = 'UPDATE' AND NEW.id = OLD.id AND NEW."revisionId" = OLD."revisionId"
     AND NEW."templateId" = OLD."templateId" AND NEW."userId" = OLD."userId" THEN
    RETURN NULL;
  END IF;
  -- Only the row's final state counts: a later write in the same
  -- transaction (a move, a new id, a delete) queues its own check.
  PERFORM 1 FROM public.sandbox_template_tag g
    WHERE g.id = NEW.id AND g."revisionId" = NEW."revisionId"
      AND g."templateId" = NEW."templateId" AND g."userId" = NEW."userId";
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  -- A write, not a lock: it conflicts with any concurrent revision change.
  UPDATE public.sandbox_template_revision r SET "manifestDigest" = r."manifestDigest"
    WHERE r.id = NEW."revisionId" AND r."userId" = NEW."userId"
      AND r."templateId" = NEW."templateId" AND r."retiredAt" IS NULL
      AND r."sourceKind"::text <> 'UPSTREAM' AND r."pendingVerifyBuildId" IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'template tag must name a live, launchable revision'
      USING ERRCODE = '23514', TABLE = 'sandbox_template_tag', CONSTRAINT = 'wssp_template_tag_live';
  END IF;
  RETURN NULL;
END $wssp$;
CREATE OR REPLACE FUNCTION public.wssp_template_revision_untagged() RETURNS trigger LANGUAGE plpgsql AS $wssp$
BEGIN
  -- The revision's final state counts: it may be launchable again by commit.
  IF EXISTS (SELECT 1 FROM public.sandbox_template_revision r WHERE r.id = NEW.id
              AND (r."retiredAt" IS NOT NULL OR r."sourceKind"::text = 'UPSTREAM'
                   OR r."pendingVerifyBuildId" IS NOT NULL))
     AND EXISTS (SELECT 1 FROM public.sandbox_template_tag g
                  WHERE g."templateId" = NEW."templateId" AND g."revisionId" = NEW.id) THEN
    RAISE EXCEPTION 'a revision a template tag names must stay live and launchable'
      USING ERRCODE = '23514', TABLE = 'sandbox_template_revision', CONSTRAINT = 'wssp_template_revision_untagged';
  END IF;
  RETURN NULL;
END $wssp$;
CREATE CONSTRAINT TRIGGER wssp_template_tag_live AFTER INSERT OR UPDATE ON public.sandbox_template_tag DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.wssp_template_tag_live();
CREATE CONSTRAINT TRIGGER wssp_template_revision_untagged AFTER UPDATE OF "retiredAt", "sourceKind", "pendingVerifyBuildId" ON public.sandbox_template_revision DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD."retiredAt" IS NULL AND OLD."sourceKind"::text <> 'UPSTREAM' AND OLD."pendingVerifyBuildId" IS NULL AND NOT (NEW."retiredAt" IS NULL AND NEW."sourceKind"::text <> 'UPSTREAM' AND NEW."pendingVerifyBuildId" IS NULL)) EXECUTE FUNCTION public.wssp_template_revision_untagged();
-- end wssp:tag-liveness

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
