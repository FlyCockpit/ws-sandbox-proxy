-- wssp:transactional
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- wssp:history-capture (records the history table for the commit marker; keep it here)
DO $wssp$ BEGIN PERFORM set_config('wssp.history', coalesce(to_regclass('_prisma_migrations')::oid::text, ''), true); END $wssp$;

-- CreateTable
CREATE TABLE "display_text_repair" (
    "tableName" TEXT NOT NULL,
    "columnName" TEXT NOT NULL,
    "rowId" TEXT NOT NULL,
    "repairedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "display_text_repair_pkey" PRIMARY KEY ("tableName","columnName","rowId")
);

-- wssp:display-text:start
-- Names, labels and one-line descriptions never contain C0/C1 controls, DEL,
-- U+2028/U+2029 or bidi controls (@wssp/config/display-text, the same class
-- as DISPLAY_TEXT_SQL_CLASS). For each column: log every row that breaks the
-- rule (ids only), rewrite it (each run of forbidden characters becomes one
-- space, then outer spaces are trimmed; a required name left empty falls back to
-- the slug (hosts, pools, templates), the email local part (users) or the row
-- id (logins, keys, tokens), an optional one becomes NULL or empty; a login,
-- account or instance name that another row in the same place already holds
-- gets the row id appended), then add the CHECK. Rows that already meet the
-- rule are never changed. The result depends only on the stored rows (unique
-- names are settled in id order), and a second run finds nothing to do.

-- Take every lock this section needs up front, in one fixed order: no row an
-- older instance writes can slip in between a rewrite and its CHECK, and no
-- later lock upgrade (ADD CONSTRAINT) can deadlock with a running request.
-- wssp:reviewed lock the covered tables in one fixed order until commit; requests wait, the running release is unaffected
LOCK TABLE "user", "oauth_client", "sandbox_host", "host_token", "sdk_key", "sandbox_pool", "sandbox_logical_template", "credential", "credential_account", "credential_instance", "webhook_endpoint", "sandbox_template_revision" IN ACCESS EXCLUSIVE MODE;

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'user', 'name', r."id" FROM "user" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "user" AS r
SET "name" = COALESCE(NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), NULLIF(btrim(regexp_replace(left(split_part(r."email", '@', 1), 100), '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."id")
WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "user" ADD CONSTRAINT "user_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'oauth_client', 'name', r."id" FROM "oauth_client" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "oauth_client" AS r
SET "name" = NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), '')
WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "oauth_client" ADD CONSTRAINT "oauth_client_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'sandbox_host', 'label', r."id" FROM "sandbox_host" AS r WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "sandbox_host" AS r
SET "label" = COALESCE(NULLIF(btrim(regexp_replace(r."label", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."slug")
WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "sandbox_host" ADD CONSTRAINT "sandbox_host_label_text_ck4a476d34" CHECK ("label" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'host_token', 'name', r."id" FROM "host_token" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "host_token" AS r
SET "name" = COALESCE(NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."id")
WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "host_token" ADD CONSTRAINT "host_token_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'sdk_key', 'name', r."id" FROM "sdk_key" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "sdk_key" AS r
SET "name" = COALESCE(NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."id")
WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "sdk_key" ADD CONSTRAINT "sdk_key_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'sandbox_pool', 'label', r."id" FROM "sandbox_pool" AS r WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "sandbox_pool" AS r
SET "label" = COALESCE(NULLIF(btrim(regexp_replace(r."label", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."slug")
WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "sandbox_pool" ADD CONSTRAINT "sandbox_pool_label_text_ck4a476d34" CHECK ("label" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'sandbox_logical_template', 'label', r."id" FROM "sandbox_logical_template" AS r WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "sandbox_logical_template" AS r
SET "label" = COALESCE(NULLIF(btrim(regexp_replace(r."label", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."slug")
WHERE r."label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "sandbox_logical_template" ADD CONSTRAINT "sandbox_template_label_text_ck4a476d34" CHECK ("label" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'credential', 'name', r."id" FROM "credential" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
-- Unique per userId: rows are rewritten one by one in id order, and each
-- takes the first candidate no other row holds at that moment (the plain
-- result, then " (<id>)", then " (<id>-2)", ...), so a name another row
-- already has can never abort the migration.
-- wssp:reviewed rewrite names unique per scope row by row in id order; each row takes the first free candidate
DO $display$
DECLARE
  r record;
  base text;
  stem text;
  suffix text;
  candidate text;
  n integer;
BEGIN
  FOR r IN SELECT "id", "userId" AS scope, "name" FROM "credential" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]' ORDER BY "id" LOOP
    base := COALESCE(NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), ''), r."id");
    candidate := base;
    n := 0;
    WHILE candidate IS NOT NULL AND EXISTS (
      SELECT 1 FROM "credential" AS o WHERE o."userId" = r.scope AND o."id" <> r."id" AND o."name" = candidate
    ) LOOP
      n := n + 1;
      suffix := ' (' || r."id" || CASE WHEN n > 1 THEN '-' || n ELSE '' END || ')';
      -- Budget the stem in UTF-16 units (the API's length unit: an astral
      -- character counts twice), dropping whole characters from the end.
      stem := base;
      WHILE length(stem) + length(regexp_replace(stem, '[^\U00010000-\U0010FFFF]', '', 'g')) > 80 - length(suffix) LOOP
        stem := left(stem, -1);
      END LOOP;
      candidate := rtrim(stem, ' ') || suffix;
    END LOOP;
    UPDATE "credential" SET "name" = candidate WHERE "id" = r."id";
  END LOOP;
END
$display$;
ALTER TABLE "credential" ADD CONSTRAINT "credential_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'credential_account', 'name', r."id" FROM "credential_account" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
-- Unique per credentialId: rows are rewritten one by one in id order, and each
-- takes the first candidate no other row holds at that moment (the plain
-- result, then " (<id>)", then " (<id>-2)", ...), so a name another row
-- already has can never abort the migration.
-- wssp:reviewed rewrite names unique per scope row by row in id order; each row takes the first free candidate
DO $display$
DECLARE
  r record;
  base text;
  stem text;
  suffix text;
  candidate text;
  n integer;
BEGIN
  FOR r IN SELECT "id", "credentialId" AS scope, "name" FROM "credential_account" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]' ORDER BY "id" LOOP
    base := NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), '');
    candidate := base;
    n := 0;
    WHILE candidate IS NOT NULL AND EXISTS (
      SELECT 1 FROM "credential_account" AS o WHERE o."credentialId" = r.scope AND o."id" <> r."id" AND o."name" = candidate
    ) LOOP
      n := n + 1;
      suffix := ' (' || r."id" || CASE WHEN n > 1 THEN '-' || n ELSE '' END || ')';
      -- Budget the stem in UTF-16 units (the API's length unit: an astral
      -- character counts twice), dropping whole characters from the end.
      stem := base;
      WHILE length(stem) + length(regexp_replace(stem, '[^\U00010000-\U0010FFFF]', '', 'g')) > 80 - length(suffix) LOOP
        stem := left(stem, -1);
      END LOOP;
      candidate := rtrim(stem, ' ') || suffix;
    END LOOP;
    UPDATE "credential_account" SET "name" = candidate WHERE "id" = r."id";
  END LOOP;
END
$display$;
ALTER TABLE "credential_account" ADD CONSTRAINT "credential_account_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'credential_instance', 'name', r."id" FROM "credential_instance" AS r WHERE r."name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
-- Unique per accountId: rows are rewritten one by one in id order, and each
-- takes the first candidate no other row holds at that moment (the plain
-- result, then " (<id>)", then " (<id>-2)", ...), so a name another row
-- already has can never abort the migration.
-- wssp:reviewed rewrite names unique per scope row by row in id order; each row takes the first free candidate
DO $display$
DECLARE
  r record;
  base text;
  stem text;
  suffix text;
  candidate text;
  n integer;
BEGIN
  FOR r IN SELECT "id", "accountId" AS scope, "name" FROM "credential_instance" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]' ORDER BY "id" LOOP
    base := NULLIF(btrim(regexp_replace(r."name", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' '), '');
    candidate := base;
    n := 0;
    WHILE candidate IS NOT NULL AND EXISTS (
      SELECT 1 FROM "credential_instance" AS o WHERE o."accountId" = r.scope AND o."id" <> r."id" AND o."name" = candidate
    ) LOOP
      n := n + 1;
      suffix := ' (' || r."id" || CASE WHEN n > 1 THEN '-' || n ELSE '' END || ')';
      -- Budget the stem in UTF-16 units (the API's length unit: an astral
      -- character counts twice), dropping whole characters from the end.
      stem := base;
      WHILE length(stem) + length(regexp_replace(stem, '[^\U00010000-\U0010FFFF]', '', 'g')) > 80 - length(suffix) LOOP
        stem := left(stem, -1);
      END LOOP;
      candidate := rtrim(stem, ' ') || suffix;
    END LOOP;
    UPDATE "credential_instance" SET "name" = candidate WHERE "id" = r."id";
  END LOOP;
END
$display$;
ALTER TABLE "credential_instance" ADD CONSTRAINT "credential_instance_name_text_ck03ae8439" CHECK ("name" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'webhook_endpoint', 'description', r."id" FROM "webhook_endpoint" AS r WHERE r."description" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "webhook_endpoint" AS r
SET "description" = btrim(regexp_replace(r."description", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' ')
WHERE r."description" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "webhook_endpoint" ADD CONSTRAINT "webhook_endpoint_description_text_ckc9e554e6" CHECK ("description" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');

INSERT INTO "display_text_repair" ("tableName", "columnName", "rowId")
SELECT 'sandbox_template_revision', 'guestVersion', r."id" FROM "sandbox_template_revision" AS r WHERE r."guestVersion" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
UPDATE "sandbox_template_revision" AS r
SET "guestVersion" = btrim(regexp_replace(r."guestVersion", '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+', ' ', 'g'), ' ')
WHERE r."guestVersion" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';
ALTER TABLE "sandbox_template_revision" ADD CONSTRAINT "sandbox_revision_guest_version_text_ck319e4536" CHECK ("guestVersion" !~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]');
-- wssp:display-text:end

-- wssp:commit-marker (lets the runner prove this transaction committed; keep it last)
DO $wssp$ DECLARE history text := current_setting('wssp.history', true); BEGIN IF history <> '' THEN EXECUTE format('UPDATE %s SET "logs" = %L WHERE "id" = (SELECT "id" FROM %s WHERE "finished_at" IS NULL AND "rolled_back_at" IS NULL ORDER BY "started_at" DESC LIMIT 1)', history::oid::regclass, 'wssp:committed', history::oid::regclass); END IF; END $wssp$;
COMMIT;
