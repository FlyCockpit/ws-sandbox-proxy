-- Each assertion returns zero rows on success. Synthetic fixtures only.

-- No covered name, label or description holds a forbidden character (the CHECKs).
SELECT 'user:' || "id" AS violation FROM "user" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'oauth_client:' || "id" AS violation FROM "oauth_client" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'sandbox_host:' || "id" AS violation FROM "sandbox_host" WHERE "label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'host_token:' || "id" AS violation FROM "host_token" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'sdk_key:' || "id" AS violation FROM "sdk_key" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'sandbox_pool:' || "id" AS violation FROM "sandbox_pool" WHERE "label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'sandbox_logical_template:' || "id" AS violation FROM "sandbox_logical_template" WHERE "label" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'credential:' || "id" AS violation FROM "credential" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'credential_account:' || "id" AS violation FROM "credential_account" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'credential_instance:' || "id" AS violation FROM "credential_instance" WHERE "name" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'webhook_endpoint:' || "id" AS violation FROM "webhook_endpoint" WHERE "description" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]'
UNION ALL
SELECT 'sandbox_template_revision:' || "id" AS violation FROM "sandbox_template_revision" WHERE "guestVersion" ~ '[\u0001-\u001f\u007f-\u009f\u200b\u2028-\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]';

-- Every repair-log row names a row of a covered column.
SELECT 'display_text_repair:' || "tableName" || '.' || "columnName" AS violation FROM "display_text_repair"
WHERE ("tableName", "columnName") NOT IN (('user', 'name'), ('oauth_client', 'name'), ('sandbox_host', 'label'), ('host_token', 'name'), ('sdk_key', 'name'), ('sandbox_pool', 'label'), ('sandbox_logical_template', 'label'), ('credential', 'name'), ('credential_account', 'name'), ('credential_instance', 'name'), ('webhook_endpoint', 'description'), ('sandbox_template_revision', 'guestVersion'));

-- The rewrite itself (every covered column, collisions, fallbacks, untouched
-- rows) is exercised on crafted rows by packages/db/src/display-text-checks.pg.test.ts,
-- which runs this migration's display-text section verbatim: rows with these
-- characters cannot be added as fixtures without changing the exact row
-- counts 0_init.check.sql asserts for these tables.
