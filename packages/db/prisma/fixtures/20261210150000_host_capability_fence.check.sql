-- Each assertion returns zero rows on success. Synthetic fixtures only.

-- Every revision requirement is a known host capability (the CHECK).
SELECT 'sandbox_template_revision:' || r."id" AS violation
FROM "sandbox_template_revision" AS r
WHERE r."requiredCapabilities" IS NULL
  OR NOT r."requiredCapabilities" <@ ARRAY['image.bootIdentity']::text[];

-- The boot-identity backfill: no capture/build revision whose capture result
-- was recorded on a host whose latest confirmed update before it installed
-- 1.5.0 or later is left without `image.bootIdentity`.
SELECT 'sandbox_template_revision:' || r."id" AS violation
FROM "sandbox_template_revision" AS r
JOIN "sandbox_template_capture" AS c ON c."revisionId" = r."id" AND c."userId" = r."userId"
WHERE r."sourceKind"::text IN ('CAPTURE', 'BUILD')
  AND NOT ('image.bootIdentity' = ANY (r."requiredCapabilities"))
  AND c."capturedAt" IS NOT NULL
  AND (
    SELECT CASE WHEN u."toVersion" ~ '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}([-+].*)?$'
      THEN string_to_array(split_part(split_part(u."toVersion", '+', 1), '-', 1), '.')::int[]
        >= ARRAY[1, 5, 0]
      ELSE false END
    FROM "sandbox_host_update" AS u
    WHERE u."hostId" = c."hostId"
      AND u."phase"::text = 'CONFIRMED'
      AND u."endedAt" IS NOT NULL
      AND u."endedAt" <= c."capturedAt"
    ORDER BY u."endedAt" DESC, u."id" DESC
    LIMIT 1
  ) IS TRUE;
