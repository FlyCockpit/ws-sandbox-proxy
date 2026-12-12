-- The 0_init fixtures include an output header with a retained segment.
SELECT h.id AS violation
FROM "sandbox_command_stream" h
JOIN "sandbox_mutation_operation" o ON o.id = h.id
WHERE h."sandboxId" IS DISTINCT FROM o."sandboxId";

-- Every sandbox, including empty ones, must match its committed headers.
SELECT s.id AS violation
FROM "sandbox_instance" s
WHERE s."retainedOutputBytes" <> COALESCE((
  SELECT SUM(h."headBytes"::bigint + h."tailBytes")
  FROM "sandbox_command_stream" h
  WHERE h."sandboxId" = s.id
), 0);
