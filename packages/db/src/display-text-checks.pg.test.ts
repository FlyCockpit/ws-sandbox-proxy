/** Display-text CHECKs: the database refuses exactly what `@wssp/config/display-text` refuses. */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import { DISPLAY_TEXT_SQL_CLASS, displayText, displayTextProblem } from "@wssp/config/display-text";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { pgTestDatabase } from "./testing/pg";

type PgError = Error & { code?: string; constraint?: string; table?: string };
type PgClient = {
  connect(): Promise<void>;
  query<Row = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: Row[] }>;
  end(): Promise<void>;
};
type Check = { table: string; name: string; constraint: string; expression: string };

const { schemaCheckConstraints } = (await import(
  new URL("../../../scripts/db/lib/schema-checks.mjs", import.meta.url).href
)) as { schemaCheckConstraints(directory: string): Check[] };
const repoChecks = schemaCheckConstraints(
  fileURLToPath(new URL("../prisma/schema", import.meta.url)),
);

/** Every stored name, label or one-line description covered by the rule. */
const COVERED = [
  ["user", "name", "user_name_text"],
  ["oauth_client", "name", "oauth_client_name_text"],
  ["sandbox_host", "label", "sandbox_host_label_text"],
  ["host_token", "name", "host_token_name_text"],
  ["sdk_key", "name", "sdk_key_name_text"],
  ["sandbox_pool", "label", "sandbox_pool_label_text"],
  ["sandbox_logical_template", "label", "sandbox_template_label_text"],
  ["credential", "name", "credential_name_text"],
  ["credential_account", "name", "credential_account_name_text"],
  ["credential_instance", "name", "credential_instance_name_text"],
  ["webhook_endpoint", "description", "webhook_endpoint_description_text"],
  ["sandbox_template_revision", "guestVersion", "sandbox_revision_guest_version_text"],
] as const;

const db = await pgTestDatabase();
const { Client } = createRequire(import.meta.url)("pg") as {
  Client: new (options: { connectionString: string }) => PgClient;
};
const client = new Client({ connectionString: db.url });
beforeAll(() => client.connect());
afterAll(async () => {
  await client.end();
  await db.close();
});

describe("display-text CHECKs (real PostgreSQL)", () => {
  it("declares one CHECK per covered column, built from the shared class", () => {
    const migration = readFileSync(
      new URL(
        "../prisma/migrations/20261210180000_display_text_names/migration.sql",
        import.meta.url,
      ),
      "utf8",
    );
    for (const [table, column, name] of COVERED) {
      const check = repoChecks.find((item) => item.name === name);
      expect(check, name).toMatchObject({
        table,
        expression: `"${column}" !~ '${DISPLAY_TEXT_SQL_CLASS}'`,
      });
      // The normalization the migration ran uses the same class.
      expect(migration).toContain(`WHERE r."${column}" ~ '${DISPLAY_TEXT_SQL_CLASS}';`);
    }
    expect(
      repoChecks.filter((item) => item.expression.includes(DISPLAY_TEXT_SQL_CLASS)),
    ).toHaveLength(COVERED.length);
  });

  it("matches the JavaScript rule for every BMP code point and astral text", async () => {
    // U+0000 cannot be stored in PostgreSQL text at all; start at U+0001.
    const values: string[] = [];
    for (let n = 1; n <= 0xffff; n += 1)
      if (n < 0xd800 || n > 0xdfff) values.push(`a${String.fromCodePoint(n)}b`);
    values.push("\u{1f469}\u200d\u{1f4bb}", "שלום", "e\u0301");
    const { rows } = await client.query<{ value: string; refused: boolean }>(
      `SELECT v AS value, v ~ '${DISPLAY_TEXT_SQL_CLASS}' AS refused FROM unnest($1::text[]) AS v`,
      [values],
    );
    expect(rows).toHaveLength(values.length);
    for (const row of rows) {
      expect(row.refused, JSON.stringify(row.value)).toBe(
        displayTextProblem(row.value) !== undefined,
      );
    }
  });

  it("refuses CR, LF and RLO in a stored name with SQLSTATE 23514 naming the constraint", async () => {
    await client.query("BEGIN");
    try {
      const userId = `user-${randomUUID()}`;
      const error = await client
        .query(`INSERT INTO "user" (id, name, email) VALUES ($1, $2, $3)`, [
          userId,
          "Owner\r\nTwo\u202e",
          `${userId}@example.test`,
        ])
        .then(
          () => undefined,
          (caught: unknown) => caught as PgError,
        );
      const check = repoChecks.find((item) => item.name === "user_name_text")!;
      expect(error).toMatchObject({ code: "23514", constraint: check.constraint, table: "user" });
    } finally {
      await client.query("ROLLBACK");
    }
  });

  it("the migration rewrites exactly the rows that break the rule, deterministically, and logs them", async () => {
    const migration = readFileSync(
      new URL(
        "../prisma/migrations/20261210180000_display_text_names/migration.sql",
        import.meta.url,
      ),
      "utf8",
    );
    const section = migration.slice(
      migration.indexOf("-- wssp:display-text:start"),
      migration.indexOf("-- wssp:display-text:end"),
    );
    expect(section).toContain("ADD CONSTRAINT");
    const T = "2026-12-10 12:00:00";
    await client.query("BEGIN");
    try {
      // Back to the state before the migration: the CHECKs are not there yet.
      for (const [table, , name] of COVERED) {
        const check = repoChecks.find((item) => item.name === name)!;
        await client.query(`ALTER TABLE "${table}" DROP CONSTRAINT "${check.constraint}"`);
      }
      const q = (sql: string, values: unknown[] = []) => client.query(sql, values);
      for (const [id, name, email] of [
        ["dt-u1", "Line\nbreak\u202euser", "dt-one@example.test"],
        ["dt-u2", "\u202e\n\t", "dt-two@example.test"],
        ["dt-u3", "Plain Name", "dt-three@example.test"],
      ])
        await q(
          `INSERT INTO "user" (id, name, email, "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $4)`,
          [id, name, email, T],
        );
      for (const [id, name] of [
        ["dt-o1", "Agent\r\n\u202eX"],
        ["dt-o2", "\n"],
        ["dt-o3", "Plain App"],
      ])
        await q(`INSERT INTO "oauth_client" (id, "clientId", name) VALUES ($1, $1, $2)`, [
          id,
          name,
        ]);
      for (const [id, slug, label] of [
        ["dt-h1", "dt-host", "Host\u2028label"],
        ["dt-h2", "dt-host-2", "\n"],
      ])
        await q(
          `INSERT INTO "sandbox_host" (id, "userId", slug, label, "createdAt", "updatedAt") VALUES ($1, 'dt-u3', $2, $3, $4, $4)`,
          [id, slug, label, T],
        );
      await q(
        `INSERT INTO "host_token" (id, "userId", "sandboxHostId", name, "lookupPrefix", "secretDigest", "createdAt", "updatedAt") VALUES ('dt-t1', 'dt-u3', 'dt-h1', $1, 'dt-host-prefix', $2, $3, $3)`,
        ["\u0007", "b".repeat(64), T],
      );
      for (const [id, name, prefix] of [
        ["dt-k1", "Key\u200bname", "dt-sdk-1"],
        // ZWJ/ZWNJ and the bidi marks are allowed: untouched.
        ["dt-k2", "Team\u200dmate\u200c\u200f", "dt-sdk-2"],
      ])
        await q(
          `INSERT INTO "sdk_key" (id, "userId", name, scopes, "lookupPrefix", "secretDigest", "createdAt", "updatedAt") VALUES ($1, 'dt-u3', $2, ARRAY['sandbox:read']::text[], $3, $4, $5, $5)`,
          [id, name, prefix, (id === "dt-k1" ? "e" : "f").repeat(64), T],
        );
      await q(
        `INSERT INTO "sandbox_pool" (id, "userId", slug, label, "createdAt", "updatedAt") VALUES ('dt-p1', 'dt-u3', 'dt-pool', $1, $2, $2)`,
        ["Pool\u0085\u2028label", T],
      );
      await q(
        `INSERT INTO "sandbox_logical_template" (id, "userId", slug, label, "createdAt", "updatedAt") VALUES ('dt-tpl', 'dt-u3', 'dt-tpl', $1, $2, $2)`,
        ["\u2066\u2069", T],
      );
      await q(
        `INSERT INTO "sandbox_template_revision" (id, "userId", "templateId", revision, "incusFingerprint", architecture, "manifestDigest", "sourceKind", "guestVersion", "createdAt") VALUES ('dt-rv1', 'dt-u3', 'dt-tpl', 1, $1, 'x86_64', $1, 'MANUAL', $2, $3)`,
        ["a".repeat(64), "1.0\n", T],
      );
      await q(
        `INSERT INTO "credential_definition" (id, "userId", slug, version, document, digest, "displayName", "createdAt") VALUES ('dt-def', 'dt-u3', 'dt-cli', 1, '{}', $1, 'CLI', $2)`,
        ["a".repeat(64), T],
      );
      const long = "L".repeat(70);
      const smile = "\u{1f600}";
      for (const [id, name] of [
        ["dt-c-plain", "Dup login"],
        ["dt-c-dup", "Dup\nlogin"],
        // Staged on an older release: the suffixed name is already taken.
        ["dt-c-a", "X\nY"],
        ["dt-c-b", "X Y"],
        ["dt-c-c", "X Y (dt-c-a)"],
        ["dt-c-t1", "Twin\rlogin"],
        ["dt-c-t2", "Twin\u2066login\u2069"],
        ["dt-c-long", `${long}\n${"L".repeat(9)}`],
        ["dt-c-long2", `${long} ${"L".repeat(9)}`],
        // 80 UTF-16 units of emoji: the " (<id>)" stem is budgeted in UTF-16.
        ["dt-c-astral", `${smile.repeat(39)}\na`],
        ["dt-c-astral2", `${smile.repeat(39)} a`],
      ])
        await q(
          `INSERT INTO "credential" (id, "userId", name, "definitionId", "definitionDigest", mode, delivery, "copyBack", "createdAt", "updatedAt") VALUES ($1, 'dt-u3', $2, 'dt-def', $3, 'EXCLUSIVE', 'GUEST', false, $4, $4)`,
          [id, name, "a".repeat(64), T],
        );
      for (const [id, ordinal, name] of [
        ["dt-a1", 1, "\r\n"],
        ["dt-a2", 2, "Acct\tone"],
        ["dt-a3", 3, "Acct\none"],
      ] as const)
        await q(
          `INSERT INTO "credential_account" (id, "userId", "credentialId", ordinal, name, "createdAt", "updatedAt") VALUES ($1, 'dt-u3', 'dt-c-plain', $2, $3, $4, $4)`,
          [id, ordinal, name, T],
        );
      for (const [id, ordinal, name] of [
        ["dt-i1", 1, "Inst\u2028one"],
        ["dt-i2", 2, "Inst one"],
      ] as const)
        await q(
          `INSERT INTO "credential_instance" (id, "userId", "credentialId", "accountId", "accountOrdinal", ordinal, capacity, state, name, "createdAt", "updatedAt") VALUES ($1, 'dt-u3', 'dt-c-plain', 'dt-a2', 2, $2, 1, 'EMPTY', $3, $4, $4)`,
          [id, ordinal, name, T],
        );
      await q(
        `INSERT INTO "webhook_endpoint" (id, "userId", url, description, "secretCiphertext", "secretNonce", "secretKeyId", events, "operationKinds", "createdAt", "updatedAt") VALUES ('dt-w1', 'dt-u3', 'https://hooks.example.test/dt', $1, decode(repeat('44',48),'hex'), decode(repeat('55',12),'hex'), 'synthetic', ARRAY['sandbox.ready']::text[], ARRAY[]::text[], $2, $2)`,
        ["\n", T],
      );

      await client.query(section);

      const value = async (table: string, column: string, id: string) =>
        (await q(`SELECT "${column}" AS v FROM "${table}" WHERE id = $1`, [id])).rows[0]?.v;
      const expected: Array<[string, string, string, string | null]> = [
        ["user", "name", "dt-u1", "Line break user"],
        ["user", "name", "dt-u2", "dt-two"],
        ["oauth_client", "name", "dt-o1", "Agent X"],
        ["oauth_client", "name", "dt-o2", null],
        ["sandbox_host", "label", "dt-h1", "Host label"],
        ["sandbox_host", "label", "dt-h2", "dt-host-2"],
        ["host_token", "name", "dt-t1", "dt-t1"],
        ["sdk_key", "name", "dt-k1", "Key name"],
        ["sandbox_pool", "label", "dt-p1", "Pool label"],
        ["sandbox_logical_template", "label", "dt-tpl", "dt-tpl"],
        ["sandbox_template_revision", "guestVersion", "dt-rv1", "1.0"],
        ["credential", "name", "dt-c-dup", "Dup login (dt-c-dup)"],
        ["credential", "name", "dt-c-a", "X Y (dt-c-a-2)"],
        ["credential", "name", "dt-c-t1", "Twin login"],
        ["credential", "name", "dt-c-t2", "Twin login (dt-c-t2)"],
        ["credential", "name", "dt-c-long", `${"L".repeat(68)} (dt-c-long)`],
        ["credential_account", "name", "dt-a1", null],
        ["credential_account", "name", "dt-a2", "Acct one"],
        ["credential_account", "name", "dt-a3", "Acct one (dt-a3)"],
        ["credential_instance", "name", "dt-i1", "Inst one (dt-i1)"],
        ["credential", "name", "dt-c-astral", `${"\u{1f600}".repeat(33)} (dt-c-astral)`],
        ["webhook_endpoint", "description", "dt-w1", ""],
      ];
      for (const [table, column, id, want] of expected)
        expect(await value(table, column, id), `${table}.${column} ${id}`).toBe(want);
      // Every repaired login, account and instance name is one the API accepts
      // unchanged (80 UTF-16 units, display text).
      for (const [table, , id, want] of expected)
        if (table.startsWith("credential") && typeof want === "string")
          expect(displayText(80).safeParse(want), `${table} ${id}`).toMatchObject({
            success: true,
            data: want,
          });
      // Untouched rows keep their exact text, ZWJ/ZWNJ included.
      for (const [table, column, id, want] of [
        ["user", "name", "dt-u3", "Plain Name"],
        ["sdk_key", "name", "dt-k2", "Team\u200dmate\u200c\u200f"],
        ["credential", "name", "dt-c-plain", "Dup login"],
        ["oauth_client", "name", "dt-o3", "Plain App"],
        ["credential_instance", "name", "dt-i2", "Inst one"],
        ["credential", "name", "dt-c-b", "X Y"],
        ["credential", "name", "dt-c-c", "X Y (dt-c-a)"],
        ["credential", "name", "dt-c-long2", `${long} ${"L".repeat(9)}`],
        ["credential", "name", "dt-c-astral2", `${smile.repeat(39)} a`],
      ] as Array<[string, string, string, string]>)
        expect(await value(table, column, id), `${table}.${column} ${id}`).toBe(want);
      // The log lists exactly the rewritten rows, ids only.
      const logged = (
        await q(
          `SELECT "tableName" || '.' || "columnName" || ':' || "rowId" AS row FROM "display_text_repair" `,
        )
      ).rows
        .map((row) => (row as { row: string }).row)
        // Compared as sets: the database's collation orders differently from JS.
        .sort();
      expect(logged).toEqual(
        expected.map(([table, column, id]) => `${table}.${column}:${id}`).sort(),
      );
      // The CHECKs are back and refuse a new control character.
      const error = await q(`UPDATE "credential" SET name = $1 WHERE id = 'dt-c-plain'`, [
        "a\nb",
      ]).then(
        () => undefined,
        (caught: unknown) => caught as PgError,
      );
      expect(error).toMatchObject({ code: "23514", table: "credential" });
    } finally {
      await client.query("ROLLBACK");
    }
  });
});
