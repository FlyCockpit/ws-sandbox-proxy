/**
 * Drift guard: verifies every PostgreSQL CHECK constraint and enum that mirrors
 * a host-frame wire enum agrees with BOTH the Rust `crates/sandbox-protocol`
 * source and the TypeScript `@wssp/sandbox-contracts` / relay wire contract on
 * a real migrated PostgreSQL database.
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import { relayDispatchKind } from "@wssp/api/sandbox/contracts";
import { leaseWireSchema } from "@wssp/api/sandbox/lease-wire";
import { pgTestDatabase } from "@wssp/db/testing/pg";
import {
  credentialSpecV11Schema,
  credentialTeardownOutcomeV11Schema,
  dispatchImageV11Schema,
  helloUpdateSchema,
  hostAdmissionV11Schema,
  hostUpdateProgressSchema,
  IMAGE_ENCRYPTION_SCHEME,
  IMAGE_LINK_ROLES,
  IMAGE_ORIGINS,
  IMAGE_TRANSFER_MODES,
  imageCapabilitiesV11Schema,
  LAUNCH_MODES,
  OPERATION_PROGRESS_PHASES,
  operationSchema,
  PROGRESS_PHASES,
  storageHealthV11Schema,
  storagePoolV11Schema,
  tunnelStatusV11Schema,
} from "@wssp/sandbox-contracts";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  seedAcceptedOperation,
  seedLaunchHost,
  seedSandboxInstance,
  seedTemplateRevision,
} from "../../../../packages/api/src/sandbox/testing/resource-fixtures";

vi.mock("@wssp/db", async () => ({
  default: (await (await import("@wssp/db/testing/pg")).pgTestDatabase()).prisma,
}));
vi.mock("@wssp/env/server", () => ({
  env: {
    SANDBOX_REQUEST_HMAC_SECRET: "0123456789abcdef".repeat(4),
    BETTER_AUTH_URL: "http://localhost:3000",
  },
  ADMIN_EMAILS: new Set<string>(),
}));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));

const { applyOperationProgress } = await import("./operation-handlers.js");
const { ALLOWED_HOST_DISPATCH_KINDS, parseDaemonControlFrame, sandboxLifecycleStateSchema } =
  await import("./protocol.js");

type PgClient = {
  connect(): Promise<void>;
  query<Row = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: Row[] }>;
  end(): Promise<void>;
};

const RUST_PROTOCOL_DIR = new URL("../../../../crates/sandbox-protocol/src/", import.meta.url);
const REPO_ROOT = new URL("../../../../", import.meta.url);

function pascalToSnake(name: string): string {
  return name
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase();
}

/**
 * Parse a `pub enum <Name> { ... }` from Rust source text together with ONLY
 * the attributes contiguous to that declaration (never scanning across a
 * preceding item). Throws on unsupported syntax so a silent drift cannot pass.
 */
function parseRustEnumWireValues(source: string, enumName: string, label: string): string[] {
  const lines = source.split("\n");
  const declIndex = lines.findIndex((line) =>
    new RegExp(`^\\s*pub\\s+enum\\s+${enumName}\\s*\\{`).test(line),
  );
  if (declIndex < 0) throw new Error(`Rust enum ${enumName} not found in ${label}`);

  // Walk upwards over ONLY attributes, comments, and blank lines attached to this enum.
  const attachedAttrs: string[] = [];
  for (let i = declIndex - 1; i >= 0; i--) {
    const trimmed = lines[i]!.trim();
    if (trimmed === "" || trimmed.startsWith("//")) continue;
    if (trimmed.startsWith("#[")) {
      attachedAttrs.unshift(trimmed);
      continue;
    }
    break;
  }

  let renameAll: string | null = null;
  for (const attr of attachedAttrs) {
    const match = /#\[serde\([^)]*rename_all\s*=\s*"([^"]+)"[^)]*\)\]/.exec(attr);
    if (match) renameAll = match[1]!;
  }

  const declLine = lines[declIndex]!;
  const openPos = declLine.indexOf("{");
  let depth = 1;
  const bodyLines: string[] = [declLine.slice(openPos + 1)];
  for (let i = declIndex + 1; i < lines.length && depth > 0; i++) {
    const line = lines[i]!;
    let collected = "";
    for (const ch of line) {
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (depth === 0) break;
      }
      collected += ch;
    }
    bodyLines.push(collected);
  }
  if (depth !== 0) throw new Error(`Unbalanced braces for Rust enum ${enumName} in ${label}`);

  const values: string[] = [];
  let pendingRename: string | null = null;
  for (const rawLine of bodyLines) {
    const line = rawLine.replace(/\/\/.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("#[")) {
      const renameMatch = /#\[serde\([^)]*rename\s*=\s*"([^"]+)"[^)]*\)\]/.exec(line);
      if (renameMatch) pendingRename = renameMatch[1]!;
      continue;
    }
    const variant = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|$)/.exec(line);
    if (!variant) throw new Error(`Unsupported variant syntax in ${enumName} (${label}): ${line}`);
    const ident = variant[1]!;
    if (pendingRename !== null) {
      values.push(pendingRename);
      pendingRename = null;
      continue;
    }
    switch (renameAll) {
      case "snake_case":
        values.push(pascalToSnake(ident));
        break;
      case "lowercase":
        values.push(ident.toLowerCase());
        break;
      case "SCREAMING_SNAKE_CASE":
        values.push(pascalToSnake(ident).toUpperCase());
        break;
      case "kebab-case":
        values.push(pascalToSnake(ident).replaceAll("_", "-"));
        break;
      case null:
        values.push(ident);
        break;
      default:
        throw new Error(`Unsupported serde rename_all="${renameAll}" in ${enumName} (${label})`);
    }
  }
  if (values.length === 0) throw new Error(`No variants found for ${enumName} in ${label}`);
  return values;
}

function rustEnumWireValues(relativeFile: string, enumName: string): string[] {
  const source = readFileSync(fileURLToPath(new URL(relativeFile, RUST_PROTOCOL_DIR)), "utf8");
  return parseRustEnumWireValues(source, enumName, relativeFile);
}

function rustConstString(relativeFile: string, constName: string): string {
  const source = readFileSync(fileURLToPath(new URL(relativeFile, RUST_PROTOCOL_DIR)), "utf8");
  const match = new RegExp(`pub\\s+const\\s+${constName}\\s*:\\s*&str\\s*=\\s*"([^"]+)"\\s*;`).exec(
    source,
  );
  expect(match, `Rust const ${constName} in ${relativeFile}`).not.toBeNull();
  return match![1]!;
}

/**
 * Extract the exact set of string literals permitted for `column` from
 * PostgreSQL's canonicalized `pg_get_constraintdef(c.oid)` output.
 * Handles both quoted (`"progressPhase"`) and unquoted lowercase (`health`,
 * `origin`, `encryption`) identifiers, optional `::text` casts, `= ANY (ARRAY[...])`,
 * and `= 'literal'::text` equality forms.
 */
function pgCheckLiteralsForColumn(constraintDef: string, column: string): string[] {
  const escaped = column.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Match either `"column"` or bare `column` (not part of a longer identifier),
  // optionally wrapped in parens and/or cast with `::text`.
  const colPattern = `(?<![A-Za-z0-9_"])\\(*(?:"${escaped}"|${escaped})(?:::text)?\\)*(?![A-Za-z0-9_"])`;
  const values = new Set<string>();
  const anyRe = new RegExp(`${colPattern}\\s*=\\s*ANY\\s*\\(ARRAY\\[([^\\]]+)\\]\\)`, "g");
  for (const match of constraintDef.matchAll(anyRe)) {
    for (const lit of match[1]!.matchAll(/'((?:[^']|'')*)'/g)) {
      values.add(lit[1]!.replaceAll("''", "'"));
    }
  }
  const eqRe = new RegExp(`${colPattern}\\s*=\\s*'((?:[^']|'')*)'(?:::text)?`, "g");
  for (const match of constraintDef.matchAll(eqRe)) {
    values.add(match[1]!.replaceAll("''", "'"));
  }
  return [...values].sort();
}

const sorted = (values: Iterable<string>) => [...new Set(values)].sort();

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

async function liveCheckDef(table: string, prefix: string): Promise<{ name: string; def: string }> {
  const rows = (
    await client.query<{ name: string; def: string; valid: boolean }>(
      `SELECT c.conname AS name, pg_get_constraintdef(c.oid) AS def, c.convalidated AS valid
         FROM pg_constraint c
         JOIN pg_class t ON t.oid = c.conrelid
         JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE c.contype = 'c' AND n.nspname = 'public'
          AND t.relname = $1 AND c.conname LIKE $2`,
      [table, `${prefix}_ck%`],
    )
  ).rows;
  expect(rows, `live CHECK ${table}.${prefix}`).toHaveLength(1);
  expect(rows[0]!.valid, `live CHECK ${table}.${prefix} must be validated`).toBe(true);
  return { name: rows[0]!.name, def: rows[0]!.def };
}

async function livePgEnumLabels(enumName: string): Promise<string[]> {
  const rows = (
    await client.query<{ label: string }>(
      `SELECT e.enumlabel AS label
         FROM pg_enum e
         JOIN pg_type t ON t.oid = e.enumtypid
         JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public' AND t.typname = $1
        ORDER BY e.enumsortorder`,
      [enumName],
    )
  ).rows;
  expect(rows.length, `live pg_enum ${enumName}`).toBeGreaterThan(0);
  return rows.map((row) => row.label);
}

describe("drift guard parsers", () => {
  it("extracts PostgreSQL CHECK literals for quoted, unquoted, cast, and ANY(ARRAY[...]) forms", () => {
    expect(
      pgCheckLiteralsForColumn(
        `CHECK ((("progressPhase" IS NULL) OR ("progressPhase" = ANY (ARRAY['fetching_image'::text, 'shrinking'::text]))))`,
        "progressPhase",
      ),
    ).toEqual(["fetching_image", "shrinking"]);
    expect(
      pgCheckLiteralsForColumn(
        `CHECK (((health = ANY (ARRAY['healthy'::text, 'unavailable'::text])) AND (("healthReason" IS NULL) OR ("healthReason" = ANY (ARRAY['io'::text, 'missing'::text])))))`,
        "health",
      ),
    ).toEqual(["healthy", "unavailable"]);
    expect(
      pgCheckLiteralsForColumn(
        `CHECK (((encryption IS NULL) OR ((encryption = 'aes256gcm-r1'::text) AND ("wrappedKey" IS NOT NULL))))`,
        "encryption",
      ),
    ).toEqual(["aes256gcm-r1"]);
    // Must not match a substring of another identifier (e.g. healthReason when asking for health).
    expect(
      pgCheckLiteralsForColumn(`CHECK (("healthReason" = 'missing'::text))`, "health"),
    ).toEqual([]);
  });

  it("does not inherit serde rename_all from a preceding Rust enum when an enum has none", () => {
    const sample = `
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum First {
    Alpha,
    Beta,
}

#[derive(Serialize)]
pub enum Second {
    GammaDelta,
}
`;
    expect(parseRustEnumWireValues(sample, "First", "sample")).toEqual(["alpha", "beta"]);
    expect(parseRustEnumWireValues(sample, "Second", "sample")).toEqual(["GammaDelta"]);
  });
});

describe("host-frame wire enum vs migrated PostgreSQL CHECK & enum drift guard", () => {
  it("keeps sandbox_operation_progress CHECK synced with Rust ProgressPhase, TS PROGRESS_PHASES and server finalizing", async () => {
    const rustPhases = rustEnumWireValues("image.rs", "ProgressPhase");
    expect(sorted(PROGRESS_PHASES)).toEqual(sorted(rustPhases));
    expect(sorted(OPERATION_PROGRESS_PHASES)).toEqual(sorted([...PROGRESS_PHASES, "finalizing"]));

    const check = await liveCheckDef("sandbox_mutation_operation", "sandbox_operation_progress");
    const dbPhases = pgCheckLiteralsForColumn(check.def, "progressPhase");
    expect(dbPhases).toEqual(sorted(OPERATION_PROGRESS_PHASES));
    expect(dbPhases).toContain("shrinking");

    // Exercise every single wire phase end-to-end through applyOperationProgress
    // against real PostgreSQL, plus server-authored "finalizing" and a negative rejection.
    const userId = `user-${randomUUID()}`;
    await db.prisma.user.create({
      data: { id: userId, name: "Owner", email: `${userId}@example.test` },
    });
    const host = await seedLaunchHost(db.prisma, {
      data: {
        userId,
        slug: `drift-${randomUUID().slice(0, 8)}`,
        label: "Drift Host",
        status: "CONNECTED",
        connectionEpoch: 1,
      },
    });
    const revision = await seedTemplateRevision(db.prisma, {
      data: {
        userId,
        sandboxHostId: host.id,
        slug: `drift-tpl-${randomUUID().slice(0, 8)}`,
        label: "Drift Tpl",
        incusFingerprint: `sha256:${"a".repeat(64)}`,
      },
    });
    const sandbox = await seedSandboxInstance(db.prisma, {
      data: {
        userId,
        hostOwnerId: userId,
        sandboxHostId: host.id,
        originHostId: host.id,
        templateId: revision.templateId,
        templateRevisionId: revision.id,
        name: `drift-${randomUUID().slice(0, 8)}`,
        state: "READY",
        generation: 1,
        liveResourcesHeld: true,
      },
    });
    const op = await seedAcceptedOperation(db.prisma, {
      data: {
        userId,
        sandboxId: sandbox.id,
        kind: "CAPTURE_TEMPLATE",
        state: "RUNNING",
        generation: 1,
        dispatchAttempt: 1,
        dispatchedHostId: host.id,
        dispatchedConnectionEpoch: 1,
        idempotencyKey: `drift-${randomUUID()}`,
        requestBodyHash: "b".repeat(64),
      },
    });

    for (const phase of PROGRESS_PHASES) {
      const result = await applyOperationProgress({
        sender: { userId, hostId: host.id, connectionEpoch: 1 },
        operationId: op.id,
        sandboxId: sandbox.id,
        generation: 1,
        attempt: 1,
        state: "running",
        progress: { phase, bytesDone: 1024, bytesTotal: 4096 },
      });
      expect(result, `applyOperationProgress(${phase})`).toEqual({ written: true });
      const row = await db.prisma.sandboxOperation.findUniqueOrThrow({
        where: { id: op.id },
        select: { progressPhase: true },
      });
      expect(row.progressPhase).toBe(phase);
    }

    await db.prisma.sandboxOperation.update({
      where: { id: op.id },
      data: { progressPhase: "finalizing" },
    });

    const invalidErr = await client
      .query(`UPDATE sandbox_mutation_operation SET "progressPhase" = $1 WHERE id = $2`, [
        "__not_a_progress_phase__",
        op.id,
      ])
      .then(
        () => null,
        (err: unknown) => err as { code?: string; constraint?: string },
      );
    expect(invalidErr).toMatchObject({ code: "23514", constraint: check.name });
  });

  it("keeps every other host-frame DB CHECK constraint synced with its Rust & TS wire source", async () => {
    // 1. sandbox_storage_report: health & healthReason
    const rustStorageHealth = rustEnumWireValues("capacity_v11.rs", "StorageHealth");
    const tsStorageHealth = [...storageHealthV11Schema.shape.health.options];
    expect(sorted(tsStorageHealth)).toEqual(sorted(rustStorageHealth));
    const storageCheck = await liveCheckDef("sandbox_host_storage_pool", "sandbox_storage_report");
    expect(pgCheckLiteralsForColumn(storageCheck.def, "health")).toEqual(sorted(rustStorageHealth));

    const rustStorageReason = rustEnumWireValues("capacity_v11.rs", "StorageReason");
    const tsStorageReason = [...storageHealthV11Schema.shape.reason.unwrap().options];
    expect(sorted(tsStorageReason)).toEqual(sorted(rustStorageReason));
    expect(pgCheckLiteralsForColumn(storageCheck.def, "healthReason")).toEqual(
      sorted(rustStorageReason),
    );

    // 2. sandbox_storage_derivation: capacitySource
    const rustCapacitySource = rustEnumWireValues("capacity_v11.rs", "CapacitySource");
    const tsCapacitySource = [...storagePoolV11Schema.shape.capacitySource.options];
    expect(sorted(tsCapacitySource)).toEqual(sorted(rustCapacitySource));
    const derivationCheck = await liveCheckDef(
      "sandbox_host_storage_pool",
      "sandbox_storage_derivation",
    );
    expect(pgCheckLiteralsForColumn(derivationCheck.def, "capacitySource")).toEqual(
      sorted(rustCapacitySource),
    );

    // 3. sandbox_host_image_cache_entry: origin
    const rustImageOrigin = rustEnumWireValues("image.rs", "ImageOrigin");
    expect(sorted(IMAGE_ORIGINS)).toEqual(sorted(rustImageOrigin));
    const cacheCheck = await liveCheckDef(
      "sandbox_host_image_cache",
      "sandbox_host_image_cache_entry",
    );
    expect(pgCheckLiteralsForColumn(cacheCheck.def, "origin")).toEqual(sorted(rustImageOrigin));

    // 4. sandbox_availability_image_facts: imageFormat (availability.result & image.verify.result)
    const tsDispatchFormats = dispatchImageV11Schema.options.map((opt) => opt.shape.format.value);
    const rustImageSource = readFileSync(
      fileURLToPath(new URL("image.rs", RUST_PROTOCOL_DIR)),
      "utf8",
    );
    for (const format of tsDispatchFormats) {
      expect(rustImageSource).toContain(`("${format}",`);
      const parsed = parseDaemonControlFrame(
        JSON.stringify({
          type: "image.verify.result",
          requestId: "req-1",
          incusFingerprint: `sha256:${"a".repeat(64)}`,
          architecture: "x86_64",
          sizeBytes: 1024,
          format,
        }),
      );
      expect(parsed.type).toBe("image.verify.result");
    }
    expect(() =>
      parseDaemonControlFrame(
        JSON.stringify({
          type: "image.verify.result",
          requestId: "req-1",
          incusFingerprint: `sha256:${"a".repeat(64)}`,
          architecture: "x86_64",
          sizeBytes: 1024,
          format: "other",
        }),
      ),
    ).toThrow();
    const availCheck = await liveCheckDef(
      "sandbox_template_availability",
      "sandbox_availability_image_facts",
    );
    expect(pgCheckLiteralsForColumn(availCheck.def, "imageFormat")).toEqual(
      sorted(tsDispatchFormats),
    );

    // 5. sandbox_image_artifact_fingerprint: format
    const artifactFormat = imageCapabilitiesV11Schema.shape.formats.element.value;
    expect(rustImageSource).toContain(`f == "${artifactFormat}"`);
    const artifactFormatCheck = await liveCheckDef(
      "sandbox_image_artifact",
      "sandbox_image_artifact_fingerprint",
    );
    expect(pgCheckLiteralsForColumn(artifactFormatCheck.def, "format")).toEqual([artifactFormat]);

    // 6. Encryption scheme CHECKs across image artifact, upload session & disk offload
    const rustEncryptionScheme = rustConstString("image.rs", "IMAGE_ENCRYPTION_SCHEME");
    expect(IMAGE_ENCRYPTION_SCHEME).toBe(rustEncryptionScheme);
    for (const [table, prefix] of [
      ["sandbox_image_artifact", "sandbox_image_artifact_encryption"],
      ["sandbox_image_upload_session", "sandbox_image_upload_session_encryption"],
      ["sandbox_image_upload_session", "sandbox_image_upload_session_disk_key"],
      ["sandbox_disk_offload", "sandbox_disk_offload_stored"],
    ] as const) {
      const encCheck = await liveCheckDef(table, prefix);
      expect(pgCheckLiteralsForColumn(encCheck.def, "encryption"), `${table}.${prefix}`).toEqual([
        rustEncryptionScheme,
      ]);
    }

    // 7. sandbox_image_link_shape: role
    const rustLinkRoles = rustEnumWireValues("image.rs", "ImageLinkRole");
    expect(sorted(IMAGE_LINK_ROLES)).toEqual(sorted(rustLinkRoles));
    const linkCheck = await liveCheckDef("sandbox_image_link", "sandbox_image_link_shape");
    expect(pgCheckLiteralsForColumn(linkCheck.def, "role")).toEqual(sorted(rustLinkRoles));

    // 8. sandbox_image_transfer_shape: mode
    const rustTransferModes = rustEnumWireValues("image.rs", "ImageTransferMode");
    expect(sorted(IMAGE_TRANSFER_MODES)).toEqual(sorted(rustTransferModes));
    const transferCheck = await liveCheckDef(
      "sandbox_image_transfer",
      "sandbox_image_transfer_shape",
    );
    expect(pgCheckLiteralsForColumn(transferCheck.def, "mode")).toEqual(sorted(rustTransferModes));

    // 9. sandbox_template_capture_resource_defaults: shrinkWarning
    const tsShrinkWarning = operationSchema.shape.shrinkWarning.unwrap().value;
    const supervisorRust = readFileSync(
      fileURLToPath(new URL("apps/cli/src/sandbox_relay/supervisor.rs", REPO_ROOT)),
      "utf8",
    );
    expect(supervisorRust).toContain(`"${tsShrinkWarning}"`);
    const captureCheck = await liveCheckDef(
      "sandbox_template_capture",
      "sandbox_template_capture_resource_defaults",
    );
    expect(pgCheckLiteralsForColumn(captureCheck.def, "shrinkWarning")).toEqual([tsShrinkWarning]);
  });

  it("keeps every Postgres enum mirrored from host frames synced with its Rust & TS wire source", async () => {
    // 1. HostUpdatePhase (host.update.progress phase + server-only REQUESTED, TIMED_OUT)
    const rustUpdatePhases = rustEnumWireValues("host_update.rs", "UpdatePhase");
    const tsUpdatePhases = [...hostUpdateProgressSchema.shape.phase.options];
    expect(sorted(tsUpdatePhases)).toEqual(sorted(rustUpdatePhases));
    const dbUpdatePhases = await livePgEnumLabels("HostUpdatePhase");
    expect(sorted(dbUpdatePhases)).toEqual(
      sorted([...rustUpdatePhases.map((v) => v.toUpperCase()), "REQUESTED", "TIMED_OUT"]),
    );

    // 2. HostRemoteUpdatePolicy (hello / host.update.state remote)
    const rustRemoteUpdates = rustEnumWireValues("host_update.rs", "RemoteUpdates");
    const tsRemoteUpdates = [...helloUpdateSchema.shape.remote.options];
    expect(sorted(tsRemoteUpdates)).toEqual(sorted(rustRemoteUpdates));
    const dbRemotePolicy = await livePgEnumLabels("HostRemoteUpdatePolicy");
    expect(sorted(dbRemotePolicy)).toEqual(sorted(rustRemoteUpdates.map((v) => v.toUpperCase())));

    // 3. NodeDaemonRuntime (hello / host.admission runtimeKind)
    const rustRuntimeKind = rustEnumWireValues("capabilities.rs", "RuntimeKind");
    const tsRuntimeKind = [...hostAdmissionV11Schema.shape.runtimeKind.options];
    expect(sorted(tsRuntimeKind)).toEqual(sorted(rustRuntimeKind));
    const dbRuntime = await livePgEnumLabels("NodeDaemonRuntime");
    expect(sorted(dbRuntime)).toEqual(sorted(rustRuntimeKind.map((v) => v.toUpperCase())));

    // 4. OperationState (operation.progress / operation.result / operation.receipt state)
    const rustOpStates = rustEnumWireValues("state.rs", "OperationState");
    const tsHostProgressStates = ["accepted", "running"] as const;
    const tsHostTerminalStates = ["succeeded", "failed", "cancelled", "unknown_outcome"] as const;
    for (const state of tsHostProgressStates) {
      const parsed = parseDaemonControlFrame(
        JSON.stringify({
          type: "operation.progress",
          id: "p-1",
          operationId: "op-1",
          sandboxId: "sbx-1",
          generation: 1,
          attempt: 1,
          state,
        }),
      );
      expect(parsed.type).toBe("operation.progress");
    }
    for (const state of tsHostTerminalStates) {
      const parsed = parseDaemonControlFrame(
        JSON.stringify({
          type: "operation.result",
          id: "r-1",
          operationId: "op-1",
          sandboxId: "sbx-1",
          generation: 1,
          attempt: 1,
          state,
        }),
      );
      expect(parsed.type).toBe("operation.result");
    }
    const dbOpStates = await livePgEnumLabels("OperationState");
    expect(sorted(dbOpStates)).toEqual(sorted(rustOpStates.map((v) => v.toUpperCase())));
    expect(sorted(dbOpStates)).toEqual(
      sorted([
        ...tsHostProgressStates.map((v) => v.toUpperCase()),
        ...tsHostTerminalStates.map((v) => v.toUpperCase()),
        "QUEUED",
        "DISPATCHED",
        "CANCEL_REQUESTED",
      ]),
    );

    // 5. SandboxLaunchMode (dispatch / adopt launchMode)
    const rustLaunchModes = rustEnumWireValues("disk.rs", "LaunchMode");
    expect(sorted(LAUNCH_MODES)).toEqual(sorted(rustLaunchModes));
    const dbLaunchModes = await livePgEnumLabels("SandboxLaunchMode");
    expect(sorted(dbLaunchModes)).toEqual(sorted(rustLaunchModes.map((v) => v.toUpperCase())));

    // 6. SandboxLeaseExpireAction (leaseWireSchema / Rust LeaseAction)
    const rustLeaseActions = rustEnumWireValues("lease.rs", "LeaseAction");
    const tsLeaseActions = [...leaseWireSchema.shape.action.options];
    expect(sorted(tsLeaseActions)).toEqual(sorted(rustLeaseActions));
    const dbLeaseActions = await livePgEnumLabels("SandboxLeaseExpireAction");
    expect(sorted(dbLeaseActions)).toEqual(sorted(rustLeaseActions.map((v) => v.toUpperCase())));

    // 7. TemplateAvailabilityStatus (availability.result entries[].status + server PENDING)
    const rustAvailStatus = rustEnumWireValues("admission.rs", "AvailabilityStatus");
    for (const status of rustAvailStatus) {
      const parsed = parseDaemonControlFrame(
        JSON.stringify({
          type: "availability.result",
          requestId: "req-1",
          connectionEpoch: 1,
          page: 0,
          entries: [
            {
              binding: {
                revisionId: "rev-1",
                artifact: `sha256:${"a".repeat(64)}`,
                manifestHash: "b".repeat(64),
                architecture: "x86_64",
              },
              status,
            },
          ],
        }),
      );
      expect(parsed.type).toBe("availability.result");
    }
    expect(() =>
      parseDaemonControlFrame(
        JSON.stringify({
          type: "availability.result",
          requestId: "req-1",
          connectionEpoch: 1,
          page: 0,
          entries: [
            {
              binding: {
                revisionId: "rev-1",
                artifact: `sha256:${"a".repeat(64)}`,
                manifestHash: "b".repeat(64),
                architecture: "x86_64",
              },
              status: "unknown_status",
            },
          ],
        }),
      ),
    ).toThrow();
    const availMap: Record<string, string> = {
      present: "AVAILABLE",
      missing: "MISSING",
      rejected: "REJECTED",
    };
    const dbAvailStatus = await livePgEnumLabels("TemplateAvailabilityStatus");
    expect(sorted(dbAvailStatus)).toEqual(
      sorted([...rustAvailStatus.map((v) => availMap[v] ?? v), "PENDING"]),
    );

    // 8. SandboxTunnelState (tunnel.status state + server PENDING; wire "stopped" -> SUSPENDED)
    const rustTunnelStates = rustEnumWireValues("tunnel.rs", "TunnelStateV11");
    const tsTunnelStates = [...tunnelStatusV11Schema.shape.state.options];
    expect(sorted(tsTunnelStates)).toEqual(sorted(rustTunnelStates));
    const tunnelMap: Record<string, string> = {
      connecting: "CONNECTING",
      connected: "CONNECTED",
      stopped: "SUSPENDED",
      error: "ERROR",
    };
    const dbTunnelStates = await livePgEnumLabels("SandboxTunnelState");
    expect(sorted(dbTunnelStates)).toEqual(
      sorted([...rustTunnelStates.map((v) => tunnelMap[v] ?? v), "PENDING"]),
    );

    // 9. CredentialCaptureOutcome (credential.capture.ack / teardown outcome; wire "deferred" is non-terminal)
    const rustCaptureOutcomes = rustEnumWireValues("credentials.rs", "CaptureAckOutcome");
    const tsCaptureOutcomes = [
      ...credentialTeardownOutcomeV11Schema.shape.capture.options[0].shape.outcome.options,
    ];
    expect(sorted(tsCaptureOutcomes)).toEqual(sorted(rustCaptureOutcomes));
    const persistedCaptureOutcomes = rustCaptureOutcomes.filter((v) => v !== "deferred");
    const dbCaptureOutcomes = await livePgEnumLabels("CredentialCaptureOutcome");
    expect(sorted(dbCaptureOutcomes)).toEqual(
      sorted(persistedCaptureOutcomes.map((v) => v.toUpperCase())),
    );

    // 10. CredentialDelivery & CredentialLeaseKind (credential spec wire <-> PG enum)
    const rustCredDelivery = rustEnumWireValues("credentials.rs", "CredentialDelivery");
    const tsCredDelivery = [...credentialSpecV11Schema.shape.leases.element.shape.delivery.options];
    expect(sorted(tsCredDelivery)).toEqual(sorted(rustCredDelivery));
    expect(sorted(await livePgEnumLabels("CredentialDelivery"))).toEqual(
      sorted(rustCredDelivery.map((v) => v.toUpperCase())),
    );

    const rustCredLeaseKind = rustEnumWireValues("credentials.rs", "CredentialLeaseKind");
    const tsCredLeaseKind = [...credentialSpecV11Schema.shape.leases.element.shape.kind.options];
    expect(sorted(tsCredLeaseKind)).toEqual(sorted(rustCredLeaseKind));
    expect(sorted(await livePgEnumLabels("CredentialLeaseKind"))).toEqual(
      sorted(rustCredLeaseKind.map((v) => v.toUpperCase())),
    );

    // 11. SandboxState (sandbox.inventory / lifecycle state; wire "absent" -> DELETED + server-only states)
    const rustSandboxStates = rustEnumWireValues("state.rs", "SandboxLifecycleState");
    const tsSandboxStates = [...sandboxLifecycleStateSchema.options];
    expect(sorted(tsSandboxStates)).toEqual(sorted(rustSandboxStates));
    const dbSandboxStates = await livePgEnumLabels("SandboxState");
    expect(sorted(dbSandboxStates)).toEqual(
      sorted([
        ...rustSandboxStates.filter((v) => v !== "absent").map((v) => v.toUpperCase()),
        "WAITING_FOR_CAPACITY",
        "OFFLOADED",
      ]),
    );

    // 12. SandboxOperationKind (every DB kind maps to a host dispatch kind in ALLOWED_HOST_DISPATCH_KINDS)
    const dbOpKinds = await livePgEnumLabels("SandboxOperationKind");
    const mappedDispatchKinds = dbOpKinds.map((kind) => {
      const mapped = relayDispatchKind(kind as Parameters<typeof relayDispatchKind>[0]);
      expect(mapped, `relayDispatchKind(${kind})`).not.toBeNull();
      return mapped!;
    });
    expect(sorted(mappedDispatchKinds)).toEqual(
      sorted(ALLOWED_HOST_DISPATCH_KINDS.filter((kind) => kind !== "sandbox.probe")),
    );
  });

  it("accounts for every public PostgreSQL enum so new host-mirrored enums cannot bypass the drift guard", async () => {
    const allLiveEnums = (
      await client.query<{ name: string }>(
        `SELECT t.typname AS name
           FROM pg_type t
           JOIN pg_namespace n ON n.oid = t.typnamespace
          WHERE t.typtype = 'e' AND n.nspname = 'public'
          ORDER BY t.typname`,
      )
    ).rows.map((row) => row.name);

    const hostFrameMirrored = [
      "CredentialCaptureOutcome",
      "CredentialDelivery",
      "CredentialLeaseKind",
      "HostRemoteUpdatePolicy",
      "HostUpdatePhase",
      "NodeDaemonRuntime",
      "OperationState",
      "SandboxLaunchMode",
      "SandboxLeaseExpireAction",
      "SandboxOperationKind",
      "SandboxState",
      "SandboxTunnelState",
      "TemplateAvailabilityStatus",
    ];
    const serverOrApiOnly = [
      "BuildContextState",
      "CapacityWaitState",
      "CredentialBindingPurpose",
      "CredentialInstanceState",
      "CredentialLeaseState",
      "CredentialLoginSessionState",
      "CredentialMode",
      "CredentialSecretKind",
      "HostAuditActor",
      "HostAuditKind",
      "HostConnectionStatus",
      "HostFileReceiptState",
      "HostQueuedCommandState",
      "HostUpdateBatchState",
      "HostUpdateBatchStepState",
      "ImageArtifactState",
      "ImagePlacementPolicy",
      "ImageStoreKind",
      "ImageTransferPurpose",
      "ImageTransferState",
      "ImageUploadSessionState",
      "OperationResultReservationState",
      "SandboxDiskCopyState",
      "SandboxDiskOffloadState",
      "SandboxEgressModeReason",
      "SandboxGuestSudoReason",
      "SandboxOffloadMode",
      "SandboxOffloadPin",
      "SandboxPurpose",
      "SandboxTeardownIntent",
      "SandboxTransferDirection",
      "SandboxTransferState",
      "SdkKeyCredentialMode",
      "SdkKeyKind",
      "SdkKeyOrigin",
      "SdkKeyPoolMode",
      "SdkKeyResourceMode",
      "TemplateBuildCleanupState",
      "TemplateBuildOrigin",
      "TemplateBuildPrincipalKind",
      "TemplateBuildSourceFormat",
      "TemplateBuildState",
      "TemplateCaptureState",
      "TemplateImagePlacement",
      "TemplateRevisionSource",
      "WebhookDeliveryState",
    ];

    expect(sorted([...hostFrameMirrored, ...serverOrApiOnly])).toEqual(sorted(allLiveEnums));
  });
});
