import { z } from "zod";

export const UPDATE_CHANNEL_VERSION = 1;
/** Must equal sandbox_runtime::guard::GUARD_VERSION of this release. */
export const RELEASE_GUARD_VERSION = 2;
const releaseVersionSchema = z
  .string()
  .max(128)
  .regex(
    /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/,
  );
export const updateVersionSchema = releaseVersionSchema.max(64);

/** Semver ordering, including numeric prerelease identifiers; build metadata has no precedence. */
export function compareReleaseVersions(a: string, b: string): number | null {
  if (!releaseVersionSchema.safeParse(a).success || !releaseVersionSchema.safeParse(b).success)
    return null;
  const parts = (v: string) => v.split("+")[0]!.split(/-(.*)/s);
  const [ac, ap] = parts(a);
  const [bc, bp] = parts(b);
  const aa = ac!.split(".").map(BigInt);
  const bb = bc!.split(".").map(BigInt);
  for (let i = 0; i < 3; i++) if (aa[i] !== bb[i]) return aa[i]! < bb[i]! ? -1 : 1;
  if (ap === undefined || bp === undefined) return ap === bp ? 0 : ap === undefined ? 1 : -1;
  const ai = ap.split(".");
  const bi = bp.split(".");
  for (let i = 0; i < Math.max(ai.length, bi.length); i++) {
    const x = ai[i];
    const y = bi[i];
    if (x === y) continue;
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) return BigInt(x) < BigInt(y) ? -1 : 1;
    if (xn !== yn) return xn ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

export const hostUpdateIdSchema = z.string().regex(/^[A-Za-z0-9_-]{21}[AQgw]$/);
/** Structured owner action; shell arguments are constrained before composing a command. */
export const hostGuardInstallSchema = z
  .object({
    kind: z.literal("guard_install"),
    binary: z.string().regex(/^\/[A-Za-z0-9._/+@-]{1,1023}$/),
    daemonUser: z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/),
    version: updateVersionSchema,
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .refine((v) => v.binary.split("/").at(-1) === `wssp-${v.version}`);
const protocolVersionSchema = z
  .string()
  .max(16)
  .regex(/^[0-9]+\.[0-9]+$/);
const heartbeatIdSchema = z
  .string()
  .min(1)
  .refine((value) => value.length <= 128);

export const helloUpdateSchema = z.object({
  channel: z.literal(UPDATE_CHANNEL_VERSION),
  remote: z.enum(["allowed", "off"]),
  method: z.enum(["self-replace", "homebrew", "cargo", "unknown"]),
  underService: z.boolean(),
  disabled: z
    .boolean()
    .nullish()
    .transform((v) => v ?? undefined)
    .optional(),
  disabledReason: z
    .string()
    .refine((value) => value.length <= 200)
    .nullish(),
  target: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-z0-9_.-]+$/),
  guardVersion: z.number().int().min(0).max(4294967295).nullable().default(null),
  pendingAction: hostGuardInstallSchema.nullable().default(null),
});
export type HelloUpdate = z.infer<typeof helloUpdateSchema>;
/** Frozen subset: future and past hello fields do not affect update negotiation. */
export const frozenRelayHelloSchema = z.object({
  type: z.literal("hello"),
  // Frozen wire lengths count UTF-16 units, rather than Zod code points.
  id: z
    .string()
    .min(1)
    .refine((value) => value.length <= 128),
  protocolVersion: protocolVersionSchema,
  daemon: z.object({
    hostId: z
      .string()
      .min(1)
      .refine((value) => value.length <= 128),
    version: z
      .string()
      .refine((value) => value.length <= 128)
      .nullish()
      .transform((v) => v ?? undefined)
      .optional(),
  }),
  update: helloUpdateSchema,
});
export const helloUpdateOnlySchema = z.object({
  type: z.literal("hello.update_only"),
  protocolVersion: protocolVersionSchema,
  updateChannel: z.literal(UPDATE_CHANNEL_VERSION),
  serverVersion: updateVersionSchema,
  connectionEpoch: z.number().int().min(1).max(2147483647),
});
export const hostUpdateOfferSchema = z.object({
  type: z.literal("host.update.offer"),
  updateId: hostUpdateIdSchema,
  version: updateVersionSchema,
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  requiredGuardVersion: z.number().int().min(0).max(4294967295),
  rollbackAfterSecs: z.number().int().min(60).max(900),
});
export const hostUpdateAckSchema = z.object({
  type: z.literal("host.update.ack"),
  updateId: hostUpdateIdSchema,
});
export const hostUpdateReasonSchema = z.enum([
  "opted_out",
  "unsupported_method",
  "not_under_service",
  "busy",
  "checksum_mismatch",
  "download_failed",
  "version_mismatch",
  "already_current",
  "downgrade",
  "in_progress",
  "guard_upgrade_required",
  "update_only_unavailable",
  "internal",
]);
export const hostUpdateProgressSchema = z
  .object({
    type: z.literal("host.update.progress"),
    updateId: hostUpdateIdSchema,
    phase: z.enum([
      "refused",
      "downloading",
      "verifying",
      "quiescing",
      "armed",
      "swapped",
      "restarting",
      "confirmed",
      "rolled_back",
      "failed",
    ]),
    reason: hostUpdateReasonSchema
      .nullish()
      .transform((v) => v ?? undefined)
      .optional(),
    // String.length matches Rust encode_utf16().count() for this wire bound.
    detail: z
      .string()
      .refine((value) => value.length <= 2000)
      .nullish()
      .transform((v) => v ?? undefined)
      .optional(),
  })
  .refine((v) => (v.phase === "refused" || v.phase === "failed") === (v.reason !== undefined));
export const hostUpdateStateSchema = z.object({
  type: z.literal("host.update.state"),
  update: helloUpdateSchema,
});
export type HostUpdateProgress = z.infer<typeof hostUpdateProgressSchema>;
export type HostUpdateOffer = z.infer<typeof hostUpdateOfferSchema>;

/** Frozen heartbeat subset for update-only sessions; other protocol fields are ignored. */
export const hostUpdateHeartbeatSchema = z.object({
  type: z.literal("heartbeat"),
  id: heartbeatIdSchema,
  sentAt: z
    .string()
    .nullish()
    .transform((v) => v ?? undefined)
    .optional(),
});
export const hostUpdateHeartbeatPongSchema = z.object({
  type: z.literal("heartbeat.pong"),
  id: heartbeatIdSchema,
  receivedAt: z
    .string()
    .min(1)
    .refine((value) => value.length <= 64),
});
