import type { z } from "zod";

type KeyRemoval = { path: PropertyKey[]; keys: string[] };
type Def = Record<string, unknown> & { type: string };
const defOf = (schema: unknown) => (schema as z.core.$ZodType)._zod.def as unknown as Def;

/**
 * Adds every object key that `schema` declares at `path` of `value`: every
 * option of a plain union, only the selected option of a discriminated union
 * (all of them when none matches), through wrappers and pipes. Covers the
 * schema kinds the response contracts use.
 */
function collectKnownKeys(
  schema: unknown,
  path: readonly PropertyKey[],
  value: unknown,
  out: Set<string>,
  depth = 0,
): void {
  if (depth > 64) return;
  const def = defOf(schema);
  const [segment, ...rest] = path;
  const child =
    segment === undefined ? undefined : (value as Record<PropertyKey, unknown> | null)?.[segment];
  const next = (inner: unknown, at = path, atValue = value) => {
    if (inner !== undefined) collectKnownKeys(inner, at, atValue, out, depth + 1);
  };
  switch (def.type) {
    case "object": {
      const shape = def.shape as Record<string, unknown>;
      if (segment === undefined) for (const key of Object.keys(shape)) out.add(key);
      else if (Object.hasOwn(shape, segment as string)) next(shape[segment as string], rest, child);
      return;
    }
    case "array":
      if (segment !== undefined) next(def.element, rest, child);
      return;
    case "record":
      if (segment !== undefined) next(def.valueType, rest, child);
      return;
    case "tuple":
      if (segment !== undefined)
        next((def.items as unknown[])[Number(segment)] ?? def.rest, rest, child);
      return;
    case "union": {
      const options = def.options as z.core.$ZodType[];
      const key = def.discriminator as string | undefined;
      const tag = key === undefined ? undefined : (value as Record<string, unknown> | null)?.[key];
      const selected = options.filter((option) =>
        option._zod.propValues?.[key ?? ""]?.has(tag as z.core.util.Primitive),
      );
      for (const option of key !== undefined && selected.length ? selected : options) next(option);
      return;
    }
    case "pipe":
      next(def.in);
      next(def.out);
      return;
    default:
      next(def.innerType);
  }
}

/**
 * The keys to drop when they alone make `issues` fail, or null when any other
 * issue (wrong type, missing field, unknown enum value, failed refinement) is
 * present, or when a reported key is one the schema declares at that path (for
 * example in another option of a plain union): a known field is never dropped.
 */
function unknownKeysOnly(
  root: z.ZodType,
  value: unknown,
  issues: readonly z.core.$ZodIssue[],
  base: readonly PropertyKey[] = [],
): KeyRemoval[] | null {
  const removals: KeyRemoval[] = [];
  for (const issue of issues) {
    const path = [...base, ...issue.path];
    if (issue.code === "unrecognized_keys") {
      const known = new Set<string>();
      collectKnownKeys(root, path, value, known);
      if (issue.keys.some((key) => known.has(key))) return null;
      removals.push({ path, keys: issue.keys });
      continue;
    }
    if (issue.code !== "invalid_union") return null;
    let chosen: KeyRemoval[] | null = null;
    for (const option of issue.errors) {
      chosen = unknownKeysOnly(root, value, option, path);
      if (chosen) break;
    }
    if (!chosen) return null;
    removals.push(...chosen);
  }
  return removals;
}

/**
 * THE parse of data the server sent (response bodies, error envelopes,
 * typed webhook events). A newer server may add fields this SDK does not
 * know; they are dropped, never passed through. Known fields are still
 * validated strictly: a wrong type, a missing required field or an unknown
 * enum value still fails. A key that any option of a plain union declares at
 * that path is never dropped (that response still fails); in a discriminated
 * union only the selected option counts.
 */
export function parseServerData<S extends z.ZodType>(
  schema: S,
  json: unknown,
): z.ZodSafeParseResult<z.output<S>> {
  let value = json;
  let parsed = schema.safeParse(value);
  // Each pass removes at least one key; nested unknowns behind a union
  // option can surface only after an outer pass, so allow a few.
  for (let pass = 0; pass < 8 && !parsed.success; pass++) {
    const removals = unknownKeysOnly(schema, value, parsed.error.issues);
    if (!removals || removals.length === 0) break;
    if (value === json) value = structuredClone(value);
    for (const { path, keys } of removals) {
      let target: unknown = value;
      for (const segment of path)
        target = (target as Record<PropertyKey, unknown> | null)?.[segment];
      if (target && typeof target === "object")
        for (const key of keys) delete (target as Record<string, unknown>)[key];
    }
    parsed = schema.safeParse(value);
  }
  return parsed;
}
