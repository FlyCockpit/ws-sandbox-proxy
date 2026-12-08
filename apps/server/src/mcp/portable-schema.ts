/**
 * The model-facing projection of an MCP tool's input schema. Model providers
 * accept different JSON Schema subsets, and a tool list is sent with every
 * turn, so one unsupported keyword breaks every request to that provider. The
 * advertised schema therefore stays inside the subset every provider accepts:
 * `type` (one string), `properties`, `required`, `items`, string `enum`,
 * `description`, `anyOf`, `additionalProperties: false` and the bound hints
 * `minimum`/`maximum`/`minLength`/`maxLength`/`pattern`/`minItems`/`maxItems`
 * (`format` only `date-time`). Validation stays the tool's zod schema, run by
 * `callMcpTool`; the projection only changes what the model sees.
 */
type Json = Record<string, unknown>;

export type PortableMcpSchema = {
  schema: Json;
  /** Top-level properties advertised as `[{name, value}]` instead of a map. */
  mapProperties: readonly string[];
};

const KEPT_FORMATS = new Set(["date-time"]);
const DROPPED = new Set([
  "$schema",
  "$id",
  "example",
  "examples",
  "default",
  "multipleOf",
  "format",
  "propertyNames",
  "maxProperties",
  "minProperties",
  "exclusiveMinimum",
  "exclusiveMaximum",
]);

const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function withSentence(description: unknown, sentence: string): string {
  const text = typeof description === "string" ? description.trim() : "";
  return text ? `${text}${/[.!?]$/.test(text) ? "" : "."} ${sentence}` : sentence;
}

/** A closed object that admits only `{}`: it carries no choice for a model. */
function isEmptyObject(schema: unknown): boolean {
  return (
    isObject(schema) &&
    schema.type === "object" &&
    isObject(schema.properties) &&
    Object.keys(schema.properties).length === 0 &&
    schema.additionalProperties === false
  );
}

/** A string-keyed map (`z.record`): no fixed properties, a schema for every value. */
function isMap(schema: Json): boolean {
  return (
    schema.type === "object" &&
    schema.properties === undefined &&
    isObject(schema.additionalProperties)
  );
}

function lowerMap(schema: Json): Json {
  const names = isObject(schema.propertyNames) ? schema.propertyNames : {};
  const name = lower({ ...names, type: "string" });
  const value = lower(schema.additionalProperties as Json);
  return {
    type: "array",
    description: withSentence(
      schema.description,
      "Pass a list of {name, value} pairs; each name at most once.",
    ),
    ...(typeof schema.maxProperties === "number" ? { maxItems: schema.maxProperties } : {}),
    items: {
      type: "object",
      properties: { name, value },
      required: ["name", "value"],
      additionalProperties: false,
    },
  };
}

/** The constant a union branch pins `property` to, if any. */
function pinned(branch: Json, property: string): string | undefined {
  const properties = isObject(branch.properties) ? branch.properties : {};
  const schema = properties[property];
  if (!isObject(schema)) return undefined;
  if (typeof schema.const === "string") return schema.const;
  const values = schema.enum;
  return Array.isArray(values) && values.length === 1 && typeof values[0] === "string"
    ? values[0]
    : undefined;
}

/**
 * A union of objects told apart by one constant property (`z.discriminatedUnion`)
 * becomes one flat object: the discriminator is an enum of every branch's value
 * and each other property says which values it belongs to. Zod still enforces
 * the exact branch.
 */
function flattenDiscriminated(union: Json, branches: unknown[]): Json | undefined {
  if (
    branches.length < 2 ||
    !branches.every((branch) => isObject(branch) && branch.type === "object")
  )
    return undefined;
  const objects = branches as Json[];
  const first = isObject(objects[0]!.properties) ? Object.keys(objects[0]!.properties) : [];
  const discriminator = first.find((property) =>
    objects.every((branch) => pinned(branch, property) !== undefined),
  );
  if (!discriminator) return undefined;
  const tags = objects.map((branch) => pinned(branch, discriminator)!);
  if (new Set(tags).size !== tags.length) return undefined;
  const requiredBy = (branch: Json) =>
    new Set(Array.isArray(branch.required) ? (branch.required as string[]) : []);
  const properties: Json = {};
  const owners = new Map<string, string[]>();
  for (const [index, branch] of objects.entries())
    for (const [property, schema] of Object.entries(branch.properties as Json)) {
      if (property === discriminator) continue;
      // Branches that type a shared field differently cannot share one flat field.
      if (property in properties) {
        if (JSON.stringify(properties[property]) !== JSON.stringify(schema)) return undefined;
      } else properties[property] = schema;
      owners.set(property, [...(owners.get(property) ?? []), tags[index]!]);
    }
  const quote = (values: string[]) => values.map((value) => `\`${value}\``).join(" or ");
  for (const [property, tagsOf] of owners) {
    if (tagsOf.length === tags.length) continue;
    const required = objects.every(
      (branch, index) => !tagsOf.includes(tags[index]!) || requiredBy(branch).has(property),
    );
    properties[property] = {
      ...(properties[property] as Json),
      description: withSentence(
        (properties[property] as Json).description,
        `Only with ${discriminator} ${quote(tagsOf)}${required ? " (required there)" : ""}; omit otherwise.`,
      ),
    };
  }
  const discriminatorSchema = (objects[0]!.properties as Json)[discriminator] as Json;
  const { const: _const, ...discriminatorRest } = discriminatorSchema;
  const required = [...requiredBy(objects[0]!)].filter((property) =>
    objects.every((branch) => requiredBy(branch).has(property)),
  );
  const { oneOf: _oneOf, anyOf: _anyOf, ...rest } = union;
  return {
    ...rest,
    type: "object",
    properties: {
      [discriminator]: { ...discriminatorRest, type: "string", enum: tags },
      ...properties,
    },
    ...(required.length ? { required } : {}),
    additionalProperties: false,
  };
}

const requiredOf = (schema: Json) =>
  new Set(Array.isArray(schema.required) ? (schema.required as string[]) : []);

function lower(input: Json): Json {
  const union = (input.oneOf ?? input.anyOf) as unknown[] | undefined;
  if (Array.isArray(union)) {
    const flat = flattenDiscriminated(input, union);
    if (flat) return lower(flat);
  }
  const out: Json = {};
  let description = input.description;
  for (const [key, value] of Object.entries(input)) {
    if (key.startsWith("x-") || DROPPED.has(key) || key === "description") continue;
    if (key === "const") out.enum = [value];
    else if (key === "oneOf" || key === "anyOf")
      out.anyOf = (value as unknown[]).map((branch) => (isObject(branch) ? lower(branch) : branch));
    else if (key === "items") out.items = isObject(value) ? lower(value) : value;
    else if (key === "properties" && isObject(value))
      out.properties = Object.fromEntries(
        Object.entries(value)
          // An optional `{}` carries no choice; a required one must stay asked for.
          .filter(([property, schema]) => !isEmptyObject(schema) || requiredOf(input).has(property))
          .map(([property, schema]) => [property, isObject(schema) ? lower(schema) : schema]),
      );
    else if (
      (key === "maximum" || key === "minimum") &&
      Math.abs(value as number) >= Number.MAX_SAFE_INTEGER
    )
      continue;
    else out[key] = value;
  }
  if (typeof input.format === "string" && KEPT_FORMATS.has(input.format)) out.format = input.format;
  // Exclusive bounds: an integer's next value inward; otherwise a sentence.
  for (const [key, bound, step, words] of [
    ["exclusiveMinimum", "minimum", 1, "Greater than"],
    ["exclusiveMaximum", "maximum", -1, "Less than"],
  ] as const) {
    const limit = input[key];
    if (typeof limit !== "number") continue;
    if (input.type === "integer") {
      const inward = (step > 0 ? Math.floor(limit) : Math.ceil(limit)) + step;
      const current = out[bound];
      out[bound] =
        typeof current === "number"
          ? step > 0
            ? Math.max(current, inward)
            : Math.min(current, inward)
          : inward;
    } else description = withSentence(description, `${words} ${limit}.`);
  }
  if (typeof input.multipleOf === "number")
    description = withSentence(description, `A multiple of ${input.multipleOf}.`);
  if (input.default !== undefined) {
    const text = String(description ?? "");
    const value = typeof input.default === "string" ? input.default : JSON.stringify(input.default);
    if (!(/default/i.test(text) && text.includes(value)))
      description = withSentence(description, `Default: ${JSON.stringify(input.default)}.`);
  }
  if (out.type === "object" && isObject(out.properties)) {
    out.additionalProperties = false;
    if (Array.isArray(out.required)) {
      const kept = (out.required as string[]).filter(
        (property) => property in (out.properties as Json),
      );
      if (kept.length) out.required = kept;
      else delete out.required;
    }
  }
  if (description !== undefined) out.description = description;
  return out;
}

/**
 * Lowers a tool's generated input JSON Schema to the portable subset. Top-level
 * string maps (`envs`, `metadata`) are advertised as `[{name, value}]` lists;
 * `normalizePortableInput` turns them back into the map the zod schema reads,
 * and the map form is still accepted.
 */
export function portableMcpSchema(generated: Json): PortableMcpSchema {
  const properties = isObject(generated.properties) ? generated.properties : {};
  const mapProperties = Object.keys(properties).filter((property) => {
    const schema = properties[property];
    return isObject(schema) && isMap(schema);
  });
  const lowered = lower({
    ...generated,
    type: "object",
    properties: Object.fromEntries(
      Object.entries(properties).map(([property, schema]) => [
        property,
        mapProperties.includes(property) ? lowerMap(schema as Json) : schema,
      ]),
    ),
  });
  return { schema: lowered, mapProperties };
}

export type PortableInputIssue = { path: (string | number)[]; message: string };

const admitsNull = (schema: Json) =>
  schema.type === "null" ||
  (Array.isArray(schema.anyOf) &&
    schema.anyOf.some((branch) => isObject(branch) && branch.type === "null"));

/**
 * Strict-mode clients (OpenAI and Anthropic structured outputs) mark every
 * property required and send `null` for the ones the model leaves out. An
 * optional property whose advertised schema admits no null is therefore read
 * as omitted; a declared null (e.g. pool_update `maxLeaseMs: null`) and a null
 * in a required property are kept for zod to judge.
 */
function withoutOptionalNulls(value: unknown, schema: unknown): unknown {
  if (!isObject(schema)) return value;
  if (Array.isArray(schema.anyOf)) {
    const kind = Array.isArray(value) ? "array" : isObject(value) ? "object" : undefined;
    const branch = (schema.anyOf as unknown[]).find(
      (candidate) => kind !== undefined && isObject(candidate) && candidate.type === kind,
    );
    return branch ? withoutOptionalNulls(value, branch) : value;
  }
  if (Array.isArray(value))
    return schema.type === "array"
      ? value.map((item) => withoutOptionalNulls(item, schema.items))
      : value;
  if (!isObject(value) || schema.type !== "object" || !isObject(schema.properties)) return value;
  const properties = schema.properties;
  const required = requiredOf(schema);
  // Object.fromEntries defines own properties, so a `__proto__` argument stays data.
  return Object.fromEntries(
    Object.entries(value).flatMap(([key, item]) => {
      const property = Object.hasOwn(properties, key) ? properties[key] : undefined;
      if (!isObject(property)) return [[key, item]];
      if (item === null && !required.has(key) && !admitsNull(property)) return [];
      return [[key, withoutOptionalNulls(item, property)]];
    }),
  );
}

/**
 * Reads a call the way the advertised schema describes it: optional nulls from
 * strict-mode clients are dropped, and each advertised `[{name, value}]` list
 * becomes the map the tool's zod schema reads (the map form is still accepted).
 * Anything else is left for zod to judge; a repeated name is refused here,
 * because a map cannot carry it. `listPath` points a zod issue on a map entry
 * back at the list position the caller sent.
 */
export function normalizePortableInput(
  raw: unknown,
  portable: PortableMcpSchema,
): {
  input: unknown;
  issues: PortableInputIssue[];
  listPath: (path: (string | number)[]) => (string | number)[];
} {
  const positions = new Map<string, Map<string, number>>();
  const listPath = (path: (string | number)[]) => {
    const [property, key, ...rest] = path;
    const index =
      typeof property === "string" && typeof key === "string"
        ? positions.get(property)?.get(key)
        : undefined;
    return index === undefined ? path : [property!, index, ...rest];
  };
  if (!isObject(raw)) return { input: raw, issues: [], listPath };
  const input = withoutOptionalNulls(raw, portable.schema) as Json;
  const issues: PortableInputIssue[] = [];
  for (const property of portable.mapProperties) {
    const list = input[property];
    if (!Array.isArray(list)) continue;
    if (
      !list.every(
        (entry) =>
          isObject(entry) &&
          Object.keys(entry).every((key) => key === "name" || key === "value") &&
          typeof entry.name === "string" &&
          typeof entry.value === "string",
      )
    )
      continue;
    const map: Json = Object.create(null);
    const names = new Map<string, number>();
    for (const [index, entry] of (list as { name: string; value: string }[]).entries()) {
      if (Object.hasOwn(map, entry.name))
        issues.push({ path: [property, index, "name"], message: "Each name may appear once." });
      map[entry.name] = entry.value;
      names.set(entry.name, index);
    }
    positions.set(property, names);
    input[property] = { ...map };
  }
  return { input, issues, listPath };
}
