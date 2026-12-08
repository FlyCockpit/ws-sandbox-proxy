import type { z } from "zod";

type Extensions = { [key: `x-wssp-${string}`]: unknown };
const extensions = new WeakMap<object, Extensions>();

/**
 * Vendor `x-wssp-*` keywords for the static OpenAPI document only. They are
 * not zod `.meta()`, which every JSON Schema generated from the schema would
 * carry (the MCP tool schemas included, where model providers reject unknown
 * keywords); `buildSdkOpenApiDocument` adds them through `applyOpenApiExtensions`.
 */
export function withOpenApiExtensions<T extends z.ZodType>(schema: T, added: Extensions): T {
  extensions.set(schema, { ...extensions.get(schema), ...added });
  return schema;
}

/** `z.toJSONSchema` `override` hook of the OpenAPI generator. */
export function applyOpenApiExtensions(ctx: {
  zodSchema: object;
  jsonSchema: Record<string, unknown>;
}): void {
  const added = extensions.get(ctx.zodSchema);
  if (added) Object.assign(ctx.jsonSchema, added);
}
