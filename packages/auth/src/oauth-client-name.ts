import { isDisplayText, normalizeDisplayText } from "@wssp/config/display-text";

/**
 * An MCP application's registered name (`oauth_client.name`) is third-party
 * metadata (dynamic client registration or a fetched Client ID Metadata
 * Document), so it is cleaned rather than refused: every Better Auth write of
 * it goes through this (the auth Prisma extension in index.ts), applying the
 * same repair the release migration applied to stored rows (each run of line
 * breaks, control or text-direction characters becomes one space, ends
 * trimmed, nothing left → no name). A name without such characters is stored
 * unchanged. The `oauth_client_name_text` CHECK refuses anything else.
 */
export function withCleanClientName<T>(data: T): T {
  if (!data || typeof data !== "object" || !("name" in data)) return data;
  const name = (data as { name?: unknown }).name;
  const clean = (value: unknown) => {
    // A name without forbidden characters (even "") is stored as given.
    if (typeof value !== "string" || isDisplayText(value)) return value;
    const normalized = normalizeDisplayText(value);
    return normalized === "" ? null : normalized;
  };
  if (name && typeof name === "object" && "set" in name)
    return { ...data, name: { ...name, set: clean((name as { set?: unknown }).set) } };
  return { ...data, name: clean(name) };
}
