import { useEffect, useState } from "react";

/**
 * The signed MCP transaction must round-trip the address bar's query byte
 * for byte (repeated `ba_param` entries, original percent-encoding), so the
 * raw string is read from `window.location.search` itself instead of
 * re-serialising the parsed search, which would rewrite both. Reading it in
 * an effect keeps the rendered markup identical on both sides: the resolver
 * starts empty so hydration matches, and only then fills in the location's
 * own query.
 */
export function useRawMcpSearch(): string | undefined {
  const [raw, setRaw] = useState<string | undefined>(undefined);
  useEffect(() => {
    setRaw(window.location.search);
  }, []);
  return raw;
}
