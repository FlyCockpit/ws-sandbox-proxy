import { z } from "zod";
import { httpUrl, originUrl } from "../url.js";

// ---------------------------------------------------------------------------
// Build-time client variable DECLARATIONS. See ./shared.ts for why these live
// in a side-effect-free module of their own.
//
// PUBLIC: every one of these is inlined into the browser bundle. Never a secret.
// ---------------------------------------------------------------------------

export const DEFAULT_APP_NAME = "WS Sandbox Proxy";

const appNameSchema = z.preprocess(
  (value) => (typeof value === "string" ? value.trim() || undefined : value),
  z.string().min(1).max(80).optional(),
);

export const webVars = {
  VITE_APP_NAME: appNameSchema,
  VITE_SERVER_URL: originUrl("VITE_SERVER_URL").optional(),
  VITE_DEV_PORT: z.coerce.number().int().min(1).max(65_535).optional(),
  VITE_DEV_SERVER_URL: originUrl("VITE_DEV_SERVER_URL").optional(),
  /** Opt-in TanStack devtools panels in local dev (`1` enables; ignored in production). */
  VITE_DEVTOOLS: z.enum(["0", "1"]).optional(),
  /** Base URL of the product docs (the repository's `docs/` directory). Unset: no doc links. */
  VITE_DOCS_URL: httpUrl("VITE_DOCS_URL").optional(),
};
