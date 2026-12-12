/** Every service scope a credential can hold (mint, consent and `/v1` route scopes). */
export const SDK_SCOPES = [
  "hosts:read",
  "hosts:execute",
  "hosts:files",
  "pools:read",
  "pools:write",
  "templates:read",
  "templates:write",
  "templates:build",
  "templates:retire",
  "setup:write",
  "sandboxes:read",
  "sandboxes:create",
  "sandboxes:manage",
  "sandboxes:destroy",
  "commands:read",
  "commands:execute",
  "files:read",
  "files:write",
  "operations:read",
  "operations:cancel",
  "webhooks:write",
  "credentials:read",
  "credentials:write",
  "credentials:use",
  "sandboxes:tunnel",
  "sandboxes:connect",
] as const;
export type SdkScope = (typeof SDK_SCOPES)[number];

/** Only native API keys can hold these scopes. Mint and MCP publication share this list. */
export const API_KEY_ONLY_SCOPES = [
  "sandboxes:connect",
  "templates:retire",
  "pools:write",
] as const satisfies readonly SdkScope[];
