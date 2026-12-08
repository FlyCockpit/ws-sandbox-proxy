import { defineConfig } from "vitest/config";

// Live layer: only `*.live.test.ts`, run by hand against real model providers
// (see apps/server/src/mcp/tools.live.test.ts for the opt-in variables). No
// TCP I/O guard: these tests make outbound HTTPS requests on purpose. Never in CI.
export default defineConfig({
  test: {
    clearMocks: false,
    globals: false,
    environment: "node",
    include: ["src/**/*.live.test.ts"],
    maxWorkers: 1,
    testTimeout: 120_000,
  },
});
