vi.mock("@wssp/api/sandbox/budgets", () => ({
  consumeCreateConnectBudget: async () => {},
  consumeSandboxWriteBudget: async () => {},
}));

import { ORPCError } from "@orpc/server";
import type { ProcedureBudgetOptions } from "@wssp/api/lib/procedure-budget";
import type { ServicePrincipal } from "@wssp/api/lib/sdk-key-access";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SandboxApiEnv } from "./auth.js";
import { sdkErrorResponse } from "./errors.js";
import { createJsonBodyLimit, createSandboxApi, SDK_JSON_MAX_BYTES } from "./middleware.js";

const limits = vi.hoisted(() => ({
  env: {
    BETTER_AUTH_SECRET: "service-principal-test",
    RATE_LIMIT_SDK_IP_POINTS: 300,
    RATE_LIMIT_SDK_KEY_POINTS: 100,
    RATE_LIMIT_SDK_OWNER_POINTS: 300,
    RATE_LIMIT_SDK_KEY_MAX_POINTS: 3000,
    SDK_LONG_POLL_OWNER_MAX: 16,
  },
  auth: vi.fn<(secret: string) => Promise<ServicePrincipal | null>>(),
  readOutput: vi.fn(),
  created: [] as { prefix: string; points: number }[],
  counts: new Map<string, number>(),
  calls: [] as string[],
}));
vi.mock("@wssp/env/server", () => ({ env: limits.env }));
vi.mock("../client-ip.js", () => ({ resolveClientIp: () => "127.0.0.1" }));
vi.mock("@wssp/env/shared", () => ({ env: {} }));
vi.mock("@wssp/api/lib/procedure-budget", () => ({
  createProcedureBudget: ({ keyPrefix, points }: ProcedureBudgetOptions) => {
    limits.created.push({ prefix: keyPrefix, points });
    return async (key: string) => {
      const bucket = `${keyPrefix}:${key}`;
      limits.calls.push(bucket);
      const next = (limits.counts.get(bucket) ?? 0) + 1;
      limits.counts.set(bucket, next);
      if (next > points) throw new ORPCError("TOO_MANY_REQUESTS");
    };
  },
}));
vi.mock("@wssp/api/lib/sdk-key-access", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@wssp/api/lib/sdk-key-access")>()),
  authenticateSdkKeySecret: limits.auth,
}));
vi.mock("@wssp/api/sandbox/services/sandboxes", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@wssp/api/sandbox/services/sandboxes")>()),
  getCommandOutput: limits.readOutput,
}));
vi.mock("@wssp/queue", () => ({ redisConnection: {} }));
vi.mock("@wssp/db", async () => ({
  default: await (await import("@wssp/api/test/mock-prisma")).createMockPrisma(),
}));

function testPrincipal(ownerId: string): ServicePrincipal {
  return {
    kind: "sdkKey",
    credentialKind: "API" as const,
    ownSandboxesOnly: false,
    expiresAt: null,
    keyId: "key-1",
    ownerId,
    resourceMode: "ALL_OWNED",
    scopes: new Set(["sandboxes:read"]),
    allowedHostIds: "allOwned",
    allowedRevisionIds: "allOwned",
    allowedPoolIds: "allUsable",
  };
}

describe("/v1 request budget families", () => {
  const defaults = { ...limits.env };
  const output = "/v1/operations/op-1/output";
  const ordinary = ["sdk-http:key:key-1", "sdk-http:owner:owner-1"];
  const service = ["sdk-http:key:key-1", "sdk-http:service-owner:owner-1"];
  const serviceOutput = ["sdk-http:key-output:key-1", "sdk-http:service-owner-output:owner-1"];
  const ip = "sdk-http:ip:127.0.0.1";
  function api() {
    const app = new Hono();
    app.route("/v1", createSandboxApi());
    return (path: string, method = "GET", header = "wssp_sdk_fixture") =>
      app.request(path, { method, headers: { authorization: `Bearer ${header}` } });
  }
  function authenticateAs(requestsPerMinute: number | null, keyId = "key-1") {
    limits.auth.mockImplementation(async () => {
      limits.calls.push("auth");
      return { ...testPrincipal("owner-1"), requestsPerMinute, keyId };
    });
  }
  beforeEach(() => {
    Object.assign(limits.env, defaults);
    limits.calls.length = 0;
    limits.created.length = 0;
    limits.counts.clear();
    limits.auth.mockReset();
    limits.readOutput.mockReset();
    limits.readOutput.mockResolvedValue({
      operationId: "op-1",
      state: "SUCCEEDED",
      exitCode: 0,
      attempt: 1,
      reset: false,
      offset: 0,
      chunks: [],
      gaps: [],
      nextCursor: "fixture",
      hasMore: false,
      receivedBytes: 0,
      totalBytes: 0,
      retainedBytes: 0,
      truncated: false,
      complete: true,
      expiresAt: null,
    });
    vi.spyOn(console, "log").mockImplementation(() => {});
  });
  afterEach(() => {
    Object.assign(limits.env, defaults);
    limits.counts.clear();
    vi.restoreAllMocks();
  });

  it("charges ordinary output reads to the existing family and enforces default points", async () => {
    authenticateAs(null);
    const request = api();
    const response = await request(`${output}?waitMs=1`);
    expect(await response.json()).toMatchObject({ complete: true });
    expect(limits.calls).toEqual([ip, "auth", ...ordinary]);
    expect(limits.created.slice(0, 3)).toEqual([
      { prefix: "sdk-http:ip", points: 300 },
      { prefix: "sdk-http:key", points: 100 },
      { prefix: "sdk-http:owner", points: 300 },
    ]);
    for (let i = 1; i < 100; i++) expect((await request(output)).status).toBe(200);
    expect((await request(output)).status).toBe(429);
    expect(limits.readOutput).toHaveBeenCalledTimes(100);
  });

  it("enforces a service key's points separately for output and other routes", async () => {
    authenticateAs(2);
    const request = api();
    expect((await request(output)).status).toBe(200);
    expect(limits.calls.splice(0)).toEqual([ip, "auth", ...serviceOutput]);
    expect((await request(`${output}?waitMs=1`)).status).toBe(200);
    expect((await request(`${output}?waitMs=0`)).status).toBe(429);
    expect(limits.counts.has(service[0]!)).toBe(false);
    expect(limits.counts.has(service[1]!)).toBe(false);
    limits.calls.length = 0;
    expect((await request("/v1/no-such-route")).status).toBe(404);
    expect(limits.calls.splice(0)).toEqual([ip, "auth", ...service]);
    expect((await request("/v1/no-such-route")).status).toBe(404);
    expect((await request("/v1/no-such-route")).status).toBe(429);
    expect(limits.created.filter(({ points }) => points === 2)).toEqual([
      { prefix: "sdk-http:key-output", points: 2 },
      { prefix: "sdk-http:key", points: 2 },
    ]);
  });

  it.each([
    ["GET", "/v1/operations/op-1"],
    ["GET", "/v1/operations/op-1/result"],
    ["POST", output],
    ["GET", `${output}/`],
  ])("keeps %s %s in the service request family", async (method, path) => {
    authenticateAs(500);
    await api()(`${path}?waitMs=1`, method);
    expect(limits.calls).toEqual([ip, "auth", ...service]);
  });

  // Every spelling the router dispatches to the output handler (HEAD runs the
  // GET handler; the path is matched decoded) spends the output family only.
  it.each([
    ["HEAD", output],
    ["GET", "/v1/operations/%6fp-1/output"],
    ["GET", "/v1/oper%61tions/op-1/output"],
    ["GET", "/v1/operations/op-1/%6futput"],
    ["GET", "/v1/operations/op%2F1/output"],
  ])("charges %s %s to the output family", async (method, path) => {
    authenticateAs(500);
    await api()(`${path}?waitMs=1`, method);
    expect(limits.calls).toEqual([ip, "auth", ...serviceOutput]);
  });

  it("clamps both key families and shares each owner budget across keys", async () => {
    limits.env.RATE_LIMIT_SDK_KEY_MAX_POINTS = 2;
    authenticateAs(3000);
    const request = api();
    expect((await request(output)).status).toBe(200);
    expect((await request("/v1/no-such-route")).status).toBe(404);
    expect((await request("/v1/no-such-route")).status).toBe(404);
    expect((await request("/v1/no-such-route")).status).toBe(429);
    authenticateAs(500, "key-2");
    expect((await request(output)).status).toBe(200);
    expect((await request("/v1/no-such-route")).status).toBe(429);
    authenticateAs(500, "key-3");
    expect((await request(output)).status).toBe(429);
    expect(limits.created.filter(({ prefix }) => prefix.startsWith("sdk-http:key"))).toEqual([
      { prefix: "sdk-http:key", points: 100 },
      { prefix: "sdk-http:key-output", points: 2 },
      { prefix: "sdk-http:key", points: 2 },
    ]);
  });

  it("charges the single IP gate before trying any bearer lookup", async () => {
    limits.env.RATE_LIMIT_SDK_IP_POINTS = 2;
    limits.auth.mockImplementation(async () => {
      limits.calls.push("auth");
      return null;
    });
    const request = api();
    expect((await request(output)).status).toBe(401);
    expect((await request("/v1/operations/op-1")).status).toBe(401);
    expect(limits.calls.splice(0)).toEqual([ip, "auth", ip, "auth"]);
    authenticateAs(1000);
    const refused = [
      output,
      `${output}?waitMs=20000`,
      "/v1/openapi.json",
      "/v1/no-such-route",
      "/v1/operations/op-1/result",
    ];
    for (const path of refused) expect((await request(path)).status).toBe(429);
    expect(limits.calls).toEqual(refused.map(() => ip));
    expect(limits.auth).toHaveBeenCalledTimes(2);
    expect(limits.readOutput).not.toHaveBeenCalled();
  });
});

/** A Hono app carrying only the JSON body admission under test. */
function jsonBodyApp(options: { deadlineMs: number; globalReaders: number; ownerReaders: number }) {
  const app = new Hono<SandboxApiEnv>();
  app.onError((error, c) => sdkErrorResponse(c, error));
  app.use("*", async (c, next) => {
    c.set("principal", testPrincipal(c.req.header("x-owner") ?? "owner-1"));
    await next();
  });
  app.use("*", createJsonBodyLimit(options));
  app.post("/echo", async (c) => c.json({ ok: true, body: await c.req.text() }));
  return app;
}

function streamingRequest(parts: {
  chunks: Uint8Array[];
  gates?: Array<Promise<void>>;
  neverDone?: boolean;
  owner?: string;
  contentLength?: number;
}) {
  let index = 0;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (index >= parts.chunks.length) {
        if (parts.neverDone) return; // never enqueues, never closes: a stalled sender
        controller.close();
        return;
      }
      const chunk = parts.chunks[index];
      if (!chunk) return;
      const gate = parts.gates?.[index];
      controller.enqueue(chunk);
      index++;
      await gate; // optional: hold the body open after this chunk
    },
  });
  return new Request("http://test/echo", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-owner": parts.owner ?? "owner-1",
      ...(parts.contentLength === undefined
        ? {}
        : { "content-length": String(parts.contentLength) }),
    },
    body: stream,
    ...({ duplex: "half" } as RequestInit & { duplex: "half" }),
  });
}

describe("createJsonBodyLimit (C22)", () => {
  it("buffers a complete JSON body and passes it downstream", async () => {
    const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 2, ownerReaders: 2 });
    const response = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":1}')] }),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, body: '{"a":1}' });
  });

  it("fails a body that stalls past the deadline and releases its slot", async () => {
    const app = jsonBodyApp({ deadlineMs: 25, globalReaders: 1, ownerReaders: 1 });
    const stalled = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":')], neverDone: true }),
    );
    expect(stalled.status).toBe(400);
    // The slot was released: a healthy body is admitted immediately after.
    const healthy = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":1}')] }),
    );
    expect(healthy.status).toBe(200);
  });

  it("refuses a second concurrent reader once the global budget is spent", async () => {
    const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 1, ownerReaders: 5 });
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const first = app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":1}')], gates: [gate] }),
    );
    await vi.waitFor(() => expect(releaseGate).toBeDefined());
    const second = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"b":2}')] }),
    );
    expect(second.status).toBe(429);
    releaseGate();
    expect((await first).status).toBe(200);
  });

  it("refuses the per-owner overflow while another owner is still admitted", async () => {
    const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 5, ownerReaders: 1 });
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const first = app.request(
      streamingRequest({
        chunks: [new TextEncoder().encode('{"a":1}')],
        gates: [gate],
        owner: "owner-1",
      }),
    );
    await vi.waitFor(() => expect(releaseGate).toBeDefined());
    // Same owner overflows its own slot while the global budget still has room.
    const sameOwner = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"b":2}')], owner: "owner-1" }),
    );
    expect(sameOwner.status).toBe(429);
    // Another owner is unaffected by owner-1's occupied slot.
    const otherOwner = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"c":3}')], owner: "owner-2" }),
    );
    expect(otherOwner.status).toBe(200);
    releaseGate();
    expect((await first).status).toBe(200);
  });

  it("sizes the buffer to a declared length and rejects a body past it", async () => {
    const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 2, ownerReaders: 2 });
    const encode = (text: string) => new TextEncoder().encode(text);
    const exact = await app.request(
      streamingRequest({ chunks: [encode('{"a":'), encode("1}")], contentLength: 7 }),
    );
    expect(exact.status).toBe(200);
    expect(await exact.json()).toEqual({ ok: true, body: '{"a":1}' });
    const over = await app.request(
      streamingRequest({ chunks: [encode('{"a":'), encode("12}")], contentLength: 7 }),
    );
    expect(over.status).toBe(413);
    // The slot was released after the rejection.
    const after = await app.request(streamingRequest({ chunks: [encode('{"a":1}')] }));
    expect(after.status).toBe(200);
  });

  it("keeps the maximum buffer without a declared length", async () => {
    const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 2, ownerReaders: 2 });
    const pad = new Uint8Array(SDK_JSON_MAX_BYTES - 8).fill(0x20);
    const fits = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":1}'), pad] }),
    );
    expect(fits.status).toBe(200);
    const tooLarge = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode('{"a":1}'), pad, pad] }),
    );
    expect(tooLarge.status).toBe(413);
  });
});

it("rejects decoded duplicate public map keys before native JSON decode", async () => {
  const app = jsonBodyApp({ deadlineMs: 5_000, globalReaders: 2, ownerReaders: 2 });
  for (const [raw, code] of [
    ['{"metadata":{"team":"first","team":"second"}}', "sandbox.metadata_invalid"],
    ['{"envs":{"A":"first","A":"second"}}', "BAD_REQUEST"],
    ['{"envs":{"A":"first","\\u0041":"second"}}', "BAD_REQUEST"],
  ] as const) {
    const response = await app.request(
      streamingRequest({ chunks: [new TextEncoder().encode(raw)] }),
    );
    expect(response.status).toBe(400);
    const text = await response.text();
    expect(text).toContain(code);
    expect(text).not.toContain("first");
  }
});

it.each(["/v1/sandboxes/sbx-123", "/v1/operations/op-456"])(
  "mounted SDK access logs preserve the full path %s without query strings",
  async (path) => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const app = new Hono();
      app.route("/v1", createSandboxApi());
      const response = await app.request(`${path}?trace=private-query-value`);
      expect(response.status).toBe(401);
      expect(log).toHaveBeenCalledTimes(2);
      expect(log.mock.calls[0]?.[0]).toMatch(new RegExp(`\\] <-- GET ${path}$`));
      expect(log.mock.calls[1]?.[0]).toContain(`--> GET ${path} 401`);
      expect(JSON.stringify(log.mock.calls)).not.toContain("private-query-value");
      expect(JSON.stringify(log.mock.calls)).not.toContain("?trace");
    } finally {
      log.mockRestore();
    }
  },
);
