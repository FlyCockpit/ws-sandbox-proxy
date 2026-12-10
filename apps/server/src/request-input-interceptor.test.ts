import { OpenAPIHandler } from "@orpc/openapi/fetch";
import { ORPCError, os, type Schema, ValidationError } from "@orpc/server";
import { RPCHandler } from "@orpc/server/fetch";
import { RequestInputError, requestInputInterceptor } from "@wssp/api/lib/request-input";
import { describe, expect, it } from "vitest";
import { z } from "zod";

const input = z.strictObject({ envs: z.record(z.string(), z.string()) });
const standard: Schema<unknown, unknown> = {
  "~standard": {
    version: 1,
    vendor: "test",
    validate: () => ({ issues: [{ path: ["standardField"], message: "standard reason" }] }),
  },
};
const router = {
  input: os
    .route({ method: "POST", path: "/input" })
    .input(input)
    .handler(() => "ok"),
  output: os
    .route({ method: "POST", path: "/output" })
    .input(z.object({}))
    .output(z.string().min(100))
    .handler(() => "private-output"),
  standard: os
    .route({ method: "POST", path: "/standard" })
    .input(standard)
    .handler(() => "ok"),
};

const errorSchema = z.object({
  code: z.string(),
  message: z.string(),
  data: z
    .object({
      issues: z.array(
        z.object({ path: z.array(z.union([z.string(), z.number()])), message: z.string() }),
      ),
    })
    .optional(),
});

for (const transport of ["rpc", "openapi"] as const) {
  describe(`${transport} input issue interceptor`, () => {
    const handler =
      transport === "rpc"
        ? new RPCHandler(router, { clientInterceptors: [requestInputInterceptor] })
        : new OpenAPIHandler(router, { clientInterceptors: [requestInputInterceptor] });
    async function call(name: keyof typeof router, value: unknown) {
      const result = await handler.handle(
        new Request(`http://localhost/${name}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(transport === "rpc" ? { json: value } : value),
        }),
      );
      if (!result.matched) throw new Error("test route did not match");
      const raw: unknown = await result.response.json();
      const body = transport === "rpc" ? z.object({ json: z.unknown() }).parse(raw).json : raw;
      return { status: result.response.status, raw: JSON.stringify(raw), body };
    }

    it("sanitizes raw record keys and unknown property names; valid input still succeeds", async () => {
      for (const value of [
        { envs: { PRIVATE_KEY: 7 } },
        { envs: {}, PRIVATE_KEY: "PRIVATE_VALUE" },
      ]) {
        const result = await call("input", value);
        expect(result.status).toBe(400);
        expect(errorSchema.parse(result.body)).toMatchObject({
          code: "BAD_REQUEST",
          message: "Input validation failed",
          data: {
            issues: [{ path: "PRIVATE_KEY" in value ? [] : ["envs"], message: expect.any(String) }],
          },
        });
        expect(result.raw).not.toContain("PRIVATE");
      }
      expect((await call("input", { envs: { GOOD: "value" } })).status).toBe(200);
    });

    it("leaves output validation opaque with status 500, and non-zod issues fail closed", async () => {
      const output = await call("output", {});
      expect(output.status).toBe(500);
      expect(errorSchema.parse(output.body)).toMatchObject({ code: "INTERNAL_SERVER_ERROR" });
      expect(errorSchema.parse(output.body).data).toBeUndefined();
      expect(output.raw).not.toContain("private-output");
      const nonZod = await call("standard", {});
      expect(nonZod.status).toBe(400);
      expect(errorSchema.parse(nonZod.body).data?.issues).toEqual([
        { path: [], message: "invalid value" },
      ]);
    });
  });
}

it("preserves the original input message and cause, and only catches BAD_REQUEST ValidationErrors", async () => {
  const parsed = input.safeParse({ envs: { PRIVATE_KEY: 7 } });
  if (parsed.success) throw new Error("expected refusal");
  const cause = new ValidationError({
    message: "Input validation failed",
    issues: parsed.error.issues,
  });
  const error = new ORPCError("BAD_REQUEST", { message: "Original message", cause });
  const options = {
    procedure: { "~orpc": { inputSchema: input } },
    path: ["input"],
    next: async () => {
      throw error;
    },
  };
  await expect(requestInputInterceptor(options)).rejects.toMatchObject({
    code: "BAD_REQUEST",
    message: "Original message",
    cause,
    data: { issues: [{ path: ["envs"], message: "expected string" }] },
  });
  await expect(requestInputInterceptor(options)).rejects.toBeInstanceOf(RequestInputError);
  for (const untouched of [
    new ORPCError("INTERNAL_SERVER_ERROR", { cause }),
    new ORPCError("BAD_REQUEST", { message: "domain rule" }),
    new Error("internal parse"),
  ]) {
    await expect(
      requestInputInterceptor({
        ...options,
        next: async () => {
          throw untouched;
        },
      }),
    ).rejects.toBe(untouched);
  }
});

it("drops untyped request issues but retains credential definition-domain feedback", async () => {
  const issues = [{ path: ["PRIVATE_KEY"], message: "PRIVATE_VALUE" }];
  const options = {
    procedure: { "~orpc": {} },
    path: ["input"],
    next: async () => {
      throw new ORPCError("BAD_REQUEST", { data: { issues } });
    },
  };
  await expect(requestInputInterceptor(options)).rejects.toMatchObject({
    code: "BAD_REQUEST",
    data: {},
  });
  const domain = new ORPCError("BAD_REQUEST", {
    data: { code: "definition.invalid", issues: [{ path: "login", message: "definition reason" }] },
  });
  await expect(
    requestInputInterceptor({
      ...options,
      next: async () => {
        throw domain;
      },
    }),
  ).rejects.toBe(domain);
});
