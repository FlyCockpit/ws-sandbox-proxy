import { describe, expect, it } from "vitest";
import {
  isUserDeviceLoginScope,
  parseUserDeviceLoginScope,
  USER_LOGIN_READ_SCOPES,
  USER_LOGIN_TEMPLATE_SCOPES,
  USER_LOGIN_WRITE_SCOPES,
  type UserLoginGrant,
  type UserLoginRequest,
  userDeviceLoginScope,
  userLoginGrantSchema,
  userLoginGrantWidening,
  userLoginScopes,
} from "./user-device-login";

const grant: UserLoginGrant = {
  access: "write",
  templates: false,
  poolMode: "SELECTED",
  poolIds: ["pool-1"],
  ownSandboxesOnly: false,
  maxLiveSandboxes: 3,
  expiresInDays: 30,
  name: "wssp login",
};

describe("user device login scope", () => {
  it.each<UserLoginRequest>([
    {},
    { access: "read" },
    { access: "write" },
    { access: "write", templates: true },
    { pools: ["build", "gpu", "pool_ID-1"] },
    { pools: ["a".repeat(191)] },
    { ownSandboxesOnly: true },
    { maxLiveSandboxes: 1 },
    { maxLiveSandboxes: 1000 },
    ...([1, 7, 30, 90] as const).map((expiresInDays) => ({ expiresInDays })),
    { pools: Array.from({ length: 50 }, (_, i) => `pool-${i}`) },
    {
      access: "write",
      pools: ["build", "gpu"],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 3,
      expiresInDays: 90,
    },
  ])("round-trips request %#", (request) => {
    const scope = userDeviceLoginScope(request);
    expect(parseUserDeviceLoginScope(scope)).toEqual(request);
    expect(isUserDeviceLoginScope(scope)).toBe(true);
    expect(userDeviceLoginScope(parseUserDeviceLoginScope(scope) ?? {})).toBe(scope);
  });

  it("serializes tokens in a stable order and accepts other token orders", () => {
    const request = parseUserDeviceLoginScope(
      "user-login templates expires:90 limit:3 own-only pools:build,gpu access:write",
    );
    expect(request).not.toBeNull();
    expect(userDeviceLoginScope(request ?? {})).toBe(
      "user-login access:write templates pools:build,gpu own-only limit:3 expires:90",
    );
  });

  it.each([
    undefined,
    null,
    "",
    "USER-LOGIN",
    "user-login:read",
    "host-slug:build",
    " user-login",
    ...["\n", "\r", "\t"].flatMap((suffix) =>
      ["limit:1", "expires:7", "pools:build", "own-only"].map(
        (token) => `user-login ${token}${suffix}`,
      ),
    ),
    "user-login templates",
    "user-login access:read templates",
    "user-login templates access:read",
    "user-login access:write templates:true",
    "user-login access:write templates templates",
    "user-login unknown",
    "user-login unknown:value",
    "user-login access:read access:write",
    "user-login pools:a pools:b",
    "user-login own-only own-only",
    "user-login limit:1 limit:2",
    "user-login expires:1 expires:7",
    "user-login  access:read",
    "user-login ",
    "user-login access:read ",
    "user-login\taccess:read",
    "user-login\naccess:read",
    "user-login access:admin",
    "user-login access",
    "user-login access:",
    "user-login own-only:true",
    "user-login pools:",
    "user-login pools:a,",
    "user-login pools:,a",
    "user-login pools:a,,b",
    "user-login pools:a,a",
    "user-login pools:-build",
    "user-login pools:_build",
    "user-login pools:build/gpu",
    "user-login pools:build.gpu",
    "user-login pools:é",
    `user-login pools:${"a".repeat(192)}`,
    `user-login pools:${Array.from({ length: 51 }, (_, i) => `p${i}`).join(",")}`,
    "user-login limit:0",
    "user-login limit:1001",
    "user-login limit:01",
    "user-login limit:-1",
    "user-login limit:1.5",
    "user-login limit:1e2",
    "user-login limit:",
    "user-login expires:2",
    "user-login expires:01",
    "user-login expires:",
  ])("rejects malformed scope %s", (scope) => {
    expect(parseUserDeviceLoginScope(scope)).toBeNull();
    expect(isUserDeviceLoginScope(scope)).toBe(false);
  });
});

describe("userLoginGrantWidening", () => {
  it("does not constrain a bare legacy request", () => {
    expect(
      userLoginGrantWidening(
        {},
        {
          ...grant,
          poolMode: "ALL_USABLE",
          poolIds: [],
          maxLiveSandboxes: null,
          expiresInDays: 90,
        },
        null,
      ),
    ).toEqual([]);
  });

  it("reports each dimension independently and together", () => {
    const request: UserLoginRequest = {
      access: "read",
      pools: ["build"],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 1,
      expiresInDays: 1,
    };
    expect(userLoginGrantWidening(request, grant, ["pool-2"])).toEqual([
      "access",
      "pools",
      "ownSandboxesOnly",
      "maxLiveSandboxes",
      "expiresInDays",
    ]);
    expect(userLoginGrantWidening({ access: "read" }, grant, null)).toEqual(["access"]);
    expect(userLoginGrantWidening({ pools: ["build"] }, grant, ["pool-2"])).toEqual(["pools"]);
    expect(userLoginGrantWidening({ ownSandboxesOnly: true }, grant, null)).toEqual([
      "ownSandboxesOnly",
    ]);
    expect(userLoginGrantWidening({ maxLiveSandboxes: 1 }, grant, null)).toEqual([
      "maxLiveSandboxes",
    ]);
    expect(userLoginGrantWidening({ expiresInDays: 7 }, grant, null)).toEqual(["expiresInDays"]);
  });

  it("treats unlimited sandboxes and all-usable pools as widening explicit restrictions", () => {
    expect(
      userLoginGrantWidening(
        { pools: ["build"], maxLiveSandboxes: 3 },
        { ...grant, poolMode: "ALL_USABLE", poolIds: [], maxLiveSandboxes: null },
        ["pool-1"],
      ),
    ).toEqual(["pools", "maxLiveSandboxes"]);
  });

  it.each([null, []])("unresolved requested pools never permit another selection (%s)", (ids) => {
    expect(userLoginGrantWidening({ pools: ["missing"] }, grant, ids)).toEqual(["pools"]);
  });

  it("accepts equal grants and narrowing in every dimension", () => {
    const request: UserLoginRequest = {
      access: "write",
      pools: ["build", "gpu"],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 3,
      expiresInDays: 30,
    };
    const equal = { ...grant, poolIds: ["pool-1", "pool-2"], ownSandboxesOnly: true };
    expect(userLoginGrantWidening(request, equal, ["pool-1", "pool-2"])).toEqual([]);
    expect(
      userLoginGrantWidening(
        request,
        { ...equal, access: "read", poolIds: ["pool-2"], maxLiveSandboxes: 1, expiresInDays: 1 },
        ["pool-1", "pool-2"],
      ),
    ).toEqual([]);
  });
});

describe("template authoring grants", () => {
  it("defaults stored grants from before template opt-in to false", () => {
    const { templates: _templates, ...stored } = grant;
    expect(userLoginGrantSchema.parse(stored)).toEqual(grant);
  });

  it("requires write access and a boolean opt-in", () => {
    expect(userLoginGrantSchema.safeParse({ ...grant, templates: true }).success).toBe(true);
    expect(
      userLoginGrantSchema.safeParse({ ...grant, access: "read", templates: true }).success,
    ).toBe(false);
    expect(userLoginGrantSchema.safeParse({ ...grant, templates: "true" }).success).toBe(false);
  });

  it("adds exactly the two template scopes only to opted-in write access", () => {
    expect(USER_LOGIN_TEMPLATE_SCOPES).toEqual(["templates:write", "templates:build"]);
    expect(userLoginScopes("write", true)).toEqual([
      ...USER_LOGIN_WRITE_SCOPES,
      ...USER_LOGIN_TEMPLATE_SCOPES,
    ]);
    expect(userLoginScopes("write", false)).toEqual(USER_LOGIN_WRITE_SCOPES);
    expect(userLoginScopes("read", false)).toEqual(USER_LOGIN_READ_SCOPES);
    expect(userLoginScopes("read", true)).toEqual(USER_LOGIN_READ_SCOPES);
  });

  it("requires confirmation for unrequested authoring even on a bare request", () => {
    const authoring = { ...grant, templates: true };
    expect(userLoginGrantWidening({}, authoring, null)).toEqual(["templates"]);
    expect(userLoginGrantWidening({ access: "write" }, authoring, null)).toEqual(["templates"]);
    expect(userLoginGrantWidening({ access: "write", templates: true }, authoring, null)).toEqual(
      [],
    );
    expect(userLoginGrantWidening({ access: "write", templates: true }, grant, null)).toEqual([]);
  });
});
