import { describe, expect, it } from "vitest";
import {
  isUserDeviceLoginScope,
  parseUserDeviceLoginScope,
  USER_LOGIN_CREDENTIAL_SCOPES,
  USER_LOGIN_READ_SCOPES,
  USER_LOGIN_TEMPLATE_RETIRE_SCOPES,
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
  templatesRetire: false,
  credentialsRead: false,
  credentialsWrite: false,
  credentialsUse: "none",
  credentialIds: [],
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
    { access: "write", templatesRetire: true },
    { access: "write", credentials: ["read"] },
    { access: "write", credentials: ["read", "write"] },
    { access: "write", credentialsUse: ["codex"] },
    { access: "write", credentialsUse: ["codex", "My Claude Login", "cred_1"] },
    { access: "write", credentialsUse: ["漢".repeat(70)] },
    { access: "write", credentialsUse: "all" },
    {
      access: "write",
      templates: true,
      templatesRetire: true,
      credentials: ["read"],
      credentialsUse: ["codex", "claude"],
    },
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
    "user-login templates-retire",
    "user-login access:read templates-retire",
    "user-login access:write templates-retire:true",
    "user-login access:write templates-retire templates-retire",
    "user-login credentials:read",
    "user-login access:read credentials:read",
    "user-login access:write credentials:",
    "user-login access:write credentials:use",
    "user-login access:write credentials:admin",
    "user-login access:write credentials:read,read",
    "user-login access:write credentials:read credentials:write",
    "user-login credentials-use-all",
    "user-login access:read credentials-use-all",
    "user-login access:write credentials-use-all:true",
    "user-login access:write credentials-use-all credentials-use-all",
    "user-login credentials-use:codex",
    "user-login access:read credentials-use:codex",
    "user-login access:write credentials-use:",
    "user-login access:write credentials-use:a,",
    "user-login access:write credentials-use:,a",
    "user-login access:write credentials-use:a,a",
    "user-login access:write credentials-use:%ZZ",
    "user-login access:write credentials-use:%20codex",
    "user-login access:write credentials-use:codex credentials-use-all",
    "user-login access:write credentials-use-all credentials-use:codex",
    `user-login access:write credentials-use:${Array.from({ length: 51 }, (_, i) => `c${i}`).join(",")}`,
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

describe("template authoring, retirement and credential grants", () => {
  it("defaults stored grants from before opt-ins to off", () => {
    const {
      templates: _templates,
      templatesRetire: _templatesRetire,
      credentialsRead: _credentialsRead,
      credentialsWrite: _credentialsWrite,
      credentialsUse: _credentialsUse,
      credentialIds: _credentialIds,
      ...stored
    } = grant;
    expect(userLoginGrantSchema.parse(stored)).toEqual(grant);
  });

  it("requires write access and valid shapes for every write-only option", () => {
    for (const key of [
      "templates",
      "templatesRetire",
      "credentialsRead",
      "credentialsWrite",
    ] as const) {
      expect(userLoginGrantSchema.safeParse({ ...grant, [key]: true }).success).toBe(true);
      expect(
        userLoginGrantSchema.safeParse({ ...grant, access: "read", [key]: true }).success,
      ).toBe(false);
      expect(userLoginGrantSchema.safeParse({ ...grant, [key]: "true" }).success).toBe(false);
    }
    expect(
      userLoginGrantSchema.safeParse({
        ...grant,
        credentialsUse: "selected",
        credentialIds: ["cred-1"],
      }).success,
    ).toBe(true);
    expect(
      userLoginGrantSchema.safeParse({ ...grant, credentialsUse: "all", credentialIds: [] })
        .success,
    ).toBe(true);
    expect(
      userLoginGrantSchema.safeParse({
        ...grant,
        access: "read",
        credentialsUse: "all",
        credentialIds: [],
      }).success,
    ).toBe(false);
    expect(
      userLoginGrantSchema.safeParse({
        ...grant,
        access: "read",
        credentialsUse: "selected",
        credentialIds: ["cred-1"],
      }).success,
    ).toBe(false);
    expect(
      userLoginGrantSchema.safeParse({ ...grant, credentialsUse: "selected", credentialIds: [] })
        .success,
    ).toBe(false);
    expect(
      userLoginGrantSchema.safeParse({ ...grant, credentialsUse: "all", credentialIds: ["cred-1"] })
        .success,
    ).toBe(false);
    expect(
      userLoginGrantSchema.safeParse({
        ...grant,
        credentialsUse: "none",
        credentialIds: ["cred-1"],
      }).success,
    ).toBe(false);
    expect(
      userLoginGrantSchema.safeParse({
        ...grant,
        credentialsUse: "selected",
        credentialIds: ["cred-1", "cred-1"],
      }).success,
    ).toBe(false);
  });

  it("adds exactly the opted-in scopes only to write access", () => {
    expect(USER_LOGIN_TEMPLATE_SCOPES).toEqual(["templates:write", "templates:build"]);
    expect(USER_LOGIN_TEMPLATE_RETIRE_SCOPES).toEqual(["templates:retire"]);
    expect(USER_LOGIN_CREDENTIAL_SCOPES).toEqual({
      read: "credentials:read",
      write: "credentials:write",
      use: "credentials:use",
    });
    expect(userLoginScopes("write", { templates: true })).toEqual([
      ...USER_LOGIN_WRITE_SCOPES,
      ...USER_LOGIN_TEMPLATE_SCOPES,
    ]);
    expect(
      userLoginScopes("write", {
        templates: true,
        templatesRetire: true,
        credentialsRead: true,
        credentialsWrite: true,
        credentialsUse: "selected",
      }),
    ).toEqual([
      ...USER_LOGIN_WRITE_SCOPES,
      ...USER_LOGIN_TEMPLATE_SCOPES,
      ...USER_LOGIN_TEMPLATE_RETIRE_SCOPES,
      "credentials:read",
      "credentials:write",
      "credentials:use",
    ]);
    expect(userLoginScopes("write", { templatesRetire: true })).toEqual([
      ...USER_LOGIN_WRITE_SCOPES,
      "templates:retire",
    ]);
    expect(userLoginScopes("write", { credentialsUse: "all" })).toEqual([
      ...USER_LOGIN_WRITE_SCOPES,
      "credentials:use",
    ]);
    expect(userLoginScopes("write", { credentialsUse: "none" })).toEqual(USER_LOGIN_WRITE_SCOPES);
    expect(userLoginScopes("write")).toEqual(USER_LOGIN_WRITE_SCOPES);
    expect(userLoginScopes("read")).toEqual(USER_LOGIN_READ_SCOPES);
    expect(
      userLoginScopes("read", {
        templates: true,
        templatesRetire: true,
        credentialsRead: true,
        credentialsWrite: true,
        credentialsUse: "all",
      }),
    ).toEqual(USER_LOGIN_READ_SCOPES);
  });

  it("requires confirmation for every unrequested opt-in and widened login allowlist", () => {
    const allOptIns: UserLoginGrant = {
      ...grant,
      templates: true,
      templatesRetire: true,
      credentialsRead: true,
      credentialsWrite: true,
      credentialsUse: "all",
      credentialIds: [],
    };
    expect(userLoginGrantWidening({}, allOptIns, null)).toEqual([
      "templates",
      "templatesRetire",
      "credentialsRead",
      "credentialsWrite",
      "credentialsUse",
    ]);
    expect(userLoginGrantWidening({ access: "write" }, allOptIns, null)).toEqual([
      "templates",
      "templatesRetire",
      "credentialsRead",
      "credentialsWrite",
      "credentialsUse",
    ]);
    expect(
      userLoginGrantWidening(
        {
          access: "write",
          templates: true,
          templatesRetire: true,
          credentials: ["read", "write"],
          credentialsUse: "all",
        },
        allOptIns,
        null,
      ),
    ).toEqual([]);
    // Narrowing from use:all to a selected allowlist is not widening.
    expect(
      userLoginGrantWidening(
        { access: "write", credentialsUse: "all" },
        { ...grant, credentialsUse: "selected", credentialIds: ["cred-1"] },
        null,
      ),
    ).toEqual([]);
    // Widening from a requested login allowlist to another login or to all requires confirmation.
    expect(
      userLoginGrantWidening(
        { access: "write", credentialsUse: ["codex"] },
        { ...grant, credentialsUse: "selected", credentialIds: ["cred-1"] },
        null,
        ["cred-1"],
      ),
    ).toEqual([]);
    expect(
      userLoginGrantWidening(
        { access: "write", credentialsUse: ["codex"] },
        { ...grant, credentialsUse: "selected", credentialIds: ["cred-1", "cred-2"] },
        null,
        ["cred-1"],
      ),
    ).toEqual(["credentialsUse"]);
    expect(
      userLoginGrantWidening(
        { access: "write", credentialsUse: ["codex"] },
        { ...grant, credentialsUse: "all", credentialIds: [] },
        null,
        ["cred-1"],
      ),
    ).toEqual(["credentialsUse"]);
    expect(
      userLoginGrantWidening(
        { access: "write", credentialsUse: ["missing"] },
        { ...grant, credentialsUse: "selected", credentialIds: ["cred-1"] },
        null,
        [],
      ),
    ).toEqual(["credentialsUse"]);
    expect(userLoginGrantWidening({ access: "write", templates: true }, grant, null)).toEqual([]);
  });
});
