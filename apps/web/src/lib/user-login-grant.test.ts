import { userLoginGrantSchema } from "@wssp/config/user-device-login";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_USER_LOGIN_DRAFT,
  draftFromRequest,
  draftMaxLiveSandboxes,
  parseUserLoginRequested,
  requestAsUserLoginRequest,
  resolvedRequestedPoolIds,
  userLoginDraftGap,
  userLoginGrantFromDraft,
} from "./user-login-grant";

const requested = {
  access: "write" as const,
  pools: [
    { ref: "build", pool: { id: "pool-1", slug: "build", label: "Build farm", ownerName: null } },
    { ref: "gpu", pool: null },
  ],
  ownSandboxesOnly: true as const,
  maxLiveSandboxes: 3,
  expiresInDays: 90 as const,
};

describe("user login request defaults", () => {
  it("keeps old CLI defaults and gives each draft its own pool selection", () => {
    expect(draftFromRequest()).toEqual(DEFAULT_USER_LOGIN_DRAFT);
    expect(draftFromRequest({})).toEqual(DEFAULT_USER_LOGIN_DRAFT);
    expect(draftFromRequest().poolIds).not.toBe(draftFromRequest().poolIds);
  });
  it("preselects every request field and excludes unresolved pools", () => {
    expect(userLoginGrantFromDraft(draftFromRequest(requested))).toEqual({
      access: "write",
      templates: false,
      templatesRetire: false,
      credentialsRead: false,
      credentialsWrite: false,
      credentialsUse: "none",
      credentialIds: [],
      poolMode: "SELECTED",
      poolIds: ["pool-1"],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 3,
      expiresInDays: 90,
      name: "wssp login",
    });
    expect(resolvedRequestedPoolIds(requested)).toEqual(["pool-1"]);
    expect(requestAsUserLoginRequest(requested)).toEqual({ ...requested, pools: ["build", "gpu"] });
  });
  it("never turns an entirely unresolved pool request into all pools", () => {
    const draft = draftFromRequest({ pools: [{ ref: "gpu", pool: null }] });
    expect(draft.poolMode).toBe("SELECTED");
    expect(userLoginGrantFromDraft(draft)).toBeNull();
  });
  it("defensively parses the wire summary", () => {
    expect(parseUserLoginRequested(requested)).toEqual(requested);
    expect(parseUserLoginRequested(undefined)).toBeUndefined();
    expect(parseUserLoginRequested({ access: "admin" })).toBeUndefined();
    expect(parseUserLoginRequested({ pools: [{ ref: "gpu" }] })).toBeUndefined();
  });
});

describe("userLoginGrantFromDraft", () => {
  it("requires an access choice and defaults to all pools and 30 days", () => {
    expect(userLoginGrantFromDraft(DEFAULT_USER_LOGIN_DRAFT)).toBeNull();
    const grant = userLoginGrantFromDraft(draftFromRequest({ access: "read" }));
    expect(grant).toEqual({
      access: "read",
      templates: false,
      templatesRetire: false,
      credentialsRead: false,
      credentialsWrite: false,
      credentialsUse: "none",
      credentialIds: [],
      poolMode: "ALL_USABLE",
      poolIds: [],
      ownSandboxesOnly: false,
      maxLiveSandboxes: null,
      expiresInDays: 30,
      name: "wssp login",
    });
    expect(userLoginGrantSchema.safeParse(grant).success).toBe(true);
  });

  it("drops a hidden pool selection from an all-pools grant", () => {
    const grant = userLoginGrantFromDraft({
      ...draftFromRequest({ access: "read" }),
      poolIds: ["pool-1"],
    });
    expect(grant?.poolIds).toEqual([]);
  });

  it("keeps selected pools, the limit, expiry and a trimmed name", () => {
    expect(
      userLoginGrantFromDraft({
        name: "  laptop  ",
        access: "write",
        templates: false,
        templatesRetire: false,
        credentialsRead: false,
        credentialsWrite: false,
        credentialsUse: "none",
        credentialIds: [],
        poolMode: "SELECTED",
        poolIds: ["pool-1", "pool-2"],
        ownSandboxesOnly: true,
        maxLiveSandboxes: " 3 ",
        expiresInDays: "7",
      }),
    ).toEqual({
      access: "write",
      templates: false,
      templatesRetire: false,
      credentialsRead: false,
      credentialsWrite: false,
      credentialsUse: "none",
      credentialIds: [],
      poolMode: "SELECTED",
      poolIds: ["pool-1", "pool-2"],
      ownSandboxesOnly: true,
      maxLiveSandboxes: 3,
      expiresInDays: 7,
      name: "laptop",
    });
  });

  it.each([
    ["SELECTED with no pools", { poolMode: "SELECTED" as const, poolIds: [] }],
    ["a blank name", { name: "   " }],
    ["a name over 120 characters", { name: "x".repeat(121) }],
    ["a zero limit", { maxLiveSandboxes: "0" }],
    ["a limit over 1000", { maxLiveSandboxes: "1001" }],
    ["a fractional limit", { maxLiveSandboxes: "2.5" }],
    ["a negative limit", { maxLiveSandboxes: "-1" }],
    ["an unoffered expiry", { expiresInDays: "14" }],
    ["no expiry", { expiresInDays: "" }],
  ])("refuses %s", (_label, change) => {
    expect(
      userLoginGrantFromDraft({ ...draftFromRequest({ access: "read" }), ...change }),
    ).toBeNull();
  });
});

describe("draftMaxLiveSandboxes", () => {
  it("reads empty as no limit and rejects non-integers", () => {
    expect(draftMaxLiveSandboxes("")).toBeNull();
    expect(draftMaxLiveSandboxes("  ")).toBeNull();
    expect(draftMaxLiveSandboxes("12")).toBe(12);
    expect(draftMaxLiveSandboxes("1e2")).toBeUndefined();
  });
});

it("preselects only requested template authoring; never preselects retirement or any credential opt-in", () => {
  expect(draftFromRequest().templates).toBe(false);
  expect(draftFromRequest().templatesRetire).toBe(false);
  expect(draftFromRequest().credentialsRead).toBe(false);
  expect(draftFromRequest().credentialsWrite).toBe(false);
  expect(draftFromRequest().credentialsUse).toBe("none");
  expect(draftFromRequest().credentialIds).toEqual([]);
  expect(draftFromRequest({ access: "write" })).toMatchObject({
    templates: false,
    templatesRetire: false,
    credentialsRead: false,
    credentialsWrite: false,
    credentialsUse: "none",
    credentialIds: [],
  });
  // use:all is NEVER preselected even when requested with write access.
  expect(draftFromRequest({ access: "write", credentialsUse: "all" })).toMatchObject({
    credentialsUse: "none",
    credentialIds: [],
  });
  // Requested retire/credential opt-ins stay unchecked; requested logins only
  // prefill the (unsent) picker, excluding unresolved refs.
  const requestedDraft = draftFromRequest({
    access: "write",
    templates: true,
    templatesRetire: true,
    credentials: ["read"],
    credentialsUse: [
      { ref: "codex", credential: { id: "cred-1", name: "codex" } },
      { ref: "missing", credential: null },
    ],
  });
  expect(requestedDraft).toMatchObject({
    templates: true,
    templatesRetire: false,
    credentialsRead: false,
    credentialsWrite: false,
    credentialsUse: "none",
    credentialIds: ["cred-1"],
  });
  expect(userLoginGrantFromDraft(requestedDraft)).toMatchObject({
    templatesRetire: false,
    credentialsRead: false,
    credentialsUse: "none",
    credentialIds: [],
  });
  // Only the approver's explicit choices put them in the grant.
  const draft = {
    ...requestedDraft,
    templatesRetire: true,
    credentialsRead: true,
    credentialsUse: "selected" as const,
  };
  expect(userLoginGrantFromDraft(draft)).toMatchObject({
    templates: true,
    templatesRetire: true,
    credentialsRead: true,
    credentialsWrite: false,
    credentialsUse: "selected",
    credentialIds: ["cred-1"],
  });
  expect(userLoginGrantFromDraft({ ...draft, access: "read" })).toBeNull();
  // Drops hidden credentialIds when switching to `all` or `none`.
  expect(userLoginGrantFromDraft({ ...draft, credentialsUse: "all" })).toMatchObject({
    credentialsUse: "all",
    credentialIds: [],
  });
});

describe("userLoginDraftGap", () => {
  const write = { ...DEFAULT_USER_LOGIN_DRAFT, access: "write" as const };
  it("names the empty selection that keeps a draft from being a grant", () => {
    expect(userLoginDraftGap(DEFAULT_USER_LOGIN_DRAFT)).toBeNull();
    expect(userLoginDraftGap(write)).toBeNull();
    expect(userLoginDraftGap({ ...write, credentialsUse: "selected" })).toBe("credentials");
    expect(
      userLoginDraftGap({ ...write, credentialsUse: "selected", credentialIds: ["cred-1"] }),
    ).toBeNull();
    expect(userLoginDraftGap({ ...write, poolMode: "SELECTED" })).toBe("pools");
    expect(userLoginDraftGap({ ...write, maxLiveSandboxes: "1e" })).toBe("invalid");
    expect(userLoginDraftGap({ ...write, name: "" })).toBe("invalid");
  });
});
